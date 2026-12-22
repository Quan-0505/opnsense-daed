"""Protected hot-upgrade and instant rollback engine for os-daed on OPNsense.

Replaces the core package without triggering full WebGUI/PF reloads (+POST_INSTALL
is bypassed via `pkg add -I`), runs an independent rollback daemon on a bounded
deadline, verifies runtime readiness and PF anchor integrity, and preserves the
live SQLite database (daed.db) across both upgrades and rollbacks.
"""
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows unit test runner
    fcntl = None

FORBIDDEN_PKG_ENTRIES = {"daed.db", "daed.db-wal", "daed.db-shm", "wing.db", "secrets.json"}
ALLOWED_STAGE_DIRS = (
    "/tmp",
    "/var/tmp",
    "/root",
    "/var/cache/pkg",
    "/usr/local/etc/daed/backups/packages",
)
EXEC_TARGETS = (
    "/usr/local/bin/daed",
    "/usr/local/etc/rc.d/daed",
    "/usr/local/libexec/daed/daed-helper.py",
    "/usr/local/libexec/daed/daed-watchdog.sh",
)
DEFAULT_UPGRADE_TIMEOUT = 180
DEFAULT_RELEASE_SOURCE = "https://api.github.com/repos/Quan-0505/opnsense-daed/releases/latest"
MAX_REMOTE_PKG_BYTES = 64 * 1024 * 1024
SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(\S+)$")
PKG_VER_RE = re.compile(r"os-daed-([0-9][0-9A-Za-z._+,-]{0,48})\.pkg$")


def _clean_volt_cache():
    for root in (Path("/tmp"), Path("/var/cache/opnsense")):
        if not root.is_dir():
            continue
        try:
            for item in root.rglob("*"):
                if item.is_file() and "daed" in item.name.lower() and "volt" in item.name.lower():
                    item.unlink(missing_ok=True)
        except OSError:
            pass


def inspect_pkg_archive(pkg_path, verify_checksums=True):
    """Validate a FreeBSD .pkg archive offline before touching the system."""
    path = Path(pkg_path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("package path must be a regular file (symlinks rejected)")
    size = path.stat().st_size
    if size < 512 or size > 256 * 1024 * 1024:
        raise ValueError("package file size out of bounds")

    pkg_sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
    try:
        with tarfile.open(path, mode="r:*") as tf:
            members = tf.getmembers()
            by_name = {}
            for m in members:
                if ".." in Path(m.name).parts:
                    raise ValueError("path traversal detected in package archive")
                if Path(m.name).name in FORBIDDEN_PKG_ENTRIES:
                    raise ValueError(f"forbidden state file in package: {m.name}")
                if m.issym() or m.islnk() or m.isdev():
                    raise ValueError(f"unsupported special file in package: {m.name}")
                by_name[m.name] = m

            if "+MANIFEST" not in by_name:
                raise ValueError("missing +MANIFEST in package archive")
            raw_manifest = tf.extractfile(by_name["+MANIFEST"]).read().decode("utf-8")
            manifest = json.loads(raw_manifest)
            if manifest.get("name") != "os-daed":
                raise ValueError("package name must be os-daed")
            version = str(manifest.get("version") or "")
            if not re.fullmatch(r"[0-9][0-9A-Za-z._+,-]{0,48}", version):
                raise ValueError("invalid package version in manifest")

            files_map = manifest.get("files")
            if not isinstance(files_map, dict) or not files_map:
                raise ValueError("package manifest contains no files")

            for abs_target, expected_entry in files_map.items():
                if not abs_target.startswith("/") or ".." in Path(abs_target).parts:
                    raise ValueError(f"invalid target path in manifest: {abs_target}")
                if isinstance(expected_entry, dict):
                    expected = str(expected_entry.get("sum") or "")
                elif isinstance(expected_entry, str):
                    expected = expected_entry
                else:
                    raise ValueError(f"invalid checksum entry for {abs_target}")
                member = by_name.get(abs_target) or by_name.get(abs_target.lstrip("/"))
                if member is None or not member.isfile():
                    raise ValueError(f"missing payload file declared in manifest: {abs_target}")
                payload = tf.extractfile(member).read()
                digest = "1$" + hashlib.sha256(payload).hexdigest()
                if verify_checksums and expected and expected != "-" and digest != expected:
                    raise ValueError(f"checksum mismatch for {abs_target}")
    except (tarfile.TarError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"malformed FreeBSD package: {exc}") from exc

    return {
        "name": "os-daed",
        "version": version,
        "abi": str(manifest.get("abi") or ""),
        "files": len(files_map),
        "bytes": size,
        "sha256": pkg_sha256,
        "path": str(path),
    }


def validate_stage_path(raw_path, allowed_dirs=ALLOWED_STAGE_DIRS):
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("missing package path")
    raw = raw_path.strip()
    if len(raw) > 512 or not raw.endswith(".pkg") or any(c in raw for c in ("\x00", "\n", "\r")):
        raise ValueError("package path must end with .pkg")
    candidate = Path(raw)
    if candidate.is_symlink():
        raise ValueError("symlink package path is not allowed")
    resolved = candidate.resolve(strict=True)
    if not any(
        resolved == Path(base).resolve() or Path(base).resolve() in resolved.parents
        for base in allowed_dirs
        if Path(base).exists()
    ):
        raise ValueError("package must reside in a trusted local staging directory")
    return resolved


def installed_version(host):
    rc, out, _ = host.run_cmd(["/usr/sbin/pkg", "query", "%v", "os-daed"], timeout=5)
    if rc == 0 and out.strip():
        return out.strip()
    ver_file = Path("/usr/local/opnsense/version/daed")
    if ver_file.is_file():
        try:
            return str(json.loads(ver_file.read_text(encoding="utf-8")).get("product_version") or "")
        except (OSError, ValueError):
            pass
    return ""


def list_package_backups(pkg_dir):
    pkg_dir = Path(pkg_dir)
    if not pkg_dir.is_dir():
        return []
    items = []
    for p in sorted(pkg_dir.glob("os-daed-*.pkg"), key=lambda f: f.stat().st_mtime, reverse=True):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            meta = inspect_pkg_archive(p, verify_checksums=False)
            items.append({
                "filename": p.name,
                "version": meta["version"],
                "bytes": meta["bytes"],
                "sha256": meta["sha256"],
                "mtime": int(p.stat().st_mtime),
            })
        except ValueError:
            continue
    return items


def archive_installed_pkg(host, pkg_dir, keep=4):
    pkg_dir = Path(pkg_dir)
    pkg_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(pkg_dir, 0o750)
    except OSError:
        pass

    cur_ver = installed_version(host)
    if not cur_ver:
        raise RuntimeError("cannot determine currently installed os-daed version")

    rc, _, err = host.run_cmd(["/usr/sbin/pkg", "create", "-f", "txz", "-o", str(pkg_dir), "os-daed"], timeout=45)
    if rc != 0:
        raise RuntimeError(f"pkg create backup failed: {err.strip() or rc}")

    candidates = sorted(
        pkg_dir.glob(f"os-daed-{cur_ver}*.pkg"),
        key=lambda f: f.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        raise RuntimeError("pkg create succeeded but backup archive not found")
    chosen = candidates[0]
    try:
        os.chmod(chosen, 0o640)
    except OSError:
        pass
    inspect_pkg_archive(chosen, verify_checksums=False)

    all_pkgs = sorted(pkg_dir.glob("os-daed-*.pkg"), key=lambda f: f.stat().st_mtime, reverse=True)
    for old in all_pkgs[keep:]:
        if old != chosen:
            try:
                old.unlink()
            except OSError:
                pass
    return chosen


def _read_trial(trial_file):
    try:
        return json.loads(Path(trial_file).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


@contextmanager
def _upgrade_lock(host):
    """Serialize upgrade/rollback operations without holding PF's policy.lock.

    Holding policy.lock while invoking `/usr/local/etc/rc.d/daed onerestart`
    would deadlock its child helper calls (`clear-pf`, `route-init`, `apply-pf`).
    """
    lock_path = Path(getattr(host, "UPGRADE_LOCK_FILE", Path(host.UPGRADE_TRIAL_FILE).with_name("upgrade.lock")))
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if fcntl is None:
        yield
        return
    with lock_path.open("a+", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("another upgrade or rollback is already in progress") from exc
        try:
            yield
        finally:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass


def _install_no_scripts(host, pkg_path, enabled):
    """Install package files without running WebGUI/global-PF post-install hooks."""
    rc, out, err = host.run_cmd(["/usr/sbin/pkg", "add", "-I", "-f", str(pkg_path)], timeout=60)
    if rc != 0:
        raise RuntimeError(f"pkg add -I failed: {(err or out).strip() or rc}")
    for target in EXEC_TARGETS:
        tp = Path(target)
        if tp.is_file():
            try:
                os.chmod(tp, 0o755)
            except OSError:
                pass
    _clean_volt_cache()
    host.run_cmd(["/usr/sbin/service", "configd", "restart"], timeout=15)
    host.run_cmd(["/usr/local/sbin/configctl", "template", "reload", "OPNsense/Daed"], timeout=15)
    if enabled:
        rc_s, out_s, err_s = host.run_cmd(["/usr/local/etc/rc.d/daed", "onerestart"], timeout=60)
        if rc_s != 0 or "DAED_OK_STARTED" not in out_s.splitlines():
            raise RuntimeError(f"service restart failed: {(err_s or out_s).strip() or rc_s}")


def _verify_post_install(host, enabled, wait_seconds=12.0):
    if not enabled:
        return
    deadline = time.monotonic() + wait_seconds
    last_err = "runtime not ready"
    while time.monotonic() < deadline:
        proc = host.read_pid_and_proc()
        ready = host._ready() if proc else {}
        if proc and ready.get("productReady"):
            try:
                host.verify_active_plan(host.parse_env())
                return
            except Exception as exc:
                last_err = f"PF verification failed: {exc}"
        time.sleep(0.6)
    raise RuntimeError(last_err)


def _spawn_upgrade_guard(host, ticket):
    rc, _, _ = host.run_cmd([
        "/usr/sbin/daemon", "-f", sys.executable,
        str(Path(host.helper_path).resolve()),
        "expire-upgrade", ticket,
    ], timeout=5)
    if rc != 0:
        raise RuntimeError("cannot arm upgrade rollback watchdog")


def status(host):
    trial = _read_trial(host.UPGRADE_TRIAL_FILE)
    now = time.monotonic()
    pending = None
    if trial and trial.get("deadline", 0) > now:
        pending = {
            "id": trial["id"],
            "from_version": trial.get("from_version", ""),
            "to_version": trial.get("to_version", ""),
            "remaining": max(0, int(trial["deadline"] - now)),
            "rollback_pkg": Path(trial.get("rollback_pkg", "")).name,
        }
    backups = list_package_backups(host.PKG_BACKUP_DIR)
    cur = installed_version(host)
    rollback_candidates = [b for b in backups if b["version"] != cur] or backups
    return {
        "status": "pending" if pending else "idle",
        "installed_version": cur,
        "pending": pending,
        "rollback_available": bool(rollback_candidates),
        "recommended_rollback": rollback_candidates[0] if rollback_candidates else None,
        "backups": backups,
    }


def _rollback_to(host, pkg_path, enabled):
    meta = inspect_pkg_archive(pkg_path, verify_checksums=False)
    _install_no_scripts(host, pkg_path, enabled)
    _verify_post_install(host, enabled)
    return meta["version"]


def start_trial(host, pkg_path, timeout_sec=DEFAULT_UPGRADE_TIMEOUT, allowed_dirs=ALLOWED_STAGE_DIRS):
    timeout_sec = max(30, min(int(timeout_sec or DEFAULT_UPGRADE_TIMEOUT), 900))
    resolved = validate_stage_path(pkg_path, allowed_dirs=allowed_dirs)
    candidate = inspect_pkg_archive(resolved)

    with _upgrade_lock(host):
        if host.TRIAL_FILE.exists():
            raise RuntimeError("scope trial is currently pending; finish it first")
        existing = _read_trial(host.UPGRADE_TRIAL_FILE)
        if existing and existing.get("deadline", 0) > time.monotonic():
            raise RuntimeError("another upgrade trial is already pending")

        env = host.parse_env()
        enabled = env.get("DAED_ENABLED") == "1"
        if enabled:
            host.verify_active_plan(env)

        host.backup_db(min_interval_sec=0)
        rollback_pkg = archive_installed_pkg(host, host.PKG_BACKUP_DIR)
        from_ver = installed_version(host)
        ticket = os.urandom(16).hex()
        trial = {
            "id": ticket,
            "from_version": from_ver,
            "to_version": candidate["version"],
            "candidate_pkg": str(resolved),
            "candidate_sha256": candidate["sha256"],
            "rollback_pkg": str(rollback_pkg),
            "enabled": enabled,
            "deadline": time.monotonic() + timeout_sec,
        }
        host.write_atomic(host.UPGRADE_TRIAL_FILE, json.dumps(trial))
        try:
            _spawn_upgrade_guard(host, ticket)
            _install_no_scripts(host, resolved, enabled)
            _verify_post_install(host, enabled)
        except Exception as exc:
            Path(host.UPGRADE_TRIAL_FILE).unlink(missing_ok=True)
            try:
                restored_ver = _rollback_to(host, rollback_pkg, enabled)
                return {
                    "status": "rolled_back",
                    "reason": str(exc),
                    "restored_version": restored_ver,
                }
            except Exception as rb_exc:
                return {
                    "status": "rollback_failed",
                    "reason": f"{exc}; rollback error: {rb_exc}",
                }

        return {
            "status": "pending",
            "id": ticket,
            "from_version": from_ver,
            "to_version": candidate["version"],
            "remaining": max(0, int(trial["deadline"] - time.monotonic())),
            "rollback_pkg": rollback_pkg.name,
        }


def confirm_trial(host, ticket):
    if not isinstance(ticket, str) or not re.fullmatch(r"[0-9a-f]{32}", ticket):
        raise ValueError("invalid upgrade ticket")
    with _upgrade_lock(host):
        trial = _read_trial(host.UPGRADE_TRIAL_FILE)
        if not trial or trial.get("id") != ticket:
            return {"status": "expired"}
        if time.monotonic() >= trial.get("deadline", 0):
            Path(host.UPGRADE_TRIAL_FILE).unlink(missing_ok=True)
            restored = _rollback_to(host, trial["rollback_pkg"], bool(trial.get("enabled")))
            return {"status": "rolled_back", "restored_version": restored, "reason": "deadline expired"}

        enabled = host.parse_env().get("DAED_ENABLED") == "1"
        _verify_post_install(host, enabled, wait_seconds=4.0)
        Path(host.UPGRADE_TRIAL_FILE).unlink(missing_ok=True)
        return {
            "status": "confirmed",
            "version": installed_version(host) or trial.get("to_version", ""),
        }


def revert_or_rollback(host, target=""):
    """Revert an active trial by ticket, or roll back to a stored backup package."""
    with _upgrade_lock(host):
        if host.TRIAL_FILE.exists():
            raise RuntimeError("scope trial is currently pending; finish it first")
        trial = _read_trial(host.UPGRADE_TRIAL_FILE)
        if trial and (not target or target == trial.get("id")):
            Path(host.UPGRADE_TRIAL_FILE).unlink(missing_ok=True)
            enabled = bool(trial.get("enabled", host.parse_env().get("DAED_ENABLED") == "1"))
            restored = _rollback_to(host, trial["rollback_pkg"], enabled)
            return {"status": "rolled_back", "restored_version": restored}

        backups = list_package_backups(host.PKG_BACKUP_DIR)
        if not backups:
            raise RuntimeError("no backup package available for rollback")

        cur = installed_version(host)
        chosen = None
        if target:
            if not re.fullmatch(r"os-daed-[0-9A-Za-z._+,-]+\.pkg", target):
                raise ValueError("invalid backup filename")
            for b in backups:
                if b["filename"] == target:
                    chosen = Path(host.PKG_BACKUP_DIR) / b["filename"]
                    break
            if chosen is None:
                raise ValueError("requested backup package not found")
        else:
            diff = [b for b in backups if b["version"] != cur]
            pick = diff[0] if diff else backups[0]
            chosen = Path(host.PKG_BACKUP_DIR) / pick["filename"]

        enabled = host.parse_env().get("DAED_ENABLED") == "1"
        host.backup_db(min_interval_sec=0)
        restored = _rollback_to(host, chosen, enabled)
        return {"status": "rolled_back", "restored_version": restored, "package": chosen.name}


def expire_daemon(host, ticket):
    while True:
        trial = _read_trial(host.UPGRADE_TRIAL_FILE)
        if not trial or trial.get("id") != ticket:
            return 0
        left = trial.get("deadline", 0) - time.monotonic()
        if left <= 0:
            break
        time.sleep(min(1.0, left))
    try:
        revert_or_rollback(host, ticket)
    except Exception:
        return 1
    return 0


def _version_tuple(raw):
    text = str(raw or "").strip().lstrip("vV")
    parts = [int(p) for p in re.findall(r"\d+", text.split("-", 1)[0])]
    while len(parts) < 3:
        parts.append(0)
    pre = 0 if "-" in text else 1
    return tuple(parts[:4]) + (pre,)


def _validate_https_url(raw_url):
    url = str(raw_url or "").strip()
    if not url or len(url) > 1024 or any(c in url for c in ("\x00", "\n", "\r", " ")):
        raise ValueError("invalid HTTPS URL")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("only HTTPS remote update sources are allowed")
    host = parsed.hostname.lower()
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        raise ValueError("loopback or local hostnames are rejected")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError("unsafe IP literal in update URL")
    except ValueError as exc:
        if "unsafe IP literal" in str(exc):
            raise
    return url


def _https_fetch_bytes(url, max_bytes=2 * 1024 * 1024, timeout=20, opener=None):
    safe_url = _validate_https_url(url)
    req = urllib.request.Request(
        safe_url,
        headers={
            "User-Agent": "os-daed-opnsense-updater/3.12",
            "Accept": "application/vnd.github+json, text/plain, application/octet-stream, */*",
        },
    )
    ctx = ssl.create_default_context()
    cafile = "/usr/local/share/certs/ca-root-nss.crt"
    if Path(cafile).is_file():
        ctx.load_verify_locations(cafile=cafile)
    fetch_fn = opener if opener is not None else (lambda r, t: urllib.request.urlopen(r, timeout=t, context=ctx))
    with fetch_fn(req, timeout) as resp:
        buf = bytearray()
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            if len(buf) + len(chunk) > max_bytes:
                raise ValueError("remote response exceeds maximum allowed size")
            buf.extend(chunk)
    return bytes(buf)


def _parse_sha256sums(text):
    mapping = {}
    for line in (text or "").splitlines():
        m = SHA256_LINE_RE.match(line.strip())
        if m:
            digest = m.group(1).lower()
            rel = m.group(2).lstrip("./")
            mapping[rel] = digest
            mapping[Path(rel).name] = digest
    return mapping


def inspect_staged_pkg(pkg_path, allowed_dirs=ALLOWED_STAGE_DIRS):
    """Validate an uploaded or locally staged .pkg with strict per-file SHA-256 verification."""
    resolved = validate_stage_path(pkg_path, allowed_dirs=allowed_dirs)
    meta = inspect_pkg_archive(resolved, verify_checksums=True)
    meta["status"] = "ok"
    meta["pkg_path"] = str(resolved)
    return meta


def check_remote_update(host, source_url="", opener=None):
    """Check GitHub Releases API or a static FreeBSD pkg repo for a newer os-daed package."""
    cur = installed_version(host)
    url = _validate_https_url(source_url or DEFAULT_RELEASE_SOURCE)
    parsed = urllib.parse.urlparse(url)

    if parsed.hostname == "api.github.com" or url.endswith(".json"):
        raw = _https_fetch_bytes(url, max_bytes=1024 * 1024, timeout=15, opener=opener)
        data = json.loads(raw.decode("utf-8"))
        tag = str(data.get("tag_name") or "").lstrip("vV")
        assets = data.get("assets") or []
        pkg_asset = None
        sums_asset = None
        for asset in assets:
            name = str(asset.get("name") or "")
            if PKG_VER_RE.fullmatch(name):
                pkg_asset = asset
            elif name.upper() in ("SHA256SUMS", "SHA256SUMS.TXT"):
                sums_asset = asset
        if not pkg_asset or not pkg_asset.get("browser_download_url"):
            return {
                "status": "no_pkg_asset",
                "installed_version": cur,
                "latest_version": tag,
                "update_available": False,
                "release_url": str(data.get("html_url") or ""),
                "source_type": "github_release",
            }
        filename = str(pkg_asset["name"])
        m_ver = PKG_VER_RE.fullmatch(filename)
        latest = m_ver.group(1) if m_ver else tag
        expected_sha = ""
        digest_field = str(pkg_asset.get("digest") or "")
        if digest_field.startswith("sha256:") and re.fullmatch(r"[0-9a-fA-F]{64}", digest_field[7:]):
            expected_sha = digest_field[7:].lower()
        elif sums_asset and sums_asset.get("browser_download_url"):
            try:
                sums_raw = _https_fetch_bytes(
                    str(sums_asset["browser_download_url"]),
                    max_bytes=256 * 1024,
                    timeout=15,
                    opener=opener,
                ).decode("utf-8", errors="ignore")
                expected_sha = _parse_sha256sums(sums_raw).get(filename, "")
            except Exception:
                expected_sha = ""
        return {
            "status": "ok",
            "source_type": "github_release",
            "installed_version": cur,
            "latest_version": latest,
            "update_available": bool(latest) and (_version_tuple(latest) > _version_tuple(cur)),
            "filename": filename,
            "download_url": _validate_https_url(str(pkg_asset["browser_download_url"])),
            "expected_sha256": expected_sha,
            "release_url": str(data.get("html_url") or ""),
        }

    base = url.rstrip("/")
    sums_url = base if base.endswith("SHA256SUMS") else f"{base}/SHA256SUMS"
    root_base = sums_url.rsplit("/", 1)[0]
    sums_raw = _https_fetch_bytes(sums_url, max_bytes=256 * 1024, timeout=15, opener=opener).decode("utf-8", errors="ignore")
    candidates = []
    for line in sums_raw.splitlines():
        m = SHA256_LINE_RE.match(line.strip())
        if not m:
            continue
        digest = m.group(1).lower()
        rel = m.group(2).lstrip("./")
        vm = PKG_VER_RE.search(Path(rel).name)
        if not vm:
            continue
        candidates.append((_version_tuple(vm.group(1)), vm.group(1), rel, digest))
    if not candidates:
        raise ValueError("no os-daed-*.pkg entry found in remote SHA256SUMS")
    candidates.sort(key=lambda item: item[0], reverse=True)
    _, latest, rel_path, expected_sha = candidates[0]
    dl_url = _validate_https_url(f"{root_base}/{rel_path}")
    return {
        "status": "ok",
        "source_type": "static_pkg_repo",
        "installed_version": cur,
        "latest_version": latest,
        "update_available": _version_tuple(latest) > _version_tuple(cur),
        "filename": Path(rel_path).name,
        "download_url": dl_url,
        "expected_sha256": expected_sha,
        "release_url": root_base + "/",
    }


def fetch_remote_pkg(host, download_url, expected_sha256="", stage_dir="/tmp", opener=None):
    """Download a remote HTTPS .pkg into stage_dir, verify SHA-256 and archive manifest."""
    safe_url = _validate_https_url(download_url)
    expected = str(expected_sha256 or "").strip().lower()
    if expected and not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("invalid expected SHA-256 digest")

    raw = _https_fetch_bytes(safe_url, max_bytes=MAX_REMOTE_PKG_BYTES, timeout=45, opener=opener)
    actual = hashlib.sha256(raw).hexdigest()
    if expected and actual != expected:
        raise ValueError(f"downloaded package SHA-256 mismatch: expected {expected[:12]}, got {actual[:12]}")

    stage = Path(stage_dir)
    stage.mkdir(parents=True, exist_ok=True)
    old_files = sorted(stage.glob("os-daed-remote-*.pkg"), key=lambda f: f.stat().st_mtime, reverse=True)
    for stale in old_files[2:]:
        try:
            stale.unlink(missing_ok=True)
        except OSError:
            pass

    dest = stage / f"os-daed-remote-{os.urandom(6).hex()}.pkg"
    dest.write_bytes(raw)
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    try:
        meta = inspect_pkg_archive(dest, verify_checksums=True)
    except Exception:
        dest.unlink(missing_ok=True)
        raise
    meta["status"] = "ok"
    meta["pkg_path"] = str(dest)
    meta["verified_remote_sha256"] = bool(expected)
    return meta
