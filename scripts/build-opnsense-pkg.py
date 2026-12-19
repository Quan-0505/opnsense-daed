#!/usr/bin/env python3
"""
构建符合 FreeBSD pkg(8) 与 OPNsense 26.7 规范的标准插件安装包 os-daed-<version>.pkg。
支持在 Windows / Linux / FreeBSD 上纯标准库运行，自动规范 LF 换行、权限与 SHA256 文件清单。
"""

import argparse
import hashlib
import io
import json
import os
import tarfile
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent

EXEC_PATHS = {
    "/usr/local/bin/daed",
    "/usr/local/etc/rc.d/daed",
    "/usr/local/libexec/daed/daed-helper.py",
    "/usr/local/libexec/daed/daed-watchdog.sh",
}

TEXT_EXTENSIONS = {
    ".php", ".inc", ".xml", ".volt", ".conf", ".py", ".sh", ".env", ".txt", ".md", ".json", ".js", ".css", ".html", ".svg",
}

FORBIDDEN_NAMES = {"daed.db", "daed.db-wal", "daed.db-shm", "wing.db", "secrets.json"}

POST_INSTALL_SCRIPT = """#!/bin/sh
mkdir -p /usr/local/etc/daed /usr/local/etc/daed/backups /usr/local/share/daed/web /usr/local/share/dae /var/run/daed /var/log/daed
chmod 750 /usr/local/etc/daed /usr/local/etc/daed/backups
chmod 755 /usr/local/bin/daed /usr/local/etc/rc.d/daed /usr/local/libexec/daed/daed-helper.py /usr/local/libexec/daed/daed-watchdog.sh
service configd restart >/dev/null 2>&1 || true
sleep 1
/usr/local/sbin/configctl template reload OPNsense/Daed >/dev/null 2>&1 || true
if [ -f /usr/local/etc/lighttpd_webgui/conf.d/daed.conf ]; then
    if ! /usr/local/sbin/lighttpd -tt -f /usr/local/etc/lighttpd_webgui/lighttpd.conf >/dev/null 2>&1; then
        echo "WARN: lighttpd mod_proxy check failed, removing daed.conf to keep WebGUI safe."
        rm -f /usr/local/etc/lighttpd_webgui/conf.d/daed.conf
    fi
fi
/usr/local/sbin/pluginctl -m >/dev/null 2>&1 || true
/usr/local/bin/php -r 'require_once("/usr/local/opnsense/mvc/script/load_phalcon.php"); (new \\OPNsense\\Base\\Menu\\MenuSystem())->invalidateCache(); (new \\OPNsense\\Base\\Menu\\MenuSystem())->persist(false); (new \\OPNsense\\Core\\ACL())->invalidateCache();' >/dev/null 2>&1 || true
/usr/local/sbin/configctl webgui restart >/dev/null 2>&1 || true
/usr/local/sbin/configctl filter reload >/dev/null 2>&1 || true
if [ -f /var/run/daed/daed.pid ]; then
    /usr/local/etc/rc.d/daed onerestart >/dev/null 2>&1 || true
fi
exit 0
"""

PRE_DEINSTALL_SCRIPT = """#!/bin/sh
/usr/local/etc/rc.d/daed onestop >/dev/null 2>&1 || true
/sbin/pfctl -a daed -F all >/dev/null 2>&1 || true
/sbin/ifconfig daed0 destroy >/dev/null 2>&1 || true
rm -f /usr/local/etc/lighttpd_webgui/conf.d/daed.conf /usr/local/etc/rc.conf.d/daed /var/run/daed/pf.anchor /var/run/daed/pf_direct.table
exit 0
"""

POST_DEINSTALL_SCRIPT = """#!/bin/sh
service configd restart >/dev/null 2>&1 || true
/usr/local/sbin/pluginctl -m >/dev/null 2>&1 || true
/usr/local/bin/php -r 'require_once("/usr/local/opnsense/mvc/script/load_phalcon.php"); (new \\OPNsense\\Base\\Menu\\MenuSystem())->invalidateCache(); (new \\OPNsense\\Base\\Menu\\MenuSystem())->persist(false); (new \\OPNsense\\Core\\ACL())->invalidateCache();' >/dev/null 2>&1 || true
/usr/local/sbin/configctl webgui restart >/dev/null 2>&1 || true
/usr/local/sbin/configctl filter reload >/dev/null 2>&1 || true
echo "os-daed removed. User state (/usr/local/etc/daed/daed.db) was preserved."
exit 0
"""


def normalize_if_text(rel_path: str, data: bytes) -> bytes:
    p = Path(rel_path)
    is_text = p.suffix.lower() in TEXT_EXTENSIONS or p.name in {"+TARGETS", "daed", "rc.conf.d"}
    if is_text and b"\x00" not in data[:4096]:
        return data.replace(b"\r\n", b"\n")
    return data


def collect_package_files(root_dir: Path, include_binary: bool = True, include_web: bool = True):
    """返回 list[(abs_target_path, bytes, mode)]，全部为确定性排序且过滤敏感文件。"""
    entries = {}

    pkg_tree = root_dir / "os-daed"
    if not pkg_tree.exists():
        raise FileNotFoundError(f"missing os-daed directory: {pkg_tree}")

    for path in sorted(pkg_tree.rglob("*")):
        if not path.is_file():
            continue
        if path.name in FORBIDDEN_NAMES or path.suffix == ".pyc" or "__pycache__" in path.parts:
            continue
        rel = path.relative_to(pkg_tree).as_posix()
        abs_path = "/" + rel
        data = normalize_if_text(abs_path, path.read_bytes())
        mode = 0o755 if abs_path in EXEC_PATHS else 0o644
        entries[abs_path] = (data, mode)

    if include_binary:
        bin_path = root_dir / "daed-freebsd-amd64"
        if not bin_path.exists():
            raise FileNotFoundError(f"missing FreeBSD binary: {bin_path}")
        entries["/usr/local/bin/daed"] = (bin_path.read_bytes(), 0o755)

    if include_web:
        web_tar = root_dir / "daed-web.tar.gz"
        if not web_tar.exists():
            raise FileNotFoundError(f"missing web bundle: {web_tar}")
        with tarfile.open(web_tar, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                mname = member.name.lstrip("./")
                if mname.startswith("daed-web/"):
                    mname = mname[len("daed-web/"):]
                elif mname.startswith("web/"):
                    mname = mname[len("web/"):]
                if not mname or Path(mname).name in FORBIDDEN_NAMES:
                    continue
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                abs_path = f"/usr/local/share/daed/web/{mname}"
                entries[abs_path] = (fobj.read(), 0o644)

    return [(k, entries[k][0], entries[k][1]) for k in sorted(entries.keys())]


def build_pkg(
    output_path: Path,
    version: str = "3.1.0",
    abi: str = "FreeBSD:15:amd64",
    arch: str = "freebsd:15:x86:64",
    product_abi: str = "26.7",
    root_dir: Path = ROOT_DIR,
    include_binary: bool = True,
    include_web: bool = True,
):
    items = collect_package_files(root_dir, include_binary=include_binary, include_web=include_web)
    flatsize = sum(len(data) for _, data, _ in items)
    files_manifest = {}
    for abs_path, data, _ in items:
        digest = hashlib.sha256(data).hexdigest()
        files_manifest[abs_path] = f"1${digest}"

    compact_manifest = {
        "name": "os-daed",
        "origin": "opnsense/os-daed",
        "version": version,
        "comment": "Rust DAED native engine for OPNsense (FreeBSD TUN + PF kernel bypass)",
        "maintainer": "Quan-0505 <noreply@users.noreply.github.com>",
        "www": "https://github.com/Quan-0505/rust-daed",
        "abi": abi,
        "arch": arch,
        "prefix": "/usr/local",
        "flatsize": flatsize,
        "licenselogic": "single",
        "licenses": ["AGPLv3"],
        "desc": (
            "Native FreeBSD/OPNsense port of Rust DAED (dae-core + BoringSSL ML-KEM) "
            "using PF kernel direct bypass (<daed_direct>), zero-copy TUN smoltcp stack, "
            "Fail-Open watchdog, and integrated DaedNext web console."
        ),
        "categories": ["net"],
        "annotations": {
            "FreeBSD_version": "1501000",
            "product_abi": product_abi,
            "product_arch": "amd64",
            "product_id": "os-daed",
            "product_name": "daed",
            "product_tier": "4",
            "product_version": version,
        },
    }

    full_manifest = dict(compact_manifest)
    full_manifest["files"] = files_manifest
    full_manifest["scripts"] = {
        "post-install": POST_INSTALL_SCRIPT,
        "pre-deinstall": PRE_DEINSTALL_SCRIPT,
        "post-deinstall": POST_DEINSTALL_SCRIPT,
    }

    now = int(time.time())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output_path, "w:xz", preset=6) as tf:
        for meta_name, obj in (
            ("+COMPACT_MANIFEST", compact_manifest),
            ("+MANIFEST", full_manifest),
        ):
            raw = (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            ti = tarfile.TarInfo(name=meta_name)
            ti.size = len(raw)
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "wheel"
            ti.mtime = now
            tf.addfile(ti, io.BytesIO(raw))

        for abs_path, data, mode in items:
            ti = tarfile.TarInfo(name=abs_path)
            ti.size = len(data)
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "wheel"
            ti.mtime = now
            tf.addfile(ti, io.BytesIO(data))

    sha = hashlib.sha256(output_path.read_bytes()).hexdigest()
    return {
        "path": str(output_path),
        "files": len(items),
        "flatsize": flatsize,
        "pkg_bytes": output_path.stat().st_size,
        "sha256": sha,
    }


def main():
    parser = argparse.ArgumentParser(description="Build standard OPNsense/FreeBSD os-daed .pkg archive")
    parser.add_argument("--version", default="3.1.0")
    parser.add_argument("--abi", default="FreeBSD:15:amd64")
    parser.add_argument("--arch", default="freebsd:15:x86:64")
    parser.add_argument("--product-abi", default="26.7")
    parser.add_argument("--out", default=None)
    parser.add_argument("--skip-binary", action="store_true")
    parser.add_argument("--skip-web", action="store_true")
    args = parser.parse_args()

    out = Path(args.out) if args.out else (ROOT_DIR / f"os-daed-{args.version}.pkg")
    res = build_pkg(
        output_path=out,
        version=args.version,
        abi=args.abi,
        arch=args.arch,
        product_abi=args.product_abi,
        include_binary=not args.skip_binary,
        include_web=not args.skip_web,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
