#!/usr/bin/env python3
"""
生成符合 FreeBSD pkg(8) v2 规范的静态软件源目录（无需 FreeBSD 宿主机，纯标准库跨平台可复现）。
可用于 GitHub Pages / GitHub Releases / 内网 HTTP 服务器，供 OPNsense 直接通过 `pkg install os-daed` 安装与升级。
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import tarfile
import time

META_CONF = """version = 2;
packing_format = "txz";
manifests = "packagesite.yaml";
filesite = "filesite.yaml";
manifests_archive = "packagesite";
filesite_archive = "filesite";
"""


def _deterministic_txz(out_path: Path, entries: list[tuple[str, bytes]], mtime: int):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz", format=tarfile.PAX_FORMAT, preset=6) as tf:
        for name, payload in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            info.mtime = mtime
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "wheel"
            tf.addfile(info, io.BytesIO(payload))
    out_path.write_bytes(buf.getvalue())


def extract_pkg_metadata(pkg_path: Path) -> dict:
    raw_bytes = pkg_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    with tarfile.open(pkg_path, mode="r:*") as tf:
        names = set(tf.getnames())
        key = "+COMPACT_MANIFEST" if "+COMPACT_MANIFEST" in names else "+MANIFEST"
        if key not in names:
            raise ValueError(f"{pkg_path.name}: missing +COMPACT_MANIFEST/+MANIFEST")
        manifest = json.loads(tf.extractfile(key).read().decode("utf-8"))

    for drop in ("files", "directories", "scripts"):
        manifest.pop(drop, None)

    rel_pkg = f"All/{pkg_path.name}"
    manifest["pkgsize"] = len(raw_bytes)
    manifest["sum"] = sha256
    manifest["path"] = rel_pkg
    manifest["repopath"] = rel_pkg
    return manifest


def build_repo(
    packages: list[Path],
    out_dir: Path,
    abi: str = "FreeBSD:15:amd64",
    base_url: str = "https://example.invalid/os-daed-repo",
    repo_name: str = "os-daed",
    priority: int = 11,
) -> dict:
    if not packages:
        raise ValueError("at least one .pkg file is required")
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", abi):
        raise ValueError("invalid FreeBSD ABI string")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", repo_name):
        raise ValueError("invalid repository name")

    epoch = int(os.environ.get("SOURCE_DATE_EPOCH") or int(time.time()))
    safe_sub = abi.lower().replace(":", "-")
    abi_dir = out_dir / safe_sub
    all_dir = abi_dir / "All"
    all_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt" and safe_sub != abi:
        alias_link = out_dir / abi
        if not alias_link.exists() and not alias_link.is_symlink():
            try:
                alias_link.symlink_to(safe_sub)
            except OSError:
                pass

    records = []
    seen_files = set()
    for pkg in sorted(packages, key=lambda p: p.name):
        if not pkg.is_file() or pkg.is_symlink():
            raise ValueError(f"invalid package file: {pkg}")
        if pkg.name in seen_files:
            raise ValueError(f"duplicate package filename: {pkg.name}")
        seen_files.add(pkg.name)
        meta = extract_pkg_metadata(pkg)
        if meta.get("abi") and meta["abi"] != abi:
            raise ValueError(f"ABI mismatch for {pkg.name}: {meta['abi']} != {abi}")
        dst = all_dir / pkg.name
        if pkg.resolve() != dst.resolve():
            shutil.copyfile(pkg, dst)
        records.append(meta)

    meta_bytes = META_CONF.encode("utf-8")
    (abi_dir / "meta.conf").write_bytes(meta_bytes)
    (abi_dir / "meta").write_bytes(meta_bytes)
    for ext in ("txz", "pkg"):
        _deterministic_txz(abi_dir / f"meta.{ext}", [("meta", meta_bytes)], epoch)

    yaml_lines = "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n" for r in records)
    yaml_bytes = yaml_lines.encode("utf-8")
    for ext in ("txz", "pkg"):
        _deterministic_txz(abi_dir / f"packagesite.{ext}", [("packagesite.yaml", yaml_bytes)], epoch)

    data_json = json.dumps({"groups": [], "packages": records}, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    for ext in ("txz", "pkg"):
        _deterministic_txz(abi_dir / f"data.{ext}", [("data", data_json)], epoch)

    clean_url = base_url.rstrip("/")
    repo_conf = (
        f"{repo_name}: {{\n"
        f'  url: "{clean_url}/{safe_sub}",\n'
        f'  mirror_type: "none",\n'
        f"  priority: {int(priority)},\n"
        f"  enabled: yes\n"
        f"}}\n"
    )
    conf_path = out_dir / f"{repo_name}.conf"
    conf_path.write_bytes(repo_conf.encode("utf-8"))

    checksums = []
    for f in sorted(abi_dir.rglob("*")):
        if f.is_file():
            rel = f.relative_to(out_dir).as_posix()
            digest = hashlib.sha256(f.read_bytes()).hexdigest()
            checksums.append(f"{digest}  {rel}\n")
    sums_path = out_dir / "SHA256SUMS"
    sums_path.write_bytes("".join(checksums).encode("utf-8"))

    return {
        "abi": abi,
        "packages": len(records),
        "latest": records[-1]["version"],
        "repo_dir": str(abi_dir),
        "client_conf": str(conf_path),
        "sha256sums": str(sums_path),
    }


def main():
    ap = argparse.ArgumentParser(description="Build static FreeBSD pkg(8) v2 repository for os-daed")
    ap.add_argument("packages", nargs="+", type=Path, help="One or more os-daed-*.pkg files")
    ap.add_argument("--out", "-o", type=Path, required=True, help="Output repository root directory")
    ap.add_argument("--abi", default="FreeBSD:15:amd64", help="Target FreeBSD ABI")
    ap.add_argument("--base-url", default="https://github.com/Quan-0505/opnsense-daed/releases/latest/download",
                    help="Base repository URL written into client .conf template")
    ap.add_argument("--name", default="os-daed", help="Repository identifier")
    args = ap.parse_args()
    summary = build_repo(args.packages, args.out, abi=args.abi, base_url=args.base_url, repo_name=args.name)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
