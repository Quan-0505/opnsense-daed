#!/usr/bin/env python3
"""
构建符合 FreeBSD pkg(8) 与 OPNsense 26.7 规范的标准插件安装包 os-daed-<version>.pkg。
支持在 Windows / Linux / FreeBSD 上纯标准库运行，自动规范 LF 换行、权限与 SHA256 文件清单。
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import tarfile
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
VERSION_PATH = "/usr/local/opnsense/version/daed"
DEFAULT_VERSION = json.loads((ROOT_DIR / "os-daed" / VERSION_PATH[1:]).read_text(encoding="utf-8"))["product_version"]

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


# DAED 3.2.0. Pin paths and uncompressed bytes, independent of tar/gzip metadata.
WEB_TREE_SHA256 = "a774e3ffded188a5ed80c0fca9c29666a963658d65a9ae8203d7890f9c2d0eea"
WEB_FILE_COUNT = 103
WEB_PATH = re.compile(r"(?:assets/[A-Za-z0-9_.-]+\.(?:js|css|ttf)|index\.html|logo\.webp)")


def check_web_path(name, size, seen):
    if (not WEB_PATH.fullmatch(name) or ".." in name or name in seen or
            size <= 0 or size > 8 * 1024 * 1024 or len(seen) >= WEB_FILE_COUNT):
        raise ValueError(f"unexpected DAED web entry: {name!r}")


def verify_web_tree(files):
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}
    digest = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
    if len(hashes) != WEB_FILE_COUNT or digest != WEB_TREE_SHA256:
        raise ValueError(f"DAED web tree differs from the pinned build: {len(hashes)} files, SHA256 {digest}")


def bundle_web(source, output):
    """Pack only the matching static application. Never normalize JS or CSS."""
    files = {}
    for path in sorted(source.rglob("*")):
        name = path.relative_to(source).as_posix()
        if path.is_symlink():
            raise ValueError(f"unexpected link: {name}")
        if name == "assets" and path.is_dir():
            continue
        if not path.is_file():
            raise ValueError(f"unexpected web item: {name}")
        check_web_path(name, path.stat().st_size, files)
        files[name] = path.read_bytes()
    verify_web_tree(files)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w:") as tf:
                for name, data in sorted(files.items()):
                    info = tarfile.TarInfo("daed-web/" + name)
                    info.size = len(data)
                    info.mode = 0o644
                    tf.addfile(info, io.BytesIO(data))
    return {"path": str(output), "files": len(files), "sha256": hashlib.sha256(output.read_bytes()).hexdigest()}


def read_web_bundle(path):
    files = {}
    with tarfile.open(path, "r:gz") as tf:
        for member in tf:
            if not member.isfile() or not member.name.startswith("daed-web/"):
                raise ValueError(f"unexpected DAED web archive member: {member.name!r}")
            name = member.name[len("daed-web/"):]
            check_web_path(name, member.size, files)
            if sum(map(len, files.values())) + member.size > 16 * 1024 * 1024:
                raise ValueError("DAED web archive exceeds size limit")
            with tf.extractfile(member) as src:
                files[name] = src.read()
    verify_web_tree(files)
    return files


def patch_import_hook(source: bytes) -> bytes:
    """Patch only the two successful import mutations and their shared hook."""
    start = source.index(b"function Ho(e)")
    stop = source.index(b"function Uo()", start)
    callback = b"onSuccess:()=>{Ho(t)}"
    if (hashlib.sha256(source[start:stop]).hexdigest() !=
            "feb83586a3158d18ff6ac018228ca171057a2aa3457f81743a08462e265ca9d2"
            or source.count(callback) != 2):
        raise ValueError("DAED import hooks changed, review the web patch")
    hook = (ROOT_DIR / "patches/web-import-refresh.js").read_text(encoding="utf-8").encode("utf-8")
    # Return the refresh promise so mutateAsync waits for the new selection.
    return (source[:start] + b"\n" + hook + b"\n" + source[stop:]).replace(callback, b"onSuccess:()=>Ho(t)")


def import_fixed_web(path):
    """Use new URLs for the fixed API and all importers, including Vite preload lists."""
    files = read_web_bundle(path)
    api = "assets/apis-tTh19udv.js"
    if api not in files:
        raise ValueError("missing pinned DAED API module")
    fixed = patch_import_hook(files[api])
    # Both servers use immutable caching for JS. Leave every original asset
    # available to tabs that were already open, including their lazy chunks.
    revision = hashlib.sha256(fixed).hexdigest()[:16]
    modules = {name: data for name, data in files.items() if name.endswith(".js")}
    changed = {api}
    while True:
        refs = [b"./" + Path(name).name.encode() for name in changed]
        parents = {name for name, data in modules.items()
                   if name not in changed and any(ref in data for ref in refs)}
        if not parents:
            break
        changed.update(parents)

    if len(changed) != 19 or "index.html" not in files:
        raise ValueError("unexpected DAED module graph")
    names = {name: name[:-3] + "-" + revision + ".js" for name in sorted(changed)}
    result = files.copy()
    for name in [*names, "index.html"]:
        data = fixed if name == api else files[name]
        for old, new in names.items():
            # index.html links to ./assets/..., Vite chunks use ./... .
            data = data.replace(Path(old).name.encode(), Path(new).name.encode())
        if data == files[name]:
            raise ValueError(f"DAED module was not updated: {name}")
        result[names.get(name, name)] = data
    return result


def patch_latency_feedback(files):
    """Keep the prior import fix and its immutable URLs for open tabs."""
    overview = "assets/Orchestrate-5p2MaPhd.js"
    subscription = "assets/Subscription-fwSWBk1a.js"
    entry = "assets/index-CpncyICE.js"
    for name, digest in [
        (overview, "c4b50df014fcdd756de82d2a764c799b7afa4d8e38694baf8ace223a169b557a"),
        (subscription, "e923dd5912b2c3c73e1764ccedee136beebffb9bbae1d696f06a30f407dbe1db"),
    ]:
        if hashlib.sha256(files[name]).hexdigest() != digest:
            raise ValueError("DAED latency hooks changed, review the web patch")

    def replace(text, old, new, expected=1):
        if text.count(old) != expected:
            raise ValueError(f"unexpected DAED latency hook: {old}")
        return text.replace(old, new)

    # Extend the existing job owner. Do not start a second test or add a poller.
    old = {name: name[:-3] + "-6724cf096666e96f.js" for name in (overview, subscription, entry)}
    panel = files[old[overview]].decode()
    notice = (ROOT_DIR / "patches/web-latency-feedback.js").read_text(encoding="utf-8")
    panel = replace(panel, "function Ie({fallbackTotal:", "\n" + notice + "\nfunction Ie({fallbackTotal:")
    panel = replace(panel, "let{t:r}=D(),i=se(),a=k(),o=ue(),{data:s,refetch:c}=P(Fe,!0)",
                    "const [issue,report]=(0,q.useState)(null);"
                    "let{t:r,i18n:locale}=D(),i=se(),a=k(),o=ue(),{data:s,refetch:c,failureCount:lost}=P(Fe,!0)")
    panel = replace(panel, "N(n)||e<=0)return;let i=n?.id??null,",
                    "N(n))return;let i=n?.id??null;if(e<=0)return report({type:'empty',id:i});report(null);let ")
    panel = replace(panel, "N(t)||t&&t.id!==i)return;x.error(e instanceof Error?e.message:r(`error`))",
                    "N(t)||t&&t.id!==i)return;report({type:'start',id:i})")
    panel = replace(panel, "m.current=!0,d.current=`cancelling`",
                    "const pending=d.current==='starting';report(null);m.current=!0,d.current=`cancelling`")
    panel = replace(panel, "!e||!N(e))return;await o.mutateAsync",
                    "!e||!N(e)){if(pending&&(!e||e.id===t?.id))report({type:'aborted',id:e?.id??null});return}"
                    "await o.mutateAsync")
    panel = replace(panel, "N(t)&&x.error(e instanceof Error?e.message:r(`error`))",
                    "N(t)&&report({type:'cancel',id:t.id})")
    panel = replace(panel, "progress:b,start:S}}", "progress:b,start:S,"
                    "notice:daedLatencyFeedback(locale?.language,v,b,issue,lost>0)}}")
    panel = replace(panel, "progress:Be,start:Ve}=Ie(", "progress:Be,start:Ve,notice:probeNotice}=Ie(")
    panel = replace(panel, "onTestAllNodeLatencies:Ve", "probeNotice,onTestAllNodeLatencies:Ve", 2)
    panel = replace(panel, "testingLatencyProgress:k}", "testingLatencyProgress:k,probeNotice}")
    panel = replace(panel, "onAction:E?T:w,children:[", "onAction:E?T:w,children:[probeNotice,")
    sub = files[old[subscription]].decode()
    sub = replace(sub, "lastLatencyProbeAt:a,", "lastLatencyProbeAt:a,probeNotice,")
    sub = replace(sub, "Q=i?", "Q=probeNotice?void 0:i?")
    sub = replace(sub, "children:[Q&&(0,J.jsx)(`div`", "children:[probeNotice,Q&&(0,J.jsx)(`div`")
    sub = replace(sub, "onClick:()=>{n?c():o()}", "'aria-label':u(n?'actions.cancel':'latency.testAllNodes'),"
                  "onClick:()=>{n?c():o()}")

    # The dependency order is Subscription -> Orchestrate -> entry -> HTML.
    # Keep the 3.3.0_1 / 3.3.1 URLs for open tabs and cached lazy imports.
    result = files.copy()

    def add_graph(sub, panel):
        previous_index = result["index.html"]
        renamed = {}
        for name, text in [(subscription, sub), (overview, panel), (entry, files[old[entry]].decode()),
                           ("index.html", files["index.html"].decode())]:
            for previous, updated in renamed.items():
                text = text.replace(Path(previous).name, Path(updated).name)
            data = text.encode()
            if name == "index.html":
                result[name] = data
                continue
            revision = hashlib.sha256(data).hexdigest()[:16]
            renamed[old[name]] = name[:-3] + "-" + revision + ".js"
            result[renamed[old[name]]] = data
        if result["index.html"] == previous_index:
            raise ValueError("missing DAED entry link")

    add_graph(sub, panel)
    # Custom nodes can run a job even without subscriptions. Use the same
    # node count as the shared controller, and allow cancelling an active job
    # even while a background refresh temporarily returns no nodes.
    panel = replace(panel, "lastLatencyProbeAt:Ee,probeNotice,",
                    "lastLatencyProbeAt:Ee,probeNotice,hasTestNodes:Math.max(Z.length,ke)>0,")
    sub = replace(sub, "lastLatencyProbeAt:a,probeNotice,", "lastLatencyProbeAt:a,probeNotice,hasTestNodes,")
    sub = replace(sub, "children:[e.length>0&&(0,J.jsxs)(`div`,{className:`flex items-center gap-2`",
                  "children:[(n||hasTestNodes||e.length>0)&&(0,J.jsxs)(`div`,{className:`flex items-center gap-2`")
    add_graph(sub, panel)
    return result


def package_web(path):
    return patch_latency_feedback(import_fixed_web(path))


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
        for name, data in package_web(web_tar).items():
            entries[f"/usr/local/share/daed/web/{name}"] = (data, 0o644)

    return [(k, entries[k][0], entries[k][1]) for k in sorted(entries.keys())]


def build_pkg(
    output_path: Path,
    version: str = DEFAULT_VERSION,
    abi: str = "FreeBSD:15:amd64",
    arch: str = "freebsd:15:x86:64",
    product_abi: str = "26.7",
    root_dir: Path = ROOT_DIR,
    include_binary: bool = True,
    include_web: bool = True,
):
    items = collect_package_files(root_dir, include_binary=include_binary, include_web=include_web)
    if not re.fullmatch(r"[0-9][0-9A-Za-z._+,-]*", version):
        raise ValueError("invalid package version")
    for i, (path, data, mode) in enumerate(items):
        if path == VERSION_PATH:
            info = json.loads(data)
            if info["product_version"] != version or info["product_abi"] != product_abi:
                info.update(product_version=version, product_abi=product_abi)
                items[i] = (path, (json.dumps(info, indent=4) + "\n").encode(), mode)
            break
    else:
        raise ValueError("missing OPNsense version file")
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

    now = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))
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
    parser.add_argument("--version", default=DEFAULT_VERSION)
    parser.add_argument("--abi", default="FreeBSD:15:amd64")
    parser.add_argument("--arch", default="freebsd:15:x86:64")
    parser.add_argument("--product-abi", default="26.7")
    parser.add_argument("--out", default=None)
    parser.add_argument("--bundle-web", type=Path, metavar="DIR",
                        help="verify a DAED 3.2.0 static tree and write only daed-web.tar.gz (or --out)")
    parser.add_argument("--skip-binary", action="store_true")
    parser.add_argument("--skip-web", action="store_true")
    args = parser.parse_args()

    if args.bundle_web is not None:
        out = Path(args.out) if args.out else ROOT_DIR / "daed-web.tar.gz"
        print(json.dumps(bundle_web(args.bundle_web, out), ensure_ascii=False, indent=2))
        return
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
