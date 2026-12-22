"""Regression tests for the DAED / OPNsense boundary. No running router is needed."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("builder", ROOT / "scripts/build-opnsense-pkg.py")
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)
VIEW = ROOT / "os-daed/usr/local/opnsense/mvc/app/views/OPNsense/Daed/index.volt"


class ConsoleBoundary(unittest.TestCase):
    def test_host_tabs_map_to_app_routes_without_replacing_the_app(self):
        text = VIEW.read_text(encoding="utf-8")
        app_keys = ["overview", "log", "config", "dns", "routing", "group", "node", "subscription"]
        self.assertEqual(re.findall(r'data-daed-tab="([a-z]+)"', text), app_keys + ["general", "diagnose"])
        self.assertEqual(text.count("<iframe "), 1)
        self.assertIn("window.location.origin + '/daed-ui/api'", text)
        self.assertIn("consoleFrame.src = '/daed-ui/#/'", text)
        self.assertIn('href="/ui/daed?daed_standalone=1"', text)
        self.assertIn("window.location.replace('/daed-ui/' + section)", text)
        self.assertLess(text.index("if (mountConsole())"), text.rindex("loadSettings();"))
        for unsafe in ["markFlatResourceDialogs", "switchDaedPanelInFrame", "pinOuterTopDuringBoot",
                       "window.scrollTo", "postMessage(", "navBtns", ".pushState(", ".replaceState("]:
            self.assertNotIn(unsafe, text)
        # Large forms use the available workspace. Keep confirmation and action controls local.
        style = text.split("style.textContent =", 1)[1].split("win.document.head", 1)[0]
        self.assertIn("sidebar-wrapper", style)
        self.assertIn("shell-mobile-nav", style)
        self.assertIn("#workspace-main > .mx-auto", style)
        self.assertIn(".workspace-heading > div > h1", style)
        self.assertIn("contentObserver.observe(win.document.body)", text)
        self.assertNotIn("documentElement.scrollHeight", text)
        dialogs = re.findall(r'body > \[data-slot="alert-dialog-content"\]\s*\{([^}]+)\}', style)
        self.assertEqual(len(dialogs), 2)
        for block in dialogs:
            self.assertLessEqual(set(re.findall(r"([a-z-]+):", block)), {"top", "max-height"})
        for selector in re.findall(r'[^{}]+(?=\{)', style):
            if 'dialog-header' in selector or 'dialog-footer' in selector:
                self.assertIn('[data-slot="dialog-content"]', selector)
                self.assertTrue(':has([data-slot="tabs"])' in selector or 'html[data-daed-tight]' in selector)
        self.assertIn('[data-slot="dialog-content"]:has([data-slot="tabs"])', style)
        for key in ("dialog-close", "dialog-overlay", "width: 100vw", "button {", "position: fixed"):
            self.assertNotIn(key, style)
        self.assertNotRegex(style, r'(?:^|[;{])\s*height:\s*100%')
        activate = text.split("function activateTab(", 1)[1].split("\n    }", 1)[0]
        for key in (".src", "mountConsole", ".click()"):
            self.assertNotIn(key, activate)
        self.assertIn("win.location.hash =", activate)
        self.assertIn("route.params.set('panel', tabKey)", activate)
        self.assertIn("if (modal)", activate)
        self.assertIn("currententrychange", text)
        self.assertIn("attributeFilter:['aria-current']", text)
        panels = re.findall(r'<a [^>]*role="tab"[^>]*aria-controls="pane-([a-z]+)"', text)
        self.assertEqual(panels, ["console"] * 8 + ["general", "diagnose"])
        for name in ["overview", "general", "diagnose"]:
            self.assertIn(f'aria-labelledby="daed-tab-{name}"', text)

    def test_narrow_host_and_service_safeguards(self):
        text = VIEW.read_text(encoding="utf-8")
        self.assertIn('body:has(#daed-root) { min-width:0; }', text)
        self.assertIn('id="srv-status-tag" title="查看体检与网卡" aria-controls="pane-diagnose"', text)
        self.assertIn('id="daed-stop-cancel" autofocus', text)
        self.assertIn('stopDialog.showModal()', text)
        self.assertIn('if (btn.disabled || serviceBusy) return;', text)
        self.assertEqual(text.count("'/api/daed/service/stop'"), 1)
        self.assertNotIn("min-width: 560px", text)

    def test_bilingual_and_upgrade_migration_panels_integrated(self):
        text = VIEW.read_text(encoding="utf-8")
        for panel_id in ('id="dm-panel"', 'id="du-panel"', 'id="du-pkg-path"', 'id="du-start"', 'id="du-revert"', 'id="dm-apply"'):
            self.assertIn(panel_id, text)
        for endpoint in (
            "'/api/daed/service/migratePreview'",
            "'/api/daed/service/migrateApply'",
            "'/api/daed/service/upgradeStatus'",
            "'/api/daed/service/upgradeTrial'",
            "'/api/daed/service/upgradeConfirm'",
            "'/api/daed/service/upgradeRevert'",
        ):
            self.assertIn(endpoint, text)
        self.assertIn("window.setDaedHostLang", text)
        self.assertIn("Safe Upgrade & Rollback", text)
        self.assertIn("Linux Config Migration", text)

    def test_no_implicit_fallback_to_an_older_web_tree(self):
        with self.assertRaises(ValueError):
            builder.verify_web_tree({"index.html": b"old"})

    def test_invalid_web_members(self):
        for name in ["../index.html", "/index.html", "daed.db", "assets/.env",
                     r"assets\malformed.js", "assets/../logo.webp", "assets/debug.map"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                builder.check_web_path(name, 12, {})
        with self.assertRaises(ValueError):
            builder.check_web_path("index.html", 100, {"index.html": b"already"})
        with self.assertRaises(ValueError):
            builder.check_web_path("assets/ui.js", 100_000_000, {})

    def test_web_archive_rejects_links_and_duplicate_names(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bad.tar.gz"
            for kind in ["link", "repeat", "absolute"]:
                with tarfile.open(path, mode="w:gz") as tf:
                    for i in range(2):
                        info = tarfile.TarInfo("daed-web/index.html")
                        info.size = 1
                        if i and kind == "absolute":
                            info.name = "/daed-web/assets/a.js"
                        if i and kind == "link":
                            info.name = "daed-web/assets/a.js"
                            info.type = tarfile.SYMTYPE
                            info.linkname = "index.html"
                            info.size = 0
                        tf.addfile(info, io.BytesIO(b"a"))
                with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "unexpected"):
                    builder.read_web_bundle(path)

    def test_input_bundle_keeps_exact_static_bytes_and_is_reproducible(self):
        files = {"index.html": b"html\r\n", "assets/Test.js": b"1\r\n", "assets/a.css": b"*{}"}
        hashes = {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}
        digest = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
        with tempfile.TemporaryDirectory() as d, patch.object(builder, "WEB_FILE_COUNT", len(files)), \
                patch.object(builder, "WEB_TREE_SHA256", digest):
            root = Path(d)
            (root / "os-daed").mkdir()
            src = root / "static"
            (src / "assets").mkdir(parents=True)
            for k, v in files.items():
                (src / k).write_bytes(v)
            out = root / "daed-web.tar.gz"
            self.assertEqual(builder.bundle_web(src, out)["sha256"], builder.bundle_web(src, root / "2.gz")["sha256"])
            with self.assertRaisesRegex(ValueError, "missing pinned DAED API module"):
                builder.collect_package_files(root, include_binary=False)
            (src / "index.html").write_bytes(b"html\n")
            with self.assertRaisesRegex(ValueError, "differs"):
                builder.bundle_web(src, out)
            self.assertEqual(builder.read_web_bundle(out), files)

    @unittest.skipUnless((ROOT / "daed-web.tar.gz").is_file(), "local WebUI build not supplied")
    def test_local_bundle_is_the_pinned_release(self):
        tree = builder.read_web_bundle(ROOT / "daed-web.tar.gz")
        self.assertEqual(len(tree), 103)
        self.assertIn("index.html", tree)
        self.assertTrue(any(name.startswith("assets/apis-") for name in tree))

    @unittest.skipUnless((ROOT / "daed-web.tar.gz").is_file(), "local WebUI build not supplied")
    def test_import_fix_has_new_urls_throughout_the_module_graph(self):
        path = ROOT / "daed-web.tar.gz"
        original = builder.read_web_bundle(path)
        files = builder.import_fixed_web(path)
        api = "assets/apis-tTh19udv.js"
        with self.assertRaises(ValueError):
            builder.patch_import_hook(original[api].replace(b"Ho(t)", b"changed(t)", 1))
        # A tab opened before the upgrade can still request its original lazy chunks.
        self.assertEqual([k for k in original if files[k] != original[k]], ["index.html"])
        additions = files.keys() - original.keys()
        self.assertEqual(len(additions), 19)
        patched = next(k for k in additions if k.startswith("assets/apis-"))
        self.assertEqual(files[patched].count(b"onSuccess:()=>Ho(t)"), 2)
        revision = hashlib.sha256(files[patched]).hexdigest()[:16]
        previous = {k.replace("-" + revision + ".js", ".js"): k for k in additions}
        self.assertTrue(previous.keys() <= original.keys())
        # Check both static and dynamic references, including Vite's preload list.
        visited, pending = set(), ["index.html"]
        while pending:
            name = pending.pop()
            if name in visited:
                continue
            self.assertIn(name, files)
            self.assertNotIn(name, previous)
            visited.add(name)
            for ref in re.findall(rb"\./(?:assets/)?([\w.-]+\.js)\b", files[name]):
                pending.append("assets/" + ref.decode())
        self.assertTrue(additions <= visited)
        current = builder.package_web(path)
        with self.assertRaises(ValueError):
            builder.patch_latency_feedback({**files, "assets/Orchestrate-5p2MaPhd.js": b"changed"})
        self.assertEqual([k for k in files if current[k] != files[k]], ["index.html"])
        added = current.keys() - files.keys()
        legacy = {
            "assets/Subscription-fwSWBk1a-31a1b14ca1c18419.js",
            "assets/Orchestrate-5p2MaPhd-a7f99c9b0f973528.js",
            "assets/index-CpncyICE-d499425d267bde46.js",
        }
        self.assertEqual(len(added), 6)
        self.assertTrue(legacy <= added)
        for name in added:
            self.assertTrue(name.endswith("-" + hashlib.sha256(current[name]).hexdigest()[:16] + ".js"))
        # Each previous lazy chunk is retained, but the new entry must load only
        # the active one, including every Vite preload reference.
        seen, pending = set(), ["index.html"]
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            self.assertIn(name, current)
            seen.add(name)
            for ref in re.findall(rb"\./(?:assets/)?([\w.-]+\.js)\b", current[name]):
                pending.append("assets/" + ref.decode())
        self.assertEqual(added - seen, legacy)
        self.assertEqual(sum(b"hasTestNodes" in current[k] for k in seen), 2)
        self.assertEqual(len(visited - seen), 3)
        self.assertEqual(len(visited), len(seen))
        self.assertIn(patched, seen)
        self.assertTrue(any(b"data-daed-probe" in current[k] for k in seen))
        files = current
        records = builder.collect_package_files(ROOT, include_binary=False)
        self.assertEqual([(p, data, mode) for p, data, mode in records if p.startswith("/usr/local/share/daed/web/")],
                         [("/usr/local/share/daed/web/" + k, files[k], 0o644) for k in sorted(files)])


if __name__ == "__main__":
    unittest.main()
