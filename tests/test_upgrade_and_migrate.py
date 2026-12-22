"""Unit tests for protected hot-upgrade/rollback, Unbound loop detection,
Linux DAED config migration, and static FreeBSD pkg repository generation."""
import contextlib
import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
LIBEXEC = ROOT / "os-daed/usr/local/libexec/daed"
if str(LIBEXEC) not in sys.path:
    sys.path.insert(0, str(LIBEXEC))

import daed_upgrade as upgrade
import daed_migrate as migrate


def _load_script(rel_path, mod_name):
    spec = importlib.util.spec_from_file_location(mod_name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pkg_builder = _load_script("scripts/build-opnsense-pkg.py", "pkg_builder_test")
repo_builder = _load_script("scripts/build-pkg-repo.py", "repo_builder_test")


class TestProtectedUpgradeAndRollback(unittest.TestCase):
    def _make_pkg(self, directory: Path, version: str) -> Path:
        out = directory / f"os-daed-{version}.pkg"
        pkg_builder.build_pkg(
            output_path=out,
            version=version,
            include_binary=False,
            include_web=False,
        )
        return out

    def test_inspect_pkg_archive_accepts_valid_and_rejects_tampered_or_forbidden(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            good = self._make_pkg(d, "3.10.0")
            meta = upgrade.inspect_pkg_archive(good)
            self.assertEqual(meta["name"], "os-daed")
            self.assertEqual(meta["version"], "3.10.0")
            self.assertGreater(meta["files"], 10)

            # Native FreeBSD `pkg create` stores files[path] as {"sum": "1$<sha256>", ...}
            native = d / "os-daed-3.10.0-native.pkg"
            payload = b"".join(hashlib.sha256(f"blk-{i}".encode()).digest() for i in range(40))
            manifest = {
                "name": "os-daed",
                "version": "3.10.0",
                "abi": "FreeBSD:15:amd64",
                "files": {
                    "/usr/local/bin/daed": {
                        "sum": "1$" + hashlib.sha256(payload).hexdigest(),
                        "uname": "root",
                        "gname": "wheel",
                        "perm": "0755",
                    }
                },
            }
            with tarfile.open(native, "w:xz") as tf:
                raw_m = json.dumps(manifest).encode("utf-8")
                ti = tarfile.TarInfo("+MANIFEST")
                ti.size = len(raw_m)
                tf.addfile(ti, io.BytesIO(raw_m))
                tf_p = tarfile.TarInfo("/usr/local/bin/daed")
                tf_p.size = len(payload)
                tf.addfile(tf_p, io.BytesIO(payload))
            native_meta = upgrade.inspect_pkg_archive(native)
            self.assertEqual(native_meta["version"], "3.10.0")
            self.assertEqual(native_meta["files"], 1)

            # Tamper with manifest version or inject forbidden daed.db
            bad_db = d / "bad-db.pkg"
            buf = io.BytesIO()
            with tarfile.open(good, "r:xz") as src, tarfile.open(fileobj=buf, mode="w:xz") as dst:
                for m in src.getmembers():
                    dst.addfile(m, src.extractfile(m))
                forb = tarfile.TarInfo("/usr/local/etc/daed/daed.db")
                forb.size = 4
                dst.addfile(forb, io.BytesIO(b"leak"))
            bad_db.write_bytes(buf.getvalue())
            with self.assertRaisesRegex(ValueError, "forbidden state file"):
                upgrade.inspect_pkg_archive(bad_db)

    def test_upgrade_trial_confirm_and_auto_rollback_preserve_db(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            stage_dir = d / "stage"
            pkg_bdir = d / "backups/packages"
            stage_dir.mkdir(parents=True)
            pkg_bdir.mkdir(parents=True)

            pkg_380 = self._make_pkg(d, "3.8.0")
            pkg_311 = self._make_pkg(stage_dir, "3.11.0")

            state = {"installed": "3.8.0", "healthy": True, "db_backups": 0}
            trial_file = d / "upgrade-trial.json"
            scope_trial = d / "scope-trial.json"

            def fake_run_cmd(args, timeout=8):
                cmd = " ".join(args)
                if "pkg query %v os-daed" in cmd:
                    return 0, state["installed"] + "\n", ""
                if "pkg create" in cmd:
                    dst = pkg_bdir / f"os-daed-{state['installed']}.pkg"
                    dst.write_bytes(pkg_380.read_bytes())
                    return 0, "", ""
                if "pkg add -I -f" in cmd:
                    target = Path(args[-1]).name
                    if "3.11.0" in target:
                        state["installed"] = "3.11.0"
                    elif "3.8.0" in target:
                        state["installed"] = "3.8.0"
                    return 0, "Installed\n", ""
                if "daemon -f" in cmd:
                    return 0, "", ""
                if "template reload" in cmd:
                    return 0, "OK\n", ""
                if "rc.d/daed onerestart" in cmd:
                    return (0, "DAED_OK_STARTED\n", "") if state["healthy"] else (1, "", "boom")
                return 0, "", ""

            host = SimpleNamespace(
                TRIAL_FILE=scope_trial,
                UPGRADE_TRIAL_FILE=trial_file,
                PKG_BACKUP_DIR=pkg_bdir,
                helper_path=LIBEXEC / "daed-helper.py",
                run_cmd=fake_run_cmd,
                parse_env=lambda: {"DAED_ENABLED": "1"},
                pf_lock=contextlib.nullcontext,
                verify_active_plan=lambda env: None,
                backup_db=lambda min_interval_sec=0: state.__setitem__("db_backups", state["db_backups"] + 1),
                write_atomic=lambda p, txt: Path(p).write_text(txt, encoding="utf-8"),
                read_pid_and_proc=lambda: {"pid": 1234, "rss_mb": 42} if state["healthy"] else None,
                _ready=lambda: {"productReady": state["healthy"]},
            )

            # 1. Successful trial -> confirm
            res = upgrade.start_trial(host, str(pkg_311), timeout_sec=120, allowed_dirs=(str(stage_dir),))
            self.assertEqual(res["status"], "pending")
            self.assertEqual(state["installed"], "3.11.0")
            self.assertTrue(trial_file.exists())
            self.assertEqual(state["db_backups"], 1)

            st = upgrade.status(host)
            self.assertEqual(st["status"], "pending")
            self.assertTrue(st["rollback_available"])

            conf = upgrade.confirm_trial(host, res["id"])
            self.assertEqual(conf["status"], "confirmed")
            self.assertFalse(trial_file.exists())

            # 2. One-click rollback from 3.11.0 -> 3.8.0
            rb = upgrade.revert_or_rollback(host)
            self.assertEqual(rb["status"], "rolled_back")
            self.assertEqual(rb["restored_version"], "3.8.0")
            self.assertEqual(state["installed"], "3.8.0")

            # 3. Broken candidate triggers immediate automatic rollback to 3.8.0
            orig_run = host.run_cmd

            def fail_on_311_restart(args, timeout=8):
                if "rc.d/daed onerestart" in " ".join(args) and state["installed"] == "3.11.0":
                    return 1, "", "simulated crash"
                return orig_run(args, timeout=timeout)

            host.run_cmd = fail_on_311_restart
            bad_res = upgrade.start_trial(host, str(pkg_311), timeout_sec=120, allowed_dirs=(str(stage_dir),))
            self.assertEqual(bad_res["status"], "rolled_back")
            self.assertEqual(bad_res["restored_version"], "3.8.0")
            self.assertEqual(state["installed"], "3.8.0")
            self.assertFalse(trial_file.exists())


class TestUnboundCoordinationAndLinuxMigration(unittest.TestCase):
    def test_unbound_loop_detection_identifies_mutual_forwarding_and_healthy_setup(self):
        with tempfile.TemporaryDirectory() as td:
            xml_path = Path(td) / "config.xml"
            # Case A: Mutual forwarding loop (DAED -> 192.0.2.1:53, Unbound -> 127.0.0.1:5353)
            xml_path.write_text(
                """<opnsense>
                    <interfaces><lan><if>mce0</if><ipaddr>192.0.2.1</ipaddr></lan></interfaces>
                    <OPNsense><unboundplus>
                        <general><enabled>1</enabled><port>53</port></general>
                        <dots><dot><enabled>1</enabled><server>127.0.0.1</server><port>5353</port></dot></dots>
                    </unboundplus></OPNsense>
                </opnsense>""",
                encoding="utf-8",
            )
            daed_dns_loop = "dns { upstream { local_ub: 'udp://192.0.2.1:53' } }"
            lvl, msg, info = migrate.check_unbound_coordination(
                xml_path, Path(td) / "none.db", {"DAED_DNS_HIJACK": "1"}, dns_text_override=daed_dns_loop
            )
            self.assertEqual(lvl, "fail")
            self.assertTrue(info["loop"])
            self.assertIn("环路", msg)

            # Case B: Healthy All-in-One setup (Unbound :53 -> external DoT, DAED -> 223.5.5.5 & 8.8.8.8)
            xml_path.write_text(
                """<opnsense>
                    <interfaces><lan><if>mce0</if><ipaddr>192.0.2.1</ipaddr></lan></interfaces>
                    <OPNsense><unboundplus>
                        <general><enabled>1</enabled><port>53</port></general>
                        <dots><dot><enabled>1</enabled><server>223.5.5.5</server><port>853</port></dot></dots>
                    </unboundplus></OPNsense>
                </opnsense>""",
                encoding="utf-8",
            )
            daed_dns_clean = """
            dns {
                upstream {
                    alidns: 'udp://223.5.5.5:53'
                    googledns: 'tcp+udp://8.8.8.8:53'
                }
            }
            """
            lvl2, _, info2 = migrate.check_unbound_coordination(
                xml_path, Path(td) / "none.db", {"DAED_DNS_HIJACK": "1"}, dns_text_override=daed_dns_clean
            )
            self.assertEqual(lvl2, "pass")
            self.assertFalse(info2["loop"])
            self.assertEqual(info2["upstreams_checked"], 2)

    def test_linux_dae_and_sqlite_migration_preserves_routing_and_nodes(self):
        linux_cfg = """global {
  tproxy_port: 12345
  lan_interface: eth0, br-lan # Linux sidecar NICs
  wan_interface: pppoe-wan
  dial_mode: domain++
}
node {
  demo: 'vless://uuid@198.51.100.10:443?security=reality#keep_exact'
}
routing {
  pname(NetworkManager) -> must_direct
  dip(geoip:cn) -> direct
  fallback: proxy
}
"""
        adapted = migrate.adapt_linux_dae_config(linux_cfg, opnsense_lan_devs=["mce0"], opnsense_wan_devs=[])
        self.assertTrue(adapted["changed"])
        self.assertIn("lan_interface: mce0 # Linux sidecar NICs", adapted["text"])
        self.assertIn("wan_interface: auto", adapted["text"])
        self.assertIn("vless://uuid@198.51.100.10:443?security=reality#keep_exact", adapted["text"])
        self.assertIn("fallback: proxy", adapted["text"])

        # Idempotency check
        second = migrate.adapt_linux_dae_config(adapted["text"], opnsense_lan_devs=["mce0"], opnsense_wan_devs=[])
        self.assertFalse(second["changed"])

        # SQLite configs table preview + apply
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "daed.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE configs (id INTEGER PRIMARY KEY, name TEXT, global TEXT)")
            conn.execute("INSERT INTO configs VALUES (1, 'from-linux', '  lan_interface: ens18\n  wan_interface: eth1\n  log_level: info')")
            conn.commit()
            conn.close()

            backed_up = []
            prev = migrate.migrate_sqlite_configs(db, opnsense_lan_devs=["vtnet0"], apply=False)
            self.assertTrue(prev["changed"])
            self.assertFalse(prev["applied"])

            app = migrate.migrate_sqlite_configs(
                db, opnsense_lan_devs=["vtnet0"], apply=True, backup_fn=lambda: backed_up.append(True)
            )
            self.assertTrue(app["applied"])
            self.assertEqual(len(backed_up), 1)

            conn = sqlite3.connect(db)
            updated_text = conn.execute("SELECT global FROM configs WHERE id = 1").fetchone()[0]
            conn.close()
            self.assertIn("lan_interface: vtnet0", updated_text)
            self.assertIn("wan_interface: auto", updated_text)


class TestStaticFreeBsdPkgRepoBuilder(unittest.TestCase):
    def test_reproducible_pkg_v2_repository_layout_and_manifests(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            pkg = d / "os-daed-3.10.0.pkg"
            pkg_builder.build_pkg(output_path=pkg, version="3.10.0", include_binary=False, include_web=False)

            old_epoch = os.environ.get("SOURCE_DATE_EPOCH")
            os.environ["SOURCE_DATE_EPOCH"] = "1797811200"
            try:
                r1 = d / "repo1"
                r2 = d / "repo2"
                s1 = repo_builder.build_repo([pkg], r1, base_url="https://pkg.example.invalid/daed")
                s2 = repo_builder.build_repo([pkg], r2, base_url="https://pkg.example.invalid/daed")
            finally:
                if old_epoch is None:
                    os.environ.pop("SOURCE_DATE_EPOCH", None)
                else:
                    os.environ["SOURCE_DATE_EPOCH"] = old_epoch

            self.assertEqual(s1["packages"], 1)
            self.assertEqual(s1["latest"], "3.10.0")
            self.assertEqual((r1 / "SHA256SUMS").read_bytes(), (r2 / "SHA256SUMS").read_bytes())

            abi_dir = r1 / "freebsd-15-amd64"
            for required in ("meta.conf", "meta.pkg", "meta.txz", "packagesite.pkg", "packagesite.txz",
                             "data.pkg", "data.txz", "All/os-daed-3.10.0.pkg"):
                self.assertTrue((abi_dir / required).is_file(), required)

            with tarfile.open(abi_dir / "packagesite.pkg", "r:xz") as tf:
                line = tf.extractfile("packagesite.yaml").read().decode("utf-8").strip()
                entry = json.loads(line)
                self.assertEqual(entry["name"], "os-daed")
                self.assertEqual(entry["version"], "3.10.0")
                self.assertEqual(entry["repopath"], "All/os-daed-3.10.0.pkg")


if __name__ == "__main__":
    unittest.main()
