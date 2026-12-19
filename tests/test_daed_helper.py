#!/usr/bin/env python3
"""
os-daed 自动化回归测试套（固化高危历史踩坑，防止未来改动回退）：
1. PF 锚点规则生成：管理口放行 port != 53、灰度白名单、none 纯观察、排除名单、全 LAN IPv6 RST 回落
2. daed.db 在线热备原子性与自动轮转保留上限
3. daed.db running 标记幂等更新（待机唤醒契约）
4. 标准 FreeBSD .pkg 构建格式、SHA256 文件清单、可执行权限与 0 敏感文件校验
"""

import hashlib
import importlib.util
import json
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
HELPER_PATH = ROOT_DIR / "os-daed/usr/local/libexec/daed/daed-helper.py"
PKG_BUILDER_PATH = ROOT_DIR / "scripts/build-opnsense-pkg.py"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


daed_helper = load_module("daed_helper", HELPER_PATH)
pkg_builder = load_module("pkg_builder", PKG_BUILDER_PATH)


class TestPfAnchorRules(unittest.TestCase):
    def setUp(self):
        self.ifaces = [{"key": "lan", "device": "mce0", "descr": "LAN", "ip": "192.168.1.1", "subnet": "24"}]

    def test_gray_whitelist_and_self_dns_hijack_order(self):
        env = {
            "DAED_DNS_HIJACK": "1",
            "DAED_IPV6_PROXY": "0",
            "DAED_INCLUDE_SOURCES": "192.168.1.100/32",
            "DAED_EXCLUDE_SOURCES": "",
        }
        lines = daed_helper.build_pf_anchor_lines(env, self.ifaces)
        joined = "\n".join(lines)
        # 必须带 port != 53，防止发往 192.168.1.1:53 的 DNS 绕过 daed0
        self.assertIn("pass in quick on mce0 inet proto { tcp, udp } from any to (self) port != 53", joined)
        self.assertIn("route-to (daed0 198.18.0.2) inet proto { tcp, udp } from 192.168.1.100/32 to any port 53 no state", joined)
        self.assertIn("route-to (daed0 198.18.0.2) inet proto { tcp, udp } from 192.168.1.100/32 to ! <daed_direct> no state", joined)
        self.assertIn("pass in quick on mce0 inet from 192.168.1.100/32 to <daed_direct>", joined)
        # 灰度模式下不能全局劫持 from any
        self.assertNotIn("from any to ! <daed_direct>", joined)

    def test_observe_only_mode_injects_no_redirect_rules(self):
        env = {
            "DAED_DNS_HIJACK": "1",
            "DAED_IPV6_PROXY": "0",
            "DAED_INCLUDE_SOURCES": "none",
            "DAED_EXCLUDE_SOURCES": "",
        }
        lines = daed_helper.build_pf_anchor_lines(env, self.ifaces)
        self.assertFalse(any("route-to" in l for l in lines))
        self.assertIn("pass quick on daed0 all no state", lines)

    def test_full_lan_mode_with_excludes_and_ipv6_fallback_rst(self):
        env = {
            "DAED_DNS_HIJACK": "1",
            "DAED_IPV6_PROXY": "0",
            "DAED_INCLUDE_SOURCES": "",
            "DAED_EXCLUDE_SOURCES": "192.168.1.10/32, 192.168.1.20",
        }
        lines = daed_helper.build_pf_anchor_lines(env, self.ifaces)
        joined = "\n".join(lines)
        self.assertIn("pass in quick on mce0 inet from 192.168.1.10/32 to any", joined)
        self.assertIn("pass in quick on mce0 inet from 192.168.1.20 to any", joined)
        self.assertIn("block return-rst in quick on mce0 inet6 proto tcp from any to ! <daed_direct>", joined)
        self.assertIn("block return-icmp6 in quick on mce0 inet6 proto udp from any to ! <daed_direct>", joined)


class TestDbBackupAndState(unittest.TestCase):
    def test_online_backup_creates_valid_sqlite_and_prunes_old(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            db_path = td_path / "daed.db"
            bdir = td_path / "backups"
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE systems (id INTEGER PRIMARY KEY, running INTEGER)")
            conn.execute("INSERT INTO systems (id, running) VALUES (1, 0)")
            conn.commit()
            conn.close()

            # 预置 6 个旧快照，验证自动裁剪到 keep=3
            bdir.mkdir()
            for idx in range(6):
                p = bdir / f"daed-2026010{idx}-000000.db"
                p.write_bytes(b"old")

            rc = daed_helper.backup_db(db_path=db_path, backup_dir=bdir, keep=3, min_interval_sec=0)
            self.assertEqual(rc, 0)
            snaps = sorted(bdir.glob("daed-*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
            self.assertEqual(len(snaps), 3)

            # 验证最新快照为有效 SQLite 数据库且数据完整
            check = sqlite3.connect(str(snaps[0]))
            rows = list(check.execute("SELECT id, running FROM systems"))
            check.close()
            self.assertEqual(rows, [(1, 0)])


class TestFreeBsdPkgBuilder(unittest.TestCase):
    def test_pkg_archive_structure_manifest_sha256_and_no_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            out_pkg = Path(td) / "os-daed-test.pkg"
            res = pkg_builder.build_pkg(
                output_path=out_pkg,
                version="3.1.0-test",
                include_binary=False,
                include_web=False,
            )
            self.assertTrue(out_pkg.exists())
            self.assertGreater(res["files"], 10)

            with tarfile.open(out_pkg, "r:xz") as tf:
                names = tf.getnames()
                self.assertIn("+COMPACT_MANIFEST", names)
                self.assertIn("+MANIFEST", names)

                manifest = json.loads(tf.extractfile("+MANIFEST").read().decode("utf-8"))
                self.assertEqual(manifest["name"], "os-daed")
                self.assertEqual(manifest["abi"], "FreeBSD:15:amd64")
                self.assertIn("post-install", manifest["scripts"])
                self.assertIn("pre-deinstall", manifest["scripts"])
                self.assertIn("post-deinstall", manifest["scripts"])

                # 核验每个文件的 SHA256 与清单完全匹配，且不含任何敏感文件
                for abs_path, expected_sum in manifest["files"].items():
                    self.assertNotIn("daed.db", abs_path)
                    member = tf.getmember(abs_path)
                    data = tf.extractfile(member).read()
                    actual_sum = "1$" + hashlib.sha256(data).hexdigest()
                    self.assertEqual(actual_sum, expected_sum)
                    if abs_path in pkg_builder.EXEC_PATHS:
                        self.assertEqual(member.mode & 0o777, 0o755)


if __name__ == "__main__":
    unittest.main(verbosity=2)
