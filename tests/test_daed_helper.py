#!/usr/bin/env python3
"""
os-daed 自动化回归测试套（固化高危历史踩坑，防止未来改动回退）：
1. PF 规则生成、管理口沿用原规则、灰度范围、纯观察、排除优先、旧版 IPv6 回落
2. daed.db 在线热备原子性与自动轮转保留上限
3. 通过地址集合确认被排除设备继续使用原来的策略路由
4. 标准 FreeBSD .pkg 构建格式、SHA256 文件清单、可执行权限与 0 敏感文件校验
"""

import hashlib
import importlib.util
import ipaddress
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
        # A management exception must not authorize traffic for unrelated clients.
        self.assertNotIn("from any to (self)", joined)
        self.assertIn("table <daed_clients4> persist { 192.168.1.100/32 }", joined)
        dns = "from <daed_clients4> to any port 53 no state"
        steer = "from <daed_clients4> to ! <daed_direct> no state"
        self.assertIn("route-to (daed0 198.18.0.2) inet proto { tcp, udp } " + dns, joined)
        self.assertIn(steer, joined)
        self.assertLess(joined.index(dns), joined.index(steer))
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
        _, tables = daed_helper.compile_plan(env, self.ifaces, "/tmp/fixture")
        actual = {str(ip) for s in tables["daed_clients4"] for ip in ipaddress.ip_network(s)}
        expected = {f"192.168.1.{i}" for i in range(2,255) if i not in (10,20)}
        self.assertEqual(actual, expected)
        self.assertNotIn("pass in quick on mce0 inet from 192.168.1.10", joined)
        self.assertIn("block return-rst in quick on mce0 inet6 proto tcp from any to ! <daed_direct>", joined)
        self.assertIn("block return-icmp6 in quick on mce0 inet6 proto udp from any to ! <daed_direct>", joined)

    def test_pf_direct_sync_contract_preserves_native_addresses(self):
        root = Path(__file__).resolve().parent.parent
        pf_rs = (root / "freebsd-tun" / "pf_direct.rs").read_text(encoding="utf-8")
        self.assertIn("DEFAULT_PF_LOCK_FILE", pf_rs)
        self.assertIn("acquire_policy_lock", pf_rs)
        self.assertIn("parse_ifconfig_native_addrs", pf_rs)
        self.assertIn("DAED_EXTRA_DIRECT_CIDRS", pf_rs)
        self.assertIn("file-only", pf_rs)
        self.assertNotIn('.args(["-t", &table_name, "-T", "replace"', pf_rs)
        for rel in ("os-daed/usr/local/etc/rc.d/daed", "os-daed/usr/local/libexec/daed/daed-watchdog.sh"):
            text = (root / rel).read_text(encoding="utf-8")
            self.assertIn("DAED_EXTRA_DIRECT_CIDRS", text, rel)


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
                info = json.loads(tf.extractfile(pkg_builder.VERSION_PATH).read())
                self.assertEqual(info["product_version"], manifest["version"])
                self.assertIn("/usr/local/libexec/daed/daed_policy.py", names)
                self.assertIn("/usr/local/libexec/daed/daed-scope.php", names)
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


class TestNicAdapterProfiles(unittest.TestCase):
    SAMPLE_PCICONF = """
ix0@pci0:1:0:0:\tclass=0x020000 rev=0x01 hdr=0x00 vendor=0x8086 device=0x1528 subvendor=0x8086 subdevice=0x0001
    vendor     = 'Intel Corporation'
    device     = 'Ethernet Controller 10-Gigabit X540-AT2'
ix1@pci0:1:0:1:\tclass=0x020000 rev=0x01 hdr=0x00 vendor=0x8086 device=0x1563 subvendor=0x8086 subdevice=0x0001
    vendor     = 'Intel Corporation'
    device     = 'Ethernet Controller 10G X550T'
ice0@pci0:2:0:0:\tclass=0x020000 rev=0x02 hdr=0x00 vendor=0x8086 device=0x1593 subvendor=0x8086 subdevice=0x0005
    vendor     = 'Intel Corporation'
    device     = 'Ethernet Controller E810-XXV for SFP'
ixl0@pci0:3:0:0:\tclass=0x020000 rev=0x02 hdr=0x00 vendor=0x8086 device=0x1572 subvendor=0x8086 subdevice=0x0001
    vendor     = 'Intel Corporation'
    device     = 'Ethernet Controller X710 for 10GbE SFP+'
mlx5_core0@pci0:4:0:0:\tclass=0x020000 rev=0x00 hdr=0x00 vendor=0x15b3 device=0x1015 subvendor=0x15b3 subdevice=0x0016
    vendor     = 'Mellanox Technologies'
    device     = 'MT27710 Family [ConnectX-4 Lx]'
mlx5_core1@pci0:5:0:0:\tclass=0x020000 rev=0x00 hdr=0x00 vendor=0x15b3 device=0x1017 subvendor=0x15b3 subdevice=0x0017
    vendor     = 'Mellanox Technologies'
    device     = 'MT27800 Family [ConnectX-5]'
mlx5_core2@pci0:6:0:0:\tclass=0x020000 rev=0x00 hdr=0x00 vendor=0x15b3 device=0x101d subvendor=0x15b3 subdevice=0x0035
    vendor     = 'Mellanox Technologies'
    device     = 'MT2892 Family [ConnectX-6 Dx]'
mlx5_core3@pci0:7:0:0:\tclass=0x020000 rev=0x00 hdr=0x00 vendor=0x15b3 device=0x101e subvendor=0x15b3 subdevice=0x0035
    vendor     = 'Mellanox Technologies'
    device     = 'ConnectX Family mlx5Gen Virtual Function'
igc0@pci0:8:0:0:\tclass=0x020000 rev=0x04 hdr=0x00 vendor=0x8086 device=0x125c subvendor=0x8086 subdevice=0x0000
    vendor     = 'Intel Corporation'
    device     = 'Ethernet Controller I226-V'
axp0@pci0:9:0:0:\tclass=0x020000 rev=0x00 hdr=0x00 vendor=0x1022 device=0x1458 subvendor=0x1022 subdevice=0x0000
    vendor     = 'Advanced Micro Devices, Inc.'
    device     = '10GbE Ethernet'
"""

    def test_mainstream_pci_chipset_identification(self):
        inv = daed_helper.parse_pciconf_inventory(self.SAMPLE_PCICONF)
        cases = [
            ("ix0", "X540-AT2", False),
            ("ix1", "X550", False),
            ("ice0", "E810-XXV", False),
            ("ixl0", "X710", False),
            ("mce0", "ConnectX-4 Lx", False),
            ("mce1", "ConnectX-5", False),
            ("mce2", "ConnectX-6 Dx", False),
            ("mce3", "SR-IOV VF", True),
            ("igc0", "I226-V", False),
            ("axp0", "AMD EPYC", False),
        ]
        for dev, expected_sub, expected_vf in cases:
            hw = daed_helper.identify_nic_hardware(dev, pci_inv=inv)
            self.assertIn(expected_sub, hw["model"], f"dev={dev} got={hw['model']}")
            self.assertEqual(hw["sriov_vf"], expected_vf, f"dev={dev} vf mismatch")

    def test_vlan_and_lagg_recursive_physical_resolution_and_lro_detection(self):
        fake_ifcfg = {
            "vlan10": "vlan10: flags=8843<UP> mtu 1500\n\toptions=80000<LINKSTATE>\n\tvlan: 10 vlanproto: 802.1q parent interface: lagg0\n",
            "lagg0": "lagg0: flags=8843<UP> mtu 1500\n\tlaggproto lacp\n\tlaggport: ice0 flags=1c<ACTIVE>\n\tlaggport: ix1 flags=1c<ACTIVE>\n",
            "ice0": "ice0: flags=8843<UP> mtu 1500\n\toptions=4e507bb<RXCSUM,TXCSUM,TSO4,LRO,VLAN_HWCSUM,MEXTPG>\n\tmedia: Ethernet autoselect (25GBase-SR <full-duplex>)\n",
            "ix1": "ix1: flags=8843<UP> mtu 1500\n\toptions=4e503bb<RXCSUM,TXCSUM,TSO4,VLAN_HWCSUM>\n\tmedia: Ethernet autoselect (10Gbase-T <full-duplex>)\n",
        }
        phys = daed_helper.resolve_underlying_physical_devs("vlan10", ifconfig_fn=lambda d: fake_ifcfg.get(d, ""))
        self.assertEqual(phys, ["ice0", "ix1"])

        nics = daed_helper.inspect_nics(
            {"DAED_LAN_INTERFACES": "vlan10"},
            ifconfig_fn=lambda d: fake_ifcfg.get(d, ""),
            pciconf_text=self.SAMPLE_PCICONF,
            sysctl_desc_fn=lambda drv, unit: "",
        )
        self.assertEqual(len(nics), 1)
        self.assertEqual(nics[0]["physical_devs"], ["ice0", "ix1"])
        self.assertIn("E810-XXV", nics[0]["model"])
        self.assertTrue(nics[0]["lro"])
        self.assertTrue(nics[0]["mextpg"])
        self.assertEqual(nics[0]["advice_level"], "warn")


if __name__ == "__main__":
    unittest.main(verbosity=2)
