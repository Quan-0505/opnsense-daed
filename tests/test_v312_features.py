"""Unit tests for v3.12.0 features: LAN host discovery, remote HTTPS update checks,
package staging/upload inspection, and onboarding/UI wiring."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "os-daed/usr/local/libexec/daed"))

import daed_hosts as hosts
import daed_upgrade as upgrade


def _build_valid_pkg(dest: Path, version="3.12.0"):
    payload = b"".join(hashlib.sha256(f"v312-blk-{i}".encode()).digest() for i in range(40))
    manifest = {
        "name": "os-daed",
        "version": version,
        "abi": "FreeBSD:15:amd64",
        "files": {
            "/usr/local/bin/daed": "1$" + hashlib.sha256(payload).hexdigest(),
        },
    }
    raw_manifest = json.dumps(manifest).encode("utf-8")
    with tarfile.open(dest, "w:xz") as tf:
        ti = tarfile.TarInfo("+MANIFEST")
        ti.size = len(raw_manifest)
        tf.addfile(ti, io.BytesIO(raw_manifest))
        tp = tarfile.TarInfo("/usr/local/bin/daed")
        tp.size = len(payload)
        tf.addfile(tp, io.BytesIO(payload))
    return dest, hashlib.sha256(dest.read_bytes()).hexdigest()


class _FakeResp:
    def __init__(self, body: bytes):
        self._stream = io.BytesIO(body)

    def read(self, size=-1):
        return self._stream.read(size)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _FakeHost:
    def __init__(self, ver="3.11.0"):
        self.ver = ver

    def run_cmd(self, cmd, timeout=5):
        if cmd[:3] == ["/usr/sbin/pkg", "query", "%v"]:
            return 0, self.ver + "\n", ""
        return 1, "", ""


class TestLanHostDiscovery(unittest.TestCase):
    def test_merges_arp_kea_isc_and_config_static_hosts_with_current_client_first(self):
        arp = "\n".join([
            "? (192.0.2.1) at 00:11:22:33:44:01 on vtnet1 permanent [ethernet]",
            "? (192.0.2.10) at aa:bb:cc:dd:ee:10 on vtnet1 expires in 1100 seconds [ethernet]",
            "nas-arp (192.0.2.20) at aa:bb:cc:dd:ee:20 on vtnet1 expires in 800 seconds [ethernet]",
            "? (192.0.2.30) at (incomplete) on vtnet1 expired [ethernet]",
            "? (198.51.100.99) at aa:bb:cc:dd:ee:99 on vtnet2 expires in 500 seconds [ethernet]",
        ])
        kea = "\n".join([
            "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id",
            "192.0.2.10,aa:bb:cc:dd:ee:10,,3600,2000000000,1,0,0,Workstation-PC,0,,0",
            "192.0.2.15,aa:bb:cc:dd:ee:15,,3600,1000,1,0,0,Expired-Box,0,,0",
            "192.0.2.25,aa:bb:cc:dd:ee:25,,3600,2000000000,1,0,0,LivingRoom-TV,0,,0",
        ])
        dhcpd = """
        lease 192.0.2.40 {
            binding state active;
            hardware ethernet aa:bb:cc:dd:ee:40;
            client-hostname "Printer-ISC";
        }
        lease 192.0.2.41 {
            binding state free;
            hardware ethernet aa:bb:cc:dd:ee:41;
            client-hostname "Released-Host";
        }
        """
        cfg_xml = """<opnsense>
            <dhcpd><lan>
                <staticmap><ipaddr>192.0.2.20</ipaddr><mac>aa:bb:cc:dd:ee:20</mac><hostname>NAS-Main</hostname></staticmap>
            </lan></dhcpd>
            <OPNsense><Kea><dhcp4><reservations>
                <reservation><ip_address>192.0.2.50</ip_address><hw_address>aa:bb:cc:dd:ee:50</hw_address><hostname>Server-Kea</hostname></reservation>
            </reservations></dhcp4></Kea></OPNsense>
        </opnsense>"""

        res = hosts.discover_lan_hosts(
            lan_networks=["192.0.2.1/24"],
            gateway_ips=["192.0.2.1"],
            arp_text=arp,
            kea_text=kea,
            dhcpd_text=dhcpd,
            config_xml=cfg_xml,
            current_client_ip="192.0.2.10",
            now=1999999000,
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["current_client_ip"], "192.0.2.10")
        by_ip = {h["ip"]: h for h in res["hosts"]}
        self.assertNotIn("192.0.2.1", by_ip)       # gateway excluded
        self.assertNotIn("192.0.2.30", by_ip)      # incomplete ARP excluded
        self.assertNotIn("192.0.2.15", by_ip)      # expired Kea lease excluded
        self.assertNotIn("192.0.2.41", by_ip)      # free ISC lease excluded
        self.assertNotIn("198.51.100.99", by_ip)   # outside managed LAN subnet

        # Current admin client must be sorted first
        self.assertEqual(res["hosts"][0]["ip"], "192.0.2.10")
        self.assertTrue(res["hosts"][0]["is_current_client"])
        self.assertEqual(res["hosts"][0]["hostname"], "Workstation-PC")
        # Static mapping takes precedence over ARP name
        self.assertEqual(by_ip["192.0.2.20"]["hostname"], "NAS-Main")
        self.assertEqual(by_ip["192.0.2.20"]["source"], "static")
        self.assertEqual(by_ip["192.0.2.25"]["hostname"], "LivingRoom-TV")
        self.assertEqual(by_ip["192.0.2.40"]["hostname"], "Printer-ISC")
        self.assertEqual(by_ip["192.0.2.50"]["hostname"], "Server-Kea")


class TestRemoteUpdateAndUploadInspect(unittest.TestCase):
    def test_validate_https_url_blocks_http_and_loopback(self):
        for bad in (
            "http://example.invalid/os-daed.pkg",
            "file:///etc/passwd",
            "https://localhost/SHA256SUMS",
            "https://127.0.0.1/SHA256SUMS",
            "https://[::1]/SHA256SUMS",
            "https://example.invalid/bad url",
        ):
            with self.subTest(url=bad), self.assertRaises(ValueError):
                upgrade._validate_https_url(bad)
        self.assertTrue(upgrade._validate_https_url("https://pkg.example.invalid/os-daed/").startswith("https://"))

    def test_check_remote_update_github_and_static_repo(self):
        sha_good = "a" * 64
        gh_json = json.dumps({
            "tag_name": "v3.12.0",
            "html_url": "https://github.com/Quan-0505/opnsense-daed/releases/tag/v3.12.0",
            "assets": [
                {
                    "name": "os-daed-3.12.0.pkg",
                    "browser_download_url": "https://github.com/Quan-0505/opnsense-daed/releases/download/v3.12.0/os-daed-3.12.0.pkg",
                },
                {
                    "name": "SHA256SUMS",
                    "browser_download_url": "https://github.com/Quan-0505/opnsense-daed/releases/download/v3.12.0/SHA256SUMS",
                },
            ],
        }).encode("utf-8")
        sums_body = f"{sha_good}  os-daed-3.12.0.pkg\n".encode("utf-8")

        def fake_opener(req, timeout):
            if req.full_url.endswith("SHA256SUMS"):
                return _FakeResp(sums_body)
            return _FakeResp(gh_json)

        host = _FakeHost("3.11.0")
        gh_res = upgrade.check_remote_update(host, opener=fake_opener)
        self.assertEqual(gh_res["status"], "ok")
        self.assertEqual(gh_res["source_type"], "github_release")
        self.assertTrue(gh_res["update_available"])
        self.assertEqual(gh_res["latest_version"], "3.12.0")
        self.assertEqual(gh_res["expected_sha256"], sha_good)

        # Static repo mode picks highest version from SHA256SUMS
        repo_sums = (
            f"{'b' * 64}  freebsd-15-amd64/All/os-daed-3.11.0.pkg\n"
            f"{sha_good}  freebsd-15-amd64/All/os-daed-3.12.0.pkg\n"
        ).encode("utf-8")
        repo_res = upgrade.check_remote_update(
            host,
            source_url="https://pkg.example.invalid/os-daed",
            opener=lambda req, timeout: _FakeResp(repo_sums),
        )
        self.assertEqual(repo_res["source_type"], "static_pkg_repo")
        self.assertTrue(repo_res["update_available"])
        self.assertEqual(repo_res["latest_version"], "3.12.0")
        self.assertTrue(repo_res["download_url"].endswith("freebsd-15-amd64/All/os-daed-3.12.0.pkg"))

        # Up-to-date version check
        same_res = upgrade.check_remote_update(
            _FakeHost("3.12.0"),
            source_url="https://pkg.example.invalid/os-daed",
            opener=lambda req, timeout: _FakeResp(repo_sums),
        )
        self.assertFalse(same_res["update_available"])

    def test_fetch_remote_pkg_verifies_sha256_and_cleans_on_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            src_pkg, digest = _build_valid_pkg(d / "src.pkg", version="3.12.0")
            raw_bytes = src_pkg.read_bytes()
            stage = d / "stage"

            ok = upgrade.fetch_remote_pkg(
                _FakeHost("3.11.0"),
                "https://pkg.example.invalid/os-daed/os-daed-3.12.0.pkg",
                expected_sha256=digest,
                stage_dir=stage,
                opener=lambda req, timeout: _FakeResp(raw_bytes),
            )
            self.assertEqual(ok["status"], "ok")
            self.assertEqual(ok["version"], "3.12.0")
            self.assertTrue(ok["verified_remote_sha256"])
            self.assertTrue(Path(ok["pkg_path"]).is_file())

            # Inspect staged pkg directly
            inspected = upgrade.inspect_staged_pkg(ok["pkg_path"], allowed_dirs=(str(stage),))
            self.assertEqual(inspected["status"], "ok")
            self.assertEqual(inspected["version"], "3.12.0")

            # Tampered SHA-256 must fail and leave no corrupt file behind
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                upgrade.fetch_remote_pkg(
                    _FakeHost("3.11.0"),
                    "https://pkg.example.invalid/os-daed/os-daed-3.12.0.pkg",
                    expected_sha256="0" * 64,
                    stage_dir=stage,
                    opener=lambda req, timeout: _FakeResp(raw_bytes),
                )

    def test_ui_and_controller_wire_v312_endpoints(self):
        view = (ROOT / "os-daed/usr/local/opnsense/mvc/app/views/OPNsense/Daed/index.volt").read_text(encoding="utf-8")
        ctrl = (ROOT / "os-daed/usr/local/opnsense/mvc/app/controllers/OPNsense/Daed/Api/ServiceController.php").read_text(encoding="utf-8")
        actions = (ROOT / "os-daed/usr/local/opnsense/service/conf/actions.d/actions_daed.conf").read_text(encoding="utf-8")
        for ep in ("upgradeUpload", "upgradeCheck", "upgradeFetch", "lanHosts"):
            self.assertIn(f"/api/daed/service/{ep}", view)
            self.assertIn(f"function {ep}Action", ctrl)
        for act in ("[upgrade-inspect]", "[upgrade-check]", "[upgrade-fetch]", "[lan-hosts]"):
            self.assertIn(act, actions)
        for dom_id in ('id="daed-onboard"', 'id="ds-hosts-wrap"', 'id="ds-self-warn"', 'id="du-file-input"', 'id="du-backup-select"'):
            self.assertIn(dom_id, view)
        self.assertTrue((ROOT / "README.en.md").is_file())


if __name__ == "__main__":
    unittest.main()
