import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SERVICE_CTRL = ROOT / "os-daed/usr/local/opnsense/mvc/app/controllers/OPNsense/Daed/Api/ServiceController.php"
INDEX_VOLT = ROOT / "os-daed/usr/local/opnsense/mvc/app/views/OPNsense/Daed/index.volt"
LIGHTTPD_TPL = ROOT / "os-daed/usr/local/opnsense/service/templates/OPNsense/Daed/lighttpd.conf"
PREPARE_CORE = ROOT / "scripts/prepare-core.sh"
CRAFTLS_PATCH = ROOT / "patches/freebsd-craftls.patch"


class TestV314CraftlsFeatures(unittest.TestCase):
    def test_service_controller_exposes_session_token_action(self):
        text = SERVICE_CTRL.read_text(encoding="utf-8")
        self.assertIn("public function sessionTokenAction()", text)
        self.assertIn("hash_hmac('sha256'", text)
        self.assertIn("SQLITE3_OPEN_READONLY", text)
        self.assertNotIn("'jwt_secret' =>", text)

    def test_index_volt_injects_session_token_before_mounting_iframe(self):
        text = INDEX_VOLT.read_text(encoding="utf-8")
        self.assertIn("/api/daed/service/sessionToken", text)
        self.assertIn("window.localStorage.setItem('token', d.token)", text)

    def test_index_volt_replaces_bypass_wording_with_direct(self):
        text = INDEX_VOLT.read_text(encoding="utf-8")
        self.assertNotIn("旁路", text)
        self.assertIn("IPv4 直连", text)
        self.assertNotIn("内核直连直连", text)

    def test_lighttpd_disables_caching_for_daed_api(self):
        text = LIGHTTPD_TPL.read_text(encoding="utf-8")
        self.assertIn('^/daed-ui/api(/|$)', text)
        self.assertIn('access 0 seconds', text)
        self.assertIn('no-store, no-cache, must-revalidate, max-age=0', text)

    def test_craftls_patch_and_prepare_script_present(self):
        self.assertTrue(CRAFTLS_PATCH.is_file())
        self.assertGreater(CRAFTLS_PATCH.stat().st_size, 10000)
        prep = PREPARE_CORE.read_text(encoding="utf-8")
        self.assertIn("3.14.0-craftls", prep)
        self.assertIn("patches/freebsd-craftls.patch", prep)


if __name__ == "__main__":
    unittest.main()
