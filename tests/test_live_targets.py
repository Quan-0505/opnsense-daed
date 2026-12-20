"""Public checkouts must never infer or contact a lab host."""
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
CONFIG = {"gateway": "gateway-lab", "clients": ["client-a", "client-b"],
          "legacy_gateway": "192.0.2.9"}


class LiveTargetsTest(unittest.TestCase):
    def setUp(self):
        self.audit = runpy.run_path(str(ROOT / "scripts/audit-crosslayer-live.py"))

    def test_missing_or_invalid_inventory_stops_before_ssh(self):
        for value in (None, "{", [], dict(CONFIG, clients=[]),
                      dict(CONFIG, clients=["one", "ONE"]),
                      dict(CONFIG, clients=["one", "gateway-LAB"]),
                      dict(CONFIG, clients=["-oBadOption", "two"]),
                      dict(CONFIG, gateway="host name"),
                      dict(CONFIG, legacy_gateway="192.0.2.9/32"),
                      dict(CONFIG, legacy_gateway=1234)):
            with self.subTest(value=value), patch("subprocess.run") as ssh, \
                    patch.object(Path, "read_text", return_value=("{" if value == "{" else json.dumps(value)),
                                 side_effect=FileNotFoundError if value is None else None):
                with self.assertRaisesRegex(SystemExit, "live-targets"):
                    self.audit["gather"](["example.org"])
                ssh.assert_not_called()

    def test_one_snapshot_for_both_clients_and_gateway(self):
        with patch.object(Path, "read_text", return_value=json.dumps(CONFIG)) as read, \
                patch("subprocess.run") as ssh:
            ssh.return_value.returncode = 0
            ssh.return_value.stdout = b'{"failed": 0}'
            self.assertEqual(len(self.audit["gather"](["example.org"])), 2)
            self.assertEqual(self.audit["live_targets"](), CONFIG)
            self.assertEqual([c.args[0][-2] for c in ssh.call_args_list], CONFIG["clients"])
            read.assert_called_once()

    def test_gateway_inventory_never_contacts_clients(self):
        checks = runpy.run_path(str(ROOT / "tests/managed_discovery.py"))
        with patch.object(Path, "read_text", return_value=json.dumps(CONFIG)), \
                patch("subprocess.run") as ssh:
            ssh.return_value.returncode = 0
            ssh.return_value.stdout = b'{"excluded": true}'
            self.assertEqual(checks["audit_all"](), {"excluded": True})
            ssh.assert_called_once()
            self.assertEqual(ssh.call_args.args[0][-2], CONFIG["gateway"])


if __name__ == "__main__":
    unittest.main()
