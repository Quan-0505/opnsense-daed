"""Offline checks on synthetic inputs. Only the private Linux run uses AnTT."""
from contextlib import contextmanager
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "os-daed/usr/local/libexec/daed"))
import daed_rule_audit as audit
from verification.antt import check, generate, proof_input


POLICY = """l4proto(udp) && port(443) && domain(full:one.example) -> block
domain(full:one.example) -> example-out
!ip(geoip:cn) && port(80) -> example-group
fallback: direct
"""


def fixture():
    return {
        "raw": [[8, 10], [1, 2], [0, 4], [4, 8], [4, 8], [2**32-1, 2**32]],
        "packed": [[0, 10], [2**32-1, 2**32]],
        "logic": proof_input.policy(POLICY, audit),
        "sourceHash": "1" * 64, "rulesHash": "2" * 64, "revision": "3" * 64,
    }


@contextmanager
def generated():
    data = fixture()
    with tempfile.TemporaryDirectory() as root:
        folder = Path(root) / "review"
        result = generate.generate(data, folder, Path(root) / "lib", batch=2)
        yield data, folder, result


class CertificateInputs(unittest.TestCase):
    def test_complete_accounting(self):
        with generated() as (data, folder, result):
            check.check_rendered(data, folder, result)
            self.assertEqual((result["runs"], result["parts"]), (2, 2))
            self.assertEqual((result["winners"], result["overlaps"]), (3, 1))
            self.assertEqual(sum(p.name.startswith("reject") for p in folder.iterdir()), 4)
            self.assertIn("(extra 4 8)", (folder / "set000/src/Input.antt").read_text("utf-8"))

    def test_emitted_duplicate_or_substitution_detected(self):
        with generated() as (data, folder, result):
            path = folder / "set000/src/Input.antt"
            text = path.read_text("utf-8")
            before = check.fingerprints(folder)
            # This mutation leaves the overall union unchanged.
            path.write_text(text.replace("(extra 1 2)", "(extra 4 8)"), encoding="utf-8")
            self.assertNotEqual(before, check.fingerprints(folder))
            with self.assertRaisesRegex(RuntimeError, "address inputs"):
                check.check_rendered(data, folder, result)

    def test_proof_must_cover_every_pair_and_rule(self):
        with generated() as (data, folder, result):
            path = folder / "routes/src/Cases.antt"
            original = path.read_text("utf-8")
            for prefix in ("pub overlap", "pub winner"):
                path.write_text(original.replace(prefix, "pub omitted", 1), encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, "missing"):
                    check.check_rendered(data, folder, result)

    def test_gaps_and_address_limits(self):
        self.assertEqual(len(generate.runs([[0, 2], [3, 5]])), 2)
        for bad in ([[0, 0]], [[1, 0]], [[1, 2**32+1]], [[True, 2]], [[-1, 0]], []):
            with self.assertRaises(ValueError):
                generate.runs(bad)
        with self.assertRaisesRegex(ValueError, "unpaired"):
            list(generate.table_blocks([[0, 2], [3, 5]], [[0, 5]], 16))

    def test_abstract_witnesses_and_privacy(self):
        logic = fixture()["logic"]
        self.assertEqual([w[0] for w in logic["witnesses"]], [1, 2, 3])
        self.assertEqual(logic["pairs"][0][:2], [1, 2])
        for word in ("example", "block", "geoip", "443", "udp", "direct"):
            self.assertNotIn(word, json.dumps(logic))
        for key, value in (("witnesses", logic["witnesses"][:-1]), ("fallback", 1),
                           ("pairs", [[2, 1, [1]]]), ("atoms", 0)):
            with self.assertRaises(ValueError):
                generate.routing({**logic, key: value})
        for bad in (None, [logic["atoms"]+1]):
            changed = deepcopy(logic)
            changed["witnesses"][0][1] = bad
            with self.assertRaises(ValueError):
                generate.routing(changed)

    def test_reader_only_accepts_one_selected_route(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "rules.sqlite"
            db = sqlite3.connect(path)
            try:
                db.execute("CREATE TABLE routings(selected INT, routing TEXT)")
                db.execute("INSERT INTO routings VALUES(0, 'hidden')")
                db.commit()
                with self.assertRaises(ValueError):
                    proof_input.selected(path)
                db.execute("INSERT INTO routings VALUES(1, ?)", (POLICY,))
                db.commit()
                self.assertEqual(proof_input.selected(path), POLICY)
                db.execute("INSERT INTO routings VALUES(1, 'duplicate')")
                db.commit()
                with self.assertRaises(ValueError):
                    proof_input.selected(path)
            finally:
                db.close()

    def test_unsupported_rule_has_no_certificate(self):
        with self.assertRaises(ValueError):
            proof_input.policy("unknown(x) -> direct\nfallback: direct", audit)

    def test_rejects_non_network_and_keeps_last_host(self):
        self.assertEqual(proof_input.intervals(["::/0", "255.255.255.255", ""]), [(2**32-1, 2**32)])
        with self.assertRaises(ValueError):
            proof_input.intervals(["192.0.2.3/24"])


if __name__ == "__main__":
    unittest.main()
