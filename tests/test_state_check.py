import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import state_check as sc  # noqa: E402

CFG = {"tiers": [
    {"name": "strict", "file": "s.txt", "rules": [{"ipsum_min": 6}], "persistence": "full"},
    {"name": "balanced", "file": "b.txt", "rules": [{"ipsum_min": 4}], "persistence": "lite", "default": True},
]}


class StateCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "s.txt").write_text("# cabecalho\n# Total: 1 IPs\n1.1.1.1\n", encoding="utf-8")
        (self.root / "b.txt").write_text("# cabecalho\n1.1.1.1\n2.2.2.2\n9.9.9.9\n", encoding="utf-8")
        (self.root / "manual.txt").write_text("9.9.9.9\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def state(self, strict, balanced):
        return {"version": 4, "tiers": {
            "strict": {"listed": {ip: [1.8e9, 1.8e9] for ip in strict}},
            "balanced": {"listed": {ip: [1.8e9, 1.8e9] for ip in balanced}}}}

    def test_consistent_state_passes_and_manual_ignored(self):
        errors, _, counts = sc.check(self.state(["1.1.1.1"], ["1.1.1.1", "2.2.2.2"]), CFG, self.root)
        self.assertEqual(errors, [])
        self.assertEqual(counts, {"strict": 1, "balanced": 2})

    def test_missing_empty_or_mismatched_state_fails(self):
        self.assertTrue(sc.check(None, CFG, self.root)[0])
        errors = sc.check(self.state([], ["1.1.1.1", "2.2.2.2"]), CFG, self.root)[0]
        self.assertTrue(any("sem IPs" in e for e in errors))
        errors = sc.check(self.state(["1.1.1.1"], ["1.1.1.1", "3.3.3.3"]), CFG, self.root)[0]
        self.assertTrue(any("nao estao no estado" in e for e in errors))
        self.assertTrue(any("nao estao na lista publicada" in e for e in errors))
        errors = sc.check({"version": 4, "tiers": {"strict": {"listed": {"1.1.1.1": [1, 1]}}}}, CFG, self.root)[0]
        self.assertTrue(any("balanced: nivel ausente" in e for e in errors))



class ListIps(unittest.TestCase):
    def test_flags_cidr_lines_as_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "s.txt").write_text("# c\n1.1.1.1\n5.6.0.0/16\n", encoding="utf-8")
            (root / "b.txt").write_text("# c\n1.1.1.1\n2.2.2.2\n", encoding="utf-8")
            self.assertEqual(sc.list_ips(root / "s.txt"), {"1.1.1.1"})
            self.assertEqual(sc.list_invalid_entries(root / "s.txt"), ["5.6.0.0/16"])
            state = {"version": 4, "tiers": {
                "strict": {"listed": {"1.1.1.1": [1.8e9, 1.8e9]}},
                "balanced": {"listed": {"1.1.1.1": [1.8e9, 1.8e9], "2.2.2.2": [1.8e9, 1.8e9]}}}}
            errors, _, _ = sc.check(state, CFG, root)
            self.assertTrue(any("CIDR" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
