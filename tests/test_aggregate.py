import sys, unittest, ipaddress, datetime
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import aggregate as a


class Parse(unittest.TestCase):
    def test_parse_mixed(self):
        text = "# c\n; c\n\n1.2.3.4\n5.6.7.8 ; SBL1\n9.9.9.0/24\n10.0.0.1\n1.2.3.4 # dup\nlixo\n2.2.2.2/32\n"
        ips, cidr = a.parse_lines(text)
        self.assertEqual([str(i) for i in ips], ["1.2.3.4", "5.6.7.8", "10.0.0.1", "1.2.3.4", "2.2.2.2"])
        self.assertEqual(cidr, 1)

    def test_is_public(self):
        for bad in ["10.1.1.1", "192.168.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1",
                    "240.0.0.1", "0.0.0.0", "255.255.255.255", "192.0.2.1", "198.51.100.1", "::1", "fe80::1",
                    "::ffff:1.2.3.4", "fc00::1"]:
            self.assertFalse(a.is_public(ipaddress.ip_address(bad)), bad)
        for good in ["8.8.8.8", "193.47.62.153", "2606:4700::1111"]:
            self.assertTrue(a.is_public(ipaddress.ip_address(good)), good)


class Build(unittest.TestCase):
    def setUp(self):
        self._orig = (a.ALLOW_FILE, a.MANUAL_FILE)
        a.ALLOW_FILE = Path("/nonexistent-allow")
        a.MANUAL_FILE = Path("/nonexistent-manual")

    def tearDown(self):
        a.ALLOW_FILE, a.MANUAL_FILE = self._orig

    def cfg(self):
        return {"min_votes": 2, "sources": [
            {"name": "t", "url": "https://t", "role": "trusted", "min_entries": 0},
            {"name": "v1", "url": "https://v1", "role": "vote", "min_entries": 0},
            {"name": "v2", "url": "https://v2", "role": "vote", "min_entries": 0},
            {"name": "bad", "url": "https://bad", "role": "vote", "min_entries": 0},
            {"name": "small", "url": "https://small", "role": "trusted", "min_entries": 5},
        ]}

    def test_voting_and_failures(self):
        data = {"https://t": "1.1.1.1\n10.0.0.1\n", "https://v1": "2.2.2.2\n3.3.3.3\n",
                "https://v2": "3.3.3.3\n4.4.4.4\n", "https://small": "7.7.7.7\n"}

        def fetcher(url):
            if url not in data:
                raise RuntimeError("boom")
            return data[url]

        ips, stats = a.build(self.cfg(), fetcher)
        self.assertEqual(ips, ["1.1.1.1", "3.3.3.3"])
        self.assertEqual(stats["sources_ok"], 3)
        self.assertTrue(stats["sources"]["bad"]["status"].startswith("falhou"))
        self.assertTrue(stats["sources"]["small"]["status"].startswith("falhou"))

    def test_allowlist_and_manual(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            a.ALLOW_FILE = Path(d, "allow.txt")
            a.MANUAL_FILE = Path(d, "manual.txt")
            a.ALLOW_FILE.write_text("# x\n1.1.1.1\n6.6.6.0/24\n")
            a.MANUAL_FILE.write_text("6.6.6.6\n8.8.8.0/30\n10.1.1.1\n9.9.9.9\n")
            ips, _ = a.build({"sources": [{"name": "t", "url": "https://t", "role": "trusted"}]},
                             lambda u: "1.1.1.1\n2.2.2.2\n")
            self.assertEqual(ips, ["2.2.2.2", "8.8.8.0", "8.8.8.1", "8.8.8.2", "8.8.8.3", "9.9.9.9"])

    def test_sorted_numeric(self):
        ips, _ = a.build({"sources": [{"name": "t", "url": "https://t", "role": "trusted"}]},
                         lambda u: "100.1.1.1\n9.1.1.1\n20.1.1.1\n")
        self.assertEqual(ips, ["9.1.1.1", "20.1.1.1", "100.1.1.1"])


class Safety(unittest.TestCase):
    def test_guards(self):
        ok = {"sources_ok": 6}
        self.assertIsNone(a.check_safety(8000, 8000, ok))
        self.assertIsNotNone(a.check_safety(4000, 8000, ok))
        self.assertIsNotNone(a.check_safety(30000, 8000, ok))
        self.assertIsNotNone(a.check_safety(500, 0, ok))
        self.assertIsNotNone(a.check_safety(8000, 8000, {"sources_ok": 1}))


class Header(unittest.TestCase):
    def cfg(self):
        return {"sources": [
            {"name": "alpha", "role": "trusted", "url": "https://a"},
            {"name": "beta", "role": "vote", "url": "https://b"},
            {"name": "off", "role": "vote", "url": "https://c", "enabled": False},
        ]}

    def test_header_shape(self):
        now = datetime.datetime(2026, 12, 4, 10, 30, 0, tzinfo=datetime.timezone.utc)
        text = a.render_ips_file(["1.2.3.4", "5.6.7.8"], self.cfg(), now)
        lines = text.splitlines()
        self.assertTrue(all(lines[i].startswith("#") for i in range(4)))
        self.assertEqual(lines[0], "# Lista de IPs maliciosos para Check Point Threat Prevention Indicators")
        self.assertEqual(lines[1], "# Fontes: alpha, beta")
        self.assertEqual(lines[2], "# Última atualização: 2026-12-04 10:30:00 UTC")
        self.assertEqual(lines[3], "# Total: 2 IPs")
        self.assertEqual(lines[4:], ["1.2.3.4", "5.6.7.8"])
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn("\n\n", text)
        parsed, cidr = a.parse_lines(text)
        self.assertEqual([str(i) for i in parsed], ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(cidr, 0)

    def test_change_detection_ignores_timestamp(self):
        cfg = self.cfg()
        t1 = datetime.datetime(2026, 12, 4, 10, 0, 0, tzinfo=datetime.timezone.utc)
        t2 = datetime.datetime(2026, 12, 4, 16, 0, 0, tzinfo=datetime.timezone.utc)
        a_file = a.render_ips_file(["1.2.3.4"], cfg, t1)
        b_same = a.render_ips_file(["1.2.3.4"], cfg, t2)
        c_diff = a.render_ips_file(["1.2.3.4", "9.9.9.9"], cfg, t2)
        self.assertNotEqual(a_file, b_same)
        self.assertEqual(a.content_without_timestamp(a_file), a.content_without_timestamp(b_same))
        self.assertNotEqual(a.content_without_timestamp(a_file), a.content_without_timestamp(c_diff))

    def test_count_ip_lines_skips_comments(self):
        now = datetime.datetime(2026, 12, 4, 10, 30, 0, tzinfo=datetime.timezone.utc)
        text = a.render_ips_file(["1.2.3.4", "5.6.7.8"], self.cfg(), now)
        self.assertEqual(a.count_ip_lines(text), 2)
        self.assertEqual(a.count_ip_lines("1.1.1.1\n"), 1)
        self.assertEqual(a.count_ip_lines(""), 0)


if __name__ == "__main__":
    unittest.main()
