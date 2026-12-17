import ipaddress
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import aggregate as a  # noqa: E402
import aggregate_nets as n  # noqa: E402

DROP_V4 = "https://example.test/drop.txt"
DROP_V6 = "https://example.test/drop_v6.json"


def cfg(**over):
    c = {"nets": {"file": "nets-drop.txt", "min_total": 1, "max_drop": 0.4, "max_growth": 3.0,
                  "max_prefix_v4": 8, "max_prefix_v6": 19,
                  "sources": [{"name": "drop", "url": DROP_V4, "min_entries": 1},
                              {"name": "drop6", "url": DROP_V6, "min_entries": 0}]}}
    c["nets"].update(over)
    return c


def fetcher(v4, v6=""):
    data = {DROP_V4: v4, DROP_V6: v6}

    def f(url):
        if url not in data:
            raise RuntimeError("sem rede")
        return data[url]
    return f


class Build(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.allow = self.tmp / "allowlist.txt"
        self.fp = self.tmp / "falsos-positivos.txt"
        self.allow.write_text("")
        self.fp.write_text("")
        p1 = mock.patch.object(a, "ALLOW_FILE", self.allow)
        p2 = mock.patch.object(a, "FP_FILE", self.fp)
        p1.start(), p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)

    def test_parses_txt_and_json_and_drops_bad(self):
        v4 = "; Spamhaus DROP\n1.10.16.0/20 ; SBL1\n10.0.0.0/8 ; privada\n4.0.0.0/6 ; demasiado larga\n"
        v6 = '{"cidr":"2a06:1280::/29","sblid":"SBL2"}\n{"type":"metadata"}\n'
        nets, st = n.build(cfg(), fetcher(v4, v6))
        self.assertEqual(nets, ["1.10.16.0/20", "2a06:1280::/29"])
        self.assertEqual(st["funil"]["removidas_nao_publicas"], 1)
        self.assertEqual(st["funil"]["removidas_demasiado_largas"], 1)

    def test_allowlist_and_fp_carve_block(self):
        self.allow.write_text("1.10.16.5\n")
        self.fp.write_text("1.10.24.0/21  # reportado\n")
        nets, st = n.build(cfg(), fetcher("1.10.16.0/20\n"))
        objs = [ipaddress.ip_network(x) for x in nets]
        self.assertFalse(any(ipaddress.ip_address("1.10.16.5") in o for o in objs))
        self.assertFalse(any(o.overlaps(ipaddress.ip_network("1.10.24.0/21")) for o in objs))
        self.assertEqual(sum(o.num_addresses for o in objs), 4096 - 2048 - 1)
        self.assertEqual(st["recortes"], {"allowlist": 1, "falsos-positivos": 1})

    def test_misp_exclusion_carves(self):
        excl = {"cloudflare": a.PrefixIndex([ipaddress.ip_network("1.10.17.0/24")])}
        nets, st = n.build(cfg(), fetcher("1.10.16.0/20\n"), excl)
        self.assertNotIn("1.10.16.0/20", nets)
        self.assertFalse(any(ipaddress.ip_network(x).overlaps(ipaddress.ip_network("1.10.17.0/24")) for x in nets))
        self.assertEqual(st["recortes"], {"cloudflare": 1})

    def test_overlapping_handles_partial_ranges(self):
        idx = a.PrefixIndex([ipaddress.ip_network("1.10.0.0/16")])
        self.assertEqual(n.overlapping(idx, ipaddress.ip_network("1.10.16.0/20")),
                         [ipaddress.ip_network("1.10.16.0/20")])
        self.assertEqual(n.overlapping(idx, ipaddress.ip_network("1.11.0.0/16")), [])

    def test_source_failure_raises(self):
        with self.assertRaises(RuntimeError):
            n.build(cfg(sources=[{"name": "x", "url": "https://nada.test/"}]), fetcher(""))

    def test_min_entries(self):
        with self.assertRaises(RuntimeError):
            n.build(cfg(sources=[{"name": "drop", "url": DROP_V4, "min_entries": 5}]), fetcher("1.10.16.0/20\n"))


class Safety(unittest.TestCase):
    def test_rules(self):
        c = {**n.DEFAULTS, "min_total": 500}
        self.assertIsNone(n.check_safety(1600, 1650, c))
        self.assertIn("so", n.check_safety(100, 0, c))
        self.assertIn("queda", n.check_safety(900, 1650, c))
        self.assertIn("crescimento", n.check_safety(6000, 1650, c))

    def test_render_counts_as_ip_lines(self):
        txt = n.render(["1.10.16.0/20", "2a06:1280::/29"], {"sources": [{"name": "drop"}]},
                       __import__("datetime").datetime(2026, 12, 17, 15, 0))
        self.assertEqual(a.count_ip_lines(txt), 2)
        self.assertIn(a.TS_PREFIX, txt)


class StatsPreserved(unittest.TestCase):
    def test_ip_aggregator_keeps_block(self):
        p = Path(tempfile.mkdtemp()) / "stats.json"
        n.update_stats({"estado": "ok", "total": 3}, p)
        kept = a.preserve_urls_block({"total": 1}, p)
        self.assertEqual(kept["redes_drop"]["total"], 3)
        self.assertEqual(json.loads(p.read_text())["redes_drop"]["estado"], "ok")


if __name__ == "__main__":
    unittest.main()
