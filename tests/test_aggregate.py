import datetime
import ipaddress
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import aggregate as a  # noqa: E402

IPA = ipaddress.ip_address
UTC = datetime.timezone.utc


class Parse(unittest.TestCase):
    def test_parse_mixed(self):
        text = "# c\n; c\n\n1.2.3.4\n5.6.7.8 ; SBL1\n9.9.9.0/24\n10.0.0.1\n1.2.3.4 # dup\nlixo\n2.2.2.2/32\n"
        ips, cidr = a.parse_lines(text)
        self.assertEqual([str(i) for i in ips], ["1.2.3.4", "5.6.7.8", "10.0.0.1", "1.2.3.4", "2.2.2.2"])
        self.assertEqual(cidr, 1)

    def test_parse_scored(self):
        text = "# IPsum\n# Last update: x\n#\n1.1.1.1\t9\n2.2.2.2\t3\nbad\t1\n3.3.3.3\n"
        self.assertEqual(a.parse_scored(text), {IPA("1.1.1.1"): 9, IPA("2.2.2.2"): 3})

    def test_is_public(self):
        for bad in ["10.1.1.1", "192.168.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1",
                    "240.0.0.1", "0.0.0.0", "255.255.255.255", "192.0.2.1", "198.51.100.1", "::1", "fe80::1",
                    "::ffff:1.2.3.4", "fc00::1"]:
            self.assertFalse(a.is_public(IPA(bad)), bad)
        for good in ["8.8.8.8", "193.47.62.153", "2606:4700::1111"]:
            self.assertTrue(a.is_public(IPA(good)), good)

    def test_header_age(self):
        now = datetime.datetime(2026, 12, 4, 12, 0, tzinfo=UTC)
        text = "# Last update: Fri, 04 Dec 2026 03:00:53 +0100\n"
        age = a.header_age_hours(text, r"Last update:\s*(.+)", now)
        self.assertAlmostEqual(age, 10.0, delta=0.1)
        self.assertIsNone(a.header_age_hours("sem data", r"Last update:\s*(.+)", now))
        self.assertIsNone(a.header_age_hours("Last update: lixo", r"Last update:\s*(.+)", now))


class Index(unittest.TestCase):
    def test_prefix_index(self):
        idx = a.PrefixIndex(a.nets_from_strings(
            ["10.0.0.0/8", "1.2.3.0/24", "1.2.4.0/24", "8.8.8.8", "2001:db8::/32", "nao-e-ip", 5]))
        for yes in ["10.255.255.255", "1.2.3.77", "1.2.4.0", "8.8.8.8", "2001:db8::1"]:
            self.assertIn(IPA(yes), idx, yes)
        for no in ["1.2.5.1", "8.8.8.9", "9.255.255.255", "11.0.0.0", "2001:db9::1"]:
            self.assertNotIn(IPA(no), idx, no)
        self.assertEqual(a.PrefixIndex([]).size, 0)
        self.assertNotIn(IPA("1.1.1.1"), a.PrefixIndex([]))

    def test_qualifies(self):
        rules = [{"ipsum_min": 6, "fresh_min": 0}, {"ipsum_min": 5, "fresh_min": 1}, {"ipsum_min": 3, "fresh_min": 2}]
        self.assertTrue(a.qualifies(6, 0, rules))
        self.assertTrue(a.qualifies(5, 1, rules))
        self.assertFalse(a.qualifies(5, 0, rules))
        self.assertTrue(a.qualifies(3, 2, rules))
        self.assertFalse(a.qualifies(3, 1, rules))
        self.assertFalse(a.qualifies(2, 5, rules))


def make_fetcher(data):
    def fetcher(url):
        v = data.get(url)
        if v is None:
            raise RuntimeError("boom")
        if isinstance(v, Exception):
            raise v
        return v
    return fetcher


class Pipeline(unittest.TestCase):
    def setUp(self):
        self._orig = (a.ALLOW_FILE, a.MANUAL_FILE)
        self.tmp = tempfile.TemporaryDirectory()
        a.ALLOW_FILE = Path(self.tmp.name, "allow.txt")
        a.MANUAL_FILE = Path(self.tmp.name, "manual.txt")

    def tearDown(self):
        a.ALLOW_FILE, a.MANUAL_FILE = self._orig
        self.tmp.cleanup()

    def cfg(self):
        return {
            "policy": {"rules": [{"ipsum_min": 6, "fresh_min": 0}, {"ipsum_min": 5, "fresh_min": 1},
                                 {"ipsum_min": 3, "fresh_min": 2}], "require_previous_run": True},
            "sources": [
                {"name": "t", "url": "https://t", "role": "trusted"},
                {"name": "ipsum", "url": "https://ipsum", "role": "scored", "required": True},
                {"name": "f1", "url": "https://f1", "role": "fresh"},
                {"name": "f2", "url": "https://f2", "role": "fresh"},
            ],
            "exclusions": {
                "misp": {"base_url": "https://misp/{name}.json",
                         "exclude": {"g": ["scan", "cdn"]}, "info": ["cloud"]},
                "json_keys": [{"name": "gh", "url": "https://gh/meta", "keys": ["web"]}],
            },
        }

    def data(self):
        ipsum = "\n".join([
            "# Last update: x",
            "1.1.1.10\t6",   # regra 1
            "1.1.1.11\t5",   # regra 2 (f1)
            "1.1.1.12\t5",   # sem confirmacao ao vivo -> nao qualifica
            "1.1.1.13\t3",   # regra 3 (f1+f2)
            "1.1.1.14\t3",   # so f1 -> nao qualifica
            "2.2.2.20\t7",   # scanner (exclusao)
            "3.3.3.30\t7",   # CDN (exclusao)
            "4.4.4.40\t7",   # cloud (info: mantem)
            "5.5.5.50\t7",   # nucleo GitHub (json_keys)
            "10.0.0.1\t9",   # privado
        ])
        return {
            "https://t": "6.6.6.60\n2.2.2.99\n",
            "https://ipsum": ipsum,
            "https://f1": "1.1.1.11\n1.1.1.13\n1.1.1.14\n",
            "https://f2": "1.1.1.13\n",
            "https://misp/scan.json": '{"list": ["2.2.2.0/24"]}',
            "https://misp/cdn.json": '{"list": ["3.3.3.0/24"]}',
            "https://misp/cloud.json": '{"list": ["4.4.4.0/24"]}',
            "https://gh/meta": '{"web": ["5.5.5.0/24"], "actions": ["1.1.1.0/24"]}',
        }

    def test_policy_exclusion_and_funnel(self):
        ips, stats, pending = a.build(self.cfg(), make_fetcher(self.data()), None)
        self.assertEqual(ips, ["1.1.1.10", "1.1.1.11", "1.1.1.13", "4.4.4.40", "6.6.6.60"])
        f = stats["funil"]
        self.assertEqual(f["qualificados_pela_politica"], 7)   # 1.1.1.10/11/13 + 2.2.2.20, 3.3.3.30, 4.4.4.40, 5.5.5.50
        self.assertEqual(f["trusted"], 2)
        self.assertEqual(f["removidos_por_exclusao"], 4)       # 2.2.2.20, 3.3.3.30, 5.5.5.50, 2.2.2.99
        self.assertEqual(f["apos_exclusao"], 5)
        self.assertEqual(stats["exclusao_por_lista"].get("scan"), 2)
        self.assertEqual(stats["exclusao_por_lista"].get("cdn"), 1)
        self.assertEqual(stats["exclusao_por_lista"].get("gh"), 1)
        self.assertEqual(stats["sobreposicao_informativa_final"], {"cloud": 1})
        self.assertEqual(f["persistencia"]["modo"], "bootstrap")
        reasons = {s["ip"]: s["reason"] for s in stats["exemplos_removidos"]}
        self.assertEqual(reasons["2.2.2.20"], "scan")
        self.assertEqual(reasons["3.3.3.30"], "cdn")
        self.assertEqual(set(map(str, pending)), set(ips))

    def test_persistence_active(self):
        prev = {IPA("1.1.1.10")}
        ips, stats, pending = a.build(self.cfg(), make_fetcher(self.data()), prev)
        # trusted (6.6.6.60) isento; 1.1.1.10 ja estava; os restantes ficam retidos 1 execucao
        self.assertEqual(ips, ["1.1.1.10", "6.6.6.60"])
        self.assertEqual(stats["funil"]["persistencia"], {"modo": "ativa", "retidos_1a_vez": 3})
        self.assertEqual(len(pending), 5)  # o estado guarda tudo o que passou, para a proxima execucao

    def test_persistence_disabled(self):
        cfg = self.cfg()
        cfg["policy"]["require_previous_run"] = False
        ips, stats, _ = a.build(cfg, make_fetcher(self.data()), set())
        self.assertEqual(len(ips), 5)
        self.assertEqual(stats["funil"]["persistencia"]["modo"], "desativada")

    def test_manual_bypass_and_allowlist_priority(self):
        a.MANUAL_FILE.write_text("2.2.2.55\n7.7.7.0/30\n10.1.1.1\n")      # 2.2.2.55 esta num scanner: manual ganha
        a.ALLOW_FILE.write_text("# x\n1.1.1.10\n7.7.7.2\n")             # allowlist ganha ao resto
        ips, stats, _ = a.build(self.cfg(), make_fetcher(self.data()), {IPA("1.1.1.11")})
        self.assertEqual(ips, ["1.1.1.11", "2.2.2.55", "6.6.6.60", "7.7.7.0", "7.7.7.1", "7.7.7.3"])
        self.assertEqual(stats["funil"]["manual"], 5)
        self.assertEqual(stats["funil"]["removidos_por_allowlist"], 1)  # 1.1.1.10 nem chegou a ser publicado (persistencia)

    def test_exclusion_failure_aborts(self):
        d = self.data()
        d["https://misp/scan.json"] = RuntimeError("rede em baixo")
        with self.assertRaises(a.ExclusionError):
            a.build(self.cfg(), make_fetcher(d), None)

    def test_exclusion_404_tolerated_info_failure_ignored(self):
        d = self.data()
        d["https://misp/cdn.json"] = a.HTTPNotFound("x")
        d["https://misp/cloud.json"] = RuntimeError("falha")      # lista 'info': nao aborta
        ips, stats, _ = a.build(self.cfg(), make_fetcher(d), None)
        self.assertIn("3.3.3.30", ips)                           # sem a lista CDN o IP nao e removido
        self.assertIn("cdn", stats["listas_exclusao_estado"])
        self.assertEqual(stats["sobreposicao_informativa_final"], {})

    def test_required_source_failure(self):
        d = self.data()
        d["https://ipsum"] = RuntimeError("boom")
        _, stats, _ = a.build(self.cfg(), make_fetcher(d), None)
        self.assertEqual(stats["required_failed"], ["ipsum"])
        self.assertIn("obrigatoria", a.check_safety(1000, 1000, stats))

    def test_stale_or_small_ipsum_is_rejected(self):
        cfg = self.cfg()
        cfg["sources"][1].update({"max_age_hours": 72, "age_header_regex": r"Last update:\s*(.+)"})
        d = self.data()
        d["https://ipsum"] = "# Last update: Mon, 01 Jan 2024 00:00:00 +0000\n1.1.1.10\t9\n"
        _, stats, _ = a.build(cfg, make_fetcher(d), None)
        self.assertTrue(stats["sources"]["ipsum"]["status"].startswith("falhou"))
        self.assertIn("desatualizada", stats["sources"]["ipsum"]["status"])
        cfg2 = self.cfg()
        cfg2["sources"][1]["min_entries"] = 100
        _, stats2, _ = a.build(cfg2, make_fetcher(self.data()), None)
        self.assertIn("minimo", stats2["sources"]["ipsum"]["status"])

    def test_sorted_numeric(self):
        cfg = {"sources": [{"name": "t", "url": "https://t", "role": "trusted"}]}
        ips, _, _ = a.build(cfg, make_fetcher({"https://t": "100.1.1.1\n9.1.1.1\n20.1.1.1\n"}), None)
        self.assertEqual(ips, ["9.1.1.1", "20.1.1.1", "100.1.1.1"])


class State(unittest.TestCase):
    def test_pending_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "state", "pending.txt")
            self.assertIsNone(a.load_pending(p))
            a.save_pending({IPA("9.9.9.9"), IPA("1.1.1.1")}, p)
            self.assertEqual(p.read_text(), "1.1.1.1\n9.9.9.9\n")
            self.assertEqual(a.load_pending(p), {IPA("1.1.1.1"), IPA("9.9.9.9")})


class Safety(unittest.TestCase):
    def test_guards(self):
        ok = {"sources_ok": 6}
        self.assertIsNone(a.check_safety(1400, 1400, ok))
        self.assertIsNotNone(a.check_safety(700, 1400, ok))       # queda > 40 %
        self.assertIsNone(a.check_safety(1000, 1400, ok))         # queda de 29 % aceitavel
        self.assertIsNotNone(a.check_safety(5000, 1400, ok))      # crescimento > 3x
        self.assertIsNotNone(a.check_safety(100, 0, ok))          # abaixo do minimo
        self.assertIsNotNone(a.check_safety(1400, 1400, {"sources_ok": 2}))


class Header(unittest.TestCase):
    def cfg(self):
        return {"sources": [
            {"name": "alpha", "role": "trusted", "url": "https://a"},
            {"name": "beta", "role": "fresh", "url": "https://b"},
            {"name": "off", "role": "fresh", "url": "https://c", "enabled": False},
        ]}

    def test_header_shape(self):
        now = datetime.datetime(2026, 12, 4, 10, 30, 0, tzinfo=UTC)
        text = a.render_ips_file(["1.2.3.4", "5.6.7.8"], self.cfg(), now)
        lines = text.splitlines()
        self.assertTrue(all(lines[i].startswith("#") for i in range(5)))
        self.assertEqual(lines[0], "# Lista de IPs maliciosos (IOCs) agregada de fontes públicas")
        self.assertEqual(lines[1], "# Fontes: alpha, beta")
        self.assertTrue(lines[2].startswith("# Validação:"))
        self.assertEqual(lines[3], "# Última atualização: 2026-12-04 10:30:00 UTC")
        self.assertEqual(lines[4], "# Total: 2 IPs")
        self.assertEqual(lines[5:], ["1.2.3.4", "5.6.7.8"])
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn("\n\n", text)
        parsed, cidr = a.parse_lines(text)
        self.assertEqual([str(i) for i in parsed], ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(cidr, 0)

    def test_change_detection_ignores_timestamp(self):
        cfg = self.cfg()
        t1 = datetime.datetime(2026, 12, 4, 10, 0, 0, tzinfo=UTC)
        t2 = datetime.datetime(2026, 12, 4, 16, 0, 0, tzinfo=UTC)
        a_file = a.render_ips_file(["1.2.3.4"], cfg, t1)
        b_same = a.render_ips_file(["1.2.3.4"], cfg, t2)
        c_diff = a.render_ips_file(["1.2.3.4", "9.9.9.9"], cfg, t2)
        self.assertNotEqual(a_file, b_same)
        self.assertEqual(a.content_without_timestamp(a_file), a.content_without_timestamp(b_same))
        self.assertNotEqual(a.content_without_timestamp(a_file), a.content_without_timestamp(c_diff))

    def test_count_ip_lines_skips_comments(self):
        now = datetime.datetime(2026, 12, 4, 10, 30, 0, tzinfo=UTC)
        text = a.render_ips_file(["1.2.3.4", "5.6.7.8"], self.cfg(), now)
        self.assertEqual(a.count_ip_lines(text), 2)
        self.assertEqual(a.count_ip_lines("1.1.1.1\n"), 1)
        self.assertEqual(a.count_ip_lines(""), 0)


if __name__ == "__main__":
    unittest.main()
