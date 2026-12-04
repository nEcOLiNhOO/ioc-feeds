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

    def cfg(self, ptr=False):
        cfg = {
            "tiers": [
                {"name": "strict", "label": "estrito", "file": "s.txt", "persistence": "full",
                 "rules": [{"ipsum_min": 6, "fresh_min": 0}, {"ipsum_min": 5, "fresh_min": 1},
                           {"ipsum_min": 3, "fresh_min": 2}]},
                {"name": "balanced", "label": "equilibrado", "file": "b.txt", "default": True, "persistence": "lite",
                 "rules": [{"ipsum_min": 6, "fresh_min": 0}, {"ipsum_min": 4, "fresh_min": 1},
                           {"ipsum_min": 3, "fresh_min": 2}]},
                {"name": "aggressive", "label": "agressivo", "file": "a.txt", "persistence": "none",
                 "rules": [{"ipsum_min": 5, "fresh_min": 0}, {"ipsum_min": 3, "fresh_min": 1},
                           {"ipsum_min": 2, "fresh_min": 2}]},
            ],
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
        if ptr:
            cfg["ptr_exclusion"] = {"enabled": True, "pattern": r"shodan|(?:^|[.\-])scanner(?:[.\-0-9]|$)",
                                    "workers": 2, "max_seconds": 60}
        return cfg

    def data(self):
        ipsum = "\n".join([
            "# Last update: x",
            "1.1.1.10\t6",   # regra 6/0
            "1.1.1.11\t5",   # 5 + f1
            "1.1.1.12\t5",   # sem feed ao vivo: so agressivo (5/0)
            "1.1.1.13\t3",   # f1+f2 (regra 3+2)
            "1.1.1.14\t3",   # so f1: so agressivo (3+1)
            "1.1.1.15\t4",   # 4 + f1: equilibrado e agressivo
            "2.2.2.20\t7",   # scanner (exclusao)
            "3.3.3.30\t7",   # CDN (exclusao)
            "4.4.4.40\t7",   # cloud (info: mantem)
            "5.5.5.50\t7",   # nucleo GitHub (json_keys)
            "8.8.0.80\t7",   # scanner so detetavel por PTR
            "10.0.0.1\t9",   # privado
        ])
        return {
            "https://t": "6.6.6.60\n2.2.2.99\n",
            "https://ipsum": ipsum,
            "https://f1": "1.1.1.11\n1.1.1.13\n1.1.1.14\n1.1.1.15\n",
            "https://f2": "1.1.1.13\n",
            "https://misp/scan.json": '{"list": ["2.2.2.0/24"]}',
            "https://misp/cdn.json": '{"list": ["3.3.3.0/24"]}',
            "https://misp/cloud.json": '{"list": ["4.4.4.0/24"]}',
            "https://gh/meta": '{"web": ["5.5.5.0/24"], "actions": ["1.1.1.0/24"]}',
        }

    def test_tiers_are_nested_and_exclusion_applied(self):
        res, stats, state = a.build(self.cfg(), make_fetcher(self.data()), None)
        base = ["1.1.1.10", "1.1.1.11", "1.1.1.13", "4.4.4.40", "6.6.6.60", "8.8.0.80"]
        self.assertEqual(res["strict"], base)
        self.assertEqual(res["balanced"], sorted(base + ["1.1.1.15"], key=lambda x: tuple(map(int, x.split(".")))))
        self.assertEqual(res["aggressive"], sorted(res["balanced"] + ["1.1.1.12", "1.1.1.14"],
                                                   key=lambda x: tuple(map(int, x.split(".")))))
        self.assertTrue(set(res["strict"]) <= set(res["balanced"]) <= set(res["aggressive"]))
        f = stats["funil"]
        self.assertEqual(f["trusted"], 2)
        self.assertEqual(f["removidos_por_exclusao"], 4)   # 2.2.2.20, 3.3.3.30, 5.5.5.50, 2.2.2.99
        self.assertEqual(stats["exclusao_por_lista"], {"scan": 2, "cdn": 1, "gh": 1})
        self.assertEqual(stats["sobreposicao_informativa_nivel_por_omissao"], {"cloud": 1})
        self.assertEqual(stats["total"], len(res["balanced"]))
        b = stats["niveis"]["balanced"]
        self.assertEqual(b["persistencia"]["modo"], "bootstrap")
        self.assertEqual(b["benignos_antes_da_exclusao"], 4)
        self.assertEqual(b["qualificados"], len(res["balanced"]) + 4 - 0 + 0)  # 7 publicados + 4 benignos - 0
        self.assertAlmostEqual(b["taxa_benignos_pre_exclusao_pct"], round(100 * 4 / b["qualificados"], 1))
        reasons = {s["ip"]: s["reason"] for s in stats["exemplos_removidos"]}
        self.assertEqual(reasons["2.2.2.20"], "scan")
        self.assertEqual(reasons["3.3.3.30"], "cdn")
        self.assertEqual(set(state["tiers"]["strict"]["pending"]), set(res["strict"]))

    def test_persistence_modes(self):
        prev = {"version": 3, "ptr": {}, "tiers": {
            "strict": {"pending": ["1.1.1.10"], "since": {}},
            "balanced": {"pending": ["1.1.1.10"], "since": {}},
            "aggressive": {"pending": [], "since": {}}}}
        res, stats, _ = a.build(self.cfg(), make_fetcher(self.data()), prev)
        # strict (full): so o que ja estava + trusted
        self.assertEqual(res["strict"], ["1.1.1.10", "6.6.6.60"])
        self.assertEqual(stats["niveis"]["strict"]["persistencia"], {"modo": "ativa-full", "retidos_1a_vez": 4})
        # balanced (lite): isenta ainda IPs confirmados por >= 2 feeds (1.1.1.13)
        self.assertEqual(res["balanced"], ["1.1.1.10", "1.1.1.13", "6.6.6.60"])
        self.assertEqual(stats["niveis"]["balanced"]["persistencia"]["modo"], "ativa-lite")
        # aggressive (none): sem espera
        self.assertEqual(len(res["aggressive"]), 9)
        self.assertEqual(stats["niveis"]["aggressive"]["persistencia"]["modo"], "desativada")

    def test_ptr_exclusion_best_effort_and_cache(self):
        calls = []

        def resolver(ip):
            calls.append(str(ip))
            if str(ip) == "8.8.0.80":
                return "x.census.shodan.io"
            if str(ip) == "1.1.1.12":
                return None            # falha: nao se exclui nem se guarda
            return ""

        res, stats, state = a.build(self.cfg(ptr=True), make_fetcher(self.data()), None, resolver)
        self.assertNotIn("8.8.0.80", res["aggressive"])
        self.assertIn("1.1.1.12", res["aggressive"])
        self.assertEqual(stats["funil"]["removidos_por_ptr"], 1)
        self.assertEqual(stats["ptr"]["detetados"], 1)
        self.assertEqual(stats["ptr"]["falhadas"], 1)
        self.assertNotIn("1.1.1.12", state["ptr"])
        self.assertEqual(state["ptr"]["8.8.0.80"], "x.census.shodan.io")
        self.assertNotIn("6.6.6.60", calls)      # trusted nunca e consultado
        calls.clear()
        a.build(self.cfg(ptr=True), make_fetcher(self.data()), state, resolver)
        self.assertEqual(calls, ["1.1.1.12"])     # so repete o que falhou; resto vem da cache

    def test_monitoring_churn_and_lifetime(self):
        t0 = datetime.datetime(2026, 12, 4, 0, 0, tzinfo=UTC)
        t1 = t0 + datetime.timedelta(hours=6)
        t2 = t0 + datetime.timedelta(hours=12)
        res0, st0, s0 = a.build(self.cfg(), make_fetcher(self.data()), None, None, t0)
        self.assertIsNone(st0["niveis"]["balanced"]["rotacao"]["adicionados"])   # bootstrap
        res1, st1, s1 = a.build(self.cfg(), make_fetcher(self.data()), s0, None, t1)
        r = st1["niveis"]["balanced"]
        self.assertEqual(r["rotacao"], {"adicionados": 0, "removidos": 0})
        self.assertEqual(r["tempo_de_vida_h"]["media_atuais"], 6.0)
        d = self.data()
        d["https://ipsum"] = d["https://ipsum"].replace("1.1.1.15\t4\n", "")
        res2, st2, s2 = a.build(self.cfg(), make_fetcher(d), s1, None, t2)
        r = st2["niveis"]["balanced"]
        self.assertEqual(r["rotacao"], {"adicionados": 0, "removidos": 1})
        self.assertEqual(r["tempo_de_vida_h"]["removidos_total"], 1)
        self.assertEqual(r["tempo_de_vida_h"]["media_removidos"], 12.0)
        self.assertEqual(r["tempo_de_vida_h"]["media_atuais"], 12.0)

    def test_history_csv(self):
        _, stats, _ = a.build(self.cfg(), make_fetcher(self.data()), None)
        tiers = a.get_tiers(self.cfg())
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "h.csv")
            a.append_history(stats, tiers, p)
            a.append_history(stats, tiers, p)
            lines = p.read_text().splitlines()
            self.assertEqual(len(lines), 3)
            self.assertTrue(lines[0].startswith("timestamp_utc,strict_total,"))
            self.assertEqual(lines[1].count(","), lines[0].count(","))

    def test_manual_bypass_and_allowlist_priority(self):
        a.MANUAL_FILE.write_text("2.2.2.55\n7.7.7.0/30\n10.1.1.1\n")      # 2.2.2.55 esta num scanner: manual ganha
        a.ALLOW_FILE.write_text("# x\n1.1.1.10\n7.7.7.2\n")             # allowlist ganha ao resto
        res, stats, _ = a.build(self.cfg(), make_fetcher(self.data()), None)
        self.assertIn("2.2.2.55", res["strict"])
        self.assertNotIn("1.1.1.10", res["strict"])
        self.assertNotIn("7.7.7.2", res["balanced"])
        self.assertIn("7.7.7.3", res["aggressive"])
        s = stats["niveis"]["balanced"]
        self.assertEqual(s["manual"], 5)
        self.assertEqual(s["removidos_por_allowlist"], 2)

    def test_exclusion_failure_aborts(self):
        d = self.data()
        d["https://misp/scan.json"] = RuntimeError("rede em baixo")
        with self.assertRaises(a.ExclusionError):
            a.build(self.cfg(), make_fetcher(d), None)

    def test_exclusion_404_tolerated_info_failure_ignored(self):
        d = self.data()
        d["https://misp/cdn.json"] = a.HTTPNotFound("x")
        d["https://misp/cloud.json"] = RuntimeError("falha")      # lista 'info': nao aborta
        res, stats, _ = a.build(self.cfg(), make_fetcher(d), None)
        self.assertIn("3.3.3.30", res["balanced"])                # sem a lista CDN o IP nao e removido
        self.assertIn("cdn", stats["listas_exclusao_estado"])
        self.assertEqual(stats["sobreposicao_informativa_nivel_por_omissao"], {})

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

    def test_sorted_numeric_and_default_tier(self):
        cfg = {"sources": [{"name": "t", "url": "https://t", "role": "trusted"}]}
        res, _, _ = a.build(cfg, make_fetcher({"https://t": "100.1.1.1\n9.1.1.1\n20.1.1.1\n"}), None)
        self.assertEqual(res["balanced"], ["9.1.1.1", "20.1.1.1", "100.1.1.1"])

    def test_invalid_persistence_is_config_error(self):
        cfg = self.cfg()
        cfg["tiers"][0]["persistence"] = "xx"
        with self.assertRaises(SystemExit):
            a.get_tiers(cfg)


class State(unittest.TestCase):
    def test_state_roundtrip_and_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "state", "state.json")
            self.assertIsNone(a.load_state(p))
            st = {"version": 3, "ptr": {"1.1.1.1": ""}, "tiers": {}}
            a.save_state(st, p)
            self.assertEqual(a.load_state(p), st)
            p.write_text("{lixo")
            self.assertIsNone(a.load_state(p))
            p.write_text('{"version": 1}')
            self.assertIsNone(a.load_state(p))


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

    TIER = {"label": "equilibrado", "rules": [{"ipsum_min": 4, "fresh_min": 1}, {"ipsum_min": 6, "fresh_min": 0}]}

    def test_header_shape(self):
        now = datetime.datetime(2026, 12, 4, 10, 30, 0, tzinfo=UTC)
        text = a.render_ips_file(["1.2.3.4", "5.6.7.8"], self.cfg(), self.TIER, now)
        lines = text.splitlines()
        self.assertTrue(all(lines[i].startswith("#") for i in range(5)))
        self.assertEqual(lines[0], "# Lista de IPs maliciosos (IOCs) agregada de fontes públicas - nível equilibrado")
        self.assertEqual(lines[1], "# Fontes: alpha, beta")
        self.assertTrue(lines[2].startswith("# Validação: IPsum≥4 + 1 feed(s) ao vivo ou IPsum≥6;"))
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
        a_file = a.render_ips_file(["1.2.3.4"], cfg, self.TIER, t1)
        b_same = a.render_ips_file(["1.2.3.4"], cfg, self.TIER, t2)
        c_diff = a.render_ips_file(["1.2.3.4", "9.9.9.9"], cfg, self.TIER, t2)
        self.assertNotEqual(a_file, b_same)
        self.assertEqual(a.content_without_timestamp(a_file), a.content_without_timestamp(b_same))
        self.assertNotEqual(a.content_without_timestamp(a_file), a.content_without_timestamp(c_diff))

    def test_count_ip_lines_skips_comments(self):
        now = datetime.datetime(2026, 12, 4, 10, 30, 0, tzinfo=UTC)
        text = a.render_ips_file(["1.2.3.4", "5.6.7.8"], self.cfg(), self.TIER, now)
        self.assertEqual(a.count_ip_lines(text), 2)
        self.assertEqual(a.count_ip_lines("1.1.1.1\n"), 1)
        self.assertEqual(a.count_ip_lines(""), 0)


if __name__ == "__main__":
    unittest.main()
