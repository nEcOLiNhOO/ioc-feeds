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

    def test_parse_networks(self):
        text = ('; Spamhaus DROP List\n; Last-Modified: x\n1.10.16.0/20 ; SBL256894\n2.56.192.0/22;SBL1\n'
                'lixo ; x\n{"cidr":"5.0.0.0/24","sblid":"SBL2"}\n{"type":"metadata","records":3}\n')
        self.assertEqual([str(n) for n in a.parse_networks(text)], ["1.10.16.0/20", "2.56.192.0/22", "5.0.0.0/24"])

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
        self._orig = (a.ALLOW_FILE, a.MANUAL_FILE, a.FP_FILE)
        self.tmp = tempfile.TemporaryDirectory()
        a.ALLOW_FILE = Path(self.tmp.name, "allow.txt")
        a.MANUAL_FILE = Path(self.tmp.name, "manual.txt")
        a.FP_FILE = Path(self.tmp.name, "fp.txt")

    def tearDown(self):
        a.ALLOW_FILE, a.MANUAL_FILE, a.FP_FILE = self._orig
        self.tmp.cleanup()

    def cfg(self, ptr=False, grace=2):
        # grace = horas REAIS de tolerancia
        cfg = {
            "tiers": [
                {"name": "strict", "label": "estrito", "file": "s.txt", "persistence": "full", "min_runs": 3,
                 "grace_hours": grace,
                 "rules": [{"ipsum_min": 6, "fresh_min": 0}, {"ipsum_min": 5, "fresh_min": 1},
                           {"ipsum_min": 3, "fresh_min": 2}]},
                {"name": "balanced", "label": "equilibrado", "file": "b.txt", "default": True, "persistence": "lite",
                 "min_runs": 2, "grace_hours": grace,
                 "rules": [{"ipsum_min": 6, "fresh_min": 0}, {"ipsum_min": 4, "fresh_min": 1},
                           {"ipsum_min": 3, "fresh_min": 2}]},
                {"name": "aggressive", "label": "agressivo", "file": "a.txt", "persistence": "none",
                 "grace_hours": grace,
                 "rules": [{"ipsum_min": 5, "fresh_min": 0}, {"ipsum_min": 3, "fresh_min": 1},
                           {"ipsum_min": 2, "fresh_min": 2}]},
            ],
            "cooldown": {"hours": {"expirou": 24, "exclusao": 72, "ptr": 168}, "override": {"ipsum_min": 6, "fresh_min": 2}},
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

    def run_at(self, hours, cfg=None, data=None, state=None, resolver=None):
        t = datetime.datetime(2026, 12, 4, 0, 0, tzinfo=UTC) + datetime.timedelta(hours=hours)
        return a.build(cfg or self.cfg(), make_fetcher(data or self.data()), state, resolver, t)

    def test_tiers_are_nested_and_exclusion_applied(self):
        res, stats, state = self.run_at(0)
        base = ["1.1.1.10", "1.1.1.11", "1.1.1.13", "4.4.4.40", "6.6.6.60", "8.8.0.80"]
        key = lambda x: tuple(map(int, x.split(".")))  # noqa: E731
        self.assertEqual(res["strict"], base)
        self.assertEqual(res["balanced"], sorted(base + ["1.1.1.15"], key=key))
        self.assertEqual(res["aggressive"], sorted(res["balanced"] + ["1.1.1.12", "1.1.1.14"], key=key))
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
        self.assertAlmostEqual(b["taxa_benignos_pre_exclusao_pct"], round(100 * 4 / b["qualificados"], 1))
        reasons = {x["ip"]: x["reason"] for x in stats["exemplos_removidos"]}
        self.assertEqual(reasons["2.2.2.20"], "scan")
        self.assertEqual(set(state["tiers"]["strict"]["listed"]), set(res["strict"]))

    def test_details_rows_match_loosest_list(self):
        Path(a.MANUAL_FILE).write_text("7.7.7.70\n", encoding="utf-8")
        res, st, state = self.run_at(0)
        rows = st["_details"]
        self.assertEqual([r["ip"] for r in rows], res["aggressive"])
        by = {r["ip"]: r for r in rows}
        for ip, r in by.items():
            strictest = next(t for t in ("strict", "balanced", "aggressive") if ip in res[t])
            self.assertEqual(r["tier"], strictest, ip)
        self.assertEqual(by["1.1.1.13"]["sources"], ["ipsum", "f1", "f2"])
        self.assertEqual(by["1.1.1.13"]["ipsum_score"], 3)
        self.assertEqual(by["6.6.6.60"]["sources"], ["t"])
        self.assertIsNone(by["6.6.6.60"]["ipsum_score"])
        self.assertEqual(by["7.7.7.70"]["sources"], ["manual"])
        self.assertIsNone(by["7.7.7.70"]["first_seen"])
        t0 = datetime.datetime(2026, 12, 4, tzinfo=UTC).timestamp()
        self.assertEqual(by["1.1.1.12"]["first_seen"], t0)
        # 2.a execucao 1 h depois: first_seen mantem-se, last_evidence avanca
        _, st2, _ = self.run_at(1, state=state)
        r2 = {r["ip"]: r for r in st2["_details"]}["1.1.1.12"]
        self.assertEqual(r2["first_seen"], t0)
        self.assertEqual(r2["last_evidence"], t0 + 3600)
        csv = a.render_details_csv(rows).splitlines()
        self.assertEqual(csv[0], "ip,tier,sources,ipsum_score,first_seen,last_evidence")
        self.assertEqual(len(csv), len(rows) + 1)
        line = next(x for x in csv if x.startswith("1.1.1.13,"))
        self.assertEqual(line, "1.1.1.13,strict,ipsum;f1;f2,3,2026-12-04T00:00:00Z,2026-12-04T00:00:00Z")
        self.assertIn("7.7.7.70,strict,manual,,,", csv)   # manual.txt entra em todos os niveis

    def drop_cfg_data(self, drop="; Spamhaus DROP\n1.1.1.0/28 ; SBL1\n9.9.0.0/16 ; SBL2\n"):
        cfg = self.cfg()
        cfg["sources"].append({"name": "drop", "url": "https://drop", "role": "network", "min_entries": 1})
        data = self.data()
        if drop is not None:
            data["https://drop"] = drop
        return cfg, data

    def test_network_source_corroborates_but_never_qualifies_alone(self):
        cfg, data = self.drop_cfg_data()
        data["https://t"] = "6.6.6.60\n"
        data["https://ipsum"] += "\n9.9.1.1\t1"   # IPsum 1 + DROP: nao chega a nenhuma regra
        res0, _, _ = self.run_at(0)
        res, st, _ = self.run_at(0, cfg=cfg, data=data)
        # 1.1.1.12 (IPsum 5, sem feed ao vivo) + DROP = 5+1 -> passa a estrito; 1.1.1.14 (3 + f1) + DROP -> estrito
        self.assertNotIn("1.1.1.12", res0["strict"])
        self.assertIn("1.1.1.12", res["strict"])
        self.assertIn("1.1.1.14", res["strict"])
        # blocos DROP nunca sao expandidos nem publicados; IPs so no DROP (ou com IPsum fraco) nao entram
        for t in res:
            self.assertFalse(any("/" in x for x in res[t]))
            self.assertNotIn("9.9.1.1", res[t])
            self.assertNotIn("9.9.0.1", res[t])
        by = {r["ip"]: r for r in st["_details"]}
        self.assertEqual(by["1.1.1.14"]["sources"], ["ipsum", "f1", "drop"])
        self.assertEqual(by["1.1.1.10"]["sources"], ["ipsum", "drop"])
        self.assertEqual(st["sources"]["drop"]["raw"], 2)
        self.assertIn("drop", a.format_header([], cfg, cfg["tiers"][0]))

    def test_never_publishes_cidrs_even_with_drop_and_nets_cfg(self):
        cfg, data = self.drop_cfg_data()
        cfg["nets"] = {"enabled": True, "output": "inline"}  # legado: nunca pode publicar CIDR
        res, st, _ = self.run_at(0, cfg=cfg, data=data)
        self.assertNotIn("_nets", st)
        # DROP continua a corroborar IPs, mas nunca publica blocos em nenhum nivel nem em ioc-details.csv
        self.assertIn("1.1.1.11", res["balanced"])
        for t in cfg["tiers"]:
            name = t["name"]
            self.assertNotIn("redes", st["niveis"][name])
            for entry in res[name]:
                self.assertNotIn("/", entry)
                ipaddress.ip_address(entry)
            text = a.render_ips_file(res[name], cfg, t)
            for line in text.splitlines():
                if line.strip() and not line.lstrip().startswith("#"):
                    self.assertNotIn("/", line)
                    ipaddress.ip_address(line.strip())
        csv_text = a.render_details_csv(st["_details"])
        for line in csv_text.splitlines()[1:]:
            ip_col = line.split(",", 1)[0]
            self.assertNotIn("/", ip_col)
            ipaddress.ip_address(ip_col)

    def test_legacy_cidrs_in_state_are_cleaned_without_error(self):
        cfg, data = self.drop_cfg_data()
        _, _, st0 = self.run_at(0, cfg=cfg, data=data)
        # Injeta CIDRs legados em todos os mapas de estado (listed, streak, cool, ptr, ptr_fail)
        for name in ("strict", "balanced", "aggressive"):
            st0["tiers"][name]["listed"]["2.57.122.0/24"] = [st0["updated"], st0["updated"]]
            st0["tiers"][name]["streak"]["43.228.156.0/22"] = 1
            st0["tiers"][name]["cool"]["45.94.31.0/24"] = [st0["updated"] + 86400, "expirou"]
        st0["ptr"]["2.57.122.0/24"] = ["bad.example", st0["updated"]]
        st0["ptr_fail"]["43.228.156.0/22"] = st0["updated"]
        res, st1, new_st = self.run_at(1, cfg=cfg, data=data, state=st0)
        for name in ("strict", "balanced", "aggressive"):
            self.assertFalse(any("/" in x for x in res[name]))
            for bucket in ("listed", "streak", "cool"):
                self.assertFalse(any("/" in k for k in new_st["tiers"][name][bucket]))
        self.assertFalse(any("/" in k for k in new_st["ptr"]))
        self.assertFalse(any("/" in k for k in new_st["ptr_fail"]))
        self.assertIn("1.1.1.11", res["balanced"])

    def test_sources_json_does_not_enable_nets(self):
        import json
        real_cfg = json.loads((a.ROOT / "sources.json").read_text(encoding="utf-8"))
        self.assertFalse((real_cfg.get("nets") or {}).get("enabled", False))

    def test_network_source_failure_is_not_fatal(self):
        cfg, data = self.drop_cfg_data(drop=None)       # fetcher falha para https://drop
        res, st, _ = self.run_at(0, cfg=cfg, data=data)
        self.assertTrue(st["sources"]["drop"]["status"].startswith("falhou"))
        self.assertEqual(st["required_failed"], [])
        res0, _, _ = self.run_at(0)
        self.assertEqual(res, res0)
        cfg, data = self.drop_cfg_data(drop="; vazio\n")  # abaixo de min_entries -> ignorada, nao aborta
        cfg["sources"][-1]["min_entries"] = 5
        res, st, _ = self.run_at(0, cfg=cfg, data=data)
        self.assertIn("minimo", st["sources"]["drop"]["status"])
        self.assertEqual(res, res0)

    def retired_data(self):
        data = self.data()
        data["https://t"] = "6.6.6.60\n7.7.7.71\n"   # 7.7.7.71: so a fonte trusted, sem exclusao
        return data

    def test_retired_source_ips_leave_immediately_unless_qualified_elsewhere(self):
        # 1.a execucao com a fonte trusted "t" ligada: 6.6.6.60 e 7.7.7.71 entram (trusted)
        _, _, state = self.run_at(0, data=self.retired_data())
        cfg = self.cfg()
        cfg["sources"][0].update({"enabled": False, "retired": True})
        data = self.retired_data()
        data["https://ipsum"] += "\n6.6.6.60\t8"      # 6.6.6.60 continua qualificado pelo IPsum (>= 6)
        res, st, state2 = self.run_at(1, cfg=cfg, data=data, state=state)
        for tier in ("strict", "balanced", "aggressive"):
            self.assertIn("6.6.6.60", res[tier])        # outras fontes qualificam-no: fica
            self.assertNotIn("7.7.7.71", res[tier])     # so vinha da fonte desligada: sai ja (sem tolerancia)
            self.assertNotIn("7.7.7.71", state2["tiers"][tier]["listed"])
        reasons = {(r["nivel"], r["ip"]): r["motivo"] for r in st["_removals"]}
        self.assertEqual(reasons[("strict", "7.7.7.71")], "fonte-retirada:t")
        self.assertNotIn("Fontes: t,", a.format_header([], cfg, cfg["tiers"][0]))
        self.assertEqual(st["sources"]["t"]["status"], "desativada")
        self.assertEqual(st["sources_ok"], 3)           # fontes desligadas nao contam como OK
        a.log_summary(st, {})                           # o resumo do log tem de aceitar fontes desligadas
        by = {r["ip"]: r for r in st["_details"]}
        self.assertNotIn("t", by["6.6.6.60"]["sources"])

    def test_retired_source_unavailable_keeps_grace(self):
        _, _, state = self.run_at(0, data=self.retired_data())
        cfg = self.cfg()
        cfg["sources"][0].update({"enabled": False, "retired": True})
        data = self.retired_data()
        del data["https://t"]                            # nao da para saber que IPs eram da fonte desligada
        res, st, _ = self.run_at(1, cfg=cfg, data=data, state=state)
        self.assertIn("7.7.7.71", res["aggressive"])     # comportamento normal: tolerancia (grace)
        self.assertIn("nao foi possivel", st["sources"]["t"]["status"])

    def test_persistence_runs_per_tier(self):
        prev = {"version": 4, "ptr": {}, "tiers": {
            "strict": {"listed": {"1.1.1.10": [0, 0]}, "streak": {"1.1.1.11": 2, "1.1.1.13": 1}},
            "balanced": {"listed": {"1.1.1.10": [0, 0]}, "streak": {"1.1.1.11": 1}},
            "aggressive": {"listed": {}, "streak": {}}}}
        res, stats, state = self.run_at(1, state=prev)
        # strict (full, 3 execucoes): 1.1.1.11 chega a 3; trusted entra logo; os outros esperam
        self.assertEqual(res["strict"], ["1.1.1.10", "1.1.1.11", "6.6.6.60"])
        self.assertEqual(stats["niveis"]["strict"]["persistencia"]["retidos_1a_vez"], 3)
        self.assertEqual(state["tiers"]["strict"]["streak"]["1.1.1.13"], 2)
        # balanced (lite, 2 execucoes): 1.1.1.13 isento (2 feeds); 1.1.1.11 chega a 2
        self.assertEqual(res["balanced"], ["1.1.1.10", "1.1.1.11", "1.1.1.13", "6.6.6.60"])
        self.assertEqual(stats["niveis"]["balanced"]["persistencia"]["modo"], "ativa-lite")
        # aggressive (none): sem espera
        self.assertEqual(len(res["aggressive"]), 9)
        self.assertEqual(stats["niveis"]["aggressive"]["persistencia"]["modo"], "desativada")

    def test_hysteresis_expiry_and_cooldown(self):
        _, _, s = self.run_at(0)
        d = self.data()
        gone = dict(d)
        gone["https://ipsum"] = d["https://ipsum"].replace("1.1.1.15\t4\n", "")
        res1, st1, s1 = self.run_at(1, data=gone, state=s)
        self.assertIn("1.1.1.15", res1["balanced"])                       # 1 h sem evidencia (<= 2 h)
        self.assertEqual(st1["niveis"]["balanced"]["em_tolerancia"], 1)
        self.assertEqual(st1["niveis"]["balanced"]["persistencia"]["tolerancia_horas"], 2)
        res2, _, s2 = self.run_at(2, data=gone, state=s1)
        self.assertIn("1.1.1.15", res2["balanced"])                       # 2 h (limite, ainda dentro)
        res3, st3, s3 = self.run_at(3, data=gone, state=s2)
        self.assertNotIn("1.1.1.15", res3["balanced"])                    # 3 h > 2 h: expirou
        rem = [r for r in st3["_removals"] if r["nivel"] == "balanced"]
        self.assertEqual(len(rem), 1)
        self.assertEqual(rem[0]["motivo"], "expirou:sem-evidencia-2h")
        self.assertEqual(rem[0]["horas_listado"], 3.0)
        self.assertEqual(st3["niveis"]["balanced"]["remocoes_por_motivo"], {"expirou": 1})
        self.assertEqual(st3["niveis"]["balanced"]["em_cooldown"], 1)
        # volta a ter evidencia, mas esta em cooldown (24 h) -> nao entra
        res4, st4, s4 = self.run_at(4, data=d, state=s3)
        self.assertNotIn("1.1.1.15", res4["balanced"])
        res5, _, s5 = self.run_at(5, data=d, state=s4)
        self.assertNotIn("1.1.1.15", res5["balanced"])
        # passado o cooldown: precisa de 2 execucoes seguidas (persistencia)
        res6, _, s6 = self.run_at(30, data=d, state=s5)
        self.assertNotIn("1.1.1.15", res6["balanced"])
        res7, _, _ = self.run_at(31, data=d, state=s6)
        self.assertIn("1.1.1.15", res7["balanced"])

    def test_grace_counts_real_hours_not_runs(self):
        _, _, s = self.run_at(0)
        gone = self.data()
        gone["https://ipsum"] = gone["https://ipsum"].replace("1.1.1.15\t4\n", "")
        # varias execucoes seguidas dentro da janela nao expiram (antes: contavam como execucoes)
        st = s
        for h in (0.25, 0.5, 1, 1.5, 2):
            res, _, st = self.run_at(h, data=gone, state=st)
            self.assertIn("1.1.1.15", res["balanced"])
        # uma unica execucao espacada, passada a janela, expira
        res, stats, _ = self.run_at(2.5, data=gone, state=st)
        self.assertNotIn("1.1.1.15", res["balanced"])
        # evidencia intermedia renova a janela
        _, _, s2 = self.run_at(0)
        _, _, s2 = self.run_at(1, data=gone, state=s2)
        _, _, s2 = self.run_at(2, data=self.data(), state=s2)         # evidencia: renova last_evidence
        res, _, _ = self.run_at(3.5, data=gone, state=s2)
        self.assertIn("1.1.1.15", res["balanced"])
        self.assertEqual(s2["tiers"]["balanced"]["listed"]["1.1.1.15"][1],
                         (datetime.datetime(2026, 12, 4, 2, 0, tzinfo=UTC)).timestamp())

    def test_legacy_state_migration_to_hours(self):
        _, _, s = self.run_at(0)
        base = datetime.datetime(2026, 12, 4, 0, 0, tzinfo=UTC).timestamp()
        listed = s["tiers"]["balanced"]["listed"]
        since = listed["1.1.1.15"][0]
        # antigo [since, miss]: 1.1.1.15 miss=0 ; 1.1.1.13 miss=0 ; 6.6.6.60 trusted miss=5 ;
        # 1.1.1.10 miss=3 ; todos sem evidencia atual exceto trusted/1.1.1.10
        gone = self.data()
        gone["https://ipsum"] = gone["https://ipsum"].replace("1.1.1.15\t4\n", "").replace("1.1.1.13\t3\n", "")
        gone["https://f1"] = "1.1.1.11\n1.1.1.14\n"
        gone["https://f2"] = ""
        old = {"version": 4, "updated": base + 3600 * 40, "ptr": {}, "tiers": {"balanced": {
            "listed": {"1.1.1.15": [since, 0], "1.1.1.13": [since, 2], "1.1.1.10": [since, 3],
                       "6.6.6.60": [since, 5]},
            "streak": {}, "cool": {}}}}
        res, st, ns = self.run_at(41, data=gone, state=old)
        bal = res["balanced"]
        self.assertIn("1.1.1.15", bal)          # miss==0: ultima evidencia = execucao anterior (1 h atras)
        self.assertNotIn("1.1.1.13", bal)       # miss>0 sem evidencia: expira na migracao
        self.assertIn("1.1.1.10", bal)          # miss>0 mas com evidencia atual: fica
        self.assertIn("6.6.6.60", bal)          # trusted: evidencia atual
        rem = {r["ip"]: r["motivo"] for r in st["_removals"] if r["nivel"] == "balanced"}
        self.assertEqual(rem, {"1.1.1.13": "expirou:sem-evidencia-2h"})
        l = ns["tiers"]["balanced"]["listed"]
        self.assertTrue(all(v[1] > 1e9 for v in l.values()))     # tudo no formato novo
        self.assertEqual(l["1.1.1.15"][1], base + 3600 * 40)     # nao renovada (sem evidencia)
        self.assertEqual(l["1.1.1.10"][1], base + 3600 * 41)

    def test_expiry_drop_does_not_trip_safeguard_but_source_failure_does(self):
        ok = {"sources_ok": 6}
        # 7000 -> 3800, 3300 por expiracao e evidencia estavel: passa
        ts = {"remocoes_por_motivo": {"expirou": 3300}, "apos_exclusao": 3800, "evidencia_anterior": 3700}
        self.assertIsNone(a.check_safety(3800, 7000, ok, ts))
        # sem a informacao do nivel, a queda de 46 % continua a abortar
        self.assertIsNotNone(a.check_safety(3800, 7000, ok))
        # queda sem expiracoes (remocao por exclusao, etc.) continua a abortar
        ts2 = {"remocoes_por_motivo": {"exclusao": 3300}, "apos_exclusao": 3800, "evidencia_anterior": 3700}
        self.assertIsNotNone(a.check_safety(3800, 7000, ok, ts2))
        # fonte "ok" mas truncada: a evidencia colapsa -> aborta, mesmo que a queda seja so por expiracao
        ts3 = {"remocoes_por_motivo": {"expirou": 3300}, "apos_exclusao": 1500, "evidencia_anterior": 3700}
        self.assertIn("evidencia", a.check_safety(3800, 7000, ok, ts3))
        # sem evidencia_anterior (1.a execucao apos migracao) nao ha comparacao
        ts4 = {"remocoes_por_motivo": {"expirou": 3300}, "apos_exclusao": 1500, "evidencia_anterior": None}
        self.assertIsNone(a.check_safety(3800, 7000, ok, ts4))
        # fontes em falha abortam sempre
        self.assertIsNotNone(a.check_safety(3800, 7000, {"sources_ok": 6, "required_failed": ["ipsum"]}, ts))

    def test_nesting_inherited_ip_ignores_looser_tier_cooldown(self):
        # Caso 175.24.165.227: IP na equilibrada mas a agressiva tem-no em cooldown (24 h) e nao o lista.
        _, _, s = self.run_at(0)
        now = datetime.datetime(2026, 12, 4, 1, 0, tzinfo=UTC).timestamp()
        s["tiers"]["aggressive"]["listed"].pop("1.1.1.15", None)
        s["tiers"]["aggressive"]["cool"] = {"1.1.1.15": [now + 20 * 3600, "expirou:sem-evidencia-12h"]}
        res, st, ns = self.run_at(1, state=s)
        self.assertIn("1.1.1.15", res["balanced"])
        self.assertIn("1.1.1.15", res["aggressive"])                        # herdado da equilibrada
        self.assertTrue(set(res["strict"]) <= set(res["balanced"]) <= set(res["aggressive"]))
        self.assertEqual(st["niveis"]["aggressive"]["herdados_de_nivel_mais_estrito"], 1)
        self.assertEqual(st["niveis"]["balanced"]["herdados_de_nivel_mais_estrito"], 0)
        self.assertNotIn("1.1.1.15", ns["tiers"]["aggressive"]["cool"])       # cooldown nao bloqueia herdados
        self.assertEqual(ns["tiers"]["aggressive"]["listed"]["1.1.1.15"][1], now)
        # execucao seguinte: continua aninhada
        res2, _, _ = self.run_at(2, state=ns)
        self.assertTrue(set(res2["strict"]) <= set(res2["balanced"]) <= set(res2["aggressive"]))

    def test_nesting_does_not_override_false_positive_or_allowlist(self):
        _, _, s = self.run_at(0)
        a.FP_FILE.write_text("1.1.1.10\n")
        res, _, _ = self.run_at(1, state=s)
        for tier in ("strict", "balanced", "aggressive"):
            self.assertNotIn("1.1.1.10", res[tier])
        self.assertTrue(set(res["strict"]) <= set(res["balanced"]) <= set(res["aggressive"]))

    def test_cooldown_override_with_strong_evidence(self):
        _, _, s = self.run_at(0)
        gone = self.data()
        gone["https://ipsum"] = gone["https://ipsum"].replace("1.1.1.15\t4\n", "")
        st = s
        for h in (1, 2, 3):
            _, _, st = self.run_at(h, data=gone, state=st)
        back = self.data()
        back["https://ipsum"] = back["https://ipsum"].replace("1.1.1.15\t4", "1.1.1.15\t7")
        back["https://f2"] = "1.1.1.13\n1.1.1.15\n"            # nivel 7 + 2 feeds = forte
        res, _, _ = self.run_at(4, data=back, state=st)
        self.assertIn("1.1.1.15", res["balanced"])

    def test_listed_ip_hitting_exclusion_is_removed_immediately(self):
        _, _, s = self.run_at(0)
        d = self.data()
        d["https://misp/scan.json"] = '{"list": ["2.2.2.0/24", "1.1.1.10/32"]}'
        res, st, s1 = self.run_at(1, data=d, state=s)
        for tier in ("strict", "balanced", "aggressive"):
            self.assertNotIn("1.1.1.10", res[tier])
        reasons = {(r["nivel"], r["ip"]): r["motivo"] for r in st["_removals"]}
        self.assertEqual(reasons[("balanced", "1.1.1.10")], "exclusao:scan")
        self.assertEqual(st["niveis"]["balanced"]["remocoes_por_motivo"], {"exclusao": 1})
        self.assertIn("1.1.1.10", s1["tiers"]["balanced"]["cool"])
        self.assertEqual(st["funil"]["removidos_por_exclusao"], 4 + 1)

    def test_listed_ip_flagged_by_ptr_is_removed_immediately(self):
        res0, _, s = self.run_at(0)
        self.assertIn("1.1.1.10", res0["balanced"])
        s["ptr"] = {"1.1.1.10": ["", 0]}                      # PTR antigo (expirado) sem nome de scanner
        res, st, s1 = self.run_at(24 * 15, cfg=self.cfg(ptr=True), state=s,
                                  resolver=lambda ip: "x.census.shodan.io" if str(ip) == "1.1.1.10" else "")
        self.assertNotIn("1.1.1.10", res["balanced"])
        reasons = {(r["nivel"], r["ip"]): r["motivo"] for r in st["_removals"]}
        self.assertEqual(reasons[("balanced", "1.1.1.10")], "ptr:x.census.shodan.io")
        self.assertIn("1.1.1.10", s1["tiers"]["balanced"]["cool"])

    def test_false_positive_file_removes_and_blocks_reentry(self):
        res0, _, s = self.run_at(0)
        self.assertIn("1.1.1.11", res0["aggressive"])
        a.FP_FILE.write_text("# reportados\n1.1.1.11  # cliente X (issue #3)\n6.6.6.0/24\n")
        a.MANUAL_FILE.write_text("6.6.6.77\n")               # o manual nao ganha ao FP
        res, st, s1 = self.run_at(1, state=s)
        for tier in ("strict", "balanced", "aggressive"):
            self.assertNotIn("1.1.1.11", res[tier])
            self.assertNotIn("6.6.6.60", res[tier])           # trusted tambem cai
            self.assertNotIn("6.6.6.77", res[tier])
        reasons = {(r["nivel"], r["ip"]): r["motivo"] for r in st["_removals"]}
        self.assertEqual(reasons[("balanced", "1.1.1.11")], "falso-positivo-reportado")
        self.assertEqual(st["falsos_positivos"]["entradas_no_ficheiro"], 2)
        # nunca volta a entrar, mesmo passadas muitas execucoes
        res2, _, _ = self.run_at(200, state=s1)
        self.assertNotIn("1.1.1.11", res2["aggressive"])

    def test_ptr_exclusion_best_effort_cache_and_backoff(self):
        calls = []

        def resolver(ip):
            calls.append(str(ip))
            if str(ip) == "8.8.0.80":
                return "x.census.shodan.io"
            if str(ip) == "1.1.1.12":
                return None            # falha: nao se exclui nem se guarda
            return ""

        res, stats, state = self.run_at(0, cfg=self.cfg(ptr=True), resolver=resolver)
        self.assertNotIn("8.8.0.80", res["aggressive"])
        self.assertIn("1.1.1.12", res["aggressive"])
        self.assertEqual(stats["funil"]["removidos_por_ptr"], 1)
        self.assertEqual(stats["ptr"]["detetados"], 1)
        self.assertEqual(stats["ptr"]["falhadas"], 1)
        self.assertNotIn("1.1.1.12", state["ptr"])
        self.assertIn("1.1.1.12", state["ptr_fail"])
        self.assertEqual(state["ptr"]["8.8.0.80"][0], "x.census.shodan.io")
        self.assertNotIn("6.6.6.60", calls)      # trusted nunca e consultado
        calls.clear()
        _, st2, s2 = self.run_at(1, cfg=self.cfg(ptr=True), state=state, resolver=resolver)
        self.assertEqual(calls, [])               # tudo em cache; a falha esta em backoff (24 h)
        self.assertEqual(st2["ptr"]["em_espera_apos_falha"], 1)
        self.run_at(26, cfg=self.cfg(ptr=True), state=s2, resolver=resolver)
        self.assertEqual(calls, ["1.1.1.12"])     # passado o backoff, repete so a falhada

    def test_monitoring_lifetime_and_rotation(self):
        res0, st0, s0 = self.run_at(0)
        self.assertIsNone(st0["niveis"]["balanced"]["rotacao"]["adicionados"])   # bootstrap
        _, st1, s1 = self.run_at(6, state=s0)
        r = st1["niveis"]["balanced"]
        self.assertEqual(r["rotacao"], {"adicionados": 0, "removidos": 0})
        self.assertEqual(r["tempo_de_vida_h"]["media_atuais"], 6.0)
        d = self.data()
        d["https://misp/scan.json"] = '{"list": ["2.2.2.0/24", "1.1.1.15/32"]}'
        _, st2, _ = self.run_at(12, data=d, state=s1)
        r = st2["niveis"]["balanced"]
        self.assertEqual(r["rotacao"], {"adicionados": 0, "removidos": 1})
        self.assertEqual(r["tempo_de_vida_h"]["removidos_total"], 1)
        self.assertEqual(r["tempo_de_vida_h"]["media_removidos"], 12.0)

    def test_history_csv_seed_and_cap(self):
        _, stats, _ = self.run_at(0)
        tiers = a.get_tiers(self.cfg())
        with tempfile.TemporaryDirectory() as d:
            seed = Path(d, "repo-history.csv")
            st = Path(d, "state-history.csv")
            c1 = a.append_history(stats, tiers, st, seed)
            self.assertEqual(len(c1.splitlines()), 2)
            seed.write_text(c1)
            st.unlink()
            c2 = a.append_history(stats, tiers, st, seed)           # sem estado: parte do ficheiro do repo
            self.assertEqual(len(c2.splitlines()), 3)
            c3 = a.append_history(stats, tiers, st, seed, max_rows=2)
            self.assertEqual(len(c3.splitlines()), 3)               # cabecalho + 2
            lines = c3.splitlines()
            self.assertTrue(lines[0].startswith("timestamp_utc,strict_total,"))
            self.assertEqual(lines[1].count(","), lines[0].count(","))

    def test_removals_log_rotation_and_frequency(self):
        now = datetime.datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
        rows = [{"nivel": "balanced", "ip": "1.1.1.1", "motivo": "exclusao:scan, x", "horas_listado": 3.0}]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "removals.csv")
            a.append_removals([], now, p)
            self.assertFalse(p.exists())
            a.append_removals(rows, now - datetime.timedelta(days=3), p)
            a.append_removals(rows, now - datetime.timedelta(hours=2), p)
            a.append_removals([dict(rows[0], motivo="ptr:x.shodan.io")], now, p)
            freq = a.removal_frequency(p, now)
            self.assertEqual(freq["24h"], {"exclusao": 1, "ptr": 1})
            self.assertEqual(freq["7d"], {"exclusao": 2, "ptr": 1})
            a.append_removals(rows * 10, now, p, max_rows=5)
            self.assertEqual(len(p.read_text().splitlines()), 6)    # cabecalho + 5

    def test_state_v3_migration(self):
        old = {"version": 3, "updated": 1000.0, "ptr": {"1.1.1.1": "x.example"},
               "tiers": {"balanced": {"pending": ["1.1.1.10", "1.1.1.11"], "since": {"1.1.1.10": 500.0},
                                      "life_n": 2, "life_sum_h": 4.0}}}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "state.json")
            import json
            p.write_text(json.dumps(old))
            st = a.load_state(p)
        self.assertEqual(st["version"], 4)
        self.assertEqual(st["tiers"]["balanced"]["listed"], {"1.1.1.10": [500.0, 0]})
        self.assertEqual(st["tiers"]["balanced"]["streak"], {"1.1.1.11": 1})
        self.assertEqual(st["ptr"]["1.1.1.1"], ["x.example", 1000.0])

    def test_manual_bypass_and_allowlist_priority(self):
        a.MANUAL_FILE.write_text("2.2.2.55\n7.7.7.0/30\n10.1.1.1\n")      # 2.2.2.55 esta num scanner: manual ganha
        a.ALLOW_FILE.write_text("# x\n1.1.1.10\n7.7.7.2\n")             # allowlist ganha ao resto
        res, stats, _ = self.run_at(0)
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
            self.run_at(0, data=d)

    def test_exclusion_404_tolerated_info_failure_ignored(self):
        d = self.data()
        d["https://misp/cdn.json"] = a.HTTPNotFound("x")
        d["https://misp/cloud.json"] = RuntimeError("falha")      # lista 'info': nao aborta
        res, stats, _ = self.run_at(0, data=d)
        self.assertIn("3.3.3.30", res["balanced"])                # sem a lista CDN o IP nao e removido
        self.assertIn("cdn", stats["listas_exclusao_estado"])
        self.assertEqual(stats["sobreposicao_informativa_nivel_por_omissao"], {})

    def test_required_source_failure(self):
        d = self.data()
        d["https://ipsum"] = RuntimeError("boom")
        _, stats, _ = self.run_at(0, data=d)
        self.assertEqual(stats["required_failed"], ["ipsum"])
        self.assertIn("obrigatoria", a.check_safety(1000, 1000, stats))

    def test_stale_or_small_ipsum_is_rejected(self):
        cfg = self.cfg()
        cfg["sources"][1].update({"max_age_hours": 72, "age_header_regex": r"Last update:\s*(.+)"})
        d = self.data()
        d["https://ipsum"] = "# Last update: Mon, 01 Jan 2024 00:00:00 +0000\n1.1.1.10\t9\n"
        _, stats, _ = self.run_at(0, cfg=cfg, data=d)
        self.assertTrue(stats["sources"]["ipsum"]["status"].startswith("falhou"))
        self.assertIn("desatualizada", stats["sources"]["ipsum"]["status"])
        cfg2 = self.cfg()
        cfg2["sources"][1]["min_entries"] = 100
        _, stats2, _ = self.run_at(0, cfg=cfg2)
        self.assertIn("minimo", stats2["sources"]["ipsum"]["status"])

    def test_sorted_numeric_and_default_tier(self):
        cfg = {"sources": [{"name": "t", "url": "https://t", "role": "trusted"}]}
        res, _, _ = a.build(cfg, make_fetcher({"https://t": "100.1.1.1\n9.1.1.1\n20.1.1.1\n"}), None)
        self.assertEqual(res["balanced"], ["9.1.1.1", "20.1.1.1", "100.1.1.1"])

    def test_invalid_config_is_error(self):
        for key, val in (("persistence", "xx"), ("min_runs", 0), ("grace_hours", "a"), ("grace_hours", 0)):
            cfg = self.cfg()
            cfg["tiers"][0][key] = val
            with self.assertRaises(SystemExit):
                a.get_tiers(cfg)


class FakeNet:
    """Substitui a camada HTTP: regista pedidos e devolve respostas programadas."""

    def __init__(self):
        self.calls = []
        self.responses = {}      # url -> (status, headers, bytes) | Exception

    def __call__(self, url, headers=None):
        self.calls.append((url, dict(headers or {})))
        r = self.responses[url]
        if isinstance(r, Exception):
            raise r
        return r


class Cache(unittest.TestCase):
    URL = "https://example.org/list.json"

    def make(self, net, clock, rules=None, max_stale=1):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        f = a.CachedFetcher(Path(d.name), {"rules": rules or [{"match": "example.org", "ttl_minutes": 60}],
                                           "max_stale_hours": max_stale}, requester=net, clock=lambda: clock[0])
        return f

    def test_ttl_conditional_and_stale(self):
        net, clock = FakeNet(), [1000.0]
        net.responses[self.URL] = (200, {"etag": '"v1"', "last-modified": "Mon, 01 Jan 2026 00:00:00 GMT"}, b"corpo-1")
        f = self.make(net, clock, max_stale=2)
        self.assertEqual(f(self.URL), "corpo-1")                     # 1.o pedido: rede
        clock[0] += 600
        self.assertEqual(f(self.URL), "corpo-1")                     # dentro do TTL: cache, sem pedido
        self.assertEqual(len(net.calls), 1)
        clock[0] += 3600
        net.responses[self.URL] = (304, {}, b"")
        self.assertEqual(f(self.URL), "corpo-1")                     # fora do TTL: pedido condicional + 304
        self.assertEqual(net.calls[1][1]["If-None-Match"], '"v1"')
        self.assertEqual(net.calls[1][1]["If-Modified-Since"], "Mon, 01 Jan 2026 00:00:00 GMT")
        clock[0] += 4000
        net.responses[self.URL] = (200, {"etag": '"v2"'}, b"corpo-2")
        self.assertEqual(f(self.URL), "corpo-2")                     # conteudo novo
        clock[0] += 4000
        net.responses[self.URL] = RuntimeError("rede em baixo")
        self.assertEqual(f(self.URL), "corpo-2")                     # falha de rede: cache antiga (dentro do limite)
        self.assertEqual(f.stats, {"rede": 2, "cache": 1, "nao_modificado": 1, "obsoleta": 1})
        clock[0] += 3600 * 3
        with self.assertRaises(RuntimeError):                        # cache demasiado antiga: erro
            f(self.URL)

    def test_no_cache_and_404(self):
        net, clock = FakeNet(), [0.0]
        net.responses[self.URL] = RuntimeError("falha")
        f = self.make(net, clock)
        with self.assertRaises(RuntimeError):
            f(self.URL)
        net.responses[self.URL] = a.HTTPNotFound(self.URL)
        with self.assertRaises(a.HTTPNotFound):
            f(self.URL)

    def test_default_ttl_zero_always_revalidates(self):
        net, clock = FakeNet(), [0.0]
        net.responses[self.URL] = (200, {"etag": "x"}, b"a")
        f = self.make(net, clock, rules=[{"match": "outro", "ttl_minutes": 5}])
        f(self.URL)
        net.responses[self.URL] = (304, {}, b"")
        f(self.URL)
        self.assertEqual(len(net.calls), 2)
        self.assertEqual(net.calls[1][1]["If-None-Match"], "x")


class State(unittest.TestCase):
    def test_state_roundtrip_and_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "state", "state.json")
            self.assertIsNone(a.load_state(p))
            st = {"version": 4, "ptr": {"1.1.1.1": ["", 1.0]}, "ptr_fail": {}, "tiers": {}}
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

    def test_render_ips_and_details_reject_cidrs(self):
        now = datetime.datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
        with self.assertRaises(ValueError):
            a.render_ips_file(["1.2.3.4", "2.57.122.0/24"], self.cfg(), self.TIER, now)
        with self.assertRaises(ValueError):
            a.render_details_csv([{"ip": "2.57.122.0/24", "tier": "strict", "sources": ["ipsum"],
                                   "ipsum_score": 5, "first_seen": None, "last_evidence": None}])

    def test_previous_count_ignores_legacy_cidr_lines(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d, "ips.txt")
            p.write_text("# cabecalho\n1.2.3.4\n2.57.122.0/24\n43.228.156.0/22\n", encoding="utf-8")
            self.assertEqual(a.previous_count(p), 1)

    def test_count_ip_lines_skips_comments(self):
        now = datetime.datetime(2026, 12, 4, 10, 30, 0, tzinfo=UTC)
        text = a.render_ips_file(["1.2.3.4", "5.6.7.8"], self.cfg(), self.TIER, now)
        self.assertEqual(a.count_ip_lines(text), 2)
        self.assertEqual(a.count_ip_lines("1.1.1.1\n"), 1)
        self.assertEqual(a.count_ip_lines(""), 0)


if __name__ == "__main__":
    unittest.main()
