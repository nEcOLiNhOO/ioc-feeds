import contextlib
import datetime
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import aggregate as a  # noqa: E402
import aggregate_urls as u  # noqa: E402

UTC = datetime.timezone.utc
NOW = datetime.datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
PSL_TEXT = "\n".join(["// teste", "com", "net", "org", "app", "io", "uk", "co.uk", "*.ck", "!www.ck",
                      "vercel.app", "github.io", "blogspot.com"] + [f"x{i}.test" for i in range(1100)])


def ph(url, verdict="medium", score=35, flags=(), op=False, signals=None):
    e = {"url": url, "verdict": verdict, "score": score, "top_signals": signals or [{"signal": "kw", "points": 20.0}]}
    for f in ("google", "phishtank", "tweetfeed", "urlscan"):
        e[f"malicious_{f}"] = f in flags
    e["malicious_openphish"] = op
    return e


def cfg():
    c = json.loads((Path(__file__).resolve().parent.parent / "sources.json").read_text(encoding="utf-8"))
    for s in c["urls"]["sources"]:
        s["min_entries"] = 1
    return c


class FakeFetcher:
    def __init__(self, phishunt, tf_month, tf_corr, fail=()):
        c = cfg()["urls"]
        base = c["safety"]["misp_base_url"]
        self.data = {
            "https://phishunt.io/feed.json": json.dumps(phishunt),
            "https://api.tweetfeed.live/v1/month": json.dumps(tf_month),
            "https://api.tweetfeed.live/v1/blocklist/urls-corroborated.txt": "# c\n" + "\n".join(tf_corr) + "\n",
            c["safety"]["psl_url"]: PSL_TEXT,
        }
        pads = [f"pad{i}.example" for i in range(10)]
        lists = {"tranco10k": ["google.com", "wixmp.com", "haveibeenpwned.com"], "lots-project": [".blogspot.com", "docs.google.com"],
                 "url-shortener": ["bit.ly"]}
        for name in c["safety"]["misp_lists"]:
            self.data[base.format(name=name)] = json.dumps({"list": lists.get(name, []) + pads})
        self.fail = set(fail)

    def __call__(self, url):
        if any(f in url for f in self.fail):
            raise RuntimeError("rede em baixo")
        return self.data[url]


def tf(value, days_ago=1, typ="url"):
    d = (NOW - datetime.timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")
    return {"date": d, "type": typ, "value": value, "tags": ["#phishing"]}


class Normalize(unittest.TestCase):
    def test_basic(self):
        n = u.normalize_url
        self.assertEqual(n("HTTPS://Evil.EXAMPLE.com/Login.PHP?a=1#frag"), "evil.example.com/Login.PHP?a=1")
        self.assertEqual(n("  http://evil.com/  "), "evil.com")
        self.assertEqual(n("http://evil.com"), "evil.com")
        self.assertEqual(n("evil.com/x"), "evil.com/x")
        self.assertEqual(n("http://evil.com:80/a"), "evil.com/a")
        self.assertEqual(n("http://evil.com:8080/a"), "evil.com:8080/a")
        self.assertEqual(n("https://user:pw@evil.com/a"), "evil.com/a")
        self.assertEqual(n("http://1.2.3.4:81/x.sh"), "1.2.3.4:81/x.sh")
        self.assertEqual(n("http://bücher.example/a"), "xn--bcher-kva.example/a")
        self.assertEqual(n("http://evil.com/a b"), None)        # espaco no meio
        self.assertEqual(n("ftp://evil.com/a"), None)
        self.assertEqual(n("http://10.0.0.1/a"), None)          # IP privado
        self.assertEqual(n("http://localhost/a"), None)         # sem ponto
        self.assertEqual(n("http://evil.com/" + "a" * 300), None)
        self.assertEqual(n("http://evil.com/ç"), "evil.com/%C3%A7")
        self.assertEqual(n("# comentario"), None)

    def test_never_scheme_and_length(self):
        for raw in ["https://a.com/x", "http://b.org/?q=1", "c.net"]:
            out = u.normalize_url(raw)
            self.assertFalse(out.startswith(("http://", "https://")))
            self.assertLessEqual(len(out), 255)

    def test_helpers(self):
        self.assertTrue(u.is_bare_root("evil.com"))
        self.assertFalse(u.is_bare_root("evil.com/a"))
        self.assertTrue(u.is_dir_prefix("x.com/ugd/"))
        self.assertFalse(u.is_dir_prefix("x.com/ugd/?a=1"))
        self.assertEqual(u.url_host("1.2.3.4:81/x"), "1.2.3.4")
        self.assertEqual(u.url_host("[2001:db8::1]:81/x"), "2001:db8::1")


class PSL(unittest.TestCase):
    def test_site(self):
        p = u.PublicSuffixList(PSL_TEXT)
        self.assertEqual(p.site("accounts.google.com"), "google.com")
        self.assertEqual(p.site("foo.vercel.app"), "foo.vercel.app")
        self.assertEqual(p.site("a.b.github.io"), "b.github.io")
        self.assertEqual(p.site("www.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(p.site("vercel.app"), "vercel.app")
        self.assertEqual(p.site("a.b.ck"), "a.b.ck")
        self.assertEqual(p.site("www.ck"), "www.ck")

    def test_invalid(self):
        with self.assertRaises(u.SourceError):
            u.PublicSuffixList("com\nnet\n")

    def test_popular(self):
        p = u.PublicSuffixList(PSL_TEXT)
        s = u.SafetyIndex({"tranco10k": ["google.com", "vercel.app"], "lots-project": [".blogspot.com"],
                           "url-shortener": ["bit.ly"]}, p)
        self.assertEqual(s.popular("accounts.google.com"), "tranco10k")
        self.assertIsNone(s.popular("foo.vercel.app"))          # site do cliente (sufixo privado da PSL)
        self.assertEqual(s.popular("vercel.app"), "tranco10k")
        self.assertIsNone(s.popular("evil.blogspot.com"))
        self.assertEqual(s.popular("blogspot.com"), "lots-project")
        self.assertIsNone(s.popular("1.2.3.4"))
        self.assertTrue(s.shortener("bit.ly"))


class Sources(unittest.TestCase):
    SCFG = {"verdict_thresholds": {"low": 20, "medium": 31, "high": 40, "critical": 95}, "openphish_default_points": 3.0}

    def test_openphish_only_dropped_and_never_counts(self):
        data = [
            ph("http://op-only.com/a", op=True, verdict="high", score=60),
            ph("http://op-gsb.com/a", op=True, flags=("google",), verdict="medium", score=33,
               signals=[{"signal": "gsb", "points": 10.0}, {"signal": "openphish_score", "points": 3.0}, {"signal": "kw", "points": 9.0}]),
            ph("http://clean.com/a", flags=("urlscan",), verdict="medium", score=33),
            ph("http://noise.com/a", verdict="noise", score=10),
            ph("http://noflag.com/a", verdict="low", score=25),
            ph("ftp://bad/a"),
        ]
        out, cnt = u.phishunt_entries(json.dumps(data), self.SCFG)
        self.assertNotIn("op-only.com/a", out)
        self.assertEqual(cnt["so_openphish"], 1)
        self.assertEqual(cnt["noise"], 1)
        self.assertEqual(cnt["invalidos"], 1)
        # 33 - 3/22*33 = 28.5 -> low (o OpenPhish ja nao conta para chegar a "medium")
        self.assertEqual(out["op-gsb.com/a"], {"flags": ["google"], "verdict": "low"})
        self.assertEqual(out["clean.com/a"]["verdict"], "medium")
        self.assertEqual(out["noflag.com/a"], {"flags": [], "verdict": "low"})
        for i in out.values():
            self.assertNotIn("openphish", i["flags"])

    def test_openphish_flag_without_signal_uses_default(self):
        data = [ph("http://x.com/a", op=True, flags=("google",), verdict="high", score=41,
                   signals=[{"signal": "kw", "points": 20.0}])]
        out, _ = u.phishunt_entries(json.dumps(data), self.SCFG)
        self.assertEqual(out["x.com/a"]["verdict"], "medium")   # 41 - 3/20*41 = 34.85

    def test_tweetfeed_age(self):
        data = [tf("http://new.com/a", 2), tf("http://old.com/a", 20), tf("dom.com", 1, "domain"), tf("ftp://x/y", 1)]
        out, cnt = u.tweetfeed_recent(json.dumps(data), 14, NOW)
        self.assertEqual(out, {"new.com/a"})
        self.assertEqual(cnt["antigos"], 1)
        self.assertEqual(cnt["invalidos"], 1)


def run_build(fetcher, prev=None, now=NOW, fp_file=None):
    with mock.patch.object(u, "URL_FP_FILE", fp_file or Path("/nonexistent/fp.txt")):
        return u.build(cfg(), fetcher, prev, now)


class Build(unittest.TestCase):
    def data(self):
        phd = [
            ph("http://strict-ph.com/login", flags=("google",), verdict="high", score=50),
            ph("http://bal-ph.com/login", flags=("google",), verdict="low", score=25),
            ph("http://hi-noflag.com/x", verdict="high", score=50),
            ph("http://agg-ph.com/x", verdict="low", score=25),
            ph("http://op.com/x", op=True, verdict="high", score=60),
            ph("http://noise.com/x", verdict="noise", score=5),
            ph("https://accounts.google.com", flags=("google",), verdict="high", score=50),   # raiz em host popular
            ph("https://docs.google.com/forms/d/abc", flags=("google",), verdict="high", score=50),  # URL exato: fica
            ph("https://download-files.wixmp.com/ugd/", flags=("google",), verdict="high", score=50),  # prefixo
            ph("https://evil.blogspot.com", flags=("google",), verdict="high", score=50),   # site do cliente: fica
        ]
        tfm = [tf("http://tf-recent.com/a", 3), tf("http://tf-old.com/a", 25), tf("http://bit.ly", 1),
               tf("https://haveibeenpwned.com/Breach/X", 1)]
        corr = ["http://corr.com/payload.exe", "1.2.3.4:8080/x"]
        return phd, tfm, corr

    def test_tiers_and_safety(self):
        res, st, state = run_build(FakeFetcher(*self.data()))
        s, b, ag = set(res["strict"]), set(res["balanced"]), set(res["aggressive"])
        self.assertTrue(s <= b <= ag)
        self.assertEqual(s, {"strict-ph.com/login", "corr.com/payload.exe", "1.2.3.4:8080/x",
                             "docs.google.com/forms/d/abc", "evil.blogspot.com"})
        self.assertEqual(b - s, {"bal-ph.com/login", "hi-noflag.com/x"})
        self.assertEqual(ag - b, {"agg-ph.com/x", "tf-recent.com/a"})
        for gone in ("op.com/x", "noise.com/x", "accounts.google.com", "download-files.wixmp.com/ugd/",
                     "tf-old.com/a", "bit.ly", "haveibeenpwned.com/Breach/X"):
            self.assertNotIn(gone, ag)
        f = st["funil"]
        self.assertEqual(f["removidos_raiz_host_popular"], 2)    # accounts.google.com e bit.ly (encurtador = popular)
        self.assertEqual(f["removidos_prefixo_host_popular"], 1)
        self.assertEqual(f["removidos_host_de_referencia"], 1)
        self.assertEqual(st["niveis"]["strict"]["persistencia"], "bootstrap")

    def test_persistence_grace_and_nesting(self):
        phd, tfm, corr = self.data()
        res, st, state = run_build(FakeFetcher(phd, tfm, corr))
        new = phd + [ph("http://brand-new.com/a", flags=("urlscan",), verdict="high", score=50)]
        t1 = NOW + datetime.timedelta(hours=1)
        res, st, state = run_build(FakeFetcher(new, tfm, corr), state, t1)
        self.assertNotIn("brand-new.com/a", res["strict"])      # 1.a vez: espera (min_runs 2)
        self.assertNotIn("brand-new.com/a", res["balanced"])
        self.assertIn("brand-new.com/a", res["aggressive"])      # agressivo: sem persistencia
        self.assertEqual(st["niveis"]["strict"]["retidos_1a_vez"], 1)
        t2 = NOW + datetime.timedelta(hours=2)
        res, st, state = run_build(FakeFetcher(new, tfm, corr), state, t2)
        self.assertIn("brand-new.com/a", res["strict"])
        # fonte deixa de reportar strict-ph: fica em tolerancia ate 24 h, depois expira
        gone = [e for e in new if "strict-ph" not in e["url"]]
        t3 = t2 + datetime.timedelta(hours=10)
        res, st, state = run_build(FakeFetcher(gone, tfm, corr), state, t3)
        self.assertIn("strict-ph.com/login", res["strict"])
        self.assertTrue(set(res["strict"]) <= set(res["balanced"]) <= set(res["aggressive"]))
        t4 = t2 + datetime.timedelta(hours=25)
        res, st, state = run_build(FakeFetcher(gone, tfm, corr), state, t4)
        for t in ("strict", "balanced", "aggressive"):
            self.assertNotIn("strict-ph.com/login", res[t])
        self.assertGreaterEqual(st["niveis"]["strict"]["remocoes_por_motivo"].get("expirou", 0), 1)

    def test_false_positive_and_cooldown(self):
        phd, tfm, corr = self.data()
        res, st, state = run_build(FakeFetcher(phd, tfm, corr))
        with tempfile.TemporaryDirectory() as d:
            fp = Path(d) / "fp.txt"
            fp.write_text("# c\nhttps://strict-ph.com/login  # issue #1\nCORR.com\n", encoding="utf-8")
            t1 = NOW + datetime.timedelta(hours=1)
            res, st, state = run_build(FakeFetcher(phd, tfm, corr), state, t1, fp)
            for t in ("strict", "balanced", "aggressive"):
                self.assertNotIn("strict-ph.com/login", res[t])
                self.assertNotIn("corr.com/payload.exe", res[t])
            self.assertEqual(st["niveis"]["strict"]["remocoes_por_motivo"]["falso-positivo-reportado"], 2)
            self.assertIn("strict-ph.com/login", state["tiers"]["strict"]["cooldown"])
            # entrada retirada do ficheiro: cooldown de 72 h impede o regresso
            fp.write_text("# vazio\n", encoding="utf-8")
            t2 = NOW + datetime.timedelta(hours=10)
            res, st, state = run_build(FakeFetcher(phd, tfm, corr), state, t2, fp)
            self.assertNotIn("strict-ph.com/login", res["strict"])
            self.assertEqual(st["niveis"]["strict"]["em_cooldown"], 2)
            t3 = NOW + datetime.timedelta(hours=80)
            res, st, state = run_build(FakeFetcher(phd, tfm, corr), state, t3, fp)
            res, st, state = run_build(FakeFetcher(phd, tfm, corr), state, t3 + datetime.timedelta(hours=1), fp)
            self.assertIn("strict-ph.com/login", res["strict"])

    def test_required_source_failure(self):
        with self.assertRaises(u.SourceError):
            run_build(FakeFetcher(*self.data(), fail=("phishunt.io",)))
        with self.assertRaises(u.SourceError):
            run_build(FakeFetcher(*self.data(), fail=("misp-warninglists",)))
        with self.assertRaises(u.SourceError):
            run_build(FakeFetcher(*self.data(), fail=("publicsuffix",)))


class Safety(unittest.TestCase):
    SG = {"min_total": {"strict": 250}, "max_drop": 0.5, "max_growth": 3.0}

    def test_thresholds(self):
        cs = u.check_safety
        self.assertIn("minimo", cs("strict", 100, 800, {}, self.SG))
        self.assertIsNone(cs("strict", 800, 0, {}, self.SG))             # primeira publicacao
        self.assertIn("queda", cs("strict", 300, 800, {}, self.SG))
        self.assertIsNone(cs("strict", 300, 800, {"remocoes_por_motivo": {"expirou": 200}}, self.SG))
        self.assertIn("crescimento", cs("strict", 2500, 800, {}, self.SG))
        self.assertIn("evidencia", cs("strict", 800, 800, {"evidencia_anterior": 900, "apos_seguranca": 300}, self.SG))


class Main(unittest.TestCase):
    def test_render(self):
        c = cfg()["urls"]
        text = u.render(["a.com/x", "b.org"], c, c["tiers"][1], NOW)
        lines = text.splitlines()
        self.assertTrue(all(l.startswith("#") for l in lines[:6]))
        self.assertEqual(lines[6:], ["a.com/x", "b.org"])
        self.assertIn("# Total: 2 URLs", text)
        self.assertIn("phishunt (CC0)", text)
        self.assertIn(a.TS_PREFIX, text)

    def test_abort_keeps_lists_and_ip_stats(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            stats = root / "stats.json"
            stats.write_text(json.dumps({"total": 4000, "urls": {"estado": "ok", "total": {"balanced": 1000}}}), encoding="utf-8")
            lst = root / "urls.txt"
            lst.write_text("# h\nold.com/x\n", encoding="utf-8")
            with mock.patch.object(u, "STATS_FILE", stats), mock.patch.object(u, "ROOT", root), \
                    mock.patch.object(u, "STATE_FILE", root / "urls-state.json"), \
                    mock.patch.object(u, "build", side_effect=u.SourceError("fonte(s) obrigatoria(s) em falha: phishunt")):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc = u.main(["--no-cache"])
            self.assertEqual(rc, 1)
            self.assertEqual(lst.read_text(encoding="utf-8"), "# h\nold.com/x\n")
            s = json.loads(stats.read_text(encoding="utf-8"))
            self.assertEqual(s["total"], 4000)
            self.assertEqual(s["urls"]["estado"], "abortado")
            self.assertEqual(s["urls"]["total"], {"balanced": 1000})
            self.assertFalse((root / "urls-state.json").exists())

    def test_ip_aggregator_preserves_urls_block(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "stats.json"
            p.write_text(json.dumps({"total": 1, "urls": {"estado": "ok"}}), encoding="utf-8")
            new = a.preserve_urls_block({"total": 2}, p)
            self.assertEqual(new, {"total": 2, "urls": {"estado": "ok"}})
            p.write_text("lixo", encoding="utf-8")
            self.assertEqual(a.preserve_urls_block({"total": 3}, p), {"total": 3})


if __name__ == "__main__":
    unittest.main()
