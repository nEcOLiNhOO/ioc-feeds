import ipaddress
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import report_fp as r  # noqa: E402

BODY = """### IP ou CIDR

1.1.1.0/24
8.8.4.4
`9.9.9.9`   # comentario
2001:4860:4860::8888

### Contexto

Cliente X
"""


class Parse(unittest.TestCase):
    def test_valid_and_invalid_entries(self):
        body = "### IP ou CIDR\n\n8.8.4.4\n1.1.1.0/24\n0.0.0.0/0\n10.0.0.1\n1.0.0.0/8\n$(rm -rf /)\n8.8.8.8; curl x\n" \
               "999.1.1.1\n2001:4860::/32\n2001:4860:4860::8888\n8.8.4.4\n\n### Contexto\n\n1.2.3.4\n"
        acc, rej = r.parse_entries(body)
        self.assertEqual([str(n) for n in acc], ["8.8.4.4/32", "1.1.1.0/24", "2001:4860:4860::8888/128"])
        reasons = dict(rej)
        self.assertIn("grande", reasons["0.0.0.0/0"])
        self.assertIn("publico", reasons["10.0.0.1"])
        self.assertIn("grande", reasons["1.0.0.0/8"])
        self.assertEqual(reasons["$(rm -rf /)"], "formato invalido")
        self.assertEqual(reasons["8.8.8.8; curl x"], "formato invalido")
        self.assertIn("invalido", reasons["999.1.1.1"])
        self.assertIn("grande", reasons["2001:4860::/32"])
        # a seccao "Contexto" nunca e lida como IP
        self.assertNotIn("1.2.3.4", [str(n.network_address) for n in acc])

    def test_form_body_and_limits(self):
        acc, rej = r.parse_entries(BODY)
        self.assertEqual(len(acc), 4)
        self.assertEqual(rej, [])
        many = "### IP ou CIDR\n\n" + "\n".join(f"8.8.{i}.1" for i in range(30)) + "\n"
        acc, rej = r.parse_entries(many)
        self.assertEqual(len(acc), r.MAX_ENTRIES)
        self.assertEqual(len(rej), 10)
        self.assertEqual(r.parse_entries("sem seccao 8.8.8.8"), ([], []))
        self.assertEqual(r.parse_entries(None), ([], []))


class Apply(unittest.TestCase):
    def test_append_dedupe_and_remove_from_lists(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            fp = root / "fp.txt"
            fp.write_text("# cab\n8.8.4.4  # antigo")
            nets = [ipaddress.ip_network(x) for x in ("8.8.4.4", "1.1.1.0/24", "1.1.1.5")]
            new, old = r.append_fp(nets, "7", "2026-12-04", fp)
            self.assertEqual([str(n) for n in new], ["1.1.1.0/24"])        # 1.1.1.5 coberto pelo /24 ja... so depois
            self.assertEqual([str(n) for n in old], ["8.8.4.4/32", "1.1.1.5/32"])
            text = fp.read_text()
            self.assertIn("1.1.1.0/24  # reportado na issue #7, 2026-12-04", text)
            self.assertEqual(text.count("8.8.4.4"), 1)
            (root / "ips.txt").write_text("# t\n# Total: 4 IPs\n1.1.1.9\n2.2.2.2\n8.8.4.4\n9.9.9.9\n")
            removed = r.remove_from_lists(nets, root, ["ips.txt", "nao-existe.txt"])
            self.assertEqual(removed, {"ips.txt": 3 - 1})   # 1.1.1.9 e 8.8.4.4
            out = (root / "ips.txt").read_text()
            self.assertEqual(out, "# t\n# Total: 2 IPs\n2.2.2.2\n9.9.9.9\n")


class Urls(unittest.TestCase):
    def test_parse_url_section(self):
        body = ("### IP ou CIDR\n\n_No response_\n\n### URL\n\nhttps://Legit.EXAMPLE.com/pagina?x=1\n"
                "`exemplo.org`\nftp://x.com/a\n$(rm -rf /)\nhttps://legit.example.com/pagina?x=1#frag\n\n"
                "### Contexto\n\nhttps://nao-ler.com/a\n")
        acc, rej = r.parse_url_entries(body)
        self.assertEqual(acc, ["legit.example.com/pagina?x=1", "exemplo.org"])
        self.assertEqual([t for t, _ in rej], ["ftp://x.com/a", "$(rm -rf /)"])
        self.assertEqual(r.parse_entries(body), ([], []))   # sem IPs: nao falha

    def test_append_and_remove_urls(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            fp = root / "fpu.txt"
            fp.write_text("# cab\nexemplo.org  # antigo\n")
            new, old = r.append_url_fp(["legit.com/a", "sub.exemplo.org/x", "host.net"], "9", "2026-12-09", fp)
            self.assertEqual(new, ["legit.com/a", "host.net"])
            self.assertEqual(old, ["sub.exemplo.org/x"])
            self.assertIn("legit.com/a  # reportado na issue #9, 2026-12-09", fp.read_text())
            (root / "urls.txt").write_text("# t\n# Total: 5 URLs\nlegit.com/a\nlegit.com/b\nhost.net\nwww.host.net/p\nmau.com/x\n")
            removed = r.remove_urls_from_lists(["legit.com/a", "host.net"], root, ["urls.txt", "nao-existe.txt"])
            self.assertEqual(removed, {"urls.txt": 3})
            self.assertEqual((root / "urls.txt").read_text(), "# t\n# Total: 2 URLs\nlegit.com/b\nmau.com/x\n")


if __name__ == "__main__":
    unittest.main()
