#!/usr/bin/env python3
"""Processa uma issue 'Reportar falso positivo' (chamado pelo workflow falso-positivo.yml).

Seguranca: o corpo da issue e INPUT NAO CONFIAVEL. So se aceitam, linha a linha, IPs/CIDRs
validados com `ipaddress` (publicos, IPv4 >= /24, IPv6 >= /48, no maximo 20 entradas). Nada do
texto livre da issue e escrito em ficheiros nem interpretado pela shell: so os IPs validados,
reformatados por este script, e um comentario fixo ("issue #N, data").

Efeitos: acrescenta as entradas novas a falsos-positivos.txt e remove-as ja das listas publicadas
(ips*.txt), para que saiam de imediato; a execucao seguinte do agregador mantem-nas fora (e regista
a remocao em removals.csv).

URLs (secao "### URL", opcional): cada linha e normalizada por aggregate_urls.normalize_url (so
http/https, maximo 255 caracteres, sem esquema). Com caminho/query = esse URL exato; so o host = todos os
URLs desse host (e subdominios). Vao para falsos-positivos-urls.txt e saem ja das urls*.txt.

Uso (env): ISSUE_BODY, ISSUE_NUMBER. Opcoes: --comment-file, --result-file, --date.
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import aggregate_urls as au  # noqa: E402
FP_FILE = ROOT / "falsos-positivos.txt"
LIST_FILES = ["ips.txt", "ips-strict.txt", "ips-aggressive.txt"]
MAX_ENTRIES = 20
MIN_PREFIX = {4: 24, 6: 48}
SECTION = re.compile(r"^###\s+IP\s+ou\s+CIDR\s*$", re.I | re.M)
URL_SECTION = re.compile(r"^###\s+URL\s*$", re.I | re.M)
URL_FP_FILE = ROOT / "falsos-positivos-urls.txt"
URL_LIST_FILES = ["urls.txt", "urls-strict.txt", "urls-aggressive.txt"]
TOKEN = re.compile(r"^[0-9A-Fa-f:.]+(?:/\d{1,3})?$")


def extract_section(body: str, section=SECTION) -> str:
    m = section.search(body or "")
    if not m:
        return ""
    rest = body[m.end():]
    nxt = re.search(r"^###\s", rest, re.M)
    return rest[:nxt.start()] if nxt else rest


def parse_entries(body: str):
    """Devolve (aceites:[ip_network], rejeitadas:[(texto_truncado, motivo)])."""
    accepted: list = []
    rejected: list = []
    for raw in extract_section(body).splitlines():
        line = raw.split("#", 1)[0].strip().strip("`*-• ").strip()
        if not line or line == "_No response_":
            continue
        if len(accepted) >= MAX_ENTRIES:
            rejected.append((line[:40], f"mais de {MAX_ENTRIES} entradas"))
            continue
        if not TOKEN.match(line):
            rejected.append((line[:40], "formato invalido"))
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            rejected.append((line[:40], "IP/CIDR invalido"))
            continue
        if net.prefixlen < MIN_PREFIX[net.version]:
            rejected.append((line[:40], f"bloco demasiado grande (minimo /{MIN_PREFIX[net.version]})"))
            continue
        if not net[0].is_global or not net[-1].is_global:
            rejected.append((line[:40], "nao e um endereco publico"))
            continue
        if net not in accepted:
            accepted.append(net)
    return accepted, rejected


def entry_str(net) -> str:
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def existing_entries(path: Path) -> set:
    out = set()
    if path.exists():
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line:
                try:
                    out.add(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    pass
    return out


def append_fp(nets: list, issue: str, date: str, path: Path = FP_FILE):
    """Acrescenta entradas novas. Devolve (novas, ja_existentes)."""
    have = existing_entries(path)
    def covered(n):
        return (any(n.version == h.version and n.subnet_of(h) for h in have)
                or any(m != n and n.version == m.version and n.subnet_of(m) for m in nets))
    new = [n for n in nets if not covered(n)]
    old = [n for n in nets if n not in new]
    if new:
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        if text and not text.endswith("\n"):
            text += "\n"
        text += "".join(f"{entry_str(n)}  # reportado na issue #{issue}, {date}\n" for n in new)
        path.write_text(text, encoding="utf-8", newline="\n")
    return new, old


def remove_from_lists(nets: list, root: Path = ROOT, files=LIST_FILES) -> dict:
    """Remove das listas publicadas os IPs cobertos pelas entradas e atualiza '# Total'."""
    removed: dict = {}
    for name in files:
        p = root / name
        if not p.exists():
            continue
        out, n_removed, n_ips = [], 0, 0
        for line in p.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                try:
                    ip = ipaddress.ip_address(s)
                except ValueError:
                    out.append(line)
                    continue
                if any(ip.version == n.version and ip in n for n in nets):
                    n_removed += 1
                    continue
                n_ips += 1
            out.append(line)
        if n_removed:
            out = [f"# Total: {n_ips} IPs" if l.startswith("# Total:") else l for l in out]
            p.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
        removed[name] = n_removed
    return removed


def parse_url_entries(body: str):
    """Devolve (aceites:[url normalizado], rejeitadas:[(texto_truncado, motivo)])."""
    accepted: list = []
    rejected: list = []
    for raw in extract_section(body, URL_SECTION).splitlines():
        line = raw.strip().strip("`*-• <>").strip()
        if not line or line == "_No response_":
            continue
        if len(accepted) >= MAX_ENTRIES:
            rejected.append((line[:60], f"mais de {MAX_ENTRIES} entradas"))
            continue
        u = au.normalize_url(line)
        if u is None:
            rejected.append((line[:60], "URL invalido (so http/https, maximo 255 caracteres)"))
            continue
        if u not in accepted:
            accepted.append(u)
    return accepted, rejected


def append_url_fp(urls: list, issue: str, date: str, path: Path = URL_FP_FILE):
    exact, hosts = au.load_fp(path)
    new = [u for u in urls if not au.fp_match(u, exact, hosts)]
    old = [u for u in urls if u not in new]
    if new:
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        if text and not text.endswith("\n"):
            text += "\n"
        text += "".join(f"{u}  # reportado na issue #{issue}, {date}\n" for u in new)
        path.write_text(text, encoding="utf-8", newline="\n")
    return new, old


def remove_urls_from_lists(urls: list, root: Path = ROOT, files=URL_LIST_FILES) -> dict:
    exact = {u for u in urls if not au.is_bare_root(u)}
    hosts = {au.url_host(u) for u in urls if au.is_bare_root(u)}
    removed: dict = {}
    for name in files:
        p = root / name
        if not p.exists():
            continue
        out, n_removed, n_urls = [], 0, 0
        for line in p.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                if au.fp_match(s, exact, hosts):
                    n_removed += 1
                    continue
                n_urls += 1
            out.append(line)
        if n_removed:
            out = [f"# Total: {n_urls} URLs" if l.startswith("# Total:") else l for l in out]
            p.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
        removed[name] = n_removed
    return removed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--comment-file", default="comment.md")
    ap.add_argument("--result-file", default="result.txt")
    ap.add_argument("--date", default=datetime.date.today().isoformat())
    args = ap.parse_args(argv)
    issue = os.environ.get("ISSUE_NUMBER", "")
    if not issue.isdigit():
        print("ISSUE_NUMBER invalido", file=sys.stderr)
        return 2
    body = os.environ.get("ISSUE_BODY", "")
    accepted, rejected = parse_entries(body)
    url_ok, url_bad = parse_url_entries(body)
    lines = []
    changed = False
    if accepted:
        new, old = append_fp(accepted, issue, args.date)
        removed = remove_from_lists(accepted)
        changed = bool(new) or any(removed.values())
        if new:
            lines.append("Registado em `falsos-positivos.txt` (nunca mais entra nas listas): "
                         + ", ".join(f"`{entry_str(n)}`" for n in new))
        if old:
            lines.append("Já estava registado: " + ", ".join(f"`{entry_str(n)}`" for n in old))
        tot = sum(removed.values())
        lines.append(f"Removido de imediato das listas publicadas: {tot} entrada(s) "
                     "(" + ", ".join(f"{k}: {v}" for k, v in removed.items()) + "). "
                     "A próxima execução horária confirma e regista o motivo em `removals.csv`.")
    if url_ok:
        new, old = append_url_fp(url_ok, issue, args.date)
        removed = remove_urls_from_lists(url_ok)
        changed = changed or bool(new) or any(removed.values())
        if new:
            lines.append("Registado em `falsos-positivos-urls.txt` (nunca mais entra nas listas de URLs): "
                         + ", ".join(f"`{u}`" for u in new))
        if old:
            lines.append("URL já estava registado: " + ", ".join(f"`{u}`" for u in old))
        lines.append(f"Removido de imediato das listas de URLs: {sum(removed.values())} entrada(s) "
                     "(" + ", ".join(f"{k}: {v}" for k, v in removed.items()) + ").")
    rejected = rejected + url_bad
    if rejected:
        lines.append("Entradas rejeitadas: " + "; ".join(f"`{t}` ({m})" for t, m in rejected))
    if not accepted and not url_ok and not rejected:
        lines.append("Não encontrei nenhum IP/CIDR nem URL nas secções «IP ou CIDR» / «URL» da issue.")
    Path(args.comment_file).write_text("\n\n".join(lines) + "\n", encoding="utf-8")
    Path(args.result_file).write_text(("changed" if changed else "unchanged") + ("\nclose" if (accepted or url_ok) else "") + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
