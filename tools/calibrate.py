#!/usr/bin/env python3
"""Calibracao dos niveis de rigor (strict / balanced / aggressive) com dados reais.

Avalia varias politicas de evidencia e mede, para cada uma:
  - total de IPs e taxa de "benignos" ANTES da exclusao (proxy de FP: n.o de IPs que cairiam
    em listas MISP de scanners/CDN/DNS/vendors a dividir pelo total);
  - confirmacao por evidencia independente de alta precisao (trusted ou >= 2 feeds ao vivo);
  - proxies de FP residuais (o que passa a exclusao): IPs de infraestrutura de sites top
    (Tranco, via DNS-over-HTTPS), IPs na mesma /24 dessa infraestrutura e PTR com palavras-chave
    de scanners/servicos legitimos;
  - retencao face a um snapshot anterior (proxy de persistencia).

Uso:
    python3 tools/calibrate.py [--tranco-top 1000] [--ptr] [--snapshot-prev DIR] [--save-snapshot DIR]
Apenas biblioteca standard. Faz pedidos HTTPS (Tranco, Cloudflare DoH, fontes de IPs).
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import io
import ipaddress
import json
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import aggregate as a  # noqa: E402

TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
DOH = "https://cloudflare-dns.com/dns-query?name={name}&type={type}"
PTR_KEYWORDS = re.compile(
    r"(censys|shodan|shadowserver|binaryedge|onyphe|leakix|stretchoid|alphastrike|netsystemsresearch|"
    r"internet-?census|project-?sonar|rapid7|qualys|nessus|tenable|scanner|\bscan\b|scan\d*\.|probe|"
    r"research|crawl|googlebot|cloudflare|akamai|fastly|apple\.com|\.microsoft\.com|"
    r"security|cyber|measurement)", re.I)

POLICIES = {
    "atual (6 | 5+1 | 3+2)":      [(6, 0), (5, 1), (3, 2)],
    "IPsum>=5":                    [(5, 0)],
    "IPsum>=4 + 1 ao vivo":        [(4, 1)],
    "IPsum>=4":                    [(4, 0)],
    "IPsum>=3 + 1 ao vivo":        [(3, 1)],
    "IPsum>=3":                    [(3, 0)],
    "hibrida (6 | 4+1 | 3+2)":     [(6, 0), (4, 1), (3, 2)],
    "hibrida (5 | 3+1 | 2+2)":     [(5, 0), (3, 1), (2, 2)],
    "IPsum>=2 + 2 ao vivo":        [(2, 2)],
}


def http_json(url: str, headers=None, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": a.USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def doh(name: str, rtype: str):
    for _ in range(3):
        try:
            d = http_json(DOH.format(name=name, type=rtype), {"accept": "application/dns-json"})
            return [x["data"] for x in d.get("Answer", []) if x.get("type") == (1 if rtype == "A" else 12)]
        except Exception:  # noqa: BLE001
            pass
    return []


def tranco_infra(top: int, cache: Path) -> set:
    if cache.exists():
        return {ipaddress.ip_address(x) for x in json.loads(cache.read_text())}
    raw = urllib.request.urlopen(urllib.request.Request(TRANCO_URL, headers={"User-Agent": a.USER_AGENT}), timeout=90).read()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        rows = list(csv.reader(io.TextIOWrapper(z.open(z.namelist()[0]))))
    domains = [r[1] for r in rows[:top]]
    names = domains + ["www." + d for d in domains]
    ips: set = set()
    with cf.ThreadPoolExecutor(16) as pool:
        for res in pool.map(lambda n: doh(n, "A"), names):
            for x in res:
                try:
                    ips.add(ipaddress.ip_address(x))
                except ValueError:
                    pass
    cache.write_text(json.dumps(sorted(str(i) for i in ips)))
    return ips


def ptr_flags(ips, cache: Path) -> dict:
    data = json.loads(cache.read_text()) if cache.exists() else {}
    todo = [str(i) for i in ips if str(i) not in data and i.version == 4]

    def one(s):
        rev = ".".join(reversed(s.split("."))) + ".in-addr.arpa"
        return s, doh(rev, "PTR")

    with cf.ThreadPoolExecutor(16) as pool:
        for s, res in pool.map(one, todo):
            data[s] = res[0].rstrip(".") if res else ""
    cache.write_text(json.dumps(data))
    return data


def gather(cfg: dict):
    trusted, scored, fresh, *_ = a.collect_sources(cfg, a.fetch)
    excl, info, status = a.load_exclusions(cfg, a.fetch)
    return trusted, scored, fresh, excl, info


def evaluate(trusted, scored, fresh, excl, rules):
    fs = list(fresh.values())
    q = set(trusted)
    for ip, lvl in scored.items():
        fc = sum(1 for s in fs if ip in s)
        if any(lvl >= m and fc >= f for m, f in rules):
            q.add(ip)
    benign = {ip for ip in q if any(ip in idx for idx in excl.values())}
    return q, q - benign, benign


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco-top", type=int, default=1000)
    ap.add_argument("--ptr", action="store_true", help="faz PTR (via DoH) dos IPs finais")
    ap.add_argument("--cache-dir", default="/tmp/cal")
    ap.add_argument("--snapshot-prev", help="diretorio com snapshot anterior (retencao)")
    ap.add_argument("--save-snapshot", help="guarda snapshot atual neste diretorio")
    ap.add_argument("--json-out")
    args = ap.parse_args(argv)
    cache = Path(args.cache_dir)
    cache.mkdir(parents=True, exist_ok=True)

    cfg = json.loads(a.SOURCES_FILE.read_text())
    trusted, scored, fresh, excl, info = gather(cfg)
    if args.save_snapshot:
        d = Path(args.save_snapshot)
        d.mkdir(parents=True, exist_ok=True)
        (d / "snap.json").write_text(json.dumps({
            "scored": {str(k): v for k, v in scored.items()},
            "trusted": sorted(map(str, trusted)),
            "fresh": {k: sorted(map(str, v)) for k, v in fresh.items()}}))
    prev = None
    if args.snapshot_prev:
        s = json.loads((Path(args.snapshot_prev) / "snap.json").read_text())
        prev = ({ipaddress.ip_address(x) for x in s["trusted"]},
                {ipaddress.ip_address(k): v for k, v in s["scored"].items()},
                {k: {ipaddress.ip_address(x) for x in v} for k, v in s["fresh"].items()})

    tr_ips = tranco_infra(args.tranco_top, cache / f"tranco{args.tranco_top}.json")
    tr_24 = {ipaddress.ip_network(f"{ip}/24", strict=False) for ip in tr_ips if ip.version == 4}
    tr_24_idx = a.PrefixIndex(tr_24)
    print(f"# Tranco top {args.tranco_top}: {len(tr_ips)} IPs de infraestrutura", file=sys.stderr)

    results = {}
    finals = {}
    for name, rules in POLICIES.items():
        q, kept, benign = evaluate(trusted, scored, fresh, excl, rules)
        finals[name] = (q, kept, benign)
    union = set().union(*(k for _, k, _ in finals.values()))
    ptr = ptr_flags(union, cache / "ptr.json") if args.ptr else {}
    fresh_sets = list(fresh.values())

    def stats_for(ips, benign_n, q_n, name):
        n = len(ips)
        conf2 = sum(1 for ip in ips if ip in trusted or sum(1 for s in fresh_sets if ip in s) >= 2)
        live1 = sum(1 for ip in ips if ip not in trusted and sum(1 for s in fresh_sets if ip in s) == 1)
        live0 = n - conf2 - live1
        tr_x = sum(1 for ip in ips if ip in tr_ips)
        tr_n = sum(1 for ip in ips if ip.version == 4 and ip in tr_24_idx)
        ptr_n = sum(1 for ip in ips if PTR_KEYWORDS.search(ptr.get(str(ip), "") or "")) if ptr else None
        return {"qualificados": q_n, "benignos_pre_exclusao": benign_n,
                "taxa_benignos_pre": round(100 * benign_n / q_n, 1) if q_n else 0,
                "apos_exclusao": n, "confirmados": conf2, "um_feed": live1, "sem_feed": live0,
                "tranco_ip": tr_x, "tranco_24": tr_n, "ptr_suspeitos": ptr_n}

    names = list(POLICIES)
    for name in names:
        q, kept, benign = finals[name]
        r = stats_for(kept, len(benign), len(q), name)
        if prev is not None:
            pq, pkept, _ = evaluate(prev[0], prev[1], prev[2], excl, POLICIES[name])
            r["retencao_pct"] = round(100 * len(kept & pkept) / len(kept), 1) if kept else 0
            r["novos_vs_snapshot"] = len(kept - pkept)
        results[name] = r

    # incrementos marginais (politicas ordenadas por n.o de IPs)
    order = sorted(names, key=lambda n: len(finals[n][1]))
    marg = {}
    for lo, hi in zip(order, order[1:]):
        delta = finals[hi][1] - finals[lo][1]
        if delta:
            s = stats_for(delta, 0, len(delta), hi)
            marg[f"{lo} -> {hi}"] = {k: s[k] for k in ("apos_exclusao", "confirmados", "um_feed", "sem_feed", "tranco_ip", "tranco_24", "ptr_suspeitos")}

    out = {"policies": results, "marginais": marg}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
