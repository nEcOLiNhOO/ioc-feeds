#!/usr/bin/env python3
"""Gera nets-drop.txt: as redes CIDR do Spamhaus DROP (blocos sequestrados ou entregues a operacoes
criminosas), prontas para um objeto de rede no firewall (Check Point Network Feed, FortiGate External
Threat Feed, Palo Alto EDL). Complementa ips*.txt, que so tem IPs individuais.

Passo independente do workflow (como aggregate_urls.py): corre depois das listas de IPs e NUNCA as afeta.
Reutiliza a cache HTTP de aggregate.py, por isso o DROP continua a ser descarregado no maximo 1x/dia.

Filtros (por esta ordem):
  1. so blocos publicos (exclui privados/reservados) e nao mais largos que `max_prefix_v4`/`max_prefix_v6`;
  2. allowlist.txt e falsos-positivos.txt: o bloco e recortado (address_exclude), nunca publicado por inteiro;
  3. listas de exclusao (MISP warninglists + nucleo do GitHub), as mesmas das listas de IPs: idem, recorte.
Salvaguardas: minimo de redes, queda/crescimento maximos face ao ficheiro anterior; se falharem, o ficheiro
anterior fica intacto e o passo termina com codigo 1 (aviso no Actions).

Uso: python3 aggregate_nets.py [--dry-run] [--force] [--no-cache]
"""
from __future__ import annotations

import argparse
import bisect
import datetime
import ipaddress
import json
import sys
from pathlib import Path

import aggregate as agg

ROOT = Path(__file__).resolve().parent
STATS_KEY = "redes_drop"
DEFAULTS = {
    "file": "nets-drop.txt",
    "sources": [],
    "max_prefix_v4": 8,
    "max_prefix_v6": 19,
    "min_total": 500,
    "max_drop": 0.40,
    "max_growth": 3.0,
}


def log(msg: str) -> None:
    agg.log(msg)


def overlapping(idx: agg.PrefixIndex, net) -> list:
    """Redes de um PrefixIndex que intersetam `net` (os intervalos estao colapsados e ordenados)."""
    starts, ranges = idx._starts[net.version], idx._ranges[net.version]
    lo, hi = int(net.network_address), int(net.broadcast_address)
    out = []
    j = bisect.bisect_right(starts, hi) - 1
    cls = ipaddress.IPv4Address if net.version == 4 else ipaddress.IPv6Address
    while j >= 0 and ranges[j][1] >= lo:
        a, b = max(ranges[j][0], lo), min(ranges[j][1], hi)
        out.extend(ipaddress.summarize_address_range(cls(a), cls(b)))
        j -= 1
    return out


def carve(net, holes: list) -> list:
    remaining = [net]
    for h in holes:
        nxt = []
        for r in remaining:
            if not r.overlaps(h):
                nxt.append(r)
            elif r.subnet_of(h):
                continue
            else:
                nxt.extend(r.address_exclude(h))
        remaining = nxt
    return list(ipaddress.collapse_addresses(remaining)) if remaining else []


def build(cfg: dict, fetcher, excl: dict | None = None) -> tuple:
    """Devolve (redes ordenadas como str, stats). `excl` = {lista: PrefixIndex} (ja carregado ou None)."""
    ncfg = {**DEFAULTS, **cfg.get("nets", {})}
    stats = {"fontes": {}, "funil": {}, "recortes": {}}
    blocks: set = set()
    for src in ncfg["sources"]:
        try:
            text = fetcher(src["url"])
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"fonte {src['name']} falhou: {exc}") from exc
        nets = agg.parse_networks(text)
        if len(nets) < src.get("min_entries", 0):
            raise RuntimeError(f"fonte {src['name']}: so {len(nets)} redes (< {src['min_entries']})")
        stats["fontes"][src["name"]] = len(nets)
        blocks.update(nets)
    stats["funil"]["redes_nas_fontes"] = len(blocks)

    kept = []
    wide = non_public = 0
    for n in blocks:
        if not (agg.is_public(n.network_address) and agg.is_public(n.broadcast_address)):
            non_public += 1
            continue
        if n.prefixlen < (ncfg["max_prefix_v4"] if n.version == 4 else ncfg["max_prefix_v6"]):
            wide += 1
            continue
        kept.append(n)
    stats["funil"]["removidas_nao_publicas"] = non_public
    stats["funil"]["removidas_demasiado_largas"] = wide

    indexes = {"allowlist": agg.net_index(*agg.load_networks(agg.ALLOW_FILE)),
               "falsos-positivos": agg.net_index(*agg.load_networks(agg.FP_FILE))}
    indexes.update(excl or {})
    out = []
    carved = 0
    for n in kept:
        holes, hit_by = [], []
        for name, idx in indexes.items():
            ov = overlapping(idx, n)
            if ov:
                holes.extend(ov)
                hit_by.append(name)
        if not holes:
            out.append(n)
            continue
        parts = carve(n, holes)
        carved += 1
        for name in hit_by:
            stats["recortes"][name] = stats["recortes"].get(name, 0) + 1
        out.extend(parts)
    out = sorted(set(out), key=lambda x: (x.version, int(x.network_address), x.prefixlen))
    stats["funil"]["redes_recortadas"] = carved
    stats["funil"]["total"] = len(out)
    stats["enderecos_ipv4"] = sum(n.num_addresses for n in out if n.version == 4)
    return [str(n) for n in out], stats


def check_safety(new_total: int, old_total: int, ncfg: dict) -> str | None:
    if new_total < ncfg["min_total"]:
        return f"so {new_total} redes (< {ncfg['min_total']})"
    if old_total:
        if new_total < old_total * (1 - ncfg["max_drop"]):
            return f"queda de {old_total} para {new_total} (> {int(ncfg['max_drop'] * 100)}%)"
        if new_total > old_total * ncfg["max_growth"]:
            return f"crescimento de {old_total} para {new_total} (> {ncfg['max_growth']}x)"
    return None


def render(nets: list, ncfg: dict, now: datetime.datetime) -> str:
    ts = now.strftime("%Y-%m-%d %H:%M:%S UTC")
    names = ", ".join(s["name"] for s in ncfg["sources"])
    return (
        "# Redes CIDR maliciosas (Spamhaus DROP: blocos sequestrados ou de operações criminosas)\n"
        f"# Fontes: {names}\n"
        "# Validação: só blocos públicos; allowlist, falsos-positivos e exclusões MISP recortados do bloco\n"
        "# Spamhaus DROP (c) The Spamhaus Project SLU - https://www.spamhaus.org/drop/\n"
        f"{agg.TS_PREFIX} {ts}\n"
        f"# Total: {len(nets)} redes\n"
        + "".join(n + "\n" for n in nets)
    )


def update_stats(block: dict, path: Path | None = None) -> None:
    path = path or agg.STATS_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
    except (OSError, ValueError):
        data = {}
    data[STATS_KEY] = block
    agg.write_atomic(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--force", action="store_true", help="ignora as salvaguardas de tamanho/variacao")
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args(argv)
    try:
        cfg = json.loads(agg.SOURCES_FILE.read_text(encoding="utf-8"))
        ncfg = {**DEFAULTS, **cfg["nets"]}
    except (OSError, ValueError, KeyError) as exc:
        log(f"[erro] sources.json (nets) invalido: {exc}")
        return 2
    now = datetime.datetime.now(datetime.timezone.utc)
    fetcher = agg.fetch if args.no_cache else agg.CachedFetcher(agg.HTTP_CACHE_DIR, cfg.get("http_cache"))
    path = ROOT / ncfg["file"]

    def abort(reason: str) -> int:
        log(f"[ABORTADO] {ncfg['file']}: {reason}. Ficheiro anterior mantido (listas de IPs nao afetadas).")
        print(f"::warning::{ncfg['file']} nao atualizado: {reason}")
        if not args.dry_run:
            update_stats({"estado": "abortado", "motivo": reason,
                          "ultima_tentativa": now.strftime("%Y-%m-%dT%H:%M:%SZ")})
        return 1

    try:
        excl, _info, _status = agg.load_exclusions(cfg, fetcher)
        nets, stats = build(cfg, fetcher, excl)
    except (RuntimeError, agg.ExclusionError) as exc:
        return abort(str(exc))
    log(f"[redes] fontes {stats['fontes']} | funil {stats['funil']} | recortes {stats['recortes']}")
    old = agg.count_ip_lines(path.read_text(encoding="utf-8")) if path.exists() else 0
    problem = check_safety(len(nets), old, ncfg)
    if problem and not args.force:
        return abort(problem)
    if args.dry_run:
        return 0
    content = render(nets, ncfg, now)
    old_text = path.read_text(encoding="utf-8") if path.exists() else ""
    changed = agg.content_without_timestamp(old_text) != agg.content_without_timestamp(content)
    if changed:
        agg.write_atomic(path, content)
    update_stats({"estado": "ok", "motivo": None, "ficheiro": ncfg["file"],
                  "gerado_em": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "ultima_tentativa": now.strftime("%Y-%m-%dT%H:%M:%SZ"), **stats})
    log(f"{ncfg['file']}: {len(nets)} redes ({'atualizado' if changed else 'sem alteracoes'})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
