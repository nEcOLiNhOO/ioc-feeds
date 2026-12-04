#!/usr/bin/env python3
"""Agrega feeds publicos de IPs maliciosos num unico ips.txt
(cabecalho de comentarios #, depois um IP por linha).

Apenas biblioteca standard. Uso:
    python3 aggregate.py            # gera/atualiza ips.txt e stats.json
    python3 aggregate.py --dry-run  # nao escreve ficheiros
    python3 aggregate.py --force    # ignora as salvaguardas de variacao de tamanho

Codigos de saida: 0 = ok (escrito ou sem alteracoes); 1 = abortado por salvaguarda
(ips.txt anterior mantido); 2 = erro de configuracao.
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT_FILE = ROOT / "ips.txt"
STATS_FILE = ROOT / "stats.json"
SOURCES_FILE = ROOT / "sources.json"
ALLOW_FILE = ROOT / "allowlist.txt"
MANUAL_FILE = ROOT / "manual.txt"

USER_AGENT = "ioc-feed-aggregator/1.0 (+https://github.com/nEcOLiNhOO)"
TIMEOUT = 60
RETRIES = 3
MAX_BYTES = 20 * 1024 * 1024

# Salvaguardas: nao sobrescrever ips.txt se o resultado for suspeito.
MIN_TOTAL = 1000          # abaixo disto nunca se escreve (a menos que --force)
MAX_DROP = 0.30           # queda > 30% face ao ficheiro anterior -> aborta
MAX_GROWTH = 3.0          # crescimento > 3x face ao anterior -> aborta
MIN_SOURCES_OK = 3        # minimo de fontes que tem de ter respondido bem
MAX_MANUAL_EXPAND = 256   # maximo de IPs ao expandir um CIDR do manual.txt
TS_PREFIX = "# Última atualização:"

IP = ipaddress.IPv4Address | ipaddress.IPv6Address


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- parsing

def is_public(ip: IP) -> bool:
    """True so para enderecos publicamente encaminhaveis (exclui privados, loopback,
    link-local, CGNAT, documentacao, multicast, reservados, nao especificados, etc.)."""
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return False
    return not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified or not ip.is_global
    )


def parse_lines(text: str):
    """Gera (IP, None) para entradas validas; ignora comentarios (# ;), linhas vazias,
    cabecalhos e CIDRs diferentes de /32 (/128). Devolve tambem o numero de CIDRs ignorados."""
    skipped_cidr = 0
    ips = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        token = line.replace(",", " ").split()[0]
        try:
            ips.append(ipaddress.ip_address(token))
            continue
        except ValueError:
            pass
        if "/" in token:
            try:
                net = ipaddress.ip_network(token, strict=False)
            except ValueError:
                continue
            if net.num_addresses == 1:
                ips.append(net.network_address)
            else:
                skipped_cidr += 1
    return ips, skipped_cidr


def load_networks(path: Path):
    """Le allowlist: devolve (set de IPs, lista de redes)."""
    singles: set[IP] = set()
    nets = []
    if not path.exists():
        return singles, nets
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            log(f"[aviso] {path.name}:{n}: entrada invalida ignorada: {line!r}")
            continue
        if net.num_addresses == 1:
            singles.add(net.network_address)
        else:
            nets.append(net)
    return singles, nets


def load_manual(path: Path) -> list[IP]:
    out: list[IP] = []
    if not path.exists():
        return out
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            log(f"[aviso] {path.name}:{n}: entrada invalida ignorada: {line!r}")
            continue
        if net.num_addresses > MAX_MANUAL_EXPAND:
            log(f"[aviso] {path.name}:{n}: {line} expande para mais de {MAX_MANUAL_EXPAND} IPs; ignorado")
            continue
        out.extend(net if net.num_addresses > 1 else [net.network_address])
    return out


# --------------------------------------------------------------------------- download

def fetch(url: str) -> str:
    if not url.lower().startswith("https://"):
        raise ValueError("apenas HTTPS e permitido")
    last: Exception | None = None
    for attempt in range(1, RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("resposta demasiado grande")
            return data.decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001 - queremos continuar com outras fontes
            last = exc
            if attempt < RETRIES:
                time.sleep(2 * attempt)
    raise RuntimeError(str(last))


# --------------------------------------------------------------------------- core

def build(sources_cfg: dict, fetcher=fetch):
    """Devolve (lista_final_ordenada, stats). `fetcher` injetavel para testes."""
    min_votes = int(sources_cfg.get("min_votes", 2))
    allow_singles, allow_nets = load_networks(ALLOW_FILE)
    manual = load_manual(MANUAL_FILE)

    trusted: set[IP] = set()
    votes: Counter = Counter()
    per_source = {}
    ok = 0

    for src in sources_cfg["sources"]:
        name, role = src["name"], src["role"]
        if src.get("enabled", True) is False:
            continue
        if role not in ("trusted", "vote"):
            raise SystemExit(f"role invalido na fonte {name}: {role}")
        info = {"role": role, "status": "ok", "raw": 0, "valid": 0, "dropped_non_public": 0,
                "skipped_cidr": 0}
        try:
            text = fetcher(src["url"])
            parsed, skipped = parse_lines(text)
            info["raw"] = len(parsed)
            info["skipped_cidr"] = skipped
            if len(parsed) < int(src.get("min_entries", 0)):
                raise RuntimeError(
                    f"so {len(parsed)} entradas (minimo {src['min_entries']}); lista ignorada")
            valid = {ip for ip in parsed if is_public(ip)}
            info["valid"] = len(valid)
            info["dropped_non_public"] = len(set(parsed)) - len(valid)
            ok += 1
            if role == "trusted":
                trusted |= valid
            else:
                votes.update(valid)
        except Exception as exc:  # noqa: BLE001
            info["status"] = f"falhou: {exc}"
            log(f"[erro] fonte {name}: {exc}")
        per_source[name] = info

    voted = {ip for ip, c in votes.items() if c >= min_votes}
    combined = trusted | voted
    manual_ok = {ip for ip in manual if is_public(ip)}
    if len(manual_ok) != len(set(manual)):
        log("[aviso] manual.txt: IPs nao publicos foram ignorados")
    combined |= manual_ok

    def allowed(ip: IP) -> bool:
        return ip in allow_singles or any(ip in n for n in allow_nets if n.version == ip.version)

    removed_by_allowlist = {ip for ip in combined if allowed(ip)}
    final = sorted(combined - removed_by_allowlist, key=lambda i: (i.version, int(i)))

    stats = {
        "total": len(final),
        "sources_ok": ok,
        "sources_total": len(per_source),
        "trusted_ips": len(trusted),
        "vote_ips_with_enough_votes": len(voted),
        "vote_ips_single_source_discarded": len(votes) - len(voted),
        "manual_ips": len(manual_ok),
        "removed_by_allowlist": len(removed_by_allowlist),
        "sources": per_source,
    }
    return [str(i) for i in final], stats


def count_ip_lines(text: str) -> int:
    """Conta linhas de IP, ignorando comentarios e linhas vazias."""
    return sum(1 for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))


def previous_count() -> int:
    if not OUT_FILE.exists():
        return 0
    return count_ip_lines(OUT_FILE.read_text(encoding="utf-8"))


def format_header(ips: list[str], sources_cfg: dict, now: datetime.datetime | None = None) -> str:
    """Cabecalho de comentarios para o ips.txt (todas as linhas comecam com #)."""
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    ts = now.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    names = ", ".join(
        src["name"] for src in sources_cfg.get("sources", []) if src.get("enabled", True) is not False
    )
    return (
        "# Lista de IPs maliciosos para Check Point Threat Prevention Indicators\n"
        f"# Fontes: {names}\n"
        f"{TS_PREFIX} {ts}\n"
        f"# Total: {len(ips)} IPs\n"
    )


def render_ips_file(ips: list[str], sources_cfg: dict, now: datetime.datetime | None = None) -> str:
    return format_header(ips, sources_cfg, now) + "".join(ip + "\n" for ip in ips)


def content_without_timestamp(text: str) -> str:
    """Conteudo do ficheiro sem a linha da data, para detetar se os IPs (ou o resto do cabecalho) mudaram."""
    kept = [line for line in text.splitlines() if not line.startswith(TS_PREFIX)]
    return "\n".join(kept) + ("\n" if kept else "")


def check_safety(new_total: int, old_total: int, stats: dict) -> str | None:
    if stats["sources_ok"] < MIN_SOURCES_OK:
        return f"apenas {stats['sources_ok']} fontes OK (minimo {MIN_SOURCES_OK})"
    if new_total < MIN_TOTAL:
        return f"total {new_total} abaixo do minimo {MIN_TOTAL}"
    if old_total >= MIN_TOTAL:
        if new_total < old_total * (1 - MAX_DROP):
            return f"queda de {old_total} para {new_total} (> {int(MAX_DROP*100)}%)"
        if new_total > old_total * MAX_GROWTH:
            return f"crescimento de {old_total} para {new_total} (> {MAX_GROWTH}x)"
    return None


def write_atomic(path: Path, content: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="nao escreve ficheiros")
    ap.add_argument("--force", action="store_true", help="ignora salvaguardas de tamanho")
    args = ap.parse_args(argv)

    try:
        cfg = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log(f"[erro] sources.json invalido: {exc}")
        return 2

    ips, stats = build(cfg)
    old_total = previous_count()

    log("fonte                     papel     estado  brutos  validos  nao-publicos  cidr-ign.")
    for name, s in stats["sources"].items():
        st = "ok" if s["status"] == "ok" else "FALHOU"
        log(f"{name:25} {s['role']:9} {st:7} {s['raw']:6}  {s['valid']:7}  {s['dropped_non_public']:12}  {s['skipped_cidr']:9}")
    log(f"trusted={stats['trusted_ips']}  votados(>={cfg.get('min_votes', 2)})={stats['vote_ips_with_enough_votes']}  "
        f"descartados(1 voto)={stats['vote_ips_single_source_discarded']}  manual={stats['manual_ips']}  "
        f"allowlist-removidos={stats['removed_by_allowlist']}")
    log(f"TOTAL: {stats['total']} IPs (anterior: {old_total})")

    problem = check_safety(stats["total"], old_total, stats)
    if problem and not args.force:
        log(f"[ABORTADO] {problem}. ips.txt anterior mantido.")
        return 1

    if args.dry_run:
        return 0

    content = render_ips_file(ips, cfg)
    old_text = OUT_FILE.read_text(encoding="utf-8") if OUT_FILE.exists() else ""
    # Ignora a linha da data: so reescreve (e gera commit) se os IPs ou o resto do cabecalho mudarem.
    if content_without_timestamp(old_text) != content_without_timestamp(content):
        write_atomic(OUT_FILE, content)
        log("ips.txt atualizado.")
    else:
        log("ips.txt sem alteracoes.")
    # stats.json sem timestamps para so gerar commit quando a lista muda.
    write_atomic(STATS_FILE, json.dumps(stats, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
