#!/usr/bin/env python3
"""Agrega feeds publicos de IPs maliciosos num unico ips.txt
(cabecalho de comentarios #, depois um IP por linha), com validacao estrita
para minimizar falsos positivos.

Pipeline (ver README, seccao "Validacao e reducao de falsos positivos"):
  1. IPs publicos validos (sem privados/reservados/bogons/multicast...).
  2. Politica de evidencia: nivel IPsum + confirmacao em feeds "ao vivo" (sem contar
     duas vezes a mesma origem) ou fontes trusted (C2 Feodo, blocklist.de strongips).
  3. Exclusao de infraestrutura benigna (MISP warninglists CC0: CDNs, DNS publico,
     scanners de investigacao, vendors, sinkholes + nucleo do GitHub), com CIDR.
  4. Persistencia: IP novo so entra na 2.a execucao consecutiva (trusted/manual isentos).
  5. allowlist.txt remove; manual.txt acrescenta.

Apenas biblioteca standard. Uso:
    python3 aggregate.py            # gera/atualiza ips.txt (+stats.json, state/)
    python3 aggregate.py --dry-run  # nao escreve ficheiros
    python3 aggregate.py --force    # ignora as salvaguardas de variacao de tamanho

Codigos de saida: 0 = ok (escrito ou sem alteracoes); 1 = abortado por salvaguarda
(ips.txt anterior mantido); 2 = erro de configuracao.
"""
from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import datetime
import email.utils
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT_FILE = ROOT / "ips.txt"
STATS_FILE = ROOT / "stats.json"
SOURCES_FILE = ROOT / "sources.json"
ALLOW_FILE = ROOT / "allowlist.txt"
MANUAL_FILE = ROOT / "manual.txt"
STATE_DIR = ROOT / "state"
PENDING_FILE = STATE_DIR / "pending.txt"

USER_AGENT = "ioc-feed-aggregator/2.0 (+https://github.com/nEcOLiNhOO/ioc-feeds)"
TIMEOUT = 60
RETRIES = 3
MAX_BYTES = 30 * 1024 * 1024
DOWNLOAD_WORKERS = 8

# Salvaguardas: nao sobrescrever ips.txt se o resultado for suspeito.
MIN_TOTAL = 300           # abaixo disto nunca se escreve (a menos que --force)
MAX_DROP = 0.40           # queda > 40% face ao ficheiro anterior -> aborta
MAX_GROWTH = 3.0          # crescimento > 3x face ao anterior -> aborta
MIN_SOURCES_OK = 4        # minimo de fontes de IPs que tem de ter respondido bem
MAX_MANUAL_EXPAND = 256   # maximo de IPs ao expandir um CIDR do manual.txt
SAMPLES_PER_LIST = 3      # exemplos de IPs removidos, por lista de exclusao
MAX_SAMPLES = 60
TS_PREFIX = "# Última atualização:"

IP = ipaddress.IPv4Address | ipaddress.IPv6Address


class HTTPNotFound(Exception):
    """Recurso removido (404): nao vale a pena repetir."""


class ExclusionError(Exception):
    """Falha ao obter uma lista de exclusao: abortar para nao publicar sem ela."""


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
    """Devolve (lista de IPs, n.o de CIDRs ignorados). Ignora comentarios (# ;), linhas
    vazias, cabecalhos e CIDRs diferentes de /32 (/128)."""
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


def parse_scored(text: str) -> dict:
    """Formato IPsum: 'IP<TAB>n.o de listas'. Devolve {IP: nivel}."""
    out: dict = {}
    for raw in text.splitlines():
        if not raw or raw.startswith("#"):
            continue
        parts = raw.split()
        if len(parts) < 2:
            continue
        try:
            ip = ipaddress.ip_address(parts[0])
            out[ip] = int(parts[1])
        except ValueError:
            continue
    return out


def header_age_hours(text: str, regex: str, now: datetime.datetime | None = None) -> float | None:
    """Idade (horas) segundo uma linha de cabecalho com data RFC 2822; None se nao existir."""
    m = re.search(regex, text)
    if not m:
        return None
    try:
        dt = email.utils.parsedate_to_datetime(m.group(1).strip())
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return (now - dt).total_seconds() / 3600.0


def load_networks(path: Path):
    """Le allowlist: devolve (set de IPs, lista de redes)."""
    singles: set = set()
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


def load_manual(path: Path) -> list:
    out: list = []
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


# --------------------------------------------------------------------------- CIDR index

class PrefixIndex:
    """Conjunto de redes IPv4/IPv6 com pesquisa O(log n) (redes colapsadas + bisect)."""

    def __init__(self, nets=()):
        self._starts = {4: [], 6: []}
        self._ranges = {4: [], 6: []}
        by_ver = {4: [], 6: []}
        for n in nets:
            by_ver[n.version].append(n)
        for ver, lst in by_ver.items():
            rng = sorted((int(n.network_address), int(n.broadcast_address))
                         for n in ipaddress.collapse_addresses(lst))
            self._ranges[ver] = rng
            self._starts[ver] = [r[0] for r in rng]
        self.size = len(by_ver[4]) + len(by_ver[6])

    def __contains__(self, ip) -> bool:
        ver = ip.version
        starts = self._starts[ver]
        i = bisect.bisect_right(starts, int(ip)) - 1
        return i >= 0 and self._ranges[ver][i][0] <= int(ip) <= self._ranges[ver][i][1]


def nets_from_strings(items) -> list:
    nets = []
    for x in items:
        if not isinstance(x, str):
            continue
        try:
            nets.append(ipaddress.ip_network(x.strip(), strict=False))
        except ValueError:
            continue
    return nets


# --------------------------------------------------------------------------- download

def fetch(url: str) -> str:
    if not url.lower().startswith("https://"):
        raise ValueError("apenas HTTPS e permitido")
    headers = {"User-Agent": USER_AGENT}
    token = os.environ.get("GITHUB_TOKEN")
    if token and urllib.parse.urlparse(url).hostname == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"
    last: Exception | None = None
    for attempt in range(1, RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("resposta demasiado grande")
            return data.decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise HTTPNotFound(url) from exc
            last = exc
        except Exception as exc:  # noqa: BLE001 - queremos continuar com outras fontes
            last = exc
        if attempt < RETRIES:
            time.sleep(2 * attempt)
    raise RuntimeError(str(last))


# --------------------------------------------------------------------------- sources

def collect_sources(cfg: dict, fetcher):
    """Descarrega as fontes de IPs. Devolve (trusted:set, scored:dict, fresh:{nome:set}, info, ok, required_failed)."""
    trusted: set = set()
    scored: dict = {}
    fresh: dict = {}
    per_source: dict = {}
    ok = 0
    required_failed: list = []

    for src in cfg["sources"]:
        name, role = src["name"], src["role"]
        if src.get("enabled", True) is False:
            continue
        if role not in ("trusted", "scored", "fresh"):
            raise SystemExit(f"role invalido na fonte {name}: {role}")
        info = {"role": role, "status": "ok", "raw": 0, "valid": 0, "dropped_non_public": 0}
        try:
            text = fetcher(src["url"])
            if role == "scored":
                parsed = parse_scored(text)
                info["raw"] = len(parsed)
                if len(parsed) < int(src.get("min_entries", 0)):
                    raise RuntimeError(f"so {len(parsed)} entradas (minimo {src['min_entries']}); lista ignorada")
                if src.get("max_age_hours") and src.get("age_header_regex"):
                    age = header_age_hours(text, src["age_header_regex"])
                    info["age_hours"] = None if age is None else round(age, 1)
                    if age is None:
                        raise RuntimeError("sem data no cabecalho; nao da para validar o frescor")
                    if age > float(src["max_age_hours"]):
                        raise RuntimeError(f"lista desatualizada ({age:.0f} h > {src['max_age_hours']} h)")
                public = {ip: lvl for ip, lvl in parsed.items() if is_public(ip)}
                info["valid"] = len(public)
                info["dropped_non_public"] = len(parsed) - len(public)
                scored.update(public)
            else:
                parsed_ips, skipped = parse_lines(text)
                info["raw"] = len(parsed_ips)
                info["skipped_cidr"] = skipped
                if len(parsed_ips) < int(src.get("min_entries", 0)):
                    raise RuntimeError(f"so {len(parsed_ips)} entradas (minimo {src['min_entries']}); lista ignorada")
                valid = {ip for ip in parsed_ips if is_public(ip)}
                info["valid"] = len(valid)
                info["dropped_non_public"] = len(set(parsed_ips)) - len(valid)
                if role == "trusted":
                    trusted |= valid
                else:
                    fresh[name] = valid
            ok += 1
        except Exception as exc:  # noqa: BLE001
            info["status"] = f"falhou: {exc}"
            log(f"[erro] fonte {name}: {exc}")
            if src.get("required"):
                required_failed.append(name)
        per_source[name] = info
    return trusted, scored, fresh, per_source, ok, required_failed


def load_exclusions(cfg: dict, fetcher):
    """Devolve (excl:{lista:PrefixIndex}, info:{lista:PrefixIndex}, status:{lista:str}).
    Levanta ExclusionError se alguma lista de exclusao nao puder ser obtida (exceto 404)."""
    ex_cfg = cfg.get("exclusions", {})
    excl: dict = {}
    info: dict = {}
    status: dict = {}

    jobs = []  # (kind, name, loader)
    misp = ex_cfg.get("misp")
    if misp:
        base = misp["base_url"]
        names: list = []
        for group in misp.get("exclude", {}).values():
            names.extend(group)
        patterns = [re.compile(p) for p in misp.get("discover_patterns", [])]
        if patterns and misp.get("discover_url"):
            try:
                listing = json.loads(fetcher(misp["discover_url"]))
                found = [x["name"] for x in listing if isinstance(x, dict) and "name" in x]
                new = [n for n in found if any(p.search(n) for p in patterns) and n not in names]
                if new:
                    log(f"[info] listas de exclusao descobertas automaticamente: {', '.join(sorted(new))}")
                names.extend(new)
            except Exception as exc:  # noqa: BLE001 - usa so a lista explicita
                log(f"[aviso] descoberta de listas MISP falhou ({exc}); a usar so a lista explicita")
        for n in sorted(set(names)):
            jobs.append(("exclude", n, base.format(name=n)))
        for n in misp.get("info", []):
            jobs.append(("info", n, base.format(name=n)))
    for jk in ex_cfg.get("json_keys", []):
        jobs.append(("exclude_json", jk["name"], jk))

    def run(job):
        kind, name, target = job
        try:
            if kind == "exclude_json":
                data = json.loads(fetcher(target["url"]))
                items: list = []
                for k in target["keys"]:
                    items.extend(data.get(k, []))
                return job, PrefixIndex(nets_from_strings(items)), "ok"
            data = json.loads(fetcher(target))
            return job, PrefixIndex(nets_from_strings(data.get("list", []))), "ok"
        except HTTPNotFound:
            return job, None, "404 (lista removida a montante; ignorada)"
        except Exception as exc:  # noqa: BLE001
            return job, None, f"falhou: {exc}"

    with concurrent.futures.ThreadPoolExecutor(DOWNLOAD_WORKERS) as pool:
        results = list(pool.map(run, jobs))

    failures = []
    for (kind, name, _), idx, st in results:
        status[name] = st
        if idx is None:
            if kind != "info" and not st.startswith("404"):
                failures.append(f"{name}: {st}")
            continue
        if idx.size == 0:
            status[name] = "vazia"
            continue
        (info if kind == "info" else excl)[name] = idx
    if failures:
        raise ExclusionError("; ".join(failures))
    return excl, info, status


# --------------------------------------------------------------------------- core

def qualifies(level: int, fresh_count: int, rules: list) -> bool:
    return any(level >= r["ipsum_min"] and fresh_count >= r.get("fresh_min", 0) for r in rules)


def build(cfg: dict, fetcher=fetch, prev_pending: set | None = None):
    """Devolve (lista_final_ordenada_str, stats, pending:set). `fetcher` injetavel para testes.
    prev_pending=None significa 'sem estado' (bootstrap: persistencia nao e aplicada)."""
    policy = cfg.get("policy", {})
    rules = policy.get("rules") or [{"ipsum_min": 5, "fresh_min": 1}]
    require_prev = bool(policy.get("require_previous_run", True))

    allow_singles, allow_nets = load_networks(ALLOW_FILE)
    manual = load_manual(MANUAL_FILE)

    trusted, scored, fresh, per_source, ok, required_failed = collect_sources(cfg, fetcher)
    excl, info_idx, ex_status = load_exclusions(cfg, fetcher)

    # --- evidencia (IPsum + confirmacao ao vivo) -------------------------------------
    fresh_sets = list(fresh.values())
    rule_hits = [0] * len(rules)
    qualified: set = set()
    for ip, lvl in scored.items():
        fc = sum(1 for s in fresh_sets if ip in s)
        hit_any = False
        for i, r in enumerate(rules):
            if lvl >= r["ipsum_min"] and fc >= r.get("fresh_min", 0):
                rule_hits[i] += 1
                hit_any = True
        if hit_any:
            qualified.add(ip)
    evidence = qualified | trusted

    # --- exclusao de infraestrutura benigna -----------------------------------------
    hits = {n: 0 for n in excl}
    samples: dict = {n: [] for n in excl}
    kept: set = set()
    removed_total = 0
    for ip in sorted(evidence, key=lambda i: (i.version, int(i))):
        matched = [n for n, idx in excl.items() if ip in idx]
        if matched:
            removed_total += 1
            for n in matched:
                hits[n] += 1
            first = matched[0]
            if len(samples[first]) < SAMPLES_PER_LIST:
                samples[first].append(str(ip))
        else:
            kept.add(ip)
    hits = {n: c for n, c in sorted(hits.items(), key=lambda kv: (-kv[1], kv[0])) if c}
    removed_samples = []
    for n in hits:
        for s in samples[n]:
            removed_samples.append({"ip": s, "reason": n})
    removed_samples = removed_samples[:MAX_SAMPLES]

    info_overlap: dict = {}
    for n, idx in info_idx.items():
        c = sum(1 for ip in kept if ip in idx)
        if c:
            info_overlap[n] = c
    info_overlap = dict(sorted(info_overlap.items(), key=lambda kv: (-kv[1], kv[0])))

    # --- persistencia ---------------------------------------------------------------
    pending = kept
    if prev_pending is None or not require_prev:
        persistence_mode = "bootstrap" if prev_pending is None else "desativada"
        published = set(pending)
        held_back = 0
    else:
        persistence_mode = "ativa"
        published = {ip for ip in pending if ip in prev_pending or ip in trusted}
        held_back = len(pending) - len(published)

    # --- manual + allowlist ---------------------------------------------------------
    manual_ok = {ip for ip in manual if is_public(ip)}
    if len(manual_ok) != len(set(manual)):
        log("[aviso] manual.txt: IPs nao publicos foram ignorados")
    combined = published | manual_ok

    def allowed(ip) -> bool:
        return ip in allow_singles or any(ip in n for n in allow_nets if n.version == ip.version)

    removed_by_allowlist = {ip for ip in combined if allowed(ip)}
    final = sorted(combined - removed_by_allowlist, key=lambda i: (i.version, int(i)))

    stats = {
        "total": len(final),
        "sources_ok": ok,
        "sources_total": len(per_source),
        "required_failed": required_failed,
        "funil": {
            "ipsum_ips_publicos": len(scored),
            "trusted": len(trusted),
            "qualificados_pela_politica": len(qualified),
            "regras": [{"ipsum_min": r["ipsum_min"], "fresh_min": r.get("fresh_min", 0), "ips": rule_hits[i]}
                       for i, r in enumerate(rules)],
            "evidencia_total": len(evidence),
            "removidos_por_exclusao": removed_total,
            "apos_exclusao": len(kept),
            "persistencia": {"modo": persistence_mode, "retidos_1a_vez": held_back},
            "manual": len(manual_ok),
            "removidos_por_allowlist": len(removed_by_allowlist),
            "final": len(final),
        },
        "exclusao_por_lista": hits,
        "exemplos_removidos": removed_samples,
        "sobreposicao_informativa_final": info_overlap,
        "listas_exclusao_estado": {n: s for n, s in sorted(ex_status.items()) if s != "ok"},
        "listas_exclusao_usadas": len(excl),
        "sources": per_source,
    }
    return [str(i) for i in final], stats, pending


def count_ip_lines(text: str) -> int:
    """Conta linhas de IP, ignorando comentarios e linhas vazias."""
    return sum(1 for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))


def previous_count() -> int:
    if not OUT_FILE.exists():
        return 0
    return count_ip_lines(OUT_FILE.read_text(encoding="utf-8"))


def load_pending(path: Path = PENDING_FILE) -> set | None:
    """None se nao existir estado (bootstrap)."""
    if not path.exists():
        return None
    ips, _ = parse_lines(path.read_text(encoding="utf-8"))
    return set(ips)


def save_pending(pending: set, path: Path = PENDING_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(str(i) + "\n" for i in sorted(pending, key=lambda i: (i.version, int(i))))
    write_atomic(path, body)


def format_header(ips: list, cfg: dict, now: datetime.datetime | None = None) -> str:
    """Cabecalho de comentarios para o ips.txt (todas as linhas comecam com #)."""
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    ts = now.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    names = ", ".join(
        src["name"] for src in cfg.get("sources", []) if src.get("enabled", True) is not False
    )
    return (
        "# Lista de IPs maliciosos (IOCs) agregada de fontes públicas\n"
        f"# Fontes: {names}\n"
        "# Validação: consenso de várias listas + exclusão de infraestrutura benigna (MISP warninglists)\n"
        f"{TS_PREFIX} {ts}\n"
        f"# Total: {len(ips)} IPs\n"
    )


def render_ips_file(ips: list, cfg: dict, now: datetime.datetime | None = None) -> str:
    return format_header(ips, cfg, now) + "".join(ip + "\n" for ip in ips)


def content_without_timestamp(text: str) -> str:
    """Conteudo do ficheiro sem a linha da data, para detetar se os IPs (ou o resto do cabecalho) mudaram."""
    kept = [line for line in text.splitlines() if not line.startswith(TS_PREFIX)]
    return "\n".join(kept) + ("\n" if kept else "")


def check_safety(new_total: int, old_total: int, stats: dict) -> str | None:
    if stats.get("required_failed"):
        return f"fonte(s) obrigatoria(s) em falha: {', '.join(stats['required_failed'])}"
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


def log_summary(stats: dict, old_total: int) -> None:
    log("fonte                     papel    estado  brutos  validos  nao-publicos")
    for name, s in stats["sources"].items():
        st = "ok" if s["status"] == "ok" else "FALHOU"
        log(f"{name:25} {s['role']:8} {st:7} {s['raw']:6}  {s['valid']:7}  {s['dropped_non_public']:12}")
    f = stats["funil"]
    log("--- funil ---")
    log(f"IPsum (IPs publicos):            {f['ipsum_ips_publicos']}")
    for r in f["regras"]:
        log(f"  regra ipsum>={r['ipsum_min']} & ao-vivo>={r['fresh_min']}: {r['ips']}")
    log(f"qualificados pela politica:      {f['qualificados_pela_politica']}  (+ trusted {f['trusted']})")
    log(f"evidencia total:                 {f['evidencia_total']}")
    log(f"removidos por exclusao:          {f['removidos_por_exclusao']}  -> {f['apos_exclusao']}")
    for n, c in list(stats["exclusao_por_lista"].items())[:12]:
        log(f"    {n}: {c}")
    p = f["persistencia"]
    log(f"persistencia ({p['modo']}):        retidos 1.a vez = {p['retidos_1a_vez']}")
    log(f"manual +{f['manual']}  allowlist -{f['removidos_por_allowlist']}")
    log(f"TOTAL: {stats['total']} IPs (anterior: {old_total})")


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

    try:
        ips, stats, pending = build(cfg, fetch, load_pending())
    except ExclusionError as exc:
        log(f"[ABORTADO] nao foi possivel obter listas de exclusao: {exc}. ips.txt anterior mantido.")
        return 1

    old_total = previous_count()
    log_summary(stats, old_total)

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
        # stats.json so muda junto com o ips.txt (sem timestamps) -> sem commits desnecessarios.
        write_atomic(STATS_FILE, json.dumps(stats, indent=2, ensure_ascii=False) + "\n")
        log("ips.txt atualizado.")
    else:
        log("ips.txt sem alteracoes.")
    save_pending(pending)  # estado local (state/, nao versionado; em CI vai para a cache)
    return 0


if __name__ == "__main__":
    sys.exit(main())
