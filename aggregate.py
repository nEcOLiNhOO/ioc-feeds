#!/usr/bin/env python3
"""Agrega feeds publicos de IPs maliciosos em listas (cabecalho de comentarios #, depois um IP
por linha) com tres niveis de rigor, validadas para equilibrar fiabilidade e protecao:

  ips-strict.txt      estrito      (minimo de falsos positivos)
  ips.txt             equilibrado  (recomendado; por omissao)
  ips-aggressive.txt  agressivo    (maxima cobertura)

Pipeline (ver README, "Validacao e reducao de falsos positivos"):
  1. IPs publicos validos (sem privados/reservados/bogons/multicast...).
  2. Politica de evidencia por nivel: IPsum (n.o de listas) + confirmacao em feeds "ao vivo"
     (sem contar duas vezes a mesma origem) ou fontes trusted (Feodo, blocklist.de strongips).
  3. Exclusao de infraestrutura benigna (MISP warninglists CC0: CDNs, DNS publico, scanners de
     investigacao, vendors, sinkholes + nucleo do GitHub), com CIDR; mais exclusao por PTR de
     scanners conhecidos (DNS-over-HTTPS, best-effort, com cache).
  4. Persistencia (por nivel): IP novo espera uma execucao, exceto trusted (e, no "lite",
     IPs confirmados por >= 2 feeds).
  5. allowlist.txt remove; manual.txt acrescenta.
  6. Monitorizacao: taxa de "benignos" antes da exclusao, rotacao (adicionados/removidos) e
     tempo de vida dos IPs, em stats.json e history.csv.

Apenas biblioteca standard. Uso:
    python3 aggregate.py            # gera/atualiza as listas (+stats.json, history.csv, state/)
    python3 aggregate.py --dry-run  # nao escreve ficheiros
    python3 aggregate.py --force    # ignora as salvaguardas de variacao de tamanho

Codigos de saida: 0 = ok; 1 = abortado por salvaguarda (listas anteriores mantidas);
2 = erro de configuracao.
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
STATS_FILE = ROOT / "stats.json"
SOURCES_FILE = ROOT / "sources.json"
ALLOW_FILE = ROOT / "allowlist.txt"
MANUAL_FILE = ROOT / "manual.txt"
STATE_DIR = ROOT / "state"
STATE_FILE = STATE_DIR / "state.json"
HISTORY_FILE = ROOT / "history.csv"
HISTORY_MAX_ROWS = 1000

USER_AGENT = "ioc-feed-aggregator/3.0 (+https://github.com/nEcOLiNhOO/ioc-feeds)"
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

DEFAULT_TIERS = [{"name": "balanced", "label": "equilibrado", "file": "ips.txt", "default": True,
                  "rules": [{"ipsum_min": 5, "fresh_min": 1}], "persistence": "lite"}]
PERSISTENCE_MODES = ("full", "lite", "none")


def qualifies(level: int, fresh_count: int, rules: list) -> bool:
    return any(level >= r["ipsum_min"] and fresh_count >= r.get("fresh_min", 0) for r in rules)


def get_tiers(cfg: dict) -> list:
    tiers = cfg.get("tiers") or DEFAULT_TIERS
    seen = set()
    for t in tiers:
        if t.get("persistence", "lite") not in PERSISTENCE_MODES:
            raise SystemExit(f"persistence invalida no nivel {t.get('name')}: {t.get('persistence')}")
        if t["file"] in seen:
            raise SystemExit(f"ficheiro repetido nos niveis: {t['file']}")
        seen.add(t["file"])
    return tiers


def describe_rules(rules: list) -> str:
    parts = []
    for r in rules:
        p = f"IPsum≥{r['ipsum_min']}"
        if r.get("fresh_min", 0):
            p += f" + {r['fresh_min']} feed(s) ao vivo"
        parts.append(p)
    return " ou ".join(parts)


def make_doh_resolver(pcfg: dict):
    """Devolve resolver(ip)->str|None. '' = sem PTR (NXDOMAIN/sem resposta); None = falha (desconhecido)."""
    url = pcfg.get("doh_url", "https://cloudflare-dns.com/dns-query?name={name}&type=PTR")

    def resolve(ip):
        try:
            u = url.format(name=ip.reverse_pointer)
            for attempt in range(2):
                try:
                    req = urllib.request.Request(u, headers={"User-Agent": USER_AGENT, "accept": "application/dns-json"})
                    with urllib.request.urlopen(req, timeout=15) as r:
                        d = json.loads(r.read(200000).decode("utf-8", "replace"))
                    break
                except Exception:  # noqa: BLE001
                    if attempt == 1:
                        return None
                    time.sleep(0.5)
            if d.get("Status") not in (0, 3):
                return None
            ans = [x["data"] for x in d.get("Answer", []) if x.get("type") == 12]
            return ans[0].rstrip(".") if ans else ""
        except Exception:  # noqa: BLE001
            return None
    return resolve


def ptr_scan(candidates, cache: dict, pcfg: dict, resolver):
    """Resolve PTR (com cache) e devolve (flagged:set, novos_cache:dict, info). Best-effort."""
    pattern = re.compile(pcfg["pattern"], re.I)
    max_lookups = int(pcfg.get("max_lookups", 12000))
    max_seconds = float(pcfg.get("max_seconds", 900))
    workers = int(pcfg.get("workers", 16))
    new_cache: dict = {}
    todo = []
    for ip in candidates:
        k = str(ip)
        if k in cache:
            new_cache[k] = cache[k]
        else:
            todo.append(ip)
    todo = todo[:max_lookups]
    started = time.monotonic()
    done = failed = skipped = 0
    chunk = max(workers * 8, 1)
    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        for i in range(0, len(todo), chunk):
            if time.monotonic() - started > max_seconds:
                skipped = len(todo) - i
                break
            part = todo[i:i + chunk]
            for ip, res in zip(part, pool.map(resolver, part)):
                if res is None:
                    failed += 1
                else:
                    new_cache[str(ip)] = res
                    done += 1
    flagged = {ip for ip in candidates if pattern.search(new_cache.get(str(ip), "") or "")}
    unresolved = sum(1 for ip in candidates if str(ip) not in new_cache)
    info = {"consultas": done, "falhadas": failed, "adiadas_por_limite": skipped,
            "em_cache": len(new_cache) - done, "sem_resolucao": unresolved, "detetados": len(flagged)}
    return flagged, new_cache, info


def build(cfg: dict, fetcher=fetch, prev_state: dict | None = None, resolver=None,
          now: datetime.datetime | None = None):
    """Devolve (resultados:{nivel:[ips str]}, stats, novo_estado).
    `fetcher` e `resolver` injetaveis para testes. prev_state=None -> bootstrap (persistencia nao aplicada)."""
    tiers = get_tiers(cfg)
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    now_ts = now.timestamp()
    allow_singles, allow_nets = load_networks(ALLOW_FILE)
    manual = load_manual(MANUAL_FILE)

    trusted, scored, fresh, per_source, ok, required_failed = collect_sources(cfg, fetcher)
    excl, info_idx, ex_status = load_exclusions(cfg, fetcher)
    fresh_sets = list(fresh.values())
    fc_map = {ip: sum(1 for s in fresh_sets if ip in s) for ip in scored}

    # --- evidencia por nivel ---------------------------------------------------------
    qual: dict = {}
    rule_hits: dict = {}
    for t in tiers:
        rules = t["rules"]
        hits = [0] * len(rules)
        q = set()
        for ip, lvl in scored.items():
            fc = fc_map[ip]
            hit = False
            for i, r in enumerate(rules):
                if lvl >= r["ipsum_min"] and fc >= r.get("fresh_min", 0):
                    hits[i] += 1
                    hit = True
            if hit:
                q.add(ip)
        qual[t["name"]] = q | trusted
        rule_hits[t["name"]] = hits
    union = set().union(*qual.values())

    # --- exclusao de infraestrutura benigna (feita uma vez sobre a uniao) ----------------
    exclusion_hits = {n: 0 for n in excl}
    samples: dict = {n: [] for n in excl}
    benign: set = set()
    for ip in sorted(union, key=lambda i: (i.version, int(i))):
        matched = [n for n, idx in excl.items() if ip in idx]
        if matched:
            benign.add(ip)
            for n in matched:
                exclusion_hits[n] += 1
            if len(samples[matched[0]]) < SAMPLES_PER_LIST:
                samples[matched[0]].append(str(ip))
    exclusion_hits = {n: c for n, c in sorted(exclusion_hits.items(), key=lambda kv: (-kv[1], kv[0])) if c}
    removed_samples = [{"ip": s, "reason": n} for n in exclusion_hits for s in samples[n]][:MAX_SAMPLES]
    after_excl = union - benign

    # --- exclusao por PTR (scanners conhecidos; best-effort) --------------------------
    pcfg = cfg.get("ptr_exclusion") or {}
    ptr_flagged: set = set()
    new_ptr_cache: dict = {}
    ptr_info = {"ativo": False}
    if pcfg.get("enabled") and pcfg.get("pattern"):
        resolver = resolver or make_doh_resolver(pcfg)
        cache = (prev_state or {}).get("ptr", {})
        ordered = sorted(after_excl - trusted, key=lambda i: (i.version, int(i)))
        ptr_flagged, new_ptr_cache, pinfo = ptr_scan(ordered, cache, pcfg, resolver)
        ptr_info = {"ativo": True, **pinfo}
        ptr_samples = [{"ip": str(i), "ptr": new_ptr_cache.get(str(i), "")} for i in sorted(ptr_flagged, key=int)[:20]]
        ptr_info["exemplos"] = ptr_samples
        log(f"[ptr] consultas={pinfo['consultas']} cache={pinfo['em_cache']} falhadas={pinfo['falhadas']} "
            f"adiadas={pinfo['adiadas_por_limite']} detetados={pinfo['detetados']}")
    after_ptr = after_excl - ptr_flagged

    manual_ok = {ip for ip in manual if is_public(ip)}
    if len(manual_ok) != len(set(manual)):
        log("[aviso] manual.txt: IPs nao publicos foram ignorados")

    def allowed(ip) -> bool:
        return ip in allow_singles or any(ip in n for n in allow_nets if n.version == ip.version)

    prev_tiers = (prev_state or {}).get("tiers", {})
    results: dict = {}
    tier_stats: dict = {}
    new_tiers_state: dict = {}
    for t in tiers:
        name = t["name"]
        q = qual[name]
        kept = q & after_ptr
        mode = t.get("persistence", "lite")
        pstate = prev_tiers.get(name)
        if prev_state is None or pstate is None:
            pmode, held_back = "bootstrap", 0
            published = set(kept)
        elif mode == "none":
            pmode, held_back = "desativada", 0
            published = set(kept)
        else:
            pmode = "ativa-" + mode
            prev_pending = {ipaddress.ip_address(x) for x in pstate.get("pending", [])}

            def exempt(ip, mode=mode):
                return ip in trusted or (mode == "lite" and fc_map.get(ip, 0) >= 2)
            published = {ip for ip in kept if ip in prev_pending or exempt(ip)}
            held_back = len(kept) - len(published)
        combined = published | manual_ok
        removed_allow = {ip for ip in combined if allowed(ip)}
        final_set = combined - removed_allow
        final = sorted(final_set, key=lambda i: (i.version, int(i)))
        results[name] = [str(i) for i in final]

        # monitorizacao: rotacao e tempo de vida
        since_prev = {k: v for k, v in (pstate or {}).get("since", {}).items()}
        have_prev = pstate is not None
        since = {str(ip): since_prev.get(str(ip), now_ts) for ip in final}
        added = [k for k in since if k not in since_prev] if have_prev else None
        removed = [k for k in since_prev if k not in since] if have_prev else None
        life_n = int((pstate or {}).get("life_n", 0))
        life_sum = float((pstate or {}).get("life_sum_h", 0.0))
        if removed:
            life_n += len(removed)
            life_sum += sum((now_ts - since_prev[k]) / 3600 for k in removed)
        ages = [(now_ts - v) / 3600 for v in since.values()]
        confirmed = sum(1 for ip in final_set if ip in trusted or fc_map.get(ip, 0) >= 2)
        benign_q = len(q & benign)
        tier_stats[name] = {
            "ficheiro": t["file"],
            "descricao": describe_rules(t["rules"]),
            "regras": [{"ipsum_min": r["ipsum_min"], "fresh_min": r.get("fresh_min", 0), "ips": rule_hits[name][i]}
                       for i, r in enumerate(t["rules"])],
            "persistencia": {"modo": pmode, "retidos_1a_vez": held_back},
            "qualificados": len(q),
            "benignos_antes_da_exclusao": benign_q,
            "taxa_benignos_pre_exclusao_pct": round(100 * benign_q / len(q), 1) if q else 0.0,
            "removidos_por_ptr": len((q - benign) & ptr_flagged),
            "apos_exclusao": len(kept),
            "manual": len(manual_ok),
            "removidos_por_allowlist": len(removed_allow),
            "total": len(final),
            "confirmados": confirmed,
            "confirmados_pct": round(100 * confirmed / len(final), 1) if final else 0.0,
            "rotacao": {"adicionados": None if added is None else len(added),
                        "removidos": None if removed is None else len(removed)},
            "tempo_de_vida_h": {
                "media_atuais": round(sum(ages) / len(ages), 1) if ages else 0.0,
                "media_removidos": round(life_sum / life_n, 1) if life_n else None,
                "removidos_total": life_n},
        }
        new_tiers_state[name] = {"pending": sorted(str(i) for i in kept), "since": since,
                                 "life_n": life_n, "life_sum_h": round(life_sum, 3)}

    default = next((t for t in tiers if t.get("default")), tiers[0])
    default_final = {ipaddress.ip_address(x) for x in results[default["name"]]}
    info_overlap: dict = {}
    for n, idx in info_idx.items():
        c = sum(1 for ip in default_final if ip in idx)
        if c:
            info_overlap[n] = c
    info_overlap = dict(sorted(info_overlap.items(), key=lambda kv: (-kv[1], kv[0])))

    stats = {
        "gerado_em": now.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "nivel_por_omissao": default["name"],
        "total": len(results[default["name"]]),
        "sources_ok": ok,
        "sources_total": len(per_source),
        "required_failed": required_failed,
        "funil": {
            "ipsum_ips_publicos": len(scored),
            "trusted": len(trusted),
            "evidencia_total_uniao_dos_niveis": len(union),
            "removidos_por_exclusao": len(benign),
            "removidos_por_ptr": len(ptr_flagged),
            "apos_exclusao": len(after_ptr),
        },
        "niveis": tier_stats,
        "exclusao_por_lista": exclusion_hits,
        "exemplos_removidos": removed_samples,
        "ptr": ptr_info,
        "sobreposicao_informativa_nivel_por_omissao": info_overlap,
        "listas_exclusao_estado": {n: s for n, s in sorted(ex_status.items()) if s != "ok"},
        "listas_exclusao_usadas": len(excl),
        "sources": per_source,
    }
    new_state = {"version": 3, "updated": now_ts, "ptr": new_ptr_cache, "tiers": new_tiers_state}
    return results, stats, new_state


def count_ip_lines(text: str) -> int:
    """Conta linhas de IP, ignorando comentarios e linhas vazias."""
    return sum(1 for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))


def previous_count(path: Path) -> int:
    if not path.exists():
        return 0
    return count_ip_lines(path.read_text(encoding="utf-8"))


def load_state(path: Path = STATE_FILE) -> dict | None:
    """None se nao existir (ou for invalido) -> bootstrap."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("version") == 3:
            return data
    except (OSError, ValueError):
        pass
    return None


def save_state(state: dict, path: Path = STATE_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_atomic(path, json.dumps(state, separators=(",", ":")))


def format_header(ips: list, cfg: dict, tier: dict | None = None, now: datetime.datetime | None = None) -> str:
    """Cabecalho de comentarios (todas as linhas comecam com #)."""
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    ts = now.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    names = ", ".join(
        src["name"] for src in cfg.get("sources", []) if src.get("enabled", True) is not False
    )
    label = (tier or {}).get("label", "equilibrado")
    rules = describe_rules(tier["rules"]) if tier and tier.get("rules") else ""
    return (
        f"# Lista de IPs maliciosos (IOCs) agregada de fontes públicas - nível {label}\n"
        f"# Fontes: {names}\n"
        f"# Validação: {rules}; exclusão de infraestrutura benigna (MISP warninglists)\n"
        f"{TS_PREFIX} {ts}\n"
        f"# Total: {len(ips)} IPs\n"
    )


def render_ips_file(ips: list, cfg: dict, tier: dict | None = None, now: datetime.datetime | None = None) -> str:
    return format_header(ips, cfg, tier, now) + "".join(ip + "\n" for ip in ips)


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


def history_row(stats: dict, tiers: list) -> tuple:
    cols = ["timestamp_utc"]
    row = [stats["gerado_em"]]
    for t in tiers:
        n = t["name"]
        s = stats["niveis"][n]
        cols += [f"{n}_total", f"{n}_adicionados", f"{n}_removidos", f"{n}_benignos_pre_pct",
                 f"{n}_idade_media_h"]
        row += [s["total"], "" if s["rotacao"]["adicionados"] is None else s["rotacao"]["adicionados"],
                "" if s["rotacao"]["removidos"] is None else s["rotacao"]["removidos"],
                s["taxa_benignos_pre_exclusao_pct"], s["tempo_de_vida_h"]["media_atuais"]]
    cols.append("ptr_scanners_detetados")
    row.append(stats["funil"]["removidos_por_ptr"])
    return cols, [str(x) for x in row]


def append_history(stats: dict, tiers: list, path: Path = HISTORY_FILE) -> None:
    cols, row = history_row(stats, tiers)
    header = ",".join(cols)
    lines: list = []
    if path.exists():
        existing = path.read_text(encoding="utf-8").splitlines()
        if existing and existing[0] == header:
            lines = existing[1:]
    lines.append(",".join(row))
    lines = lines[-HISTORY_MAX_ROWS:]
    write_atomic(path, header + "\n" + "\n".join(lines) + "\n")


def log_summary(stats: dict, olds: dict) -> None:
    log("fonte                     papel    estado  brutos  validos  nao-publicos")
    for name, s in stats["sources"].items():
        st = "ok" if s["status"] == "ok" else "FALHOU"
        log(f"{name:25} {s['role']:8} {st:7} {s['raw']:6}  {s['valid']:7}  {s['dropped_non_public']:12}")
    f = stats["funil"]
    log("--- funil (uniao dos niveis) ---")
    log(f"IPsum (IPs publicos): {f['ipsum_ips_publicos']} | evidencia: {f['evidencia_total_uniao_dos_niveis']} | "
        f"exclusao: -{f['removidos_por_exclusao']} | PTR: -{f['removidos_por_ptr']} | restam {f['apos_exclusao']}")
    for n, c in list(stats["exclusao_por_lista"].items())[:10]:
        log(f"    {n}: {c}")
    for name, s in stats["niveis"].items():
        p = s["persistencia"]
        log(f"[{name}] {s['descricao']}: qualificados {s['qualificados']} (benignos pre-exclusao "
            f"{s['taxa_benignos_pre_exclusao_pct']}%) -> apos exclusao {s['apos_exclusao']} -> "
            f"persistencia {p['modo']} (retidos {p['retidos_1a_vez']}) -> TOTAL {s['total']} "
            f"(anterior {olds.get(name, 0)}; +{s['rotacao']['adicionados']} / -{s['rotacao']['removidos']})")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="nao escreve ficheiros")
    ap.add_argument("--force", action="store_true", help="ignora salvaguardas de tamanho")
    args = ap.parse_args(argv)

    try:
        cfg = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))
        tiers = get_tiers(cfg)
    except (OSError, ValueError, KeyError) as exc:
        log(f"[erro] sources.json invalido: {exc}")
        return 2

    try:
        results, stats, state = build(cfg, fetch, load_state())
    except ExclusionError as exc:
        log(f"[ABORTADO] nao foi possivel obter listas de exclusao: {exc}. Listas anteriores mantidas.")
        return 1

    olds = {t["name"]: previous_count(ROOT / t["file"]) for t in tiers}
    log_summary(stats, olds)

    for t in tiers:
        problem = check_safety(stats["niveis"][t["name"]]["total"], olds[t["name"]], stats)
        if problem and not args.force:
            log(f"[ABORTADO] nivel {t['name']}: {problem}. Listas anteriores mantidas.")
            return 1

    if args.dry_run:
        return 0

    changed = []
    for t in tiers:
        path = ROOT / t["file"]
        content = render_ips_file(results[t["name"]], cfg, t)
        old_text = path.read_text(encoding="utf-8") if path.exists() else ""
        # Ignora a linha da data: so reescreve se os IPs (ou o resto do cabecalho) mudarem.
        if content_without_timestamp(old_text) != content_without_timestamp(content):
            write_atomic(path, content)
            changed.append(t["file"])
    write_atomic(STATS_FILE, json.dumps(stats, indent=2, ensure_ascii=False) + "\n")
    append_history(stats, tiers)
    save_state(state)  # estado local (state/, nao versionado; em CI vai para a cache)
    log("listas atualizadas: " + (", ".join(changed) if changed else "nenhuma (sem alteracoes de IPs)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
