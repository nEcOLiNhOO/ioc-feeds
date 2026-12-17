#!/usr/bin/env python3
"""Agrega feeds publicos de IPs maliciosos em listas (cabecalho de comentarios #, depois um IP
por linha) com tres niveis de rigor, validadas para equilibrar fiabilidade e protecao:

  ips-strict.txt      estrito      (minimo de falsos positivos)
  ips.txt             equilibrado  (recomendado; por omissao)
  ips-aggressive.txt  agressivo    (maxima cobertura)

Pipeline (ver README, "Validacao e reducao de falsos positivos"):
  1. IPs publicos validos (sem privados/reservados/bogons/multicast...).
  2. Politica de evidencia por nivel: IPsum (n.o de listas) + confirmacao em feeds "ao vivo"
     (sem contar duas vezes a mesma origem) ou fontes trusted (blocklist.de strongips).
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
import gzip
import hashlib
import ipaddress
import json
import os
import re
import sys
import threading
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


def parse_networks(text: str) -> list:
    """Blocos CIDR de listas tipo Spamhaus DROP ('1.2.3.0/24 ; SBL123'), ignorando comentarios (# ;).
    Aceita tambem o formato JSON por linha ({"cidr": "..."})."""
    nets = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("{"):
            try:
                token = json.loads(line).get("cidr") or ""
            except ValueError:
                continue
        else:
            line = line.split("#", 1)[0].split(";", 1)[0].strip()
            if not line:
                continue
            token = line.split()[0]
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return nets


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


def index_overlaps(idx: PrefixIndex, net) -> list:
    """Partes de `net` cobertas por um PrefixIndex (intervalos colapsados e ordenados)."""
    starts, ranges = idx._starts[net.version], idx._ranges[net.version]
    lo, hi = int(net.network_address), int(net.broadcast_address)
    cls = ipaddress.IPv4Address if net.version == 4 else ipaddress.IPv6Address
    out = []
    j = bisect.bisect_right(starts, hi) - 1
    while j >= 0 and ranges[j][1] >= lo:
        out.extend(ipaddress.summarize_address_range(cls(max(ranges[j][0], lo)), cls(min(ranges[j][1], hi))))
        j -= 1
    return out


def carve_net(net, holes: list) -> list:
    """Remove `holes` de `net` (address_exclude) e devolve as sub-redes que sobram."""
    remaining = [net]
    for h in holes:
        nxt = []
        for r in remaining:
            if not r.overlaps(h):
                nxt.append(r)
            elif not r.subnet_of(h):
                nxt.extend(r.address_exclude(h))
        remaining = nxt
    return list(ipaddress.collapse_addresses(remaining))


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

def _request(url: str, extra_headers: dict | None = None):
    """GET HTTPS com retries. Devolve (status, headers_lower, bytes). 304 devolve (304, headers, b'').
    404 -> HTTPNotFound; outras falhas -> RuntimeError."""
    if not url.lower().startswith("https://"):
        raise ValueError("apenas HTTPS e permitido")
    headers = {"User-Agent": USER_AGENT, **(extra_headers or {})}
    token = os.environ.get("GITHUB_TOKEN")
    if token and urllib.parse.urlparse(url).hostname == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"
    last: Exception | None = None
    for attempt in range(1, RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                data = resp.read(MAX_BYTES + 1)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
            if len(data) > MAX_BYTES:
                raise ValueError("resposta demasiado grande")
            return 200, hdrs, data
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return 304, {k.lower(): v for k, v in exc.headers.items()}, b""
            if exc.code == 404:
                raise HTTPNotFound(url) from exc
            last = exc
        except Exception as exc:  # noqa: BLE001 - queremos continuar com outras fontes
            last = exc
        if attempt < RETRIES:
            time.sleep(2 * attempt)
    raise RuntimeError(str(last))


def fetch(url: str) -> str:
    return _request(url)[2].decode("utf-8", errors="replace")


class CachedFetcher:
    """Fetch com cache em disco e pedidos condicionais (ETag / If-Modified-Since).

    - dentro do TTL da regra (por substring do URL) nao faz pedido nenhum;
    - fora do TTL revalida com If-None-Match/If-Modified-Since (304 = reutiliza a cache);
    - se a rede falhar usa a cache ate `max_stale_hours` (com aviso); sem cache propaga o erro.
    Corpo guardado em gzip. Seguro entre threads (um ficheiro por URL)."""

    def __init__(self, cache_dir: Path, cfg: dict | None = None, requester=None, clock=time.time):
        cfg = cfg or {}
        self.dir = Path(cache_dir)
        self.rules = cfg.get("rules", [])
        self.default_ttl = float(cfg.get("default_ttl_minutes", 0))
        self.max_stale = float(cfg.get("max_stale_hours", 168)) * 3600
        self.requester = requester or _request
        self.clock = clock
        self.stats = {"rede": 0, "cache": 0, "nao_modificado": 0, "obsoleta": 0}
        self._lock = threading.Lock()
        self.dir.mkdir(parents=True, exist_ok=True)

    def _count(self, k: str) -> None:
        with self._lock:
            self.stats[k] += 1

    def ttl_for(self, url: str) -> float:
        for r in self.rules:
            if r["match"] in url:
                return float(r["ttl_minutes"]) * 60
        return self.default_ttl * 60

    def _paths(self, url: str):
        key = hashlib.sha256(url.encode()).hexdigest()[:32]
        return self.dir / f"{key}.gz", self.dir / f"{key}.json"

    def _load(self, url: str):
        body_p, meta_p = self._paths(url)
        try:
            meta = json.loads(meta_p.read_text())
            text = gzip.decompress(body_p.read_bytes()).decode("utf-8", errors="replace")
            return meta, text
        except (OSError, ValueError, EOFError):
            return None, None

    def _save(self, url: str, data: bytes, meta: dict) -> None:
        body_p, meta_p = self._paths(url)
        write_bytes_atomic(body_p, gzip.compress(data, 6))
        write_bytes_atomic(meta_p, json.dumps(meta).encode())

    def __call__(self, url: str) -> str:
        meta, text = self._load(url)
        now = self.clock()
        if meta is not None:
            age = now - float(meta.get("fetched_at", 0))
            if age < self.ttl_for(url):
                self._count("cache")
                return text
        headers = {}
        if meta is not None:
            if meta.get("etag"):
                headers["If-None-Match"] = meta["etag"]
            if meta.get("last_modified"):
                headers["If-Modified-Since"] = meta["last_modified"]
        try:
            status, hdrs, data = self.requester(url, headers)
        except HTTPNotFound:
            raise
        except Exception as exc:  # noqa: BLE001
            if meta is not None and now - float(meta.get("fetched_at", 0)) <= self.max_stale:
                log(f"[aviso] {url}: {exc}; a usar cache antiga")
                self._count("obsoleta")
                return text
            raise
        if status == 304 and meta is not None:
            meta["fetched_at"] = now
            write_bytes_atomic(self._paths(url)[1], json.dumps(meta).encode())
            self._count("nao_modificado")
            return text
        self._save(url, data, {"etag": hdrs.get("etag"), "last_modified": hdrs.get("last-modified"),
                               "fetched_at": now})
        self._count("rede")
        return data.decode("utf-8", errors="replace")


def write_bytes_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


# --------------------------------------------------------------------------- sources

def collect_sources(cfg: dict, fetcher):
    """Descarrega as fontes de IPs. Devolve (trusted:set, scored:dict, fresh:{nome:set}, info, ok, required_failed,
    trusted_by:{nome:set}, networks:{nome:PrefixIndex}, retired:{nome:set|None}).

    role "network" (ex.: Spamhaus DROP): lista de blocos CIDR. NUNCA e expandida para IPs nem publicada; serve
    so como voto de confirmacao (como um feed "fresh") para IPs que o IPsum ja reporta."""
    trusted: set = set()
    trusted_by: dict = {}
    networks: dict = {}
    retired: dict = {}
    scored: dict = {}
    fresh: dict = {}
    per_source: dict = {}
    ok = 0
    required_failed: list = []

    for src in cfg["sources"]:
        name, role = src["name"], src["role"]
        if src.get("enabled", True) is False:
            # Fonte desligada: nao conta para nada. Se tiver "retired", os seus IPs sao descarregados
            # apenas para a revalidacao imediata (ver build(): revalidacao_imediata).
            retired[name] = None
            continue
        if role not in ("trusted", "scored", "fresh", "network"):
            raise SystemExit(f"role invalido na fonte {name}: {role}")
        info = {"role": role, "status": "ok", "raw": 0, "valid": 0, "dropped_non_public": 0}
        try:
            text = fetcher(src["url"])

            def check_age():
                if src.get("max_age_hours") and src.get("age_header_regex"):
                    age = header_age_hours(text, src["age_header_regex"])
                    info["age_hours"] = None if age is None else round(age, 1)
                    if age is None:
                        raise RuntimeError("sem data no cabecalho; nao da para validar o frescor")
                    if age > float(src["max_age_hours"]):
                        raise RuntimeError(f"lista desatualizada ({age:.0f} h > {src['max_age_hours']} h)")

            if role == "network":
                nets = parse_networks(text)
                info["raw"] = len(nets)
                if len(nets) < int(src.get("min_entries", 0)):
                    raise RuntimeError(f"so {len(nets)} blocos (minimo {src['min_entries']}); lista ignorada")
                check_age()
                public = [n for n in nets if is_public(n.network_address) and is_public(n.broadcast_address)]
                info["valid"] = len(public)
                info["dropped_non_public"] = len(nets) - len(public)
                networks[name] = PrefixIndex(public)
                networks[name].blocks = public  # blocos originais (para publicar redes por nivel)
            elif role == "scored":
                parsed = parse_scored(text)
                info["raw"] = len(parsed)
                if len(parsed) < int(src.get("min_entries", 0)):
                    raise RuntimeError(f"so {len(parsed)} entradas (minimo {src['min_entries']}); lista ignorada")
                check_age()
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
                    trusted_by[name] = valid
                else:
                    fresh[name] = valid
            ok += 1
        except Exception as exc:  # noqa: BLE001
            info["status"] = f"falhou: {exc}"
            log(f"[erro] fonte {name}: {exc}")
            if src.get("required"):
                required_failed.append(name)
        per_source[name] = info
    # Fontes desligadas marcadas "retired": descarrega so para saber que IPs eram seus (revalidacao imediata).
    for src in cfg["sources"]:
        name = src["name"]
        if src.get("enabled", True) is not False or not src.get("retired") or name not in retired:
            continue
        info = {"role": src["role"], "status": "desativada", "raw": 0, "valid": 0, "dropped_non_public": 0}
        if src["role"] not in ("trusted", "fresh"):
            info["status"] = "desativada (retired ignorado: so fontes trusted/fresh)"
            per_source[name] = info
            continue
        try:
            ips, _ = parse_lines(fetcher(src["url"]))
            retired[name] = {ip for ip in ips if is_public(ip)}
            info["raw"] = len(ips)
            info["valid"] = len(retired[name])
        except Exception as exc:  # noqa: BLE001 - best-effort: sem a lista, nada e revalidado
            info["status"] = f"desativada (retired: nao foi possivel obter a lista: {exc})"
            log(f"[aviso] fonte desativada {name}: {exc}")
        per_source[name] = info
    return trusted, scored, fresh, per_source, ok, required_failed, trusted_by, networks, retired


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

FP_FILE = ROOT / "falsos-positivos.txt"
REMOVALS_FILE = ROOT / "removals.csv"
STATE_HISTORY_FILE = STATE_DIR / "history.csv"
HTTP_CACHE_DIR = STATE_DIR / "http"
STATE_VERSION = 4
DEFAULT_GRACE_H = 12      # tolerancia por omissao (horas REAIS sem evidencia atual)
LEGACY_TS_MIN = 1e9       # listed[ip][1] < isto -> formato antigo [since, n.o de execucoes sem evidencia]
REMOVALS_MAX_ROWS = 5000
PTR_TTL_DAYS = 14
PTR_FAIL_BACKOFF_H = 24
DEFAULT_COOLDOWN_H = {"expirou": 24, "exclusao": 72, "ptr": 168}
DEFAULT_OVERRIDE = {"ipsum_min": 6, "fresh_min": 2}

DEFAULT_TIERS = [{"name": "balanced", "label": "equilibrado", "file": "ips.txt", "default": True,
                  "rules": [{"ipsum_min": 5, "fresh_min": 1}], "persistence": "lite"}]
PERSISTENCE_MODES = ("full", "lite", "none")


def qualifies(level: int, fresh_count: int, rules: list) -> bool:
    return any(level >= r["ipsum_min"] and fresh_count >= r.get("fresh_min", 0) for r in rules)


def get_tiers(cfg: dict) -> list:
    tiers = cfg.get("tiers") or DEFAULT_TIERS
    seen = set()
    for t in tiers:
        mode = t.get("persistence", "lite")
        if mode not in PERSISTENCE_MODES:
            raise SystemExit(f"persistence invalida no nivel {t.get('name')}: {mode}")
        if t["file"] in seen:
            raise SystemExit(f"ficheiro repetido nos niveis: {t['file']}")
        seen.add(t["file"])
        if "min_runs" in t and (not isinstance(t["min_runs"], int) or t["min_runs"] < 1):
            raise SystemExit(f"min_runs invalido no nivel {t.get('name')}: {t['min_runs']}")
        gh = t.get("grace_hours")
        if "grace_hours" in t and (isinstance(gh, bool) or not isinstance(gh, (int, float)) or gh <= 0):
            raise SystemExit(f"grace_hours invalido no nivel {t.get('name')}: {gh}")
    return tiers


def tier_params(t: dict) -> tuple:
    """(modo, min_runs, grace_hours)"""
    mode = t.get("persistence", "lite")
    min_runs = 1 if mode == "none" else int(t.get("min_runs", 2))
    return mode, min_runs, float(t.get("grace_hours", DEFAULT_GRACE_H))


def describe_rules(rules: list) -> str:
    parts = []
    for r in rules:
        p = f"IPsum≥{r['ipsum_min']}"
        if r.get("fresh_min", 0):
            p += f" + {r['fresh_min']} feed(s) ao vivo"
        parts.append(p)
    return " ou ".join(parts)


def net_index(singles, nets) -> PrefixIndex:
    allnets = list(nets) + [ipaddress.ip_network(ip) for ip in singles]
    return PrefixIndex(allnets)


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


def ptr_scan(candidates, cache: dict, fails: dict, pcfg: dict, resolver, now_ts: float):
    """Resolve PTR com cache (TTL) e backoff de falhas. Devolve (flagged, cache_novo, fails_novo, info).
    cache: {ip: [nome, ts]}; fails: {ip: ts}. Best-effort."""
    pattern = re.compile(pcfg["pattern"], re.I)
    max_lookups = int(pcfg.get("max_lookups", 4000))
    max_seconds = float(pcfg.get("max_seconds", 600))
    workers = int(pcfg.get("workers", 16))
    ttl = float(pcfg.get("ttl_days", PTR_TTL_DAYS)) * 86400
    backoff = float(pcfg.get("fail_backoff_hours", PTR_FAIL_BACKOFF_H)) * 3600
    new_cache: dict = {}
    new_fails: dict = {}
    todo = []
    waiting = 0
    fresh_hits = 0
    for ip in candidates:
        k = str(ip)
        ent = cache.get(k)
        if ent is not None:
            new_cache[k] = ent                      # mantem ate ser renovada
        if ent is not None and now_ts - ent[1] < ttl:
            fresh_hits += 1
            continue
        if k in fails and now_ts - fails[k] < backoff:
            new_fails[k] = fails[k]
            waiting += 1
            continue
        todo.append(ip)
    # as mais antigas/novas primeiro: sem cache antes de renovacoes
    todo.sort(key=lambda i: (str(i) in new_cache, ))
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
                    new_fails[str(ip)] = now_ts
                else:
                    new_cache[str(ip)] = [res, now_ts]
                    done += 1
    # entradas fora dos candidatos: mantem so enquanto dentro do TTL
    for k, ent in cache.items():
        if k not in new_cache and now_ts - ent[1] < ttl:
            new_cache[k] = ent
    flagged = {ip for ip in candidates if pattern.search((new_cache.get(str(ip)) or ["", 0])[0] or "")}
    unresolved = sum(1 for ip in candidates if str(ip) not in new_cache)
    info = {"consultas": done, "falhadas": failed, "adiadas_por_limite": skipped,
            "em_espera_apos_falha": waiting, "em_cache": fresh_hits,
            "sem_resolucao": unresolved, "detetados": len(flagged)}
    return flagged, new_cache, new_fails, info


def kind_of(reason: str) -> str:
    return reason.split(":", 1)[0]


def tier_networks(cfg: dict, tiers: list, results: dict, networks: dict, guards: list, tier_stats: dict) -> dict:
    """Blocos CIDR das listas "network" (Spamhaus DROP) a publicar em cada nivel.

    Mesma regra das listas de IPs: um bloco nunca qualifica sozinho. Entra num nivel se esse nivel ja lista
    pelo menos um IP dentro do bloco (IP que cumpriu as regras do nivel, a exclusao, a persistencia, etc.).
    O aninhamento estrito ⊂ equilibrado ⊂ agressivo herda-se dos IPs. allowlist, falsos-positivos e listas de
    exclusao sao recortados do bloco (a parte coberta nunca e publicada). Devolve {nivel: [cidr str]}."""
    ncfg = cfg.get("nets") or {}
    out = {t["name"]: [] for t in tiers}
    if not ncfg.get("enabled", False):
        return out
    max_v4, max_v6 = ncfg.get("max_prefix_v4", 8), ncfg.get("max_prefix_v6", 19)
    blocks = set()
    for idx in networks.values():
        for b in getattr(idx, "blocks", []):
            if b.prefixlen >= (max_v4 if b.version == 4 else max_v6):
                blocks.add(b)
    by_ver = {4: sorted((b for b in blocks if b.version == 4), key=lambda b: int(b.network_address)),
              6: sorted((b for b in blocks if b.version == 6), key=lambda b: int(b.network_address))}
    starts = {v: [int(b.network_address) for b in lst] for v, lst in by_ver.items()}

    span = {v: max((b.num_addresses for b in lst), default=0) for v, lst in by_ver.items()}

    def containing(ip) -> list:
        """Blocos que contem o IP: candidatos com inicio <= IP e a menos de um bloco maximo de distancia."""
        lst, st, x = by_ver[ip.version], starts[ip.version], int(ip)
        i = bisect.bisect_right(st, x) - 1
        found = []
        while i >= 0 and st[i] > x - span[ip.version]:
            if ip in lst[i]:
                found.append(lst[i])
            i -= 1
        return found

    carved_cache: dict = {}
    for t in tiers:
        active = set()
        for ip_s in results[t["name"]]:
            active.update(containing(ipaddress.ip_address(ip_s)))
        lines, n_carved = set(), 0
        for b in active:
            if b not in carved_cache:
                holes = [h for g in guards for h in index_overlaps(g, b)]
                carved_cache[b] = (carve_net(b, holes) if holes else [b], bool(holes))
            parts, was_carved = carved_cache[b]
            lines.update(parts)
            n_carved += was_carved
        out[t["name"]] = [str(n) for n in sorted(lines, key=lambda n: (n.version, int(n.network_address), n.prefixlen))]
        tier_stats[t["name"]]["redes"] = {"blocos_ativos": len(active), "blocos_recortados": n_carved,
                                          "linhas": len(out[t["name"]]),
                                          "enderecos_ipv4": sum(n.num_addresses for n in lines if n.version == 4)}
    return out


def build(cfg: dict, fetcher=fetch, prev_state: dict | None = None, resolver=None,
          now: datetime.datetime | None = None):
    """Devolve (resultados:{nivel:[ips str]}, stats, novo_estado). stats['_removals'] tem as remocoes.
    `fetcher` e `resolver` injetaveis para testes. prev_state=None -> bootstrap (persistencia nao aplicada).

    Por IP listado, em cada execucao: remocao IMEDIATA se cair numa lista de exclusao, PTR de scanner,
    falsos-positivos.txt ou allowlist; sem evidencia atual -> histerese medida em HORAS REAIS (grace_hours,
    desde a ultima vez com evidencia, independentemente de quantas execucoes houve) e depois expira. IPs removidos ficam em cooldown (nao voltam sem evidencia forte)."""
    tiers = get_tiers(cfg)
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    now_ts = now.timestamp()
    allow_idx = net_index(*load_networks(ALLOW_FILE))
    fp_singles, fp_nets = load_networks(FP_FILE)
    fp_idx = net_index(fp_singles, fp_nets)
    manual = load_manual(MANUAL_FILE)
    cd_cfg = cfg.get("cooldown", {})
    cooldown_h = {**DEFAULT_COOLDOWN_H, **cd_cfg.get("hours", {})}
    override = {**DEFAULT_OVERRIDE, **cd_cfg.get("override", {})}

    trusted, scored, fresh, per_source, ok, required_failed, trusted_by, networks, retired = collect_sources(cfg, fetcher)
    excl, info_idx, ex_status = load_exclusions(cfg, fetcher)
    # Votos de confirmacao ao vivo: feeds "fresh" (IP exato) + listas "network" (IP dentro de um bloco CIDR, ex.:
    # Spamhaus DROP). So contam para IPs que o IPsum ja reporta: um bloco DROP sozinho nunca qualifica um IP.
    fresh_sets = list(fresh.values()) + list(networks.values())
    fc_map = {ip: sum(1 for s in fresh_sets if ip in s) for ip in scored}

    prev_tiers = (prev_state or {}).get("tiers", {})

    def prev_listed_of(name):
        return {ipaddress.ip_address(k): v for k, v in prev_tiers.get(name, {}).get("listed", {}).items()}
    prev_listed = {t["name"]: prev_listed_of(t["name"]) for t in tiers}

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
    all_listed = set().union(*prev_listed.values()) if prev_listed else set()

    # --- exclusao de infraestrutura benigna: candidatos + IPs ja listados (revalidacao) ----
    exclusion_hits = {n: 0 for n in excl}
    samples: dict = {n: [] for n in excl}
    benign_by: dict = {}
    for ip in sorted(union | all_listed, key=lambda i: (i.version, int(i))):
        matched = [n for n, idx in excl.items() if ip in idx]
        if matched:
            benign_by[ip] = matched[0]
            if ip in union:
                for n in matched:
                    exclusion_hits[n] += 1
                if len(samples[matched[0]]) < SAMPLES_PER_LIST:
                    samples[matched[0]].append(str(ip))
    benign = set(benign_by)
    exclusion_hits = {n: c for n, c in sorted(exclusion_hits.items(), key=lambda kv: (-kv[1], kv[0])) if c}
    removed_samples = [{"ip": s, "reason": n} for n in exclusion_hits for s in samples[n]][:MAX_SAMPLES]
    benign_union = benign & union

    # --- revalidacao imediata de IPs de fontes desligadas ("retired") -------------------------
    # Um IP listado que pertence a uma fonte desligada e que NAO qualifica hoje com as fontes restantes
    # (em nenhum nivel) perde a tolerancia: sai nesta execucao ("fonte-retirada:<fonte>"), sem esperar
    # grace_hours. Perde tambem a isencao de PTR das fontes trusted. IPs que outras fontes ainda
    # qualificam (com as regras normais, persistencia e exclusoes) mantem-se.
    recheck: set = set()
    recheck_src: dict = {}
    for rname, rset in retired.items():
        for ip in (rset or set()):
            if ip in all_listed and all(ip not in qual[t["name"]] for t in tiers):
                recheck.add(ip)
                recheck_src.setdefault(ip, rname)
    if retired:
        log(f"[fontes] desativadas: {', '.join(sorted(retired))}; IPs listados a revalidar ja: {len(recheck)}")

    # --- exclusao por PTR (scanners que as warninglists nao conhecem; best-effort) ----------
    pcfg = cfg.get("ptr_exclusion") or {}
    ptr_flagged: set = set()
    ptr_name: dict = {}
    new_ptr_cache: dict = {}
    new_ptr_fails: dict = {}
    ptr_info = {"ativo": False}
    if pcfg.get("enabled") and pcfg.get("pattern"):
        resolver = resolver or make_doh_resolver(pcfg)
        cache = {}
        for k, v in (prev_state or {}).get("ptr", {}).items():
            cache[k] = v if isinstance(v, list) else [v, now_ts]
        fails = (prev_state or {}).get("ptr_fail", {})
        cands = sorted((((union | all_listed) - benign) - trusted) | recheck, key=lambda i: (i.version, int(i)))
        ptr_flagged, new_ptr_cache, new_ptr_fails, pinfo = ptr_scan(cands, cache, fails, pcfg, resolver, now_ts)
        ptr_name = {ip: new_ptr_cache[str(ip)][0] for ip in ptr_flagged}
        ptr_info = {"ativo": True, **pinfo,
                    "exemplos": [{"ip": str(i), "ptr": ptr_name[i]} for i in sorted(ptr_flagged, key=int)[:20]]}
        log(f"[ptr] consultas={pinfo['consultas']} falhadas={pinfo['falhadas']} em_espera={pinfo['em_espera_apos_falha']} "
            f"adiadas={pinfo['adiadas_por_limite']} detetados={pinfo['detetados']}")

    manual_ok = {ip for ip in manual if is_public(ip)}
    if len(manual_ok) != len(set(manual)):
        log("[aviso] manual.txt: IPs nao publicos foram ignorados")

    def strong(ip) -> bool:
        return ip in trusted or (scored.get(ip, 0) >= override["ipsum_min"]
                                 and fc_map.get(ip, 0) >= override["fresh_min"])

    results: dict = {}
    tier_stats: dict = {}
    new_tiers_state: dict = {}
    all_removals: list = []
    for t in tiers:
        name = t["name"]
        q = qual[name]
        mode, min_runs, grace_h = tier_params(t)
        grace_s = grace_h * 3600
        grace_label = f"{grace_h:g}h"
        pstate = prev_tiers.get(name)
        bootstrap = prev_state is None or pstate is None
        kept = {ip for ip in q if ip not in benign and ip not in ptr_flagged}   # evidencia + validacao
        cool = {ipaddress.ip_address(k): v for k, v in (pstate or {}).get("cool", {}).items() if v[0] > now_ts}
        eligible = {ip for ip in kept if ip not in fp_idx and ip not in allow_idx
                    and not (ip in cool and not strong(ip))}
        prev_l = prev_listed[name]
        listed: dict = {}
        removals: list = []
        life_n = int((pstate or {}).get("life_n", 0))
        life_sum = float((pstate or {}).get("life_sum_h", 0.0))
        for ip, (since, last_ev) in prev_l.items():
            if last_ev < LEGACY_TS_MIN:
                # Estado antigo [since, execucoes_sem_evidencia]. miss==0 -> teve evidencia na execucao
                # anterior (usa a hora dessa execucao; senao agora). miss>0 -> nao sabemos quando foi a
                # ultima evidencia (execucoes esparsas): conta como fora da tolerancia, expira ja se
                # continuar sem evidencia (migracao unica).
                last_ev = (prev_state or {}).get("updated", now_ts) if last_ev == 0 else 0.0
            reason = None
            cool_kind = None
            if ip in fp_idx:
                reason = "falso-positivo-reportado"
            elif ip in allow_idx:
                reason = "allowlist"
            elif ip in benign:
                reason, cool_kind = f"exclusao:{benign_by[ip]}", "exclusao"
            elif ip in ptr_flagged:
                reason, cool_kind = f"ptr:{ptr_name.get(ip, '')}", "ptr"
            elif ip in eligible or ip in kept:
                listed[ip] = [since, now_ts]
            elif ip in recheck:
                reason = f"fonte-retirada:{recheck_src[ip]}"
            elif now_ts - last_ev > grace_s:
                reason, cool_kind = f"expirou:sem-evidencia-{grace_label}", "expirou"
            else:
                listed[ip] = [since, last_ev]
            if reason is not None:
                hours = round((now_ts - since) / 3600, 1)
                removals.append({"nivel": name, "ip": str(ip), "motivo": reason, "horas_listado": hours})
                life_n += 1
                life_sum += hours
                if cool_kind:
                    cool[ip] = [now_ts + cooldown_h[cool_kind] * 3600, reason]
        prev_streak = {ipaddress.ip_address(k): v for k, v in (pstate or {}).get("streak", {}).items()}
        streak: dict = {}
        for ip in sorted(eligible - set(listed), key=lambda i: (i.version, int(i))):
            n = prev_streak.get(ip, 0) + 1
            exempt = ip in trusted or (mode == "lite" and fc_map.get(ip, 0) >= 2)
            if bootstrap or mode == "none" or n >= min_runs or exempt:
                listed[ip] = [now_ts, now_ts]
            else:
                streak[ip] = n
        listed_set = set(listed)
        combined = listed_set | manual_ok
        manual_blocked = {ip for ip in manual_ok if ip in fp_idx or ip in allow_idx}
        final_set = combined - manual_blocked
        final = sorted(final_set, key=lambda i: (i.version, int(i)))
        results[name] = [str(i) for i in final]
        allow_hit = {ip for ip in (kept | set(prev_l) | manual_ok) if ip in allow_idx}
        fp_hit = {ip for ip in (kept | set(prev_l) | manual_ok) if ip in fp_idx}

        added = [ip for ip in listed_set if ip not in prev_l] if not bootstrap else None
        removed_n = len([r for r in removals]) if not bootstrap else None
        ages = [(now_ts - v[0]) / 3600 for v in listed.values()]
        confirmed = sum(1 for ip in final_set if ip in trusted or fc_map.get(ip, 0) >= 2)
        benign_q = len(q & benign)
        by_kind: dict = {}
        for r in removals:
            by_kind[kind_of(r["motivo"])] = by_kind.get(kind_of(r["motivo"]), 0) + 1
        tier_stats[name] = {
            "ficheiro": t["file"],
            "descricao": describe_rules(t["rules"]),
            "regras": [{"ipsum_min": r["ipsum_min"], "fresh_min": r.get("fresh_min", 0), "ips": rule_hits[name][i]}
                       for i, r in enumerate(t["rules"])],
            "persistencia": {"modo": "bootstrap" if bootstrap else ("desativada" if mode == "none" else f"ativa-{mode}"),
                             "execucoes_minimas": min_runs, "tolerancia_horas": grace_h,
                             "retidos_1a_vez": len(streak)},
            "qualificados": len(q),
            "benignos_antes_da_exclusao": benign_q,
            "taxa_benignos_pre_exclusao_pct": round(100 * benign_q / len(q), 1) if q else 0.0,
            "removidos_por_ptr": len((q - benign) & ptr_flagged),
            "apos_exclusao": len(kept),
            "elegiveis": len(eligible),
            "em_tolerancia": sum(1 for v in listed.values() if v[1] < now_ts),
            "em_cooldown": len(cool),
            "evidencia_anterior": (pstate or {}).get("evidencia_n"),
            "manual": len(manual_ok),
            "removidos_por_allowlist": len(allow_hit),
            "removidos_por_falso_positivo": len(fp_hit),
            "total": len(final),
            "confirmados": confirmed,
            "confirmados_pct": round(100 * confirmed / len(final), 1) if final else 0.0,
            "rotacao": {"adicionados": None if added is None else len(added), "removidos": removed_n},
            "remocoes_por_motivo": by_kind,
            "tempo_de_vida_h": {
                "media_atuais": round(sum(ages) / len(ages), 1) if ages else 0.0,
                "media_removidos": round(life_sum / life_n, 1) if life_n else None,
                "removidos_total": life_n},
        }
        all_removals.extend(removals)
        new_tiers_state[name] = {
            "listed": {str(ip): v for ip, v in listed.items()},
            "streak": {str(ip): n for ip, n in streak.items()},
            "cool": {str(ip): v for ip, v in cool.items()},
            "life_n": life_n, "life_sum_h": round(life_sum, 3),
            "evidencia_n": len(kept)}

    # --- aninhamento garantido: estrito subset equilibrado subset agressivo ---------------------
    # Os niveis estao por ordem do mais estrito ao mais lato em sources.json. Um nivel mais lato tem de
    # conter todos os IPs do nivel anterior; se um IP ficou de fora so por cooldown proprio, persistencia
    # ou tolerancia desse nivel, e herdado (conta como listado e com evidencia). falsos-positivos.txt e
    # allowlist aplicam-se a todos os niveis (logo nunca estao no nivel mais estrito); exclusao/PTR
    # tambem sao globais.
    keyf = lambda i: (i.version, int(i))  # noqa: E731
    for i in range(1, len(tiers)):
        prev_name, name = tiers[i - 1]["name"], tiers[i]["name"]
        prev_final = {ipaddress.ip_address(x) for x in results[prev_name]}
        cur_final = {ipaddress.ip_address(x) for x in results[name]}
        inherited = prev_final - cur_final
        inherited = {ip for ip in inherited if ip not in fp_idx and ip not in allow_idx}
        ts = new_tiers_state[name]
        st_stats = tier_stats[name]
        was_removal: set = set()
        if inherited:
            for ip in inherited:
                ent = ts["listed"].get(str(ip))
                since = ent[0] if ent else now_ts
                ts["listed"][str(ip)] = [since, now_ts]
                ts["streak"].pop(str(ip), None)
                ts["cool"].pop(str(ip), None)
            inh_str = {str(ip) for ip in inherited}
            keep_rem = []
            for r in all_removals:
                if r["nivel"] == name and r["ip"] in inh_str:
                    was_removal.add(r["ip"])
                    continue
                keep_rem.append(r)
            all_removals = keep_rem
            if was_removal:
                by_kind = {}
                for r in all_removals:
                    if r["nivel"] == name:
                        by_kind[kind_of(r["motivo"])] = by_kind.get(kind_of(r["motivo"]), 0) + 1
                st_stats["remocoes_por_motivo"] = by_kind
            if was_removal and st_stats["rotacao"]["removidos"] is not None:
                st_stats["rotacao"]["removidos"] -= len(was_removal)
        results[name] = [str(x) for x in sorted(cur_final | inherited, key=keyf)]
        st_stats["herdados_de_nivel_mais_estrito"] = len(inherited)
        if inherited and st_stats["rotacao"]["adicionados"] is not None:
            prev_looser = prev_tiers.get(name, {}).get("listed", {})
            st_stats["rotacao"]["adicionados"] += len({ip for ip in inherited if str(ip) not in prev_looser})
        st_stats["total"] = len(results[name])
        st_stats["em_cooldown"] = len(ts["cool"])

    tier_nets = tier_networks(cfg, tiers, results, networks, [allow_idx, fp_idx, *excl.values()], tier_stats)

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
            "removidos_por_exclusao": len(benign_union),
            "removidos_por_ptr": len(ptr_flagged & union),
            "apos_exclusao": len(union - benign - ptr_flagged),
        },
        "niveis": tier_stats,
        "falsos_positivos": {"entradas_no_ficheiro": len(fp_singles) + len(fp_nets)},
        "remocoes_desta_execucao": all_removals[:200],
        "exclusao_por_lista": exclusion_hits,
        "exemplos_removidos": removed_samples,
        "ptr": ptr_info,
        "sobreposicao_informativa_nivel_por_omissao": info_overlap,
        "listas_exclusao_estado": {n: s for n, s in sorted(ex_status.items()) if s != "ok"},
        "listas_exclusao_usadas": len(excl),
        "sources": per_source,
        "_removals": all_removals,
    }
    new_state = {"version": STATE_VERSION, "updated": now_ts, "ptr": new_ptr_cache, "ptr_fail": new_ptr_fails,
                 "tiers": new_tiers_state}

    # --- detalhes por IP (ioc-details.csv, informativo): 1 linha por IP do nivel mais lato -----------
    def sources_of(ip) -> list:
        out = [n for n, sset in trusted_by.items() if ip in sset]
        if ip in scored:
            out.append(ipsum_name)
        out.extend(n for n, sset in fresh.items() if ip in sset)
        out.extend(n for n, idx in networks.items() if ip in idx)
        if ip in manual_ok:
            out.append("manual")
        return out
    ipsum_name = next((src["name"] for src in cfg["sources"] if src["role"] == "scored"), "ipsum")
    tier_sets = [(t["name"], set(results[t["name"]])) for t in tiers]
    details = []
    for ip_s in results[tiers[-1]["name"]]:
        ip = ipaddress.ip_address(ip_s)
        strictest = next(n for n, sset in tier_sets if ip_s in sset)
        ents = [ts["listed"][ip_s] for ts in new_tiers_state.values() if ip_s in ts["listed"]]
        details.append({
            "ip": ip_s, "tier": strictest, "sources": sources_of(ip),
            "ipsum_score": scored.get(ip),
            "first_seen": min(e[0] for e in ents) if ents else None,
            "last_evidence": max(e[1] for e in ents) if ents else None,
        })
    stats["_details"] = details
    stats["_nets"] = tier_nets
    return results, stats, new_state


def count_ip_lines(text: str) -> int:
    """Conta linhas de IP, ignorando comentarios e linhas vazias."""
    return sum(1 for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#"))


def previous_count(path: Path) -> int:
    """N.o de IPs individuais do ficheiro anterior (as redes CIDR do modo "inline" nao contam)."""
    if not path.exists():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines()
               if line.strip() and not line.lstrip().startswith("#") and "/" not in line)


def migrate_v3(data: dict) -> dict:
    """Estado v3 (since/pending) -> v4 (listed/streak/cool)."""
    now_ts = data.get("updated", time.time())
    tiers = {}
    for name, t in data.get("tiers", {}).items():
        since = t.get("since", {})
        pending = t.get("pending", [])
        tiers[name] = {"listed": {ip: [ts, 0] for ip, ts in since.items()},
                       "streak": {ip: 1 for ip in pending if ip not in since},
                       "cool": {}, "life_n": t.get("life_n", 0), "life_sum_h": t.get("life_sum_h", 0.0)}
    return {"version": STATE_VERSION, "updated": now_ts,
            "ptr": {k: [v, now_ts] for k, v in data.get("ptr", {}).items()}, "ptr_fail": {}, "tiers": tiers}


def load_state(path: Path = STATE_FILE) -> dict | None:
    """None se nao existir (ou for invalido) -> bootstrap."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(data, dict):
        if data.get("version") == STATE_VERSION:
            return data
        if data.get("version") == 3:
            return migrate_v3(data)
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


def render_ips_file(ips: list, cfg: dict, tier: dict | None = None, now: datetime.datetime | None = None,
                    nets: list | None = None) -> str:
    """Cabecalho + IPs; com `nets` (modo "inline"), as redes CIDR do DROP seguem-se aos IPs."""
    head = format_header(ips, cfg, tier, now)
    if nets:
        head += (f"# Redes: {len(nets)} blocos CIDR do Spamhaus DROP com pelo menos um IP deste nível "
                 "((c) The Spamhaus Project SLU)\n")
    return head + "".join(ip + "\n" for ip in ips) + "".join(n + "\n" for n in (nets or []))


def render_nets_file(nets: list, cfg: dict, tier: dict, now: datetime.datetime | None = None) -> str:
    """Ficheiro so de redes (modo "files"): mesmo cabecalho, uma rede CIDR por linha."""
    head = format_header([], cfg, tier, now).replace("# Lista de IPs maliciosos", "# Redes CIDR maliciosas")
    head = re.sub(r"^# Total: .*$", f"# Total: {len(nets)} redes (Spamhaus DROP com pelo menos um IP deste nível; "
                  "(c) The Spamhaus Project SLU)", head, flags=re.M)
    return head + "".join(n + "\n" for n in nets)


def nets_file_for(tier: dict) -> str:
    """ips.txt -> nets.txt, ips-strict.txt -> nets-strict.txt (ou o campo `nets_file` do nivel)."""
    return tier.get("nets_file") or re.sub(r"^ips", "nets", tier["file"])


DETAILS_FILE = ROOT / "ioc-details.csv"
DETAILS_COLS = ("ip", "tier", "sources", "ipsum_score", "first_seen", "last_evidence")


def iso_utc(ts: float | None) -> str:
    if ts is None:
        return ""
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def render_details_csv(rows: list) -> str:
    """CSV informativo (RFC 4180, sem comentarios): ip,tier,sources,ipsum_score,first_seen,last_evidence.
    sources separadas por ';'; datas em UTC ISO 8601; campos vazios quando nao se aplicam."""
    out = [",".join(DETAILS_COLS)]
    for r in rows:
        score = "" if r.get("ipsum_score") is None else str(r["ipsum_score"])
        out.append(",".join([r["ip"], r["tier"], ";".join(r["sources"]), score,
                             iso_utc(r.get("first_seen")), iso_utc(r.get("last_evidence"))]))
    return "\n".join(out) + "\n"


def content_without_timestamp(text: str) -> str:
    """Conteudo do ficheiro sem a linha da data, para detetar se os IPs (ou o resto do cabecalho) mudaram."""
    kept = [line for line in text.splitlines() if not line.startswith(TS_PREFIX)]
    return "\n".join(kept) + ("\n" if kept else "")


def check_safety(new_total: int, old_total: int, stats: dict, tier_stats: dict | None = None) -> str | None:
    """Salvaguardas contra falhas de fontes. `tier_stats` (stats do nivel) permite distinguir quedas por
    politica de quedas por falha: as expiracoes por tolerancia (sem evidencia ha > grace_hours) sao uma
    decisao da politica, nao um sintoma de falha, e nao contam para a queda; em vez disso verifica-se que a
    evidencia atual (IPs que cumprem a politica) nao caiu > MAX_DROP face a execucao anterior."""
    expired = 0
    if tier_stats:
        expired = int(tier_stats.get("remocoes_por_motivo", {}).get("expirou", 0))
    if stats.get("required_failed"):
        return f"fonte(s) obrigatoria(s) em falha: {', '.join(stats['required_failed'])}"
    if stats["sources_ok"] < MIN_SOURCES_OK:
        return f"apenas {stats['sources_ok']} fontes OK (minimo {MIN_SOURCES_OK})"
    if new_total < MIN_TOTAL:
        return f"total {new_total} abaixo do minimo {MIN_TOTAL}"
    if old_total >= MIN_TOTAL:
        if new_total + expired < old_total * (1 - MAX_DROP):
            return f"queda de {old_total} para {new_total} (> {int(MAX_DROP*100)}%)"
        if new_total > old_total * MAX_GROWTH:
            return f"crescimento de {old_total} para {new_total} (> {MAX_GROWTH}x)"
    if tier_stats:
        prev_ev, cur_ev = tier_stats.get("evidencia_anterior"), tier_stats.get("apos_exclusao")
        if prev_ev and cur_ev is not None and prev_ev >= MIN_TOTAL and cur_ev < prev_ev * (1 - MAX_DROP):
            return (f"evidencia atual caiu de {prev_ev} para {cur_ev} (> {int(MAX_DROP*100)}%): "
                    "possivel falha de fonte")
    return None


def preserve_urls_block(stats: dict, path: Path | None = None) -> dict:
    """O bloco "urls" do stats.json e escrito por aggregate_urls.py (passo separado do workflow); o agregador
    de IPs reescreve o ficheiro e tem de o manter tal como estava."""
    path = path or STATS_FILE
    try:
        old = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(old, dict) and "urls" in old:
            stats["urls"] = old["urls"]
    except (OSError, ValueError):
        pass
    return stats


def write_atomic(path: Path, content: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


# --------------------------------------------------------------------------- monitorizacao

HISTORY_MAX_ROWS = 24 * 90   # ~90 dias de execucoes horarias
REMOVAL_COLS = "timestamp_utc,nivel,ip,motivo,horas_listado"
VALIDATION_KINDS = ("exclusao", "ptr", "falso-positivo-reportado", "allowlist")


def history_row(stats: dict, tiers: list) -> tuple:
    cols = ["timestamp_utc"]
    row = [stats["gerado_em"]]
    for t in tiers:
        n = t["name"]
        s = stats["niveis"][n]
        k = s["remocoes_por_motivo"]
        cols += [f"{n}_total", f"{n}_adicionados", f"{n}_removidos", f"{n}_removidos_validacao",
                 f"{n}_expirados", f"{n}_benignos_pre_pct", f"{n}_idade_media_h"]
        row += [s["total"], "" if s["rotacao"]["adicionados"] is None else s["rotacao"]["adicionados"],
                "" if s["rotacao"]["removidos"] is None else s["rotacao"]["removidos"],
                sum(k.get(x, 0) for x in VALIDATION_KINDS), k.get("expirou", 0),
                s["taxa_benignos_pre_exclusao_pct"], s["tempo_de_vida_h"]["media_atuais"]]
    cols.append("ptr_scanners_detetados")
    row.append(stats["funil"]["removidos_por_ptr"])
    return cols, [str(x) for x in row]


def append_history(stats: dict, tiers: list, path: Path = STATE_HISTORY_FILE, seed: Path | None = None,
                   max_rows: int = HISTORY_MAX_ROWS) -> str:
    """Acrescenta uma linha (ao estado; se nao existir, parte de `seed`). Devolve o conteudo final."""
    cols, row = history_row(stats, tiers)
    header = ",".join(cols)
    lines: list = []
    for src in (path, seed):
        if src is not None and src.exists():
            existing = src.read_text(encoding="utf-8").splitlines()
            if existing and existing[0] == header:
                lines = existing[1:]
            break
    lines.append(",".join(row))
    lines = lines[-max_rows:]
    content = header + "\n" + "\n".join(lines) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    write_atomic(path, content)
    return content


def append_removals(rows: list, now: datetime.datetime, path: Path = REMOVALS_FILE,
                    max_rows: int = REMOVALS_MAX_ROWS) -> None:
    """Registo (rotativo) de remocoes de IPs listados, com motivo. So reescreve se houver remocoes."""
    if not rows:
        return
    ts = now.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines: list = []
    if path.exists():
        existing = path.read_text(encoding="utf-8").splitlines()
        if existing and existing[0] == REMOVAL_COLS:
            lines = existing[1:]
    for r in rows:
        motivo = r["motivo"].replace(",", ";")
        lines.append(f"{ts},{r['nivel']},{r['ip']},{motivo},{r['horas_listado']}")
    write_atomic(path, REMOVAL_COLS + "\n" + "\n".join(lines[-max_rows:]) + "\n")


def removal_frequency(path: Path, now: datetime.datetime) -> dict:
    """Contagem de remocoes por motivo nas ultimas 24 h e 7 dias (a partir de removals.csv)."""
    out = {"24h": {}, "7d": {}}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines()[1:]:
        parts = line.split(",")
        if len(parts) < 5:
            continue
        try:
            ts = datetime.datetime.strptime(parts[0], "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
        age = (now - ts).total_seconds()
        kind = kind_of(parts[3])
        if age <= 7 * 86400:
            out["7d"][kind] = out["7d"].get(kind, 0) + 1
            if age <= 86400:
                out["24h"][kind] = out["24h"].get(kind, 0) + 1
    return out


def log_summary(stats: dict, olds: dict) -> None:
    log("fonte                     papel    estado  brutos  validos  nao-publicos")
    for name, s in stats["sources"].items():
        st = "ok" if s["status"] == "ok" else ("DESLIG." if s["status"].startswith("desativada") else "FALHOU")
        log(f"{name:25} {s['role']:8} {st:7} {s['raw']:6}  {s['valid']:7}  {s['dropped_non_public']:12}")
    f = stats["funil"]
    log("--- funil (uniao dos niveis) ---")
    log(f"IPsum (IPs publicos): {f['ipsum_ips_publicos']} | evidencia: {f['evidencia_total_uniao_dos_niveis']} | "
        f"exclusao: -{f['removidos_por_exclusao']} | PTR: -{f['removidos_por_ptr']} | restam {f['apos_exclusao']}")
    for n, c in list(stats["exclusao_por_lista"].items())[:10]:
        log(f"    {n}: {c}")
    for name, s in stats["niveis"].items():
        p = s["persistencia"]
        log(f"[{name}] elegiveis {s['elegiveis']} | persistencia {p['modo']} (retidos {p['retidos_1a_vez']}) | "
            f"em tolerancia {s['em_tolerancia']} | cooldown {s['em_cooldown']} | remocoes {s['remocoes_por_motivo']} "
            f"-> TOTAL {s['total']} (anterior {olds.get(name, 0)}; +{s['rotacao']['adicionados']} / -{s['rotacao']['removidos']})")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="nao escreve ficheiros")
    ap.add_argument("--force", action="store_true", help="ignora salvaguardas de tamanho")
    ap.add_argument("--no-cache", action="store_true", help="ignora a cache HTTP (fetch direto)")
    args = ap.parse_args(argv)

    try:
        cfg = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))
        tiers = get_tiers(cfg)
    except (OSError, ValueError, KeyError) as exc:
        log(f"[erro] sources.json invalido: {exc}")
        return 2

    fetcher = fetch if args.no_cache else CachedFetcher(HTTP_CACHE_DIR, cfg.get("http_cache"))
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        results, stats, state = build(cfg, fetcher, load_state(), None, now)
    except ExclusionError as exc:
        log(f"[ABORTADO] nao foi possivel obter listas de exclusao: {exc}. Listas anteriores mantidas.")
        return 1
    if isinstance(fetcher, CachedFetcher):
        stats["http_cache"] = dict(fetcher.stats)
        log(f"[http] {fetcher.stats}")

    olds = {t["name"]: previous_count(ROOT / t["file"]) for t in tiers}
    log_summary(stats, olds)

    for t in tiers:
        problem = check_safety(stats["niveis"][t["name"]]["total"], olds[t["name"]], stats, stats["niveis"][t["name"]])
        if problem and not args.force:
            log(f"[ABORTADO] nivel {t['name']}: {problem}. Listas anteriores mantidas.")
            return 1

    removals = stats.pop("_removals")
    details = stats.pop("_details")
    tier_nets = stats.pop("_nets", {})
    nets_mode = (cfg.get("nets") or {}).get("output", "inline") if (cfg.get("nets") or {}).get("enabled") else None
    if args.dry_run:
        return 0

    changed = []
    for t in tiers:
        path = ROOT / t["file"]
        nets = tier_nets.get(t["name"], [])
        content = render_ips_file(results[t["name"]], cfg, t, now, nets if nets_mode == "inline" else None)
        old_text = path.read_text(encoding="utf-8") if path.exists() else ""
        # Ignora a linha da data: so reescreve se os IPs (ou o resto do cabecalho) mudarem.
        if content_without_timestamp(old_text) != content_without_timestamp(content):
            write_atomic(path, content)
            changed.append(t["file"])
        if nets_mode == "files":
            npath = ROOT / nets_file_for(t)
            ncontent = render_nets_file(nets, cfg, t, now)
            nold = npath.read_text(encoding="utf-8") if npath.exists() else ""
            if content_without_timestamp(nold) != content_without_timestamp(ncontent):
                write_atomic(npath, ncontent)
                changed.append(npath.name)
    write_atomic(DETAILS_FILE, render_details_csv(details))
    append_removals(removals, now)
    stats["falsos_positivos"]["remocoes_por_motivo"] = removal_frequency(REMOVALS_FILE, now)
    preserve_urls_block(stats)
    write_atomic(STATS_FILE, json.dumps(stats, indent=2, ensure_ascii=False) + "\n")
    # Historico completo (1 linha por execucao) vive no estado/cache; history.csv e uma copia que o
    # workflow so faz commit quando as listas mudam (ou 1x por dia), para nao gerar 1 commit extra por hora.
    content = append_history(stats, tiers, STATE_HISTORY_FILE, HISTORY_FILE)
    write_atomic(HISTORY_FILE, content)
    save_state(state)
    log("listas atualizadas: " + (", ".join(changed) if changed else "nenhuma (sem alteracoes de IPs)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
