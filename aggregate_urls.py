#!/usr/bin/env python3
"""Agrega feeds publicos de URLs maliciosos (phishing/malware) em listas de texto com um URL por linha
(cabecalho de comentarios #), em tres niveis encaixados, como as listas de IPs:

  urls-strict.txt      estrito      (minimo de falsos positivos)
  urls.txt             equilibrado  (recomendado; por omissao)
  urls-aggressive.txt  agressivo    (maxima cobertura)

Formato: SEM esquema (http:// / https://): host[:porta][/caminho][?query]. E a unica forma aceite sem
erros pela Palo Alto (EDL do tipo URL List) e pela Fortinet (threat feed URL/category trunca o esquema).

Pipeline (ver README, "Listas de URLs"):
  1. Fontes CC0 sem chave (sources.json -> urls.sources): Phishunt (feed JSON, com flags por fonte) e
     TweetFeed (URLs dos ultimos N dias + subconjunto corroborado).
  2. Normalizacao: so http/https; hosts que sao enderecos IP (IPv4, IPv6, decimal/hex/octal) rejeitados
     (as listas de URLs so tem URLs com nome de dominio; motivo host_ip nas estatisticas); host em minusculas (IDN -> punycode); sem fragmento, credenciais,
     espacos nem porta por omissao; caminho/query mantidos tal como vieram; maximo 255 caracteres; dedup.
  3. OpenPhish nunca conta (licenca proibe redistribuicao): URLs do Phishunt cuja UNICA flag externa e
     malicious_openphish sao descartados, e o contributo do OpenPhish e retirado ao score do Phishunt
     antes de calcular o veredicto usado nos niveis.
  4. Seguranca: um URL num host popular/partilhado (Tranco top-10k, LOTS, encurtadores, link-in-bio,
     gateways IPFS, MISP warninglists) so entra como URL exato; a raiz "nua" (sem caminho nem query)
     de um desses hosts (ou de um encurtador) e descartada, porque bloquearia o site inteiro. O site
     registavel calcula-se com a Public Suffix List (foo.vercel.app e um site do cliente; accounts.google.com
     pertence a google.com).
  5. falsos-positivos-urls.txt (URL exato ou host inteiro) remove sempre, com cooldown de 72 h.
  6. Persistencia por nivel (min_runs execucoes seguidas), tolerancia em horas reais (grace_hours) e
     heranca entre niveis (estrito <= equilibrado <= agressivo, garantido).
  7. Salvaguardas proprias (minimo por nivel, variacao maxima, fonte obrigatoria em falha). Se algo
     falhar, as listas de URLs anteriores ficam intactas e as listas de IPs NAO sao afetadas
     (este script corre num passo separado do workflow).

Apenas biblioteca standard. Uso:
    python3 aggregate_urls.py [--dry-run] [--force] [--no-cache]
Codigos de saida: 0 = ok; 1 = abortado (listas de URLs anteriores mantidas); 2 = erro de configuracao.
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import re
import sys
import time
import urllib.parse
from pathlib import Path

import aggregate as agg

ROOT = agg.ROOT
SOURCES_FILE = ROOT / "sources.json"
STATS_FILE = ROOT / "stats.json"
URL_FP_FILE = ROOT / "falsos-positivos-urls.txt"
STATE_FILE = agg.STATE_DIR / "urls-state.json"
HTTP_CACHE_DIR = agg.HTTP_CACHE_DIR
STATE_VERSION = 1
MAX_URL_LEN = 255
TS_PREFIX = agg.TS_PREFIX
VERDICTS = ("noise", "low", "medium", "high", "critical")
NON_OPENPHISH_FLAGS = ("malicious_google", "malicious_phishtank", "malicious_tweetfeed", "malicious_urlscan")
log = agg.log


class SourceError(Exception):
    pass


# --------------------------------------------------------------------------- normalizacao

_BAD_CHARS = re.compile(r"[\s\x00-\x1f\x7f]")
IP_HOST = "host_ip"   # motivo: o "host" do URL e um endereco IP (a lista de URLs so aceita nomes de dominio)


def _num(label: str):
    """Numero de um rotulo ao estilo inet_aton: decimal, octal (0...), hexadecimal (0x...). None se nao for."""
    try:
        if label.lower().startswith("0x"):
            return int(label, 16) if len(label) > 2 else None
        if len(label) > 1 and label.startswith("0"):
            return int(label, 8)
        return int(label, 10) if label.isdigit() else None
    except ValueError:
        return None


def is_ip_literal(host: str) -> bool:
    """True se o host for um IP: IPv4/IPv6 normal, IPv6 entre [], ou IPv4 em forma decimal/hex/octal
    (3232235777, 0x7f000001, 0177.0.0.1, 127.1). Um dominio termina sempre num TLD com letras/xn--."""
    h = host.strip().strip("[]").rstrip(".").split("%", 1)[0]
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    labels = h.split(".")
    if not 1 <= len(labels) <= 4:
        return False
    nums = [_num(x) for x in labels]
    if any(n is None for n in nums):
        return False
    # inet_aton: os primeiros rotulos sao bytes; o ultimo ocupa os bytes restantes
    if any(n > 255 for n in nums[:-1]):
        return False
    return nums[-1] < 256 ** (5 - len(labels))


def normalize_url(raw: str, reject: str | None = None) -> str | None:
    """Devolve 'host[:porta]/caminho?query' (sem esquema) ou None se invalido.
    So http/https (um valor sem esquema e tratado como http). Raiz = so o host (sem '/').
    Hosts que sao enderecos IP (IPv4, IPv6, formas decimal/hex/octal) sao rejeitados; com reject=IP_HOST
    devolve IP_HOST em vez de None, para as estatisticas distinguirem esse motivo."""
    def ip_reject():
        return IP_HOST if reject == IP_HOST else None
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    if "://" not in s:
        s = "http://" + s
    scheme = s.split("://", 1)[0].lower()
    if scheme not in ("http", "https"):
        return None
    s = s.split("#", 1)[0]
    if _BAD_CHARS.search(s):
        return None
    try:
        parts = urllib.parse.urlsplit(s)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    host = host.rstrip(".").lower()
    if not host:
        return None
    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    if ip is not None or is_ip_literal(host):
        return ip_reject()
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None
    if not re.fullmatch(r"[a-z0-9_]([a-z0-9_-]{0,62}\.)*[a-z0-9_-]{1,63}", host) or "." not in host:
        return None
    tld = host.rsplit(".", 1)[1]
    if tld.isdigit():          # TLD numerico nao existe: e um IP malformado (ex.: 1.2.3.4.5, 999.999.999.999)
        return ip_reject()
    hostpart = host
    if port is not None and not (port == 80 and scheme == "http") and not (port == 443 and scheme == "https"):
        if port in (80, 443):
            pass  # porta "trocada" (http:443): o esquema perde-se, a porta e irrelevante para o filtro
        else:
            hostpart += f":{port}"
    safe = "/%:@!$&'()*+,;=-._~?"
    path = urllib.parse.quote(parts.path or "", safe=safe)
    query = urllib.parse.quote(parts.query or "", safe=safe)
    rest = path + (("?" + query) if query else "")
    if rest in ("", "/"):
        rest = ""
    elif not rest.startswith("/"):
        rest = "/" + rest
    out = hostpart + rest
    if len(out) > MAX_URL_LEN:
        return None
    return out


def url_host(u: str) -> str:
    """Host (sem porta) de um URL normalizado."""
    h = u.split("/", 1)[0]
    if h.startswith("["):
        return h[1:h.index("]")]
    return h.rsplit(":", 1)[0] if ":" in h else h


def is_bare_root(u: str) -> bool:
    return "/" not in u


def is_dir_prefix(u: str) -> bool:
    """Caminho tipo diretorio (acaba em '/', sem query): em host popular equivale a bloquear uma pasta inteira."""
    return "/" in u and "?" not in u and u.endswith("/")


def host_in(host: str, names: set) -> bool:
    labels = host.split(".")
    return any(".".join(labels[i:]) in names for i in range(len(labels)))


# --------------------------------------------------------------------------- Public Suffix List

class PublicSuffixList:
    def __init__(self, text: str):
        self.rules, self.wild, self.exc = set(), set(), set()
        for line in text.splitlines():
            line = line.strip().split(" ", 1)[0]
            if not line or line.startswith("//"):
                continue
            try:
                line = line.encode("idna").decode("ascii") if not line.startswith(("*", "!")) else line
            except UnicodeError:
                continue
            if line.startswith("!"):
                self.exc.add(line[1:])
            elif line.startswith("*."):
                self.wild.add(line[2:])
            else:
                self.rules.add(line)
        if len(self.rules) < 1000:
            raise SourceError(f"Public Suffix List invalida ({len(self.rules)} regras)")

    def site(self, host: str) -> str:
        """Dominio registavel (eTLD+1, incluindo a secao privada da PSL). IPs e sufixos devolvem o proprio host."""
        labels = host.split(".")
        suffix_len = 1
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if cand in self.exc:
                suffix_len = len(labels) - i - 1
                break
            if cand in self.rules:
                suffix_len = len(labels) - i
                break
            if i + 1 < len(labels) and ".".join(labels[i + 1:]) in self.wild:
                suffix_len = len(labels) - i
                break
        if suffix_len >= len(labels):
            return host
        return ".".join(labels[-(suffix_len + 1):])


# --------------------------------------------------------------------------- listas de seguranca

class SafetyIndex:
    """Hosts populares/partilhados. Entrada 'x.com' cobre x.com e subdominios (ate ao site registavel)."""

    def __init__(self, names: dict, psl: PublicSuffixList | None):
        self.sets = {k: {n.strip().lstrip(".").lower() for n in v if isinstance(n, str) and n.strip()}
                     for k, v in names.items()}
        self.psl = psl

    def popular(self, host: str) -> str | None:
        """Nome da lista que torna o host popular/partilhado (ou None). Verifica o host e os seus pais ate
        ao site registavel (inclusive): accounts.google.com -> google.com (top-10k) e popular;
        foo.vercel.app -> o site e foo.vercel.app (sufixo privado da PSL), logo NAO e popular por vercel.app."""
        try:
            ipaddress.ip_address(host)
            return None
        except ValueError:
            pass
        site = self.psl.site(host) if self.psl else host
        labels = host.split(".")
        n_site = len(site.split("."))
        for i in range(0, len(labels) - n_site + 1):
            cand = ".".join(labels[i:])
            for k, s in self.sets.items():
                if cand in s:
                    return k
        return None

    def shortener(self, host: str) -> bool:
        s = self.sets.get("url-shortener", set())
        labels = host.split(".")
        return any(".".join(labels[i:]) in s for i in range(len(labels)))


def load_misp_names(cfg: dict, fetcher) -> dict:
    base = cfg["misp_base_url"]
    out = {}
    for name in cfg["misp_lists"]:
        try:
            data = json.loads(fetcher(base.format(name=name)))
            lst = data.get("list", [])
        except agg.HTTPNotFound:
            log(f"[aviso] lista MISP {name} nao existe (404); ignorada")
            continue
        except Exception as exc:  # noqa: BLE001
            raise SourceError(f"lista de seguranca {name}: {exc}") from exc
        if len(lst) < 10:
            raise SourceError(f"lista de seguranca {name} com {len(lst)} entradas")
        out[name] = lst
    return out


# --------------------------------------------------------------------------- fontes

def verdict_for(score: float, thresholds: dict) -> str:
    v = "noise"
    for name in VERDICTS[1:]:
        if score >= thresholds[name]:
            v = name
    return v


def phishunt_entries(text: str, scfg: dict) -> tuple:
    """Devolve ({url: info}, contagens). info = {'flags': [..sem openphish..], 'verdict': veredicto sem OpenPhish}.

    Semantica (phishunt.io/api): malicious_openphish = 'presente no feed OpenPhish'; false = nao assinalado
    ou nao consultado. O score (0-100) soma sinais pesados; o sinal OpenPhish aparece em top_signals como
    'openphish_score'. Retira-se ao score a parte do OpenPhish (proporcional: pontos OpenPhish / soma dos
    top_signals x score; se a flag estiver ativa mas o sinal nao vier nos top-5, usa-se o peso por omissao)."""
    data = json.loads(text)
    if not isinstance(data, list):
        raise SourceError("phishunt: JSON nao e uma lista")
    th = scfg["verdict_thresholds"]
    op_default = float(scfg.get("openphish_default_points", 3.0))
    out, cnt = {}, {"brutos": len(data), "invalidos": 0, IP_HOST: 0, "so_openphish": 0, "noise": 0}
    for e in data:
        if not isinstance(e, dict):
            cnt["invalidos"] += 1
            continue
        u = normalize_url(e.get("url", ""), reject=IP_HOST)
        if u == IP_HOST:
            cnt[IP_HOST] += 1
            continue
        if u is None:
            cnt["invalidos"] += 1
            continue
        flags = [f.replace("malicious_", "") for f in NON_OPENPHISH_FLAGS if e.get(f) is True]
        op = e.get("malicious_openphish") is True
        if op and not flags:
            cnt["so_openphish"] += 1
            continue
        try:
            score = float(e.get("score") or 0)
        except (TypeError, ValueError):
            score = 0.0
        sig = [s for s in (e.get("top_signals") or []) if isinstance(s, dict)]
        total_pts = sum(float(s.get("points") or 0) for s in sig)
        op_pts = sum(float(s.get("points") or 0) for s in sig if s.get("signal") == "openphish_score")
        if op and op_pts == 0:
            op_pts = op_default
        if op_pts and total_pts > 0 and score < th["critical"]:
            score = max(0.0, score - op_pts * score / max(total_pts, op_pts))
        verdict = verdict_for(score, th)
        if e.get("verdict") == "noise" or verdict == "noise":
            cnt["noise"] += 1
            continue
        prev = out.get(u)
        if prev is None or VERDICTS.index(verdict) > VERDICTS.index(prev["verdict"]):
            out[u] = {"flags": sorted(set(flags) | set(prev["flags"] if prev else [])), "verdict": verdict}
        else:
            prev["flags"] = sorted(set(prev["flags"]) | set(flags))
    return out, cnt


def tweetfeed_recent(text: str, max_days: float, now: datetime.datetime) -> tuple:
    """URLs (type=url) dos ultimos max_days dias do JSON /v1/month do TweetFeed."""
    data = json.loads(text)
    if not isinstance(data, list):
        raise SourceError("tweetfeed: JSON nao e uma lista")
    cutoff = now - datetime.timedelta(days=max_days)
    out, cnt = set(), {"brutos": 0, "invalidos": 0, IP_HOST: 0, "antigos": 0}
    for r in data:
        if not isinstance(r, dict) or r.get("type") != "url":
            continue
        cnt["brutos"] += 1
        try:
            d = datetime.datetime.strptime(str(r.get("date", "")), "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            cnt["invalidos"] += 1
            continue
        if d < cutoff:
            cnt["antigos"] += 1
            continue
        u = normalize_url(r.get("value", ""), reject=IP_HOST)
        if u == IP_HOST:
            cnt[IP_HOST] += 1
            continue
        if u is None:
            cnt["invalidos"] += 1
            continue
        out.add(u)
    return out, cnt


def text_urls(text: str) -> tuple:
    out, cnt = set(), {"brutos": 0, "invalidos": 0, IP_HOST: 0}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        cnt["brutos"] += 1
        u = normalize_url(s, reject=IP_HOST)
        if u == IP_HOST:
            cnt[IP_HOST] += 1
            continue
        if u is None:
            cnt["invalidos"] += 1
        else:
            out.add(u)
    return out, cnt


def collect(cfg: dict, fetcher, now: datetime.datetime) -> tuple:
    """Devolve (phishunt:{url:info}, tf_recent:set, tf_corr:set, info:{fonte:dict}, failed:[fonte])."""
    ph, tf_recent, tf_corr = {}, set(), set()
    info, failed = {}, []
    for s in cfg["sources"]:
        name, fmt = s["name"], s["format"]
        if s.get("enabled", True) is False:
            info[name] = {"estado": "desligada"}
            continue
        try:
            text = fetcher(s["url"])
            if fmt == "phishunt-json":
                ph, cnt = phishunt_entries(text, s)
                n = len(ph) + cnt["so_openphish"] + cnt["noise"] + cnt[IP_HOST]
            elif fmt == "tweetfeed-json":
                tf_recent, cnt = tweetfeed_recent(text, float(s.get("max_days", 14)), now)
                n = cnt["brutos"]
                cnt["aceites"] = len(tf_recent)
            elif fmt == "text":
                tf_corr, cnt = text_urls(text)
                n = cnt["brutos"]
            else:
                raise SourceError(f"formato desconhecido {fmt}")
            if n < int(s.get("min_entries", 1)):
                raise SourceError(f"so {n} entradas (minimo {s.get('min_entries')})")
            info[name] = {"estado": "ok", **cnt}
        except Exception as exc:  # noqa: BLE001
            log(f"[erro] fonte de URLs {name}: {exc}")
            info[name] = {"estado": f"falha: {str(exc)[:200]}"}
            if s.get("required", True):
                failed.append(name)
    return ph, tf_recent, tf_corr, info, failed


# --------------------------------------------------------------------------- falsos positivos

def load_fp(path: Path | None = None) -> tuple:
    """Devolve (urls_exatos:set, hosts:set). Linha com caminho/query = URL exato; so host = host inteiro
    (e subdominios)."""
    path = path or URL_FP_FILE
    exact, hosts = set(), set()
    if path.exists():
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.split(" #", 1)[0].strip()
            if not line or line.startswith("#"):
                continue
            u = normalize_url(line)
            if u is None:
                continue
            if is_bare_root(u):
                hosts.add(url_host(u))
            else:
                exact.add(u)
    return exact, hosts


def fp_match(u: str, exact: set, hosts: set) -> bool:
    if u in exact:
        return True
    labels = url_host(u).split(".")
    return any(".".join(labels[i:]) in hosts for i in range(len(labels)))


# --------------------------------------------------------------------------- construcao

def qualify(cfg_tiers: list, ph: dict, tf_recent: set, tf_corr: set) -> dict:
    """{nivel: set(urls elegiveis)} segundo as regras de cada nivel (antes de seguranca/persistencia)."""
    out = {}
    for t in cfg_tiers:
        r = t["rules"]
        sel = set()
        min_v = VERDICTS.index(r.get("phishunt_min_verdict", "low"))
        flag_v = VERDICTS.index(r.get("phishunt_flagged_min_verdict", "low"))
        need_flag = bool(r.get("phishunt_require_flag", False))
        for u, i in ph.items():
            v = VERDICTS.index(i["verdict"])
            if i["flags"] and v >= flag_v:
                sel.add(u)
            elif not need_flag and v >= min_v:
                sel.add(u)
        if r.get("tweetfeed_corroborated"):
            sel |= tf_corr
        if r.get("tweetfeed_recent"):
            sel |= tf_recent
        out[t["name"]] = sel
    return out


def build(cfg: dict, fetcher, prev_state: dict | None, now: datetime.datetime) -> tuple:
    """Devolve (resultados:{nivel:[urls]}, stats, novo_estado). Levanta SourceError se nao for seguro gerar."""
    ucfg = cfg["urls"]
    tiers = ucfg["tiers"]
    now_ts = now.timestamp()
    ph, tf_recent, tf_corr, src_info, failed = collect(ucfg, fetcher, now)
    stats = {"fontes": src_info, "required_failed": failed}
    if failed:
        raise SourceError(f"fonte(s) obrigatoria(s) em falha: {', '.join(failed)}")
    try:
        psl = PublicSuffixList(fetcher(ucfg["safety"]["psl_url"]))
    except SourceError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise SourceError(f"Public Suffix List: {exc}") from exc
    safety = SafetyIndex(load_misp_names(ucfg["safety"], fetcher), psl)
    fp_exact, fp_hosts = load_fp()
    never_hosts = {x.lower() for x in ucfg["safety"].get("never_list_hosts", [])}

    elig = qualify(tiers, ph, tf_recent, tf_corr)
    universe = set().union(*elig.values()) if elig else set()
    prev_listed_all = set()
    for pt in ((prev_state or {}).get("tiers") or {}).values():
        prev_listed_all |= set((pt or {}).get("listed", {}))
    dropped = {}  # url -> motivo (avaliado tambem para os URLs ja listados: um FP sai de imediato)
    popular_n = 0
    prev_known_all = set(prev_listed_all)
    for pt in ((prev_state or {}).get("tiers") or {}).values():
        prev_known_all |= set((pt or {}).get("pending", {}))
    for u in universe | prev_known_all:
        if is_ip_literal(url_host(u)):
            # URLs com IP no lugar do dominio nunca entram e saem logo (sem tolerancia)
            dropped[u] = IP_HOST
            continue
        if fp_match(u, fp_exact, fp_hosts):
            dropped[u] = "falso-positivo-reportado"
            continue
        h = url_host(u)
        if host_in(h, never_hosts):
            dropped[u] = "host-de-referencia"
            continue
        pop = safety.popular(h)
        if pop:
            if u in universe:
                popular_n += 1
            if is_bare_root(u):
                dropped[u] = "raiz-host-popular"
                continue
            if is_dir_prefix(u):
                # ex.: download-files.wixmp.com/ugd/ -> alguns fabricantes tratam como prefixo (todo o diretorio)
                dropped[u] = "prefixo-host-popular"
                continue
        if is_bare_root(u) and safety.shortener(h):
            dropped[u] = "raiz-encurtador"
    funnel = {
        "phishunt_aceites": len(ph), "tweetfeed_recentes": len(tf_recent), "tweetfeed_corroborados": len(tf_corr),
        "candidatos": len(universe), "em_host_popular_url_exato": popular_n - sum(1 for u, m in dropped.items() if m in ("raiz-host-popular", "prefixo-host-popular") and u in universe),
        "removidos_raiz_host_popular": sum(1 for u, m in dropped.items() if m == "raiz-host-popular" and u in universe),
        "removidos_raiz_encurtador": sum(1 for u, m in dropped.items() if m == "raiz-encurtador" and u in universe),
        "removidos_prefixo_host_popular": sum(1 for u, m in dropped.items() if m == "prefixo-host-popular" and u in universe),
        "removidos_host_de_referencia": sum(1 for u, m in dropped.items() if m == "host-de-referencia" and u in universe),
        "removidos_falso_positivo": sum(1 for u, m in dropped.items() if m == "falso-positivo-reportado"),
        "candidatos_host_ip": sum(1 for u, m in dropped.items() if m == IP_HOST and u in universe),
    }
    stats["funil"] = funnel

    bootstrap = not (prev_state and prev_state.get("version") == STATE_VERSION and prev_state.get("tiers"))
    prev_tiers = (prev_state or {}).get("tiers", {})
    cd_h = float(ucfg.get("cooldown_hours", {}).get("falso-positivo", 72))
    new_state = {"version": STATE_VERSION, "updated": now_ts, "tiers": {}}
    results, tier_stats = {}, {}
    inherited: set = set()
    # do mais rigoroso para o mais permissivo: cada nivel herda os URLs listados do anterior (encaixe garantido)
    for t in tiers:
        name = t["name"]
        p = prev_tiers.get(name, {})
        listed_prev = p.get("listed", {})   # url -> [since, last_evidence]
        pending_prev = {u: n for u, n in p.get("pending", {}).items() if not is_ip_literal(url_host(u))}
        cooldown = {u: v for u, v in p.get("cooldown", {}).items()
                    if float(v[0]) > now_ts and not is_ip_literal(url_host(u))}
        min_runs = int(t.get("min_runs", 1)) if t.get("persistence", "none") != "none" else 1
        grace = float(t.get("grace_hours", 24)) * 3600
        ok = {u for u in elig[name] if u not in dropped}
        listed, pending = {}, {}
        removals = {"expirou": 0}
        held = in_cd = 0
        for u in ok:
            if u in cooldown:
                in_cd += 1
                continue
            if u in listed_prev:
                listed[u] = [listed_prev[u][0], now_ts]
                continue
            n = int(pending_prev.get(u, 0)) + 1
            if bootstrap or n >= min_runs:
                listed[u] = [now_ts, now_ts]
            else:
                pending[u] = n
                held += 1
        grace_n = 0
        for u, (since, last) in listed_prev.items():
            if u in listed:
                continue
            if u in dropped:
                removals[dropped[u]] = removals.get(dropped[u], 0) + 1
                if dropped[u] == "falso-positivo-reportado":
                    cooldown[u] = [now_ts + cd_h * 3600, "falso-positivo-reportado"]
                continue
            if u in cooldown:
                continue
            if now_ts - float(last) <= grace:
                listed[u] = [since, last]
                grace_n += 1
            else:
                removals["expirou"] += 1
        for u in inherited:
            if u not in listed and u not in dropped:
                listed[u] = [now_ts, now_ts]
        inherited = set(listed)
        final = sorted(listed)
        prev_set = set(listed_prev)
        results[name] = final
        new_state["tiers"][name] = {"listed": listed, "pending": pending, "cooldown": cooldown}
        tier_stats[name] = {
            "ficheiro": t["file"], "total": len(final), "elegiveis": len(elig[name]), "apos_seguranca": len(ok),
            "evidencia_anterior": p.get("evidence"),
            "evidencia_anterior_host_ip": p.get("evidence_host_ip", 0), "persistencia": "bootstrap" if bootstrap else (
                f"{min_runs} execucoes" if min_runs > 1 else "desativada"),
            "retidos_1a_vez": held, "em_tolerancia": grace_n, "em_cooldown": in_cd,
            "remocoes_por_motivo": {k: v for k, v in removals.items() if v},
            "rotacao": {"adicionados": len(set(final) - prev_set) if not bootstrap else None,
                        "removidos": len(prev_set - set(final)) if not bootstrap else None},
        }
        new_state["tiers"][name]["evidence"] = len(ok)
        # quantos dos URLs com evidencia desta execucao teriam host IP se nao fossem rejeitados (0 apos a regra):
        # permite comparar a evidencia da proxima execucao sem o efeito desta mudanca de politica
        new_state["tiers"][name]["evidence_host_ip"] = 0
    stats["niveis"] = tier_stats
    return results, stats, new_state


# --------------------------------------------------------------------------- salvaguardas e escrita

def count_lines(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#"))


POLICY_REMOVALS = ("expirou", IP_HOST)   # motivos de remocao que nao contam para a queda maxima


def check_safety(name: str, new_total: int, old_total: int, tstats: dict, sg: dict) -> str | None:
    mn = int(sg["min_total"].get(name, 1))
    if new_total < mn:
        return f"total {new_total} abaixo do minimo {mn}"
    # remocoes por politica (expiracao por tolerancia, URLs com IP no host) nao sao sintoma de falha de fonte
    policy = sum(int(tstats.get("remocoes_por_motivo", {}).get(k, 0)) for k in POLICY_REMOVALS)
    drop, growth = float(sg["max_drop"]), float(sg["max_growth"])
    if old_total >= mn:
        if new_total + policy < old_total * (1 - drop):
            return f"queda de {old_total} para {new_total} (> {int(drop*100)}%)"
        if new_total > old_total * growth:
            return f"crescimento de {old_total} para {new_total} (> {growth}x)"
    prev_ev, cur_ev = tstats.get("evidencia_anterior"), tstats.get("apos_seguranca")
    prev_ip = int(tstats.get("evidencia_anterior_host_ip", 0))
    if prev_ev and prev_ev - prev_ip >= mn and cur_ev is not None and cur_ev < (prev_ev - prev_ip) * (1 - drop):
        return f"evidencia atual caiu de {prev_ev} para {cur_ev} (> {int(drop*100)}%): possivel falha de fonte"
    return None


def render(urls: list, ucfg: dict, tier: dict, now: datetime.datetime) -> str:
    ts = now.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    names = ", ".join(f"{s['name']} ({s.get('license_short', '')})".replace(" ()", "")
                      for s in ucfg["sources"] if s.get("enabled", True) is not False)
    return (
        f"# Lista de URLs maliciosos (IOCs) agregada de fontes públicas - nível {tier['label']}\n"
        f"# Fontes: {names}\n"
        f"# Formato: um URL por linha, sem esquema (sem http:// nem https://): host[:porta][/caminho][?query]\n"
        f"# Validação: {tier['description']}; URLs em sites populares/partilhados só como URL exato\n"
        f"{TS_PREFIX} {ts}\n"
        f"# Total: {len(urls)} URLs\n"
    ) + "".join(u + "\n" for u in urls)


def load_state(path: Path | None = None) -> dict | None:
    path = path or STATE_FILE
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and d.get("version") == STATE_VERSION else None


def update_stats(block: dict, path: Path | None = None) -> None:
    path = path or STATS_FILE
    try:
        stats = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(stats, dict):
            stats = {}
    except (OSError, ValueError):
        stats = {}
    stats["urls"] = block
    agg.write_atomic(path, json.dumps(stats, indent=2, ensure_ascii=False) + "\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--force", action="store_true", help="ignora as salvaguardas de tamanho/variacao")
    ap.add_argument("--no-cache", action="store_true")
    args = ap.parse_args(argv)
    try:
        cfg = json.loads(SOURCES_FILE.read_text(encoding="utf-8"))
        ucfg = cfg["urls"]
        tiers = ucfg["tiers"]
        sg = ucfg["safeguards"]
    except (OSError, ValueError, KeyError) as exc:
        log(f"[erro] sources.json (urls) invalido: {exc}")
        return 2
    now = datetime.datetime.now(datetime.timezone.utc)
    fetcher = agg.fetch if args.no_cache else agg.CachedFetcher(HTTP_CACHE_DIR, ucfg.get("http_cache"))
    prev_block = {}
    try:
        prev_block = json.loads(STATS_FILE.read_text(encoding="utf-8")).get("urls", {}) or {}
    except (OSError, ValueError, AttributeError):
        pass

    def abort(reason: str) -> int:
        log(f"[ABORTADO] listas de URLs: {reason}. Listas de URLs anteriores mantidas (IPs nao afetados).")
        print(f"::warning::listas de URLs nao atualizadas: {reason}")
        if not args.dry_run:
            block = dict(prev_block)
            block.update({"estado": "abortado", "motivo": reason,
                          "ultima_tentativa": now.strftime("%Y-%m-%dT%H:%M:%SZ")})
            update_stats(block)
        return 1

    try:
        results, stats, state = build(cfg, fetcher, load_state(), now)
    except SourceError as exc:
        return abort(str(exc))
    for name, s in stats["niveis"].items():
        log(f"[urls/{name}] elegiveis {s['elegiveis']} | apos seguranca {s['apos_seguranca']} | persistencia "
            f"{s['persistencia']} (retidos {s['retidos_1a_vez']}) | tolerancia {s['em_tolerancia']} | "
            f"remocoes {s['remocoes_por_motivo']} -> TOTAL {s['total']}")
    log(f"[urls] fontes {stats['fontes']}")
    log(f"[urls] funil {stats['funil']}")
    for t in tiers:
        old = count_lines(ROOT / t["file"])
        problem = check_safety(t["name"], stats["niveis"][t["name"]]["total"], old, stats["niveis"][t["name"]], sg)
        if problem and not args.force:
            return abort(f"nivel {t['name']}: {problem}")
    if args.dry_run:
        return 0
    changed = []
    for t in tiers:
        path = ROOT / t["file"]
        content = render(results[t["name"]], ucfg, t, now)
        old_text = path.read_text(encoding="utf-8") if path.exists() else ""
        if agg.content_without_timestamp(old_text) != agg.content_without_timestamp(content):
            agg.write_atomic(path, content)
            changed.append(t["file"])
    block = {"estado": "ok", "motivo": None, "gerado_em": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
             "ultima_tentativa": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
             "nivel_por_omissao": next((t["file"] for t in tiers if t.get("default")), "urls.txt"),
             "total": {t["name"]: len(results[t["name"]]) for t in tiers},
             "salvaguardas": sg, **stats}
    update_stats(block)
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    agg.write_atomic(STATE_FILE, json.dumps(state, separators=(",", ":")) + "\n")
    if isinstance(fetcher, agg.CachedFetcher):
        log(f"[urls/http] {fetcher.stats}")
    log("listas de URLs atualizadas: " + (", ".join(changed) if changed else "nenhuma (sem alteracoes)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
