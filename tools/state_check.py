#!/usr/bin/env python3
"""Verifica o estado (state/state.json) contra as listas publicadas.

Usado pelo workflow:
  * na migracao unica (cache do Actions -> branch `state`), com --strict: o estado importado tem de
    existir, ter a versao atual, nao estar vazio e conter exatamente os IPs de cada lista (menos os de
    manual.txt, que nao vivem no estado). Se falhar, a execucao para e nada e gravado no branch.
  * nas execucoes normais, sem --strict: so informa (as diferencas sao normais se uma execucao anterior
    publicou as listas mas nao conseguiu gravar o estado; a execucao seguinte corrige-as).

Codigos de saida: 0 = ok (ou so avisos sem --strict); 1 = estado invalido/inconsistente com --strict.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import aggregate as a  # noqa: E402


def list_ips(path: Path) -> set:
    if not path.exists():
        return set()
    out = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "/" in s:
            continue
        try:
            out.add(str(ipaddress.ip_address(s)))
        except ValueError:
            continue
    return out


def list_invalid_entries(path: Path) -> list:
    """Linhas nao-comentario que contem CIDR ('/') ou nao sao IPs individuais validos."""
    if not path.exists():
        return []
    bad = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "/" in s:
            bad.append(s)
            continue
        try:
            ipaddress.ip_address(s)
        except ValueError:
            bad.append(s)
    return bad


def check(state: dict | None, cfg: dict, root: Path = ROOT) -> tuple[list, list, dict]:
    """Devolve (erros, avisos, contagens:{nivel:n_listados})."""
    errors: list = []
    warnings: list = []
    counts: dict = {}
    if state is None:
        return ["estado inexistente, invalido ou de versao desconhecida"], warnings, counts
    tiers_state = state.get("tiers") or {}
    manual = {str(ip) for ip in a.load_manual(root / "manual.txt")}
    for t in a.get_tiers(cfg):
        name = t["name"]
        listed = set((tiers_state.get(name) or {}).get("listed", {}))
        counts[name] = len(listed)
        if name not in tiers_state:
            errors.append(f"{name}: nivel ausente do estado")
            continue
        if not listed:
            errors.append(f"{name}: estado sem IPs listados")
            continue
        invalid = list_invalid_entries(root / t["file"])
        if invalid:
            errors.append(f"{name}: {len(invalid)} entradas CIDR ou invalidas na lista publicada "
                          f"(ex.: {', '.join(invalid[:3])})")
        published = list_ips(root / t["file"])
        missing = published - manual - listed
        extra = listed - published
        if missing:
            errors.append(f"{name}: {len(missing)} IPs da lista publicada nao estao no estado "
                          f"(ex.: {', '.join(sorted(missing)[:3])})")
        if extra:
            errors.append(f"{name}: {len(extra)} IPs no estado nao estao na lista publicada "
                          f"(ex.: {', '.join(sorted(extra)[:3])})")
    return errors, warnings, counts


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", default=str(a.STATE_FILE))
    ap.add_argument("--strict", action="store_true", help="falha (exit 1) se houver qualquer inconsistencia")
    args = ap.parse_args(argv)
    cfg = json.loads(a.SOURCES_FILE.read_text(encoding="utf-8"))
    state = a.load_state(Path(args.state))
    errors, warnings, counts = check(state, cfg)
    print("estado: " + ", ".join(f"{k}={v}" for k, v in counts.items()) if counts else "estado: vazio")
    for w in warnings:
        print(f"[aviso] {w}")
    for e in errors:
        print(f"[{'erro' if args.strict else 'aviso'}] {e}")
    if errors and args.strict:
        return 1
    if not errors:
        print("estado consistente com as listas publicadas")
    return 0


if __name__ == "__main__":
    sys.exit(main())
