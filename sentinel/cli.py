"""Linha de comando do Cyber Sentinel.

  painel     abre o painel no navegador (servidor local)
  analisar   lê os logs, calcula as métricas, exporta CSV/JSON/HTML e grava os hashes
  verificar  confere se algum arquivo de uma análise foi alterado
"""
from __future__ import annotations

import argparse
import sys
import threading
import webbrowser
from pathlib import Path

from . import integrity, runner
from .metrics import VIEWS, Params

LABEL = {"snort": "Snort", "cowrie": "Cowrie", "uniao": "União", "integrado": "Integrado"}


def _params(a: argparse.Namespace) -> Params:
    return Params(a.tolerancia, a.corroboracao, a.prioridade)


def print_summary(result: dict) -> None:
    for i in result["entradas"]:
        if i["fonte"] != "cenarios":
            print(f"{LABEL[i['fonte']]:7} {i['eventos']} eventos lidos, {i['ignoradas']} linhas ignoradas")
    v = result["metricas"]["visoes"]
    print()
    print(f"{'':28}" + "".join(f"{LABEL[k]:>11}" for k in VIEWS))

    def line(label, fn):
        print(f"{label:28}" + "".join(f"{fn(v[k]):>11}" for k in VIEWS))

    line("Taxa de detecção", lambda d: f"{d['taxa_deteccao'] * 100:.0f}%")
    line("Falsos positivos (alertas)", lambda d: str(d["falsos_positivos"]))
    line("Falsos negativos", lambda d: str(d["falsos_negativos"]))
    line("Tempo médio de alerta", lambda d: "-" if d["tempo_medio_alerta_s"] is None else f"{d['tempo_medio_alerta_s']:.2f}s")
    line("Volume de alertas", lambda d: str(d["volume_total"]))
    r = result["metricas"]["reducao_fp"]
    if r is not None:
        print(f"\nRedução de falsos positivos (integrado x união): {r * 100:.1f}%")


def cmd_analisar(a: argparse.Namespace) -> int:
    try:
        result, run_dir = runner.analyze_paths(Path(a.saida), a.snort, a.cowrie, a.cenarios, _params(a),
                                               year=a.ano, snort_utc_offset=a.snort_utc_offset)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    print_summary(result)
    print(f"\nResultados em {run_dir.resolve()}  (abra relatorio.html)")
    return 0


def cmd_verificar(a: argparse.Namespace) -> int:
    d = Path(a.pasta)
    if not (d / integrity.MANIFEST).is_file():
        print(f"Erro: {d / integrity.MANIFEST} não existe", file=sys.stderr)
        return 1
    res = integrity.verify_manifest(d)
    for name, status in res:
        print(f"{status:9} {name}")
    bad = [r for r in res if r[1] != "OK"]
    print("\nÍntegro." if not bad else f"\n{len(bad)} arquivo(s) com problema.")
    return 0 if not bad else 2


def cmd_painel(a: argparse.Namespace) -> int:
    from .server import serve
    if not a.sem_navegador:
        threading.Timer(0.8, lambda: webbrowser.open(f"http://127.0.0.1:{a.porta}")).start()
    serve(Path(a.saida), a.porta)
    return 0


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--saida", default="resultados", help="pasta onde as análises são gravadas")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cyber_sentinel")
    sub = p.add_subparsers(dest="cmd", required=True)

    pa = sub.add_parser("painel", help="abre o painel no navegador")
    _common(pa)
    pa.add_argument("--porta", type=int, default=8765)
    pa.add_argument("--sem-navegador", action="store_true", help="não abrir o navegador sozinho")
    pa.set_defaults(fn=cmd_painel)

    an = sub.add_parser("analisar", help="calcula as métricas a partir dos logs")
    _common(an)
    an.add_argument("--snort", help="arquivo alert_fast ou alert_json do Snort")
    an.add_argument("--cowrie", help="arquivo cowrie.json")
    an.add_argument("--cenarios", required=True, help="JSON com os cenários executados")
    an.add_argument("--tolerancia", type=float, default=5.0, help="segundos de tolerância na janela do cenário (5)")
    an.add_argument("--corroboracao", type=float, default=60.0, help="janela de corroboração Snort x Cowrie, em segundos (60)")
    an.add_argument("--prioridade", type=int, default=1,
                    help="alertas do Snort com prioridade até este valor entram sem corroboração; 0 desliga (1)")
    an.add_argument("--ano", type=int, default=2026, help="ano, se o Snort não rodou com -y")
    an.add_argument("--snort-utc-offset", type=float, default=0.0,
                    help="fuso do Snort em horas, se não rodou com -U (ex.: -3)")
    an.set_defaults(fn=cmd_analisar)

    ve = sub.add_parser("verificar", help="confere os hashes SHA-256 de uma análise")
    ve.add_argument("pasta", help="pasta da análise (ex.: resultados/20261018-140000)")
    ve.set_defaults(fn=cmd_verificar)

    a = p.parse_args(argv)
    return a.fn(a)
