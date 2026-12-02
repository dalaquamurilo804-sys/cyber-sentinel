"""Exportação em CSV/JSON e relatório HTML (o próprio painel com os dados embutidos)."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from .metrics import VIEWS

WEB = Path(__file__).resolve().parent / "web" / "painel.html"
DATA_TAG = '<script id="dados" type="application/json"></script>'


FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _cell(value):
    """Evita injeção de fórmula no Excel: os logs vêm de atacantes (honeypot)."""
    if value is None:
        return ""
    if isinstance(value, str) and value.startswith(FORMULA_START):
        return "'" + value
    return value


def write_events_csv(result: dict, path: Path) -> Path:
    cols = ["t", "fonte", "ip_origem", "ip_destino", "porta", "tipo", "resumo",
            "prioridade", "sessao", "cenario", "integracao"]
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:   # BOM: abre certo no Excel
        w = csv.writer(fh, delimiter=";")
        w.writerow(cols)
        for r in result["eventos"]:
            w.writerow([_cell(r[c]) for c in cols])
    return path


def write_metrics_csv(result: dict, path: Path) -> Path:
    v = result["metricas"]["visoes"]
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(["visao", "cenario", "nome", "detectado", "alertas", "tempo_ate_alerta_s"])
        for view in VIEWS:
            for sid, d in v[view]["por_cenario"].items():
                tta = d["tempo_ate_alerta_s"]
                w.writerow([view, _cell(sid), _cell(d["nome"]), int(d["detectado"]), d["alertas"],
                            "" if tta is None else f"{tta:.3f}".replace(".", ",")])
    return path


def write_json(obj, path: Path) -> Path:
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def render_report(result: dict) -> str:
    html = WEB.read_text(encoding="utf-8")
    payload = json.dumps(result, ensure_ascii=False).replace("</", "<\\/")
    if DATA_TAG not in html:
        raise RuntimeError("marcador de dados não encontrado em painel.html")
    return html.replace(DATA_TAG, f'<script id="dados" type="application/json">{payload}</script>')


def write_report(result: dict, path: Path) -> Path:
    path.write_text(render_report(result), encoding="utf-8")
    return path
