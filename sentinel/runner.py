"""Executa uma análise completa numa pasta: lê, calcula, exporta e grava os hashes.

Estrutura da pasta de uma execução:
  logs/                 cópia exata dos arquivos de entrada
  resultado.json        tudo o que o painel mostra
  metricas.json         só as métricas do Quadro 1
  eventos.csv           todos os eventos, com cenário e situação na integração
  metricas_por_cenario.csv
  relatorio.html        o painel com os dados embutidos (abre sem servidor)
  hashes.sha256         SHA-256 de todos os arquivos acima
"""
from __future__ import annotations

import json
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional

from . import analysis, export, integrity, metrics, parsers
from .metrics import Params

SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_name(name: str, fallback: str) -> str:
    n = SAFE.sub("_", Path(name or "").name).strip("._")
    return n or fallback


def new_run_dir(base: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    d, i = base / stamp, 1
    while d.exists():
        i += 1
        d = base / f"{stamp}-{i}"
    (d / "logs").mkdir(parents=True)
    return d


def analyze(run_dir: Path, snort: Optional[Path], cowrie: Optional[Path], cenarios: Path,
            params: Params, year: int = 2026, snort_utc_offset: float = 0.0,
            example: bool = False) -> dict:
    """Os arquivos já devem estar em run_dir/logs."""
    if not snort and not cowrie:
        raise ValueError("informe ao menos um log (Snort ou Cowrie)")
    scenarios = metrics.load_scenarios(cenarios)
    if not scenarios:
        raise ValueError("o arquivo de cenários está vazio")

    inputs, s_ev, c_ev = [], [], []
    if snort:
        s_ev, skip = parsers.load_snort(snort, year, snort_utc_offset)
        inputs.append({"fonte": "snort", "arquivo": snort.name, "eventos": len(s_ev),
                       "ignoradas": skip, "sha256": integrity.sha256_file(snort)})
    if cowrie:
        c_ev, skip = parsers.load_cowrie(cowrie)
        inputs.append({"fonte": "cowrie", "arquivo": cowrie.name, "eventos": len(c_ev),
                       "ignoradas": skip, "sha256": integrity.sha256_file(cowrie)})
    inputs.append({"fonte": "cenarios", "arquivo": cenarios.name, "eventos": len(scenarios),
                   "ignoradas": 0, "sha256": integrity.sha256_file(cenarios)})
    if not s_ev and not c_ev:
        raise ValueError("nenhuma linha dos logs foi reconhecida; confira o formato (alert_fast, alert_json ou cowrie.json)")

    result = analysis.run(s_ev, c_ev, scenarios, params, inputs, example)
    result["pasta"] = run_dir.name

    outputs = [
        export.write_json(result, run_dir / "resultado.json"),
        export.write_json(result["metricas"], run_dir / "metricas.json"),
        export.write_events_csv(result, run_dir / "eventos.csv"),
        export.write_metrics_csv(result, run_dir / "metricas_por_cenario.csv"),
        export.write_report(result, run_dir / "relatorio.html"),
    ]
    logs = sorted(p for p in (run_dir / "logs").iterdir() if p.is_file())
    integrity.write_manifest(logs + outputs, run_dir)
    return result


def analyze_paths(base: Path, snort: Optional[str], cowrie: Optional[str], cenarios: str,
                  params: Params, **kw) -> tuple[dict, Path]:
    run_dir = new_run_dir(base)
    copied = {}
    for key, src in (("snort", snort), ("cowrie", cowrie), ("cenarios", cenarios)):
        if src:
            dst = run_dir / "logs" / safe_name(src, key)
            if dst.exists():
                dst = run_dir / "logs" / f"{key}_{dst.name}"
            shutil.copy2(src, dst)
            copied[key] = dst
    try:
        return analyze(run_dir, copied.get("snort"), copied.get("cowrie"), copied["cenarios"], params, **kw), run_dir
    except Exception:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise


def analyze_texts(base: Path, files: dict[str, dict], params: Params, **kw) -> tuple[dict, Path]:
    """files = {"snort": {"nome", "texto"}, "cowrie": {...}, "cenarios": {...}}."""
    if not files.get("cenarios"):
        raise ValueError("falta o arquivo de cenários")
    json.loads(files["cenarios"]["texto"])   # erro claro antes de criar a pasta
    run_dir = new_run_dir(base)
    paths = {}
    for key in ("snort", "cowrie", "cenarios"):
        f = files.get(key)
        if f and f.get("texto"):
            dst = run_dir / "logs" / f"{key}_{safe_name(f.get('nome', ''), key)}"
            dst.write_text(f["texto"], encoding="utf-8", newline="")
            paths[key] = dst
    try:
        return analyze(run_dir, paths.get("snort"), paths.get("cowrie"), paths["cenarios"], params, **kw), run_dir
    except Exception:
        shutil.rmtree(run_dir, ignore_errors=True)
        raise
