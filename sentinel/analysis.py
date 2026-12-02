"""Monta o resultado completo de uma análise (usado pela CLI e pelo painel)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import metrics
from .metrics import Params, Scenario
from .models import Event

# Passos "redondos" para a série temporal, em segundos.
STEPS = (1, 5, 10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 86400)
TARGET_BUCKETS = 120


def _iso(d: datetime) -> str:
    return d.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def time_series(events: list[Event], reason: dict[int, Optional[str]], scenarios: list[Scenario]) -> dict:
    times = [e.ts for e in events] + [s.start for s in scenarios] + [s.end for s in scenarios]
    if not times:
        return {"passo_s": 60, "pontos": []}
    t0, t1 = min(times), max(times)
    span = max((t1 - t0).total_seconds(), 1)
    step = next((s for s in STEPS if span / s <= TARGET_BUCKETS), STEPS[-1])
    base = datetime.fromtimestamp(int(t0.timestamp()) // step * step, tz=timezone.utc)
    n = int((t1 - base).total_seconds() // step) + 1
    pts = [{"t": _iso(base + timedelta(seconds=i * step)), "snort": 0, "cowrie": 0, "integrado": 0}
           for i in range(n)]
    for e in events:
        i = int((e.ts - base).total_seconds() // step)
        pts[i][e.source] += 1
        if reason[id(e)]:
            pts[i]["integrado"] += 1
    return {"passo_s": step, "pontos": pts}


def volume_by_type(events: list[Event], top: int = 12) -> list[dict]:
    c = Counter((e.source, e.kind) for e in events)
    return [{"fonte": f, "tipo": k, "n": n} for (f, k), n in c.most_common(top)]


def run(snort: list[Event], cowrie: list[Event], scenarios: list[Scenario], params: Params,
        inputs: list[dict], example: bool = False) -> dict:
    events = sorted(snort + cowrie, key=lambda e: e.ts)
    m = metrics.compute(events, scenarios, params)
    reason = metrics.integration_reason(events, params)
    tol = timedelta(seconds=params.tolerancia_s)

    # No Cowrie só o session.connect traz destino; os demais eventos herdam pela sessão.
    dest = {e.session: (e.dst_ip, e.dst_port) for e in cowrie if e.session and e.dst_ip}

    rows = []
    for e in events:
        s = metrics.attribute(e, scenarios, tol)
        dst_ip, dst_port = (e.dst_ip, e.dst_port) if e.dst_ip else dest.get(e.session, ("", None))
        rows.append({
            "t": _iso(e.ts), "fonte": e.source, "ip_origem": e.src_ip, "ip_destino": dst_ip,
            "porta": dst_port, "tipo": e.kind, "resumo": e.summary(), "prioridade": e.priority,
            "sessao": e.session, "cenario": s.sid if s else None, "integracao": reason[id(e)],
        })

    return {
        "versao": 1,
        "gerado_em": _iso(datetime.now(timezone.utc)),
        "exemplo": example,
        "entradas": inputs,
        "cenarios": [{"id": s.sid, "nome": s.name, "ip_origem": s.src_ip,
                      "inicio": _iso(s.start), "fim": _iso(s.end)} for s in scenarios],
        "metricas": m,
        "serie": time_series(events, reason, scenarios),
        "por_tipo": volume_by_type(events),
        "eventos": rows,
    }
