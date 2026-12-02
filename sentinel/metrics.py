"""Métricas do Quadro 1 do artigo.

Entrada: eventos já lidos (parsers.py) e a lista de cenários executados, que
o pesquisador preenche a partir do protocolo de testes (IP de origem, início
e fim de cada cenário, em UTC).

Atribuição: um evento pertence a um cenário quando o IP de origem é o do
cenário e o horário cai em [início - tolerância, fim + tolerância].

Visões calculadas:
  snort      só os alertas do Snort
  cowrie     só os eventos do Cowrie
  uniao      os dois somados, sem nenhum cruzamento
  integrado  correlação da seção 4.3: todo evento do Cowrie, mais os alertas do
             Snort corroborados por um evento do Cowrie do mesmo IP de origem
             dentro da janela de corroboração. Alertas do Snort com prioridade
             <= prioridade_sem_corroboracao também entram, para não perder o que
             nunca chega ao honeypot (seção 2.3). Use 0 para desligar.
"""
from __future__ import annotations

import json
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import mean
from typing import Optional

from .models import Event

VIEWS = ("snort", "cowrie", "uniao", "integrado")


@dataclass
class Scenario:
    sid: str
    name: str
    src_ip: str
    start: datetime
    end: datetime


@dataclass
class Params:
    tolerancia_s: float = 5.0
    corroboracao_s: float = 60.0
    prioridade_sem_corroboracao: int = 1

    def validate(self) -> None:
        if self.tolerancia_s < 0 or self.corroboracao_s < 0:
            raise ValueError("tolerância e janela de corroboração não podem ser negativas")
        if not 0 <= self.prioridade_sem_corroboracao <= 4:
            raise ValueError("prioridade sem corroboração deve estar entre 0 e 4")


def _dt(s: str) -> datetime:
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def parse_scenarios(data: dict) -> list[Scenario]:
    if not isinstance(data, dict) or not isinstance(data.get("cenarios"), list):
        raise ValueError('o arquivo de cenários precisa ter a chave "cenarios" com uma lista')
    out = []
    for i, c in enumerate(data["cenarios"], 1):
        missing = [k for k in ("id", "ip_origem", "inicio", "fim") if k not in c]
        if missing:
            raise ValueError(f"cenário {i}: faltam os campos {', '.join(missing)}")
        try:
            s = Scenario(str(c["id"]), c.get("nome", str(c["id"])), c["ip_origem"],
                         _dt(c["inicio"]), _dt(c["fim"]))
        except ValueError as exc:
            raise ValueError(f"cenário {c['id']}: horário inválido ({exc})") from None
        if s.end < s.start:
            raise ValueError(f"cenário {s.sid}: fim antes do início")
        out.append(s)
    if len({s.sid for s in out}) != len(out):
        raise ValueError("há cenários com o mesmo id")
    return out


def load_scenarios(path: str | Path) -> list[Scenario]:
    return parse_scenarios(json.loads(Path(path).read_text(encoding="utf-8")))


def attribute(ev: Event, scenarios: list[Scenario], tol: timedelta) -> Optional[Scenario]:
    for s in scenarios:
        if ev.src_ip == s.src_ip and s.start - tol <= ev.ts <= s.end + tol:
            return s
    return None


def integration_reason(events: list[Event], p: Params) -> dict[int, Optional[str]]:
    """Para cada evento (por id()), o motivo de entrar na visão integrada, ou None."""
    cowrie_ts: dict[str, list[float]] = defaultdict(list)
    for e in events:
        if e.source == "cowrie":
            cowrie_ts[e.src_ip].append(e.ts.timestamp())
    for v in cowrie_ts.values():
        v.sort()

    out: dict[int, Optional[str]] = {}
    for e in events:
        if e.source == "cowrie":
            out[id(e)] = "honeypot"
            continue
        ts = cowrie_ts.get(e.src_ip, [])
        t = e.ts.timestamp()
        i = bisect_left(ts, t - p.corroboracao_s)
        if i < len(ts) and ts[i] <= t + p.corroboracao_s:
            out[id(e)] = "corroborado"
        elif p.prioridade_sem_corroboracao and (e.priority or 3) <= p.prioridade_sem_corroboracao:
            out[id(e)] = "prioridade"
        else:
            out[id(e)] = None
    return out


def _view_events(events: list[Event], view: str, reason: dict[int, Optional[str]]) -> list[Event]:
    if view == "uniao":
        return events
    if view == "integrado":
        return [e for e in events if reason[id(e)]]
    return [e for e in events if e.source == view]


def compute(events: list[Event], scenarios: list[Scenario], params: Params | None = None) -> dict:
    p = params or Params()
    p.validate()
    tol = timedelta(seconds=p.tolerancia_s)
    events = sorted(events, key=lambda e: e.ts)
    reason = integration_reason(events, p)
    result: dict = {
        "parametros": vars(p).copy(),
        "total_cenarios": len(scenarios),
        "visoes": {},
        "integracao": {
            "snort_total": sum(1 for e in events if e.source == "snort"),
            "snort_corroborados": sum(1 for e in events if reason[id(e)] == "corroborado"),
            "snort_por_prioridade": sum(1 for e in events if reason[id(e)] == "prioridade"),
            "snort_descartados": sum(1 for e in events if e.source == "snort" and not reason[id(e)]),
        },
    }

    for view in VIEWS:
        evs = _view_events(events, view, reason)
        by_scn: dict[str, list[Event]] = {s.sid: [] for s in scenarios}
        unmatched = 0
        for e in evs:
            s = attribute(e, scenarios, tol)
            if s:
                by_scn[s.sid].append(e)
            else:
                unmatched += 1

        per_scn, ttas = {}, []
        for s in scenarios:
            hits = by_scn[s.sid]
            tta = (hits[0].ts - s.start).total_seconds() if hits else None
            if tta is not None:
                ttas.append(tta)
            per_scn[s.sid] = {"nome": s.name, "detectado": bool(hits),
                              "alertas": len(hits), "tempo_ate_alerta_s": tta}

        detected = sum(1 for v in per_scn.values() if v["detectado"])
        result["visoes"][view] = {
            "taxa_deteccao": detected / len(scenarios) if scenarios else 0.0,
            "detectados": detected,
            "falsos_negativos": len(scenarios) - detected,
            "falsos_positivos": unmatched,
            "tempo_medio_alerta_s": mean(ttas) if ttas else None,
            "volume_total": len(evs),
            "por_cenario": per_scn,
        }

    fp_u = result["visoes"]["uniao"]["falsos_positivos"]
    fp_i = result["visoes"]["integrado"]["falsos_positivos"]
    result["reducao_fp"] = (fp_u - fp_i) / fp_u if fp_u else None
    return result
