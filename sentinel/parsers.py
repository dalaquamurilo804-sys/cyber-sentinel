"""Leitura dos logs do Snort (alert_fast ou alert_json) e do Cowrie (JSON lines).

Todos os horários são convertidos para UTC. O Snort deve rodar com -U (UTC) e
-y (ano no timestamp); se não for o caso, informe snort_utc_offset e year.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Optional

from .models import Event

# Exemplo (Snort 2.9 com -y):
# 10/18/26-14:03:22.123456  [**] [1:1000001:1] CS SSH brute force [**] [Classification: Attempted Administrator Privilege Gain] [Priority: 1] {TCP} 10.10.0.66:51234 -> 10.10.0.20:22
# Snort 3 coloca a mensagem entre aspas; as duas formas são aceitas.
FAST_RE = re.compile(
    r"^(?P<mon>\d{2})/(?P<day>\d{2})(?:/(?P<yr>\d{2,4}))?-(?P<time>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+\"?(?P<msg>.*?)\"?\s+\[\*\*\]"
    r"(?:\s+\[Classification:\s*(?P<cls>[^\]]*)\])?"
    r"(?:\s+\[Priority:\s*(?P<prio>\d+)\])?"
    r"\s+\{(?P<proto>\w+)\}\s+(?P<src>[\d.]+)(?::(?P<sport>\d+))?\s+->\s+(?P<dst>[\d.]+)(?::(?P<dport>\d+))?"
)


def _snort_ts(mon: str, day: str, yr: Optional[str], hms: str, year: int, offset_h: float) -> datetime:
    if yr:
        y = int(yr)
        year = y + 2000 if y < 100 else y
    if "." not in hms:
        hms += ".0"
    local = datetime.strptime(f"{year}-{mon}-{day} {hms}", "%Y-%m-%d %H:%M:%S.%f")
    return (local - timedelta(hours=offset_h)).replace(tzinfo=timezone.utc)


def parse_snort_fast_line(line: str, year: int = 2026, snort_utc_offset: float = 0.0) -> Optional[Event]:
    m = FAST_RE.match(line.strip())
    if not m:
        return None
    g = m.groupdict()
    return Event(
        ts=_snort_ts(g["mon"], g["day"], g["yr"], g["time"], year, snort_utc_offset),
        source="snort",
        src_ip=g["src"],
        dst_ip=g["dst"],
        dst_port=int(g["dport"]) if g["dport"] else None,
        kind=g["msg"].strip(),
        priority=int(g["prio"]) if g["prio"] else 3,
        sid=int(g["sid"]),
        detail={"classification": g["cls"] or "", "proto": g["proto"],
                "src_port": int(g["sport"]) if g["sport"] else None},
        raw=line.rstrip("\n"),
    )


def parse_snort_json_line(line: str, year: int = 2026, snort_utc_offset: float = 0.0) -> Optional[Event]:
    """Formato alert_json do Snort 3."""
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        return None
    ts = d.get("timestamp", "")
    m = re.match(r"(\d{2})/(\d{2})(?:/(\d{2,4}))?-([\d:.]+)", ts)
    if not m or "src_addr" not in d:
        return None
    return Event(
        ts=_snort_ts(m.group(1), m.group(2), m.group(3), m.group(4), year, snort_utc_offset),
        source="snort",
        src_ip=d["src_addr"],
        dst_ip=d.get("dst_addr", ""),
        dst_port=_port(d.get("dst_port")),
        kind=d.get("msg", "").strip('"'),
        priority=int(d.get("priority", 3)),
        sid=int(d.get("sid", 0)),
        detail={"classification": d.get("class", ""), "proto": d.get("proto", ""),
                "src_port": d.get("src_port")},
        raw=line.rstrip("\n"),
    )


def _port(value) -> Optional[int]:
    """Porta como inteiro de 0 a 65535; qualquer outra coisa vira None (log é entrada não confiável)."""
    try:
        p = int(value)
    except (TypeError, ValueError):
        return None
    return p if 0 <= p <= 65535 else None


def parse_cowrie_line(line: str) -> Optional[Event]:
    try:
        d = json.loads(line)
    except json.JSONDecodeError:
        return None
    if "eventid" not in d or "src_ip" not in d:
        return None
    ts = datetime.fromisoformat(d["timestamp"].replace("Z", "+00:00"))
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return Event(
        ts=ts.astimezone(timezone.utc),
        source="cowrie",
        src_ip=d["src_ip"],
        dst_ip=d.get("dst_ip", ""),
        dst_port=_port(d.get("dst_port")),
        kind=d["eventid"],
        session=d.get("session"),
        detail={k: v for k, v in d.items() if k not in ("eventid", "src_ip", "timestamp")},
        raw=line.rstrip("\n"),
    )


def _lines(path: Path) -> Iterable[str]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.strip():
                yield line


def load_snort(path: str | Path, year: int = 2026, snort_utc_offset: float = 0.0) -> tuple[list[Event], int]:
    """Retorna (eventos, linhas ignoradas). Detecta sozinho fast x json."""
    events, skipped = [], 0
    for line in _lines(Path(path)):
        parser = parse_snort_json_line if line.lstrip().startswith("{") else parse_snort_fast_line
        ev = parser(line, year, snort_utc_offset)
        if ev:
            events.append(ev)
        else:
            skipped += 1
    return events, skipped


def load_cowrie(path: str | Path) -> tuple[list[Event], int]:
    events, skipped = [], 0
    for line in _lines(Path(path)):
        ev = parse_cowrie_line(line)
        if ev:
            events.append(ev)
        else:
            skipped += 1
    return events, skipped
