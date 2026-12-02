"""Estruturas de dados compartilhadas pelo pipeline do Cyber Sentinel."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Technique:
    """Técnica do MITRE ATT&CK associada a um evento."""
    tactic: str          # ex.: "Credential Access"
    technique_id: str    # ex.: "T1110.001"
    name: str            # ex.: "Password Guessing"

    def label(self) -> str:
        return f"{self.technique_id} {self.name}"


@dataclass
class Event:
    """Um registro normalizado vindo do Snort ou do Cowrie."""
    ts: datetime                 # sempre em UTC (timezone-aware)
    source: str                  # "snort" | "cowrie"
    src_ip: str
    dst_ip: str
    dst_port: Optional[int]
    kind: str                    # Snort: mensagem da assinatura / Cowrie: eventid
    priority: Optional[int] = None   # só Snort (1 = mais grave)
    sid: Optional[int] = None        # só Snort
    session: Optional[str] = None    # só Cowrie
    detail: dict = field(default_factory=dict)
    technique: Optional[Technique] = None
    raw: str = ""

    def summary(self) -> str:
        if self.source == "snort":
            return f"[P{self.priority}] {self.kind}"
        d = self.detail
        if self.kind == "cowrie.login.failed":
            return f"login falhou {d.get('username')}:{d.get('password')}"
        if self.kind == "cowrie.login.success":
            return f"login OK {d.get('username')}:{d.get('password')}"
        if self.kind == "cowrie.command.input":
            return f"$ {d.get('input')}"
        if self.kind == "cowrie.session.file_download":
            return f"download {d.get('url')}"
        if self.kind == "cowrie.client.version":
            return f"cliente {d.get('version')}"
        return self.kind.replace("cowrie.", "")


@dataclass
class Incident:
    """Conjunto de eventos do mesmo IP de origem próximos no tempo."""
    incident_id: str
    src_ip: str
    events: list[Event]
    score: int = 0
    confirmed: bool = False

    @property
    def start(self) -> datetime:
        return self.events[0].ts

    @property
    def end(self) -> datetime:
        return self.events[-1].ts

    @property
    def sources(self) -> set[str]:
        return {e.source for e in self.events}

    @property
    def corroborated(self) -> bool:
        """True quando Snort e Cowrie viram o mesmo atacante."""
        return self.sources == {"snort", "cowrie"}

    def count(self, source: str) -> int:
        return sum(1 for e in self.events if e.source == source)

    def techniques(self) -> list[Technique]:
        seen: dict[str, Technique] = {}
        for e in self.events:
            if e.technique and e.technique.technique_id not in seen:
                seen[e.technique.technique_id] = e.technique
        return list(seen.values())

    def credentials(self) -> list[tuple[str, str]]:
        out = []
        for e in self.events:
            if e.kind in ("cowrie.login.failed", "cowrie.login.success"):
                out.append((e.detail.get("username", ""), e.detail.get("password", "")))
        return out

    def commands(self) -> list[str]:
        return [e.detail.get("input", "") for e in self.events if e.kind == "cowrie.command.input"]
