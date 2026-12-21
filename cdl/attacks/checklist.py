"""Technique checklist: which Stratus techniques may run, and what they cost."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass
class Technique:
    id: str
    attack_id: str
    tactic: str
    key_events: list[str]
    prerequisites: str
    cost: str
    free_confirmed: bool
    phase: int


def load_techniques(path: Path = Path("attacks/techniques.yaml")) -> dict[str, Technique]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    out = {}
    for tid, v in data.items():
        out[tid] = Technique(
            id=tid,
            attack_id=str(v["attack_id"]),
            tactic=v["tactic"],
            key_events=list(v["key_events"]),
            prerequisites=v.get("prerequisites", ""),
            cost=v.get("cost", ""),
            free_confirmed=bool(v.get("free_confirmed", False)),
            phase=int(v["phase"]),
        )
    return out
