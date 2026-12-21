"""Shared data types: run records (ground truth) and alerts."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

Phase = tuple[datetime, datetime]


def principal_key(arn: str) -> str:
    """Collapse an ARN to a stable principal identity.

    Assumed-role ARNs carry a per-session suffix, so every session of the same
    role must map to the same key.
    """
    if ":assumed-role/" in arn:
        return "assumed-role/" + arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    if ":role/" in arn:
        return "assumed-role/" + arn.rsplit("/", 1)[-1]
    if ":user/" in arn:
        return "user/" + arn.rsplit("/", 1)[-1]
    if arn.endswith(":root"):
        return "root"
    return arn


@dataclass
class RunRecord:
    run_id: str
    kind: Literal["attack", "benign"]
    technique_id: str | None
    principal_arn: str
    phases: dict[str, Phase]
    status: Literal["ok", "failed"]
    error: str | None = None

    def to_json(self) -> str:
        d = asdict(self)
        d["phases"] = {k: [s.isoformat(), e.isoformat()] for k, (s, e) in self.phases.items()}
        return json.dumps(d, ensure_ascii=False, indent=2)

    @classmethod
    def from_json(cls, s: str) -> RunRecord:
        d = json.loads(s)
        d["phases"] = {
            k: (datetime.fromisoformat(a), datetime.fromisoformat(b)) for k, (a, b) in d["phases"].items()
        }
        return cls(**d)

    def save(self, runs_dir: Path) -> Path:
        runs_dir.mkdir(parents=True, exist_ok=True)
        path = runs_dir / f"{self.run_id}.json"
        path.write_text(self.to_json(), encoding="utf-8")
        return path


@dataclass(frozen=True)
class Alert:
    rule_id: str
    rule_title: str
    ruleset: Literal["custom", "sigmahq"]
    event_id: str
    event_time: datetime
    event_name: str
    actor_arn: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["event_time"] = self.event_time.isoformat()
        return d

    @classmethod
    def from_dict(cls, d: dict) -> Alert:
        return cls(**{**d, "event_time": datetime.fromisoformat(d["event_time"])})
