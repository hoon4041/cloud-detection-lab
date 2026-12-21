"""Lab configuration loaded from lab.toml (git-ignored)."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class LabConfig:
    management_account_id: str
    lab_account_id: str
    attacker_profile: str
    admin_profile: str
    lab_region: str = "ap-northeast-2"
    global_region: str = "us-east-1"
    stratus_cmd: list[str] = field(default_factory=lambda: ["stratus"])
    resource_prefixes: list[str] = field(default_factory=lambda: ["stratus-red-team", "cdl-benign"])


def load_config(path: Path = Path("lab.toml")) -> LabConfig:
    with open(path, "rb") as f:
        return LabConfig(**tomllib.load(f))
