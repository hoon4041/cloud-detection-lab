"""Labeled public CloudTrail datasets: python -m cdl fetch-public."""

from __future__ import annotations

import hashlib
import json
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import yaml

MANIFEST = Path("datasets/public.yaml")
DEST = Path("data/public")  # git-ignored: third-party logs contain other people's account ids


@dataclass
class Dataset:
    id: str
    path: str
    sha256: str
    bytes: int
    attack_events: list[str]
    in_scope: bool
    needs_correlation: bool

    def is_attack(self, event: dict) -> bool:
        return "*" in self.attack_events or event.get("eventName") in self.attack_events


@dataclass
class Manifest:
    repository: str
    commit: str
    license: str
    datasets: list[Dataset]
    excluded: list[dict]


def load_manifest(path: Path = MANIFEST) -> Manifest:
    d = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return Manifest(d["repository"], d["commit"], d["license"], [Dataset(**x) for x in d["datasets"]], d["excluded"])


def parse_events(text: str) -> list[dict]:
    """Read JSON objects however they are joined (lines, pretty-printed, {"Records": []}); drop repeated eventIDs."""
    decoder, i, by_id = json.JSONDecoder(), 0, {}
    text = text.lstrip("\ufeff")
    while True:
        while i < len(text) and text[i] in " \t\r\n,":
            i += 1
        if i >= len(text):
            return list(by_id.values())
        obj, i = decoder.raw_decode(text, i)
        for event in obj.get("Records", [obj]):
            by_id.setdefault(event["eventID"], event)


def _http_get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as resp:
        return resp.read()


def fetch(manifest: Manifest, dest: Path, *, get: Callable[[str], bytes] = _http_get) -> int:
    """Download missing files at the pinned commit. A file is written only if its sha256 matches."""
    root = Path(dest).resolve()
    base = manifest.repository.replace("https://github.com/", "https://media.githubusercontent.com/media/")

    def one(ds: Dataset) -> int:
        target = (root / ds.path).resolve()
        if not target.is_relative_to(root):
            raise ValueError(f"{ds.id}: path escapes the destination folder")
        if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == ds.sha256:
            return 0
        body = get(f"{base}/{manifest.commit}/{ds.path}")
        if hashlib.sha256(body).hexdigest() != ds.sha256:
            raise ValueError(f"{ds.id}: sha256 does not match datasets/public.yaml")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
        return 1

    with ThreadPoolExecutor(8) as pool:
        return sum(pool.map(one, manifest.datasets))


def register(sub) -> None:
    p = sub.add_parser("fetch-public", help="download the labeled public CloudTrail datasets into data/public")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    m = load_manifest()
    print(f"downloading up to {sum(d.bytes for d in m.datasets) / 1e6:.0f} MB from {m.repository}")
    print(f"{fetch(m, DEST)} files downloaded, {len(m.datasets)} verified")
    return 0
