"""Collect CloudTrail Event history (free, management events, 90 days).

python -m cdl collect --since ISO --until ISO   -> data/events.jsonl
python -m cdl latency <run_id>                  -> runs/<run_id>.latency.json
python -m cdl detonate <technique> --latency    -> same file, polled while the attack runs
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import boto3

from cdl.config import load_config
from cdl.models import RunRecord, principal_key

CALL_GAP_S = 0.5  # LookupEvents allows about 2 calls per second per account and region


def _lookup_all(client, start: datetime, end: datetime, sleep: Callable[[float], None]) -> Iterator[dict]:
    kwargs = {"StartTime": start, "EndTime": end}
    while True:
        resp = client.lookup_events(**kwargs)
        for e in resp.get("Events", []):
            yield json.loads(e["CloudTrailEvent"])
        token = resp.get("NextToken")
        if not token:
            return
        sleep(CALL_GAP_S)
        kwargs["NextToken"] = token


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def collect(clients: dict, start: datetime, end: datetime, out_path: Path, *, sleep=time.sleep) -> int:
    """Merge events from every region into out_path, deduped by eventID. Returns how many were new."""
    by_id = {r["eventID"]: r for r in _read_jsonl(out_path)}
    before = len(by_id)
    for i, client in enumerate(clients.values()):
        if i:
            sleep(CALL_GAP_S)
        for record in _lookup_all(client, start, end, sleep):
            by_id.setdefault(record["eventID"], record)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(by_id.values(), key=lambda r: (r.get("eventTime", ""), r["eventID"]))
    out_path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in ordered), encoding="utf-8")
    return len(by_id) - before


@dataclass(frozen=True)
class Sighting:
    seen_at: datetime
    event_time: datetime  # CloudTrail's own time for the earliest matching event
    exact: bool  # False: already visible at the first poll, so the delay is only an upper bound


def latency_record(seen: Sighting | None) -> dict:
    if seen is None:
        return {"visible_at": None, "log_latency_s": None, "upper_bound_s": None}
    delay = (seen.seen_at - seen.event_time).total_seconds()
    return {"visible_at": seen.seen_at.isoformat(),
            "log_latency_s": delay if seen.exact else None,
            "upper_bound_s": None if seen.exact else delay}


def poll_until_visible(
    client,  # one CloudTrail client or a list (one per region)
    principal: str,
    since: datetime,
    *,
    timeout_s: int = 1800,
    interval_s: int = 30,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    sleep=time.sleep,
) -> Sighting | None:
    """Poll until an event by `principal` (a principal_key) newer than `since` shows up; None on timeout."""
    clients = client if isinstance(client, list) else [client]
    first = None
    while True:
        now = clock()
        first = first or now
        times = [
            datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00"))
            for c in clients
            for record in _lookup_all(c, since, now, sleep)
            if principal_key((record.get("userIdentity") or {}).get("arn", "")) == principal
        ]
        if times:
            return Sighting(now, min(times), exact=now > first)
        if (now - first).total_seconds() >= timeout_s:
            return None
        sleep(interval_s)


class LatencyWatch:
    """Polls in a background thread so the delay is measured from the moment the attack starts."""

    def __init__(self, clients: list, principal: str, **poll_kwargs):
        self._clients, self._principal, self._kwargs = clients, principal, poll_kwargs
        self._result: dict = {}
        self._thread: threading.Thread | None = None

    def start(self, since: datetime) -> None:
        self._thread = threading.Thread(target=self._run, args=(since,), daemon=True)
        self._thread.start()

    def _run(self, since: datetime) -> None:
        try:
            self._result = latency_record(poll_until_visible(self._clients, self._principal, since, **self._kwargs))
        except Exception as exc:  # a failed measurement must not disturb the attack or its cleanup
            self._result = {**latency_record(None), "error": f"{type(exc).__name__}: {exc}"}

    def wait(self) -> dict:
        while self._thread.is_alive():
            self._thread.join(0.5)  # short joins keep Ctrl+C responsive on Windows
        return self._result


def aware_datetime(text: str) -> datetime:
    try:
        value = datetime.fromisoformat(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an ISO time: {text}") from exc
    if value.tzinfo is None:
        raise argparse.ArgumentTypeError(f"{text} has no time zone; add +09:00 (KST) or Z (UTC)")
    return value


def register(sub) -> None:
    p = sub.add_parser("collect", help="download CloudTrail event history into data/events.jsonl")
    p.add_argument("--since", required=True, type=aware_datetime)
    p.add_argument("--until", required=True, type=aware_datetime)
    p.set_defaults(func=_collect_cli)
    q = sub.add_parser("latency", help="measure how long a run's events take to appear in event history")
    q.add_argument("run_id")
    q.set_defaults(func=_latency_cli)


def _session(cfg):
    from cdl.attacks.run import verify_lab_identity

    session = boto3.Session(profile_name=cfg.admin_profile)
    verify_lab_identity(session, cfg)
    return session


def _collect_cli(args) -> int:
    cfg = load_config()
    session = _session(cfg)
    regions = [cfg.global_region, cfg.lab_region]
    clients = {r: session.client("cloudtrail", region_name=r) for r in regions}
    n = collect(clients, args.since, args.until, Path("data/events.jsonl"))
    print(f"{n} new events")
    return 0


def latency_clients(cfg) -> list:
    session = _session(cfg)
    return [session.client("cloudtrail", region_name=r) for r in (cfg.lab_region, cfg.global_region)]


def save_latency(runs_dir: Path, run_id: str, out: dict) -> None:
    (runs_dir / f"{run_id}.latency.json").write_text(json.dumps(out), encoding="utf-8")
    print(out)


def _latency_cli(args) -> int:
    cfg = load_config()
    rec = RunRecord.from_json(Path(f"runs/{args.run_id}.json").read_text(encoding="utf-8"))
    phase = rec.phases.get("detonate") or rec.phases["benign"]
    seen = poll_until_visible(latency_clients(cfg), principal_key(rec.principal_arn), phase[0])
    save_latency(Path("runs"), args.run_id, latency_record(seen))
    return 0
