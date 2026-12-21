"""Collect CloudTrail Event history (free, management events, 90 days).

python -m cdl collect --since ISO --until ISO   -> data/events.jsonl
python -m cdl latency <run_id>                  -> runs/<run_id>.latency.json
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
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


def poll_until_visible(
    client,  # one CloudTrail client or a list (one per region)
    principal: str,
    since: datetime,
    *,
    timeout_s: int = 1800,
    interval_s: int = 30,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    sleep=time.sleep,
) -> datetime | None:
    """First clock time at which an event by `principal` (a principal_key) shows up after `since`."""
    clients = client if isinstance(client, list) else [client]
    first = None
    while True:
        now = clock()
        first = first or now
        for c in clients:
            for record in _lookup_all(c, since, now, sleep):
                if principal_key(record.get("userIdentity", {}).get("arn", "")) == principal:
                    return now
        if (now - first).total_seconds() >= timeout_s:
            return None
        sleep(interval_s)


def register(sub) -> None:
    p = sub.add_parser("collect", help="download CloudTrail event history into data/events.jsonl")
    p.add_argument("--since", required=True, type=datetime.fromisoformat)
    p.add_argument("--until", required=True, type=datetime.fromisoformat)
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


def _latency_cli(args) -> int:
    cfg = load_config()
    rec = RunRecord.from_json(Path(f"runs/{args.run_id}.json").read_text(encoding="utf-8"))
    phase = rec.phases.get("detonate") or rec.phases["benign"]
    session = _session(cfg)
    clients = [session.client("cloudtrail", region_name=r) for r in (cfg.lab_region, cfg.global_region)]
    seen = poll_until_visible(clients, principal_key(rec.principal_arn), phase[0])
    out = {"visible_at": seen.isoformat() if seen else None,
           "log_latency_s": (seen - phase[0]).total_seconds() if seen else None}
    Path(f"runs/{args.run_id}.latency.json").write_text(json.dumps(out), encoding="utf-8")
    print(out)
    return 0
