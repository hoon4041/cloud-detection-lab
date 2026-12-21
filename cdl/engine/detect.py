"""Run rules over collected events: python -m cdl detect --ruleset custom|sigmahq."""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from cdl.collector.enrich import enrich
from cdl.engine.match import rule_matches
from cdl.engine.rules import LoadedRule, load_rules
from cdl.models import Alert


@dataclass
class DetectStats:
    events: int
    rules: int
    seconds: float


def _event_time(record: dict) -> datetime:
    return datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00"))


def run_detection(events: Iterable[dict], rules: list[LoadedRule]) -> tuple[list[Alert], DetectStats]:
    alerts: list[Alert] = []
    count = 0
    start = time.perf_counter()
    for record in events:
        count += 1
        enriched = enrich(record)
        for r in rules:
            if rule_matches(r.rule, enriched):
                alerts.append(Alert(
                    rule_id=r.id,
                    rule_title=r.title,
                    ruleset=r.ruleset,
                    event_id=record["eventID"],
                    event_time=_event_time(record),
                    event_name=record.get("eventName", ""),
                    actor_arn=(record.get("userIdentity") or {}).get("arn", ""),
                ))
    return alerts, DetectStats(count, len(rules), time.perf_counter() - start)


def register(sub) -> None:
    p = sub.add_parser("detect", help="run a rule set over data/events.jsonl")
    p.add_argument("--ruleset", choices=["custom", "sigmahq"], required=True)
    p.add_argument("--rules-dir", default="rules")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    rules, rejected = load_rules(Path(args.rules_dir) / args.ruleset, args.ruleset)
    lines = Path("data/events.jsonl").read_text(encoding="utf-8").splitlines()
    alerts, stats = run_detection((json.loads(l) for l in lines if l.strip()), rules)
    out = Path("data/alerts")
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{args.ruleset}.jsonl").write_text(
        "".join(json.dumps(a.to_dict(), ensure_ascii=False) + "\n" for a in alerts), encoding="utf-8")
    meta = {**asdict(stats), "rejected": [{"path": str(r.path), "reason": r.reason} for r in rejected]}
    (out / f"{args.ruleset}.meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"{args.ruleset}: {len(alerts)} alerts from {stats.events} events, {stats.rules} rules, {len(rejected)} rejected")
    return 0
