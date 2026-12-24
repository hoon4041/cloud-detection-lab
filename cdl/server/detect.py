"""Run rules over sanitized server logs: python -m cdl detect-server --ruleset custom|sigmahq."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from cdl.engine.match import trees_match
from cdl.server.correlate import Episode, Hit, correlate, episodes, group_key
from cdl.server.rules import CorrelationRule, EventRule, ServerRules, load_server_rules

EVENTS = Path("data/server/events.jsonl")
ALERTS = Path("data/server/alerts")
SINGLE_EVENT_QUIET = 300  # rules without a time window: one alert per source until it is quiet this long
_COMMON = {"eventID", "eventTime", "source", "src", "src_known"}
EVENT_FIELDS = {  # what server/sanitize.py can put in an event
    "sshd": _COMMON | {"outcome", "method", "user", "user_valid"},
    "webserver": _COMMON | {"cs-method", "cs-uri-stem", "sc-status", "cs-user-agent"},
}


@dataclass(frozen=True)
class ServerAlert:
    rule_id: str
    rule_title: str
    ruleset: str
    level: str
    group: dict[str, str]
    start: datetime
    end: datetime
    events: int

    def to_dict(self) -> dict:
        return {**asdict(self), "start": self.start.isoformat(), "end": self.end.isoformat()}

    @classmethod
    def from_dict(cls, d: dict) -> ServerAlert:
        return cls(**{**d, "start": datetime.fromisoformat(d["start"]), "end": datetime.fromisoformat(d["end"])})


def event_time(event: dict) -> datetime:
    return datetime.fromisoformat(event["eventTime"])


def load_events(path: Path) -> list[dict]:
    """Events by time, then file order. Refuses a file whose transfer was cut off."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{path} is not UTF-8; fetch it inside cmd /c, because PowerShell's > changes the encoding") from None
    try:
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    except json.JSONDecodeError:
        rows = []
    if not rows or rows[-1] != {"end": True, "events": len(rows) - 1}:
        raise ValueError(f"{path} is incomplete; fetch it again")
    return sorted(rows[:-1], key=event_time)


def missing_fields(rule: EventRule) -> set[str]:
    return set(rule.fields - EVENT_FIELDS[rule.source])


def _event_hits(rule: EventRule, events: list[dict]) -> list[Hit]:
    positions: Counter = Counter()
    hits = []
    for seq, event in enumerate(events):
        if event["source"] == rule.source and trees_match(rule.trees, event):
            key = group_key(event, ("src",))
            time = event_time(event)
            hits.append(Hit(event, time, time, seq, positions[key], positions[key]))
            positions[key] += 1
    return hits


def run_server_detection(events: list[dict], rules: ServerRules) -> list[ServerAlert]:
    """events must be in load_events order."""
    hits: dict[str, list[Hit]] = {}
    alerts: list[ServerAlert] = []

    def raise_alerts(rule: EventRule | CorrelationRule, found: list[Episode]) -> None:
        alerts.extend(ServerAlert(rule.key, rule.title, rule.ruleset, rule.level, e.fields, e.start, e.end, e.events)
                      for e in found if rule.alerts)

    for rule in rules.events:
        hits[rule.key] = _event_hits(rule, events)
        raise_alerts(rule, episodes(hits[rule.key], ("src",), SINGLE_EVENT_QUIET))
    for rule in rules.correlations:
        hits[rule.key] = correlate(rule, [hits[ref] for ref in rule.refs])
        raise_alerts(rule, episodes(hits[rule.key], rule.group_by, rule.seconds))
    return sorted(alerts, key=lambda a: (a.start, a.rule_title))


def register(sub) -> None:
    p = sub.add_parser("detect-server", help="run a rule set over sanitized server logs")
    p.add_argument("--ruleset", choices=["custom", "sigmahq"], required=True)
    p.add_argument("--rules-dir", default="rules/server")
    p.add_argument("--events", default=str(EVENTS))
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    rules = load_server_rules(Path(args.rules_dir) / args.ruleset, args.ruleset)
    if not (rules.events or rules.correlations):
        print(f"no rules found in {Path(args.rules_dir) / args.ruleset}")
        return 1
    try:
        events = load_events(Path(args.events))
    except (OSError, ValueError) as exc:
        print(exc)
        return 1
    alerts = run_server_detection(events, rules)
    meta = {
        "events": len(events),
        "rules": sum(r.alerts for r in rules.events + rules.correlations),
        "alerts": len(alerts),
        "rejected": [{"path": r.path.as_posix(), "reason": r.reason} for r in rules.rejected],
        "missing_fields": {r.title: sorted(missing_fields(r)) for r in rules.events if missing_fields(r)},
    }
    ALERTS.mkdir(parents=True, exist_ok=True)
    (ALERTS / f"{args.ruleset}.jsonl").write_text(
        "".join(json.dumps(a.to_dict(), ensure_ascii=False) + "\n" for a in alerts), encoding="utf-8", newline="\n")
    (ALERTS / f"{args.ruleset}.meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"{args.ruleset}: {len(alerts)} alerts from {len(events)} events, {meta['rules']} rules, "
          f"{len(rules.rejected)} rejected, {len(meta['missing_fields'])} need fields that are never collected")
    return 0
