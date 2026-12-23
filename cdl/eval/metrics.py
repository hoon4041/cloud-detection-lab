"""Ground-truth labeling and detection metrics: python -m cdl evaluate."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from cdl.attacks.checklist import Technique, load_techniques
from cdl.models import Alert, RunRecord, principal_key

Label = Literal["attack", "setup", "benign", "unlabeled"]
STRATUS_MARKER = "stratus-red-team"


@dataclass
class TechniqueResult:
    technique_id: str
    attack_id: str
    runs: int
    detected_runs: int
    rules_fired: list[str]
    failed_runs: int = 0


@dataclass
class RulesetResult:
    ruleset: str
    loaded: int
    rejected: int
    techniques_detected: int
    techniques_total: int
    benign_events: int
    false_positive_alerts: int
    fp_by_rule: dict[str, list[str]]
    engine_ms_per_event: float


@dataclass
class EvalResult:
    techniques: dict[str, list[TechniqueResult]]
    rulesets: list[RulesetResult]
    log_latency_s: list[float] = field(default_factory=list)
    latency_upper_bound_only: int = 0  # runs whose log was already visible when polling began

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> EvalResult:
        return cls(
            techniques={k: [TechniqueResult(**t) for t in v] for k, v in d["techniques"].items()},
            rulesets=[RulesetResult(**r) for r in d["rulesets"]],
            log_latency_s=list(d.get("log_latency_s", [])),
            latency_upper_bound_only=d.get("latency_upper_bound_only", 0),
        )


def _event_time(event: dict) -> datetime:
    return datetime.fromisoformat(event["eventTime"].replace("Z", "+00:00"))


def _within(t: datetime, window: tuple[datetime, datetime], grace: timedelta) -> bool:
    return window[0] - grace <= t <= window[1] + grace


def _is_run_actor(actor: str, run: RunRecord) -> bool:
    # Some techniques act through principals Stratus creates during warmup (e.g. a federation-token user).
    return actor == principal_key(run.principal_arn) or (run.kind == "attack" and STRATUS_MARKER in actor)


def label_event(event: dict, runs: list[RunRecord], grace_s: int = 5) -> tuple[Label, str | None]:
    t = _event_time(event)
    actor = principal_key((event.get("userIdentity") or {}).get("arn", ""))
    grace = timedelta(seconds=grace_s)
    mine = [r for r in runs if _is_run_actor(actor, r)]
    for r in mine:
        if r.kind == "attack" and "detonate" in r.phases and _within(t, r.phases["detonate"], grace):
            return "attack", r.run_id
    for r in mine:
        if r.kind == "attack" and any(_within(t, r.phases[p], grace) for p in ("warmup", "cleanup") if p in r.phases):
            return "setup", r.run_id
    for r in mine:
        if r.kind == "benign" and "benign" in r.phases and _within(t, r.phases["benign"], grace):
            return "benign", r.run_id
    return "unlabeled", None


def evaluate(events: list[dict], runs: list[RunRecord], alerts_by_ruleset: dict[str, list[Alert]],
             meta_by_ruleset: dict[str, dict], latencies: list[float],
             techniques: dict[str, Technique]) -> EvalResult:
    labels = {e["eventID"]: label_event(e, runs) for e in events}
    attack_runs = [r for r in runs if r.kind == "attack"]
    technique_ids = sorted({r.technique_id for r in attack_runs if r.technique_id})
    benign_events = sum(1 for lab, _ in labels.values() if lab == "benign")

    tech_results: dict[str, list[TechniqueResult]] = {}
    ruleset_results: list[RulesetResult] = []
    for ruleset, alerts in alerts_by_ruleset.items():
        fired_by_run: dict[str, set[str]] = {}
        fp_by_rule: dict[str, set[str]] = {}
        fp_alerts = 0
        for a in alerts:
            lab, run_id = labels.get(a.event_id, ("unlabeled", None))
            if lab == "attack":
                fired_by_run.setdefault(run_id, set()).add(a.rule_title)
            elif lab == "benign":
                fp_alerts += 1
                fp_by_rule.setdefault(a.rule_title, set()).add(a.event_name)

        results = []
        for tid in technique_ids:
            ok = [r for r in attack_runs if r.technique_id == tid and r.status != "failed"]
            failed = sum(1 for r in attack_runs if r.technique_id == tid and r.status == "failed")
            detected = [r for r in ok if fired_by_run.get(r.run_id)]
            fired = sorted(set().union(*(fired_by_run[r.run_id] for r in detected)))
            t = techniques.get(tid)
            results.append(TechniqueResult(tid, t.attack_id if t else "", len(ok), len(detected), fired, failed))
        tech_results[ruleset] = results

        meta = meta_by_ruleset.get(ruleset, {})
        n_events = meta.get("events", 0)
        ruleset_results.append(RulesetResult(
            ruleset=ruleset,
            loaded=meta.get("rules", 0),
            rejected=len(meta.get("rejected", [])),
            techniques_detected=sum(1 for r in results if r.detected_runs > 0),
            techniques_total=sum(1 for r in results if r.runs > 0),
            benign_events=benign_events,
            false_positive_alerts=fp_alerts,
            fp_by_rule={k: sorted(v) for k, v in sorted(fp_by_rule.items())},
            engine_ms_per_event=round(meta.get("seconds", 0.0) * 1000 / n_events, 4) if n_events else 0.0,
        ))
    return EvalResult(tech_results, ruleset_results, list(latencies))


def register(sub) -> None:
    p = sub.add_parser("evaluate", help="label events by run windows and score each rule set")
    p.set_defaults(func=_cli)


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def _cli(args) -> int:
    events = _read_jsonl(Path("data/events.jsonl"))
    runs_dir = Path("runs")
    runs = [RunRecord.from_json(p.read_text(encoding="utf-8"))
            for p in sorted(runs_dir.glob("*.json")) if not p.name.endswith(".latency.json")]
    latencies, upper_only = [], 0
    for p in sorted(runs_dir.glob("*.latency.json")):
        lat = json.loads(p.read_text(encoding="utf-8"))
        if lat.get("log_latency_s") is not None:
            latencies.append(float(lat["log_latency_s"]))
        elif lat.get("upper_bound_s") is not None:
            upper_only += 1
    alerts, metas = {}, {}
    for ruleset in ("custom", "sigmahq"):
        path = Path(f"data/alerts/{ruleset}.jsonl")
        if path.exists():
            alerts[ruleset] = [Alert.from_dict(d) for d in _read_jsonl(path)]
            meta = Path(f"data/alerts/{ruleset}.meta.json")
            metas[ruleset] = json.loads(meta.read_text(encoding="utf-8")) if meta.exists() else {}
    result = evaluate(events, runs, alerts, metas, latencies, load_techniques())
    result.latency_upper_bound_only = upper_only
    Path("data/eval.json").write_text(json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    for r in result.rulesets:
        print(f"{r.ruleset}: {r.techniques_detected}/{r.techniques_total} techniques, {r.false_positive_alerts} FP alerts")
    return 0
