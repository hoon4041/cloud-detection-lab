"""Sample alerts for a person to judge, then summarise the verdicts: python -m cdl review-server --sample | --score.

The sampling and the wording of the result were committed before any real log was read.
"""

from __future__ import annotations

import csv
import io
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from cdl.engine.match import trees_match
from cdl.server.detect import ALERTS, EVENTS, ServerAlert, event_time, load_events
from cdl.server.rules import EventRule, ServerRules, load_server_rules

SEED, LIMIT, EXAMPLES = 20261224, 100, 5
ATTACK, NORMAL, UNSURE = VERDICTS = ("공격 시도", "정상", "모르겠음")
REVIEW_ALERTS, REVIEW_MISSED = Path("data/server/review_alerts.csv"), Path("data/server/review_missed.csv")
ALERT_COLUMNS = ["rule", "level", "src", "src_known", "start", "end", "events", "examples", "verdict", "fallback_page"]
MISSED_COLUMNS = ["source", "src", "src_known", "time", "detail", "verdict"]


def sample_alerts(alerts: list[ServerAlert], limit: int = LIMIT, seed: int = SEED) -> list[ServerAlert]:
    """Everything up to the limit; above it, equal places per rule so a noisy rule cannot crowd out the others."""
    if len(alerts) <= limit:
        return alerts
    by_rule = defaultdict(list)
    for i, a in enumerate(alerts):
        by_rule[a.rule_id].append(i)
    quota: Counter = Counter()
    while quota.total() < limit:
        for rule in sorted(by_rule):
            if quota[rule] < len(by_rule[rule]) and quota.total() < limit:
                quota[rule] += 1
    rng = random.Random(seed)
    return [alerts[i] for i in sorted(i for rule in sorted(by_rule) for i in rng.sample(by_rule[rule], quota[rule]))]


def sample_missed(events: list[dict], alerts: list[ServerAlert], limit: int = LIMIT, seed: int = SEED) -> list[dict]:
    """Failed SSH logins and web 4xx outside every alert of the same source."""
    periods = defaultdict(list)
    for a in alerts:
        periods[a.group.get("src")].append((a.start, a.end))

    def quiet(e: dict) -> bool:
        suspicious = e.get("outcome") == "failure" if e["source"] == "sshd" else 400 <= e["sc-status"] < 500
        return suspicious and not any(start <= event_time(e) <= end for start, end in periods[e.get("src")])

    left = [e for e in events if quiet(e)]
    if len(left) <= limit:
        return left
    return [left[i] for i in sorted(random.Random(seed).sample(range(len(left)), limit))]


def _detail(e: dict) -> str:
    if e["source"] == "sshd":
        return f"{e.get('outcome')} {e.get('method')} {e.get('user')}"
    text = f"{e.get('cs-method', '-')} {e.get('cs-uri-stem', '-')} {e['sc-status']}"
    return f"{text} | {e['cs-user-agent']}" if "cs-user-agent" in e else text


def _event_rules(key: str, rules: ServerRules) -> list[EventRule]:
    """The single-event rules an alert is built from."""
    refs = {c.key: c.refs for c in rules.correlations}
    if key in refs:
        return [r for ref in refs[key] for r in _event_rules(ref, rules)]
    return [r for r in rules.events if r.key == key]


def _alert_row(a: ServerAlert, events: list[dict], rules: ServerRules) -> list[str]:
    leaves = _event_rules(a.rule_id, rules)
    matched = [e for e in events if a.start <= event_time(e) <= a.end
               and any(r.source == e["source"] and trees_match(r.trees, e) for r in leaves)]
    examples = list(dict.fromkeys(_detail(e) for e in matched))[:EXAMPLES]
    known = "y" if any(e.get("src_known") for e in matched) else ""
    return [a.rule_title, a.level, a.group.get("src", ""), known, a.start.isoformat(), a.end.isoformat(), str(a.events),
            "\n".join(examples), "", ""]


def _safe_cell(value: str) -> str:
    """User agents are written by attackers; Excel would run a cell that starts like a formula."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def write_csv(path: Path, header: list[str], rows: list[list[str]]) -> None:
    with Path(path).open("w", encoding="utf-8-sig", newline="") as f:  # the BOM lets Excel show Korean
        csv.writer(f).writerows([header, *([_safe_cell(c) for c in row] for row in rows)])


def _read_csv(path: Path) -> list[dict]:
    data = path.read_bytes()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp949")  # what Excel on Korean Windows saves
    return list(csv.DictReader(io.StringIO(text, newline="")))


def render_review(alert_rows: list[dict], missed_rows: list[dict], totals: dict[str, int], reviewers: int) -> str:
    """Totals only: no source, path or date may appear here, because this text is meant to be published."""
    out = ["| 규칙 | 전체 경보 | 확인 | 공격 시도 | 정상 | 모르겠음 | 공격 시도 비율 |", "|---|---|---|---|---|---|---|"]
    for rule, total in totals.items():
        n = Counter(r["verdict"] for r in alert_rows if r["rule"] == rule)
        judged = n[ATTACK] + n[NORMAL]
        ratio = f"{100 * n[ATTACK] / judged:.0f}% ({n[ATTACK]}/{judged})" if judged else "-"
        out.append(f"| {rule} | {total} | {n.total()} | {n[ATTACK]} | {n[NORMAL]} | {n[UNSURE]} | {ratio} |")
    fallback = sum((r.get("fallback_page") or "").strip().lower() == "y" for r in alert_rows)
    m = Counter(r["verdict"] for r in missed_rows)
    out += ["", f"- 확인한 사람: {reviewers}명. 비율은 `공격 시도 ÷ (공격 시도 + 정상)`이며 모르겠음은 뺐습니다.",
            f"- 모든 경로에 200을 주는 화면 때문에 울린 경보: {fallback}건",
            f"- 울리지 않은 SSH 실패·웹 4xx 표본 {m.total()}건: 공격 시도 {m[ATTACK]}, 정상 {m[NORMAL]}, 모르겠음 {m[UNSURE]}. "
            "놓친 공격의 예를 찾기 위한 것이며 탐지율이 아닙니다."]
    return "\n".join(out)


def register(sub) -> None:
    p = sub.add_parser("review-server", help="sample alerts for manual review, or summarise the verdicts")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sample", action="store_true")
    mode.add_argument("--score", action="store_true")
    p.add_argument("--reviewers", type=int, default=1, help="how many people judged the sample")
    p.add_argument("--rules-dir", default="rules/server")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    alerts_file = ALERTS / "custom.jsonl"
    if not alerts_file.exists():
        print(f"{alerts_file} is missing; run detect-server --ruleset custom first")
        return 1
    alerts = [ServerAlert.from_dict(json.loads(line)) for line in alerts_file.read_text(encoding="utf-8").split("\n") if line]
    rules = load_server_rules(Path(args.rules_dir) / "custom", "custom")
    return _sample(alerts, rules) if args.sample else _score(alerts, rules, args.reviewers)


def _sample(alerts: list[ServerAlert], rules: ServerRules) -> int:
    for path in (REVIEW_ALERTS, REVIEW_MISSED):
        if path.exists():
            print(f"{path} already exists; move it away first so no verdict is lost")
            return 1
    try:
        events = load_events(EVENTS)
    except (OSError, ValueError) as exc:
        print(exc)
        return 1
    by_src = defaultdict(list)
    for e in events:
        by_src[e.get("src")].append(e)
    picked, missed = sample_alerts(alerts), sample_missed(events, alerts)
    write_csv(REVIEW_ALERTS, ALERT_COLUMNS, [_alert_row(a, by_src[a.group.get("src")], rules) for a in picked])
    write_csv(REVIEW_MISSED, MISSED_COLUMNS, [
        [e["source"], e.get("src", ""), "y" if e.get("src_known") else "", e["eventTime"], _detail(e), ""] for e in missed])
    print(f"wrote {len(picked)} of {len(alerts)} alerts to {REVIEW_ALERTS} and {len(missed)} quiet events to {REVIEW_MISSED}")
    return 0


def _score(alerts: list[ServerAlert], rules: ServerRules, reviewers: int) -> int:
    tables, ok = [], True
    for path in (REVIEW_ALERTS, REVIEW_MISSED):
        if not path.exists():
            print(f"{path} is missing; run review-server --sample first")
            return 1
        rows = _read_csv(path)
        for row in rows:
            row["verdict"] = (row.get("verdict") or "").strip()
        bad = [str(i) for i, row in enumerate(rows, 2) if row["verdict"] not in VERDICTS]
        if bad:
            print(f"{path.name}: {', '.join(bad)} - the verdict in these rows must be one of {', '.join(VERDICTS)}")
            ok = False
        tables.append(rows)
    if not ok:
        return 1
    count = Counter(a.rule_title for a in alerts)
    titles = [r.title for r in rules.events + rules.correlations if r.alerts]
    print(render_review(*tables, {t: count[t] for t in titles}, reviewers))
    return 0
