"""Score both rule sets on the public datasets: python -m cdl evaluate-public."""

from __future__ import annotations

import json
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path

from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionNOT

from cdl.engine.detect import run_detection
from cdl.engine.rules import LoadedRule, load_rules
from cdl.eval.report import update_readme
from cdl.public.data import DEST, Dataset, Manifest, load_manifest, parse_events


@dataclass
class DatasetResult:
    id: str
    in_scope: bool
    needs_correlation: bool
    attack_events: int
    attack_events_hit: int
    rules_fired: list[str]
    other_alerts: int  # alerts on unlabeled background events: neither detections nor proven false positives
    specific: bool  # an attack event was hit by a rule that names the action, not only the kind of caller

    @property
    def detected(self) -> bool:
        return self.attack_events_hit > 0


def names_action(rule: LoadedRule) -> bool:
    """True if the rule selects on eventName. Rules without it (e.g. "any assumed role") alert on whoever acts,
    whatever they do, so their hits say little about detecting the attack."""

    def uses_event_name(node) -> bool:
        if isinstance(node, ConditionNOT):
            return False
        if isinstance(node, ConditionFieldEqualsValueExpression):
            return node.field == "eventName"
        return any(uses_event_name(a) for a in node.args)

    return any(uses_event_name(t) for t in rule.trees)


def evaluate_dataset(ds: Dataset, events: list[dict], rules: list[LoadedRule]) -> DatasetResult:
    attack_ids = {e["eventID"] for e in events if ds.is_attack(e)}
    if not attack_ids:
        raise ValueError(f"{ds.id}: attack_events match nothing in the file")
    alerts, _ = run_detection(events, rules)
    hits = [a for a in alerts if a.event_id in attack_ids]
    action_rules = {r.id for r in rules if names_action(r)}
    return DatasetResult(ds.id, ds.in_scope, ds.needs_correlation, len(attack_ids), len({a.event_id for a in hits}),
                         sorted({a.rule_title for a in hits}), len(alerts) - len(hits),
                         any(a.rule_id in action_rules for a in hits))


RULESETS = ("custom", "sigmahq")


def _evaluate_one(ds: Dataset, data_dir: Path, rules_dir: Path) -> dict[str, DatasetResult]:
    events = parse_events((data_dir / ds.path).read_text(encoding="utf-8"))
    return {rs: evaluate_dataset(ds, events, load_rules(rules_dir / rs, rs)[0]) for rs in RULESETS}


def evaluate_all(manifest: Manifest, data_dir: Path, rules_dir: Path, *, workers: int = 4) -> dict[str, list[DatasetResult]]:
    one = partial(_evaluate_one, data_dir=data_dir, rules_dir=rules_dir)
    if workers == 1:
        rows = [one(ds) for ds in manifest.datasets]
    else:
        # Biggest files first so the slowest ones start together; results go back in manifest order.
        order = sorted(range(len(manifest.datasets)), key=lambda i: -manifest.datasets[i].bytes)
        rows = [None] * len(order)
        with ProcessPoolExecutor(workers) as pool:
            for i, row in zip(order, pool.map(one, [manifest.datasets[i] for i in order]), strict=True):
                rows[i] = row
    return {rs: [row[rs] for row in rows] for rs in RULESETS}


GROUPS = [
    ("내 규칙이 노리는 행위", lambda r: r.in_scope),
    ("노리지 않지만 이벤트 하나로 보이는 공격", lambda r: not r.in_scope and not r.needs_correlation),
    ("여러 이벤트를 묶어야 보이는 공격", lambda r: not r.in_scope and r.needs_correlation),
    ("전체", lambda r: True),
]


def _cell(r: DatasetResult) -> str:
    if not r.detected:
        return "❌"
    return ("✅ " if r.specific else "△ ") + ", ".join(r.rules_fired)


LEGEND = ("✅ 행위(eventName)를 지정한 규칙이 공격 이벤트를 잡음 · △ 누가 호출했는지만 보는 규칙이 울림"
          "(예: 역할로 실행한 모든 이벤트) · ❌ 울린 규칙 없음")


def _table(custom: list[DatasetResult], sigma: list[DatasetResult], keep) -> list[str]:
    return ["| 데이터셋 | 내 규칙 | SigmaHQ |", "|---|---|---|"] + [
        f"| {c.id} | {_cell(c)} | {_cell(s)} |" for c, s in zip(custom, sigma, strict=True) if keep(c)]


def render_public(results: dict[str, list[DatasetResult]], manifest: Manifest) -> tuple[str, str]:
    """(README block, full report)"""
    custom, sigma = results["custom"], results["sigmahq"]
    summary = ["| 데이터셋 묶음 | 데이터셋 수 | 내 규칙 (행위 지정) | SigmaHQ (행위 지정) | 내 규칙 (모든 경보) | SigmaHQ (모든 경보) |",
               "|---|---|---|---|---|---|"]
    for name, keep in GROUPS:
        cs, ss = [r for r in custom if keep(r)], [r for r in sigma if keep(r)]
        summary.append(f"| {name} | {len(cs)} | {sum(r.specific for r in cs)} | {sum(r.specific for r in ss)} "
                       f"| {sum(r.detected for r in cs)} | {sum(r.detected for r in ss)} |")
    head = "\n".join(summary)
    readme = head + "\n\n" + LEGEND + "\n\n내 규칙이 노리는 행위의 상세 결과:\n\n" + "\n".join(_table(custom, sigma, GROUPS[0][1])) + "\n"
    full = [f"출처: {manifest.repository} (커밋 `{manifest.commit}`, {manifest.license})", "", head, "", LEGEND]
    for name, keep in GROUPS[:3]:
        full += ["", f"## {name}", "", *_table(custom, sigma, keep)]
    full += ["", "## 정답이 아닌 이벤트에 울린 경보", "",
             "배경 이벤트가 정상인지 확인된 데이터가 아니므로 오탐으로 세지 않고 따로 적습니다.", "",
             "| 데이터셋 | 내 규칙 | SigmaHQ |", "|---|---|---|"]
    full += [f"| {c.id} | {c.other_alerts} | {s.other_alerts} |"
             for c, s in zip(custom, sigma, strict=True) if c.other_alerts or s.other_alerts]
    full += ["", "## 제외한 데이터셋", "", *[f"- {x['id']}: {x['reason']}" for x in manifest.excluded]]
    return readme, "\n".join(full) + "\n"


BASELINE = Path("results/public_baseline.json")  # custom rules as first scored, before they were tuned on this data


def save_baseline(path: Path, custom: list[DatasetResult], *, rule_count: int) -> None:
    Path(path).parent.mkdir(exist_ok=True)
    data = {"rules": rule_count, "results": [asdict(r) for r in custom]}
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")


def load_baseline(path: Path) -> tuple[int, list[DatasetResult]]:
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return d["rules"], [DatasetResult(**r) for r in d["results"]]


def render_comparison(baseline: tuple[int, list[DatasetResult]], after: list[DatasetResult], *, rule_count: int) -> str:
    before_count, before = baseline
    out = ["| 내 규칙 | 고치기 전 | 고친 후 |", "|---|---|---|", f"| 규칙 수 | {before_count} | {rule_count} |"]
    for name, keep in GROUPS:
        b, a = [r for r in before if keep(r)], [r for r in after if keep(r)]
        out.append(f"| {name} (데이터셋 {len(a)}개) | {sum(r.specific for r in b)} | {sum(r.specific for r in a)} |")
    out.append(f"| 정답이 아닌 이벤트에 울린 경보 | {sum(r.other_alerts for r in before)} | {sum(r.other_alerts for r in after)} |")
    was, now = {r.id for r in before if r.specific}, {r.id for r in after if r.specific}
    out += ["", f"- 새로 잡은 데이터셋: {', '.join(sorted(now - was)) or '없음'}",
            f"- 더 이상 못 잡는 데이터셋: {', '.join(sorted(was - now)) or '없음'}"]
    return "\n".join(out)


def register(sub) -> None:
    p = sub.add_parser("evaluate-public", help="score both rule sets on data/public and update the README")
    p.add_argument("--save-baseline", action="store_true",
                   help="only store the custom results as the 'before tuning' baseline")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    m = load_manifest()
    results = evaluate_all(m, DEST, Path("rules"))
    rule_count = len(load_rules(Path("rules/custom"), "custom")[0])
    if args.save_baseline:
        if BASELINE.exists():
            print(f"{BASELINE} already exists; delete it first if you really want a new baseline")
            return 1
        save_baseline(BASELINE, results["custom"], rule_count=rule_count)
        print(f"wrote {BASELINE}")
        return 0
    readme, full = render_public(results, m)
    if BASELINE.exists():
        comparison = render_comparison(load_baseline(BASELINE), results["custom"], rule_count=rule_count)
        readme = f"#### 규칙을 고치기 전과 후\n\n{comparison}\n\n#### 현재 규칙과 SigmaHQ 비교\n\n{readme}"
        full += f"\n## 규칙을 고치기 전과 후\n\n{comparison}\n"
    Path("results").mkdir(exist_ok=True)
    Path("results/public.md").write_text("# 공개 데이터셋 결과\n\n" + full, encoding="utf-8", newline="\n")
    update_readme(Path("README.md"), readme, "public")
    for rs, res in results.items():
        print(f"{rs}: {sum(r.specific for r in res)}/{len(res)} by action-specific rules, "
              f"{sum(r.detected for r in res)} counting every alert")
    return 0
