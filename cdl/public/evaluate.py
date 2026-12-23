"""Score both rule sets on the public datasets: python -m cdl evaluate-public."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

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

    @property
    def detected(self) -> bool:
        return self.attack_events_hit > 0


def evaluate_dataset(ds: Dataset, events: list[dict], rules: list[LoadedRule]) -> DatasetResult:
    attack_ids = {e["eventID"] for e in events if ds.is_attack(e)}
    if not attack_ids:
        raise ValueError(f"{ds.id}: attack_events match nothing in the file")
    alerts, _ = run_detection(events, rules)
    hits = [a for a in alerts if a.event_id in attack_ids]
    return DatasetResult(ds.id, ds.in_scope, ds.needs_correlation, len(attack_ids), len({a.event_id for a in hits}),
                         sorted({a.rule_title for a in hits}), len(alerts) - len(hits))


GROUPS = [
    ("내 규칙이 노리는 행위", lambda r: r.in_scope),
    ("노리지 않지만 이벤트 하나로 보이는 공격", lambda r: not r.in_scope and not r.needs_correlation),
    ("여러 이벤트를 묶어야 보이는 공격", lambda r: not r.in_scope and r.needs_correlation),
    ("전체", lambda r: True),
]


def _cell(r: DatasetResult) -> str:
    return "✅ " + ", ".join(r.rules_fired) if r.detected else "❌"


def _table(custom: list[DatasetResult], sigma: list[DatasetResult], keep) -> list[str]:
    return ["| 데이터셋 | 내 규칙 | SigmaHQ |", "|---|---|---|"] + [
        f"| {c.id} | {_cell(c)} | {_cell(s)} |" for c, s in zip(custom, sigma, strict=True) if keep(c)]


def render_public(results: dict[str, list[DatasetResult]], manifest: Manifest) -> tuple[str, str]:
    """(README block, full report)"""
    custom, sigma = results["custom"], results["sigmahq"]
    summary = ["| 데이터셋 묶음 | 데이터셋 수 | 내 규칙이 탐지 | SigmaHQ가 탐지 |", "|---|---|---|---|"]
    for name, keep in GROUPS:
        cs, ss = [r for r in custom if keep(r)], [r for r in sigma if keep(r)]
        summary.append(f"| {name} | {len(cs)} | {sum(r.detected for r in cs)} | {sum(r.detected for r in ss)} |")
    head = "\n".join(summary)
    readme = head + "\n\n내 규칙이 노리는 행위의 상세 결과:\n\n" + "\n".join(_table(custom, sigma, GROUPS[0][1])) + "\n"
    full = [f"출처: {manifest.repository} (커밋 `{manifest.commit}`, {manifest.license})", "", head]
    for name, keep in GROUPS[:3]:
        full += ["", f"## {name}", "", *_table(custom, sigma, keep)]
    full += ["", "## 정답이 아닌 이벤트에 울린 경보", "",
             "배경 이벤트가 정상인지 확인된 데이터가 아니므로 오탐으로 세지 않고 따로 적습니다.", "",
             "| 데이터셋 | 내 규칙 | SigmaHQ |", "|---|---|---|"]
    full += [f"| {c.id} | {c.other_alerts} | {s.other_alerts} |"
             for c, s in zip(custom, sigma, strict=True) if c.other_alerts or s.other_alerts]
    full += ["", "## 제외한 데이터셋", "", *[f"- {x['id']}: {x['reason']}" for x in manifest.excluded]]
    return readme, "\n".join(full) + "\n"


def register(sub) -> None:
    p = sub.add_parser("evaluate-public", help="score both rule sets on data/public and update the README")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    m = load_manifest()
    rules = {rs: load_rules(Path("rules") / rs, rs)[0] for rs in ("custom", "sigmahq")}
    results: dict[str, list[DatasetResult]] = {rs: [] for rs in rules}
    for ds in m.datasets:
        events = parse_events((DEST / ds.path).read_text(encoding="utf-8"))
        for rs, loaded in rules.items():
            results[rs].append(evaluate_dataset(ds, events, loaded))
    readme, full = render_public(results, m)
    Path("results").mkdir(exist_ok=True)
    Path("results/public.md").write_text("# 공개 데이터셋 결과\n\n" + full, encoding="utf-8", newline="\n")
    update_readme(Path("README.md"), readme, "public")
    for rs, res in results.items():
        print(f"{rs}: {sum(r.detected for r in res)}/{len(res)} datasets detected")
    return 0
