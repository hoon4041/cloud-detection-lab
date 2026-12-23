"""Render data/eval.json as Korean Markdown tables: python -m cdl report."""

from __future__ import annotations

import json
from pathlib import Path
from statistics import median

from cdl.eval.metrics import EvalResult, TechniqueResult

NA = "–"


def _cell(t: TechniqueResult | None, with_rules: bool) -> str:
    if t is None:
        return NA
    if t.runs == 0:
        return f"실행 안 됨 (실패 {t.failed_runs})" if t.failed_runs else NA
    if t.detected_runs == 0:
        return "❌"
    text = "✅"
    if t.detected_runs < t.runs:
        text += f" {t.detected_runs}/{t.runs}"
    if with_rules and t.rules_fired:
        text += " " + ", ".join(t.rules_fired)
    return text


def _num(x: float) -> str:
    return f"{x:.0f}" if x >= 10 else f"{x:.3g}"


def render_markdown(result: EvalResult) -> str:
    custom = {t.technique_id: t for t in result.techniques.get("custom", [])}
    sigma = {t.technique_id: t for t in result.techniques.get("sigmahq", [])}
    has_sigma = "sigmahq" in result.techniques
    out = ["### 기법별 탐지", "",
           "| 기법 | ATT&CK | 실행 수 | 내 규칙 | SigmaHQ |", "|---|---|---|---|---|"]
    for tid in sorted(set(custom) | set(sigma)):
        any_t = custom.get(tid) or sigma[tid]
        runs = str(any_t.runs) + (f" (실패 {any_t.failed_runs})" if any_t.failed_runs else "")
        sig = _cell(sigma.get(tid), with_rules=False) if has_sigma else NA
        out.append(f"| {tid} | {any_t.attack_id} | {runs} | {_cell(custom.get(tid), True)} | {sig} |")

    out += ["", "### 규칙 세트 요약", "",
            "| 규칙 세트 | 로드한 규칙 | 거부한 규칙 | 탐지 기법 | 정상 이벤트 | 오탐 경보 |",
            "|---|---|---|---|---|---|"]
    for r in result.rulesets:
        out.append(f"| {r.ruleset} | {r.loaded} | {r.rejected} | {r.techniques_detected}/{r.techniques_total} "
                   f"| {r.benign_events} | {r.false_positive_alerts} |")

    out += ["", "### 오탐 상세", "", "| 규칙 세트 | 규칙 | 정상 이벤트 이름 |", "|---|---|---|"]
    fp_rows = [(r.ruleset, rule, ", ".join(names)) for r in result.rulesets for rule, names in r.fp_by_rule.items()]
    out += [f"| {rs} | {rule} | {names} |" for rs, rule, names in fp_rows] or [f"| {NA} | 오탐 없음 | {NA} |"]

    lat = result.log_latency_s
    measured = str(len(lat))
    if result.latency_upper_bound_only:
        measured += f" (상한값만 있어 제외한 실행 {result.latency_upper_bound_only})"
    out += ["", "### 지연", "", "| 항목 | 값 |", "|---|---|",
            f"| 지연을 잰 실행 수 | {measured} |",
            f"| 로그 가시화 지연 중앙값 (초) | {_num(median(lat)) if lat else NA} |",
            f"| 로그 가시화 지연 최댓값 (초) | {_num(max(lat)) if lat else NA} |"]
    out += [f"| 엔진 처리 시간, {r.ruleset} (ms/이벤트) | {r.engine_ms_per_event:.3f} |" for r in result.rulesets]
    return "\n".join(out) + "\n"


def update_readme(readme: Path, block: str, name: str = "results") -> None:
    start_mark, end_mark = f"<!-- {name}:start -->", f"<!-- {name}:end -->"
    text = Path(readme).read_text(encoding="utf-8")
    if text.count(start_mark) != 1 or text.count(end_mark) != 1 or text.index(start_mark) > text.index(end_mark):
        raise ValueError(f"{readme} needs exactly one {start_mark} … {end_mark} pair")
    head, rest = text.split(start_mark, 1)
    _, tail = rest.split(end_mark, 1)
    Path(readme).write_text(f"{head}{start_mark}\n{block.strip()}\n{end_mark}{tail}", encoding="utf-8", newline="\n")


def register(sub) -> None:
    p = sub.add_parser("report", help="write results/phase1.md and the README results block from data/eval.json")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    result = EvalResult.from_dict(json.loads(Path("data/eval.json").read_text(encoding="utf-8")))
    md = render_markdown(result)
    Path("results").mkdir(exist_ok=True)
    Path("results/phase1.md").write_text("# 1단계 결과\n\n" + md, encoding="utf-8")
    update_readme(Path("README.md"), md)
    print("wrote results/phase1.md and README.md")
    return 0
