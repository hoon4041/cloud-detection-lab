import json

import pytest

from cdl.eval.metrics import EvalResult, RulesetResult, TechniqueResult
from cdl.eval.report import render_markdown, update_readme

TID = "aws.persistence.iam-backdoor-user"
SES = "aws.discovery.ses-enumerate"


def ruleset(name, detected, fp=0, fp_by_rule=None):
    return RulesetResult(name, 11 if name == "custom" else 55, 0 if name == "custom" else 3, detected, 2, 40, fp,
                         fp_by_rule or {}, 0.0123)


SAMPLE_RESULT = EvalResult(
    techniques={
        "custom": [TechniqueResult(TID, "T1098.001", 2, 2, ["Access key created for a different IAM user"]),
                   TechniqueResult(SES, "T1526", 1, 1, ["SES account enumeration"], failed_runs=1)],
        "sigmahq": [TechniqueResult(TID, "T1098.001", 2, 0, []),
                    TechniqueResult(SES, "T1526", 1, 1, ["AWS SES Enumeration"], failed_runs=1)],
    },
    rulesets=[ruleset("custom", 2, 1, {"Access key created for a different IAM user": ["CreateAccessKey"]}),
              ruleset("sigmahq", 1)],
    log_latency_s=[120.0, 300.0, 600.0],
    latency_upper_bound_only=2,
)


def test_render_has_technique_row_and_fp_total():
    md = render_markdown(SAMPLE_RESULT)
    assert "| aws.persistence.iam-backdoor-user | T1098.001 | 2 | ✅ Access key created for a different IAM user | ❌ |" in md
    assert "오탐 경보" in md
    assert "| custom | 11 | 0 | 2/2 | 40 | 1 |" in md


def test_render_fp_detail_and_latency():
    md = render_markdown(SAMPLE_RESULT)
    assert "| Access key created for a different IAM user | CreateAccessKey |" in md
    assert "| 로그 가시화 지연 중앙값 (초) | 300 |" in md and "| 로그 가시화 지연 최댓값 (초) | 600 |" in md
    assert "| 지연을 잰 실행 수 | 3 (상한값만 있어 제외한 실행 2) |" in md
    assert "실패 1" in md


def test_render_without_latency_or_sigmahq():
    res = EvalResult({"custom": SAMPLE_RESULT.techniques["custom"]}, [SAMPLE_RESULT.rulesets[0]], [])
    md = render_markdown(res)
    assert "| aws.persistence.iam-backdoor-user | T1098.001 | 2 | ✅ Access key created for a different IAM user | – |" in md
    assert "| 로그 가시화 지연 중앙값 (초) | – |" in md


def test_update_readme_replaces_only_marked_block(tmp_path):
    p = tmp_path / "README.md"
    p.write_text("intro\n<!-- results:start -->\nold\n<!-- results:end -->\noutro\n", encoding="utf-8")
    update_readme(p, "NEW")
    assert p.read_text(encoding="utf-8") == "intro\n<!-- results:start -->\nNEW\n<!-- results:end -->\noutro\n"


def test_update_readme_without_markers_raises(tmp_path):
    p = tmp_path / "README.md"
    p.write_text("no markers\n", encoding="utf-8")
    with pytest.raises(ValueError):
        update_readme(p, "NEW")
    assert p.read_text(encoding="utf-8") == "no markers\n"


def test_repo_readme_has_markers():
    from pathlib import Path

    text = Path("README.md").read_text(encoding="utf-8")
    assert text.count("<!-- results:start -->") == 1 and text.count("<!-- results:end -->") == 1


def test_report_cli_writes_results_and_readme(tmp_path, monkeypatch):
    from cdl.cli import main

    monkeypatch.chdir(tmp_path)
    (tmp_path / "data").mkdir()
    (tmp_path / "data/eval.json").write_text(json.dumps(SAMPLE_RESULT.to_dict()), encoding="utf-8")
    (tmp_path / "README.md").write_text("a\n<!-- results:start -->\n<!-- results:end -->\n", encoding="utf-8")
    assert main(["report"]) == 0
    assert "T1098.001" in (tmp_path / "results/phase1.md").read_text(encoding="utf-8")
    assert "T1098.001" in (tmp_path / "README.md").read_text(encoding="utf-8")
