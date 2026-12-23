import hashlib
import json
from pathlib import Path

import pytest

from cdl.engine.rules import load_rules
from cdl.eval.report import update_readme
from cdl.public.data import Dataset, Manifest, fetch, load_manifest, parse_events
from cdl.public.evaluate import (DatasetResult, evaluate_all, evaluate_dataset, load_baseline, names_action, render_comparison,
                                 render_public, save_baseline)

CUSTOM, _ = load_rules(Path("rules/custom"), "custom")
ACTOR = {"type": "IAMUser", "userName": "a", "arn": "arn:aws:iam::123456789012:user/a"}


def ev(eid, name, source="cloudtrail", **params):
    return {"eventID": eid, "eventName": name, "eventSource": f"{source}.amazonaws.com", "eventTime": "2026-12-22T01:00:00Z",
            "userIdentity": ACTOR, "recipientAccountId": "123456789012", "requestParameters": params or None}


def ds(body=b"{}", attack=("StopLogging",), **kw):
    return Dataset(id=kw.pop("id", "T1/x"), path=kw.pop("path", "datasets/x/f.json"), sha256=hashlib.sha256(body).hexdigest(),
                   bytes=len(body), attack_events=list(attack), in_scope=kw.pop("in_scope", True),
                   needs_correlation=kw.pop("needs_correlation", False))


def manifest(*items):
    return Manifest("https://github.com/splunk/attack_data", "abc123", "Apache-2.0", list(items), [])


def test_repo_manifest_is_valid():
    m = load_manifest(Path("datasets/public.yaml"))
    assert len(m.datasets) == 54 and len({d.id for d in m.datasets}) == 54 and len(m.excluded) == 3
    assert all(d.attack_events and len(d.sha256) == 64 for d in m.datasets)


def test_parse_accepts_lines_concatenated_and_records_wrapper():
    a, b, c = ev("1", "A"), ev("2", "B"), ev("3", "C")
    text = "\ufeff" + json.dumps(a, indent=1) + "\r\n" + json.dumps(b) + json.dumps({"Records": [c, a]})
    assert [e["eventID"] for e in parse_events(text)] == ["1", "2", "3"]  # duplicate "1" dropped


def test_fetch_uses_pinned_commit_verifies_and_skips_existing(tmp_path):
    body, urls = b'{"eventID": "1"}', []

    def get(url):
        urls.append(url)
        return body

    m = manifest(ds(body))
    assert fetch(m, tmp_path, get=get) == 1 and fetch(m, tmp_path, get=get) == 0
    assert urls == ["https://media.githubusercontent.com/media/splunk/attack_data/abc123/datasets/x/f.json"]
    assert (tmp_path / "datasets/x/f.json").read_bytes() == body


def test_fetch_rejects_wrong_content(tmp_path):
    with pytest.raises(ValueError, match="sha256"):
        fetch(manifest(ds(b"good")), tmp_path, get=lambda url: b"evil")
    assert not (tmp_path / "datasets/x/f.json").exists()


def test_fetch_refuses_path_outside_destination(tmp_path):
    with pytest.raises(ValueError, match="path"):
        fetch(manifest(ds(b"x", path="../evil.json")), tmp_path / "in", get=lambda url: b"x")
    assert not (tmp_path / "evil.json").exists()


def test_alert_on_background_event_is_not_a_detection():
    events = [ev("1", "UpdateTrail"), ev("2", "DeleteTrail")]
    r = evaluate_dataset(ds(attack=["UpdateTrail"]), events, CUSTOM)
    assert (r.detected, r.attack_events, r.attack_events_hit, r.other_alerts, r.rules_fired) == (False, 1, 0, 1, [])


def test_attack_event_hit_is_a_detection_and_star_labels_everything():
    events = [ev("1", "StopLogging"), ev("2", "ListUsers", "iam")]
    r = evaluate_dataset(ds(), events, CUSTOM)
    assert r.detected and r.attack_events_hit == 1 and len(r.rules_fired) == 1 and r.other_alerts == 0
    assert evaluate_dataset(ds(attack=["*"]), events, CUSTOM).attack_events == 2


def test_label_that_matches_no_event_is_an_error():
    with pytest.raises(ValueError, match="T1/x"):
        evaluate_dataset(ds(attack=["Typo"]), [ev("1", "StopLogging")], CUSTOM)


def test_rule_that_only_looks_at_the_actor_is_not_action_specific():
    sigma = {r.path.stem: r for r in load_rules(Path("rules/sigmahq"), "sigmahq")[0]}
    assert not names_action(sigma["aws_sts_assumerole_misuse"]) and not names_action(sigma["aws_root_account_usage"])
    assert names_action(sigma["aws_update_login_profile"]) and all(names_action(r) for r in CUSTOM)


def test_eventname_only_in_a_negated_filter_does_not_count(tmp_path):
    (tmp_path / "n.yml").write_text(
        "title: n\nid: 5f2c3a4e-0000-4000-8000-0000000000a1\nlogsource: {product: aws, service: cloudtrail}\n"
        "detection:\n  s: {userIdentity.type: Root}\n  f: {eventName: X}\n  condition: s and not f\n", encoding="utf-8")
    assert not names_action(load_rules(tmp_path, "custom")[0][0])


def test_actor_only_alert_is_detected_but_not_specific():
    sigma = [r for r in load_rules(Path("rules/sigmahq"), "sigmahq")[0] if r.path.stem == "aws_root_account_usage"]
    e = ev("1", "StopLogging")
    e["userIdentity"] = {"type": "Root", "arn": "arn:aws:iam::123456789012:root"}
    r = evaluate_dataset(ds(), [e], sigma)
    assert r.detected and not r.specific
    assert evaluate_dataset(ds(), [e], CUSTOM).specific


def test_evaluate_all_keeps_manifest_order_and_own_labels(tmp_path):
    body = (json.dumps(ev("1", "UpdateTrail")) + json.dumps(ev("2", "DeleteTrail"))).encode()
    items = [ds(body, ["DeleteTrail"], id="T1/a"), ds(body, ["UpdateTrail"], id="T1/b")]  # same file, two labels
    (tmp_path / "datasets/x").mkdir(parents=True)
    (tmp_path / "datasets/x/f.json").write_bytes(body)
    res = evaluate_all(manifest(*items), tmp_path, Path("rules"), workers=1)
    assert [(r.id, r.specific) for r in res["custom"]] == [("T1/a", True), ("T1/b", False)]


def result(i, hit, in_scope=True, corr=False, specific=None):
    return DatasetResult(f"T1/{i}", in_scope, corr, 2, 1 if hit else 0, ["R"] if hit else [], 0,
                         hit if specific is None else specific)


def test_render_public_counts_each_group():
    res = {"custom": [result("a", True), result("b", False), result("c", False, False, True)],
           "sigmahq": [result("a", True), result("b", True, specific=False), result("c", False, False, True)]}
    summary, full = render_public(res, manifest())
    assert "| 내 규칙이 노리는 행위 | 2 | 1 | 1 | 1 | 2 |" in summary
    assert "| 전체 | 3 | 1 | 1 | 1 | 2 |" in summary
    assert "| 여러 이벤트를 묶어야 보이는 공격 | 1 | 0 | 0 | 0 | 0 |" in summary
    assert "| T1/b | ❌ | △ R |" in full and "abc123" in full


def test_update_readme_custom_markers(tmp_path):
    p = tmp_path / "R.md"
    p.write_text("<!-- results:start -->\nkeep\n<!-- results:end -->\n<!-- public:start -->\nold\n<!-- public:end -->\n", encoding="utf-8")
    update_readme(p, "NEW", "public")
    t = p.read_text(encoding="utf-8")
    assert "keep" in t and "old" not in t and "<!-- public:start -->\nNEW\n<!-- public:end -->" in t


def test_baseline_roundtrip_and_before_after_table(tmp_path):
    before = [result("a", True), result("b", False), result("c", False, False, True)]
    after = [result("a", True), result("b", True), result("c", False, False, True)]
    path = tmp_path / "base.json"
    save_baseline(path, before, rule_count=11)
    table = render_comparison(load_baseline(path), after, rule_count=13)
    assert "| 규칙 수 | 11 | 13 |" in table
    assert "| 내 규칙이 노리는 행위 (데이터셋 2개) | 1 | 2 |" in table
    assert "| 전체 (데이터셋 3개) | 1 | 2 |" in table
    assert "새로 잡은 데이터셋: T1/b" in table and "더 이상 못 잡는 데이터셋: 없음" in table


def test_comparison_reports_regressions(tmp_path):
    path = tmp_path / "base.json"
    save_baseline(path, [result("a", True)], rule_count=1)
    assert "더 이상 못 잡는 데이터셋: T1/a" in render_comparison(load_baseline(path), [result("a", False)], rule_count=1)
