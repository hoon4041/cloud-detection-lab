import json
from pathlib import Path

from cdl.engine.detect import run_detection
from cdl.engine.rules import load_rules

CUSTOM, _ = load_rules(Path("rules/custom"), "custom")
FIX = Path("tests/fixtures/events")
E_STOP = json.loads((FIX / "attack_aws.defense-evasion.cloudtrail-stop.json").read_text())[0]
E_LIST = {"eventID": "list-1", "eventName": "ListUsers", "eventSource": "iam.amazonaws.com",
          "eventTime": "2026-12-22T01:30:00Z", "userIdentity": {"arn": "arn:aws:iam::123456789012:user/a"},
          "recipientAccountId": "123456789012", "requestParameters": None}
RID_TAMPER = next(r.id for r in CUSTOM if r.path.stem == "cloudtrail_logging_tampered")


def test_alerts_only_for_matching_events():
    alerts, stats = run_detection([E_STOP, E_LIST], CUSTOM)
    assert [(a.rule_id, a.event_id) for a in alerts] == [(RID_TAMPER, E_STOP["eventID"])]
    assert stats.events == 2 and stats.rules == len(CUSTOM) and stats.seconds >= 0


def test_alert_fields_from_event():
    a = run_detection([E_STOP], CUSTOM)[0][0]
    assert a.event_name == "StopLogging" and a.event_time.tzinfo is not None and a.ruleset == "custom"
    assert a.actor_arn == E_STOP["userIdentity"]["arn"]
    assert a.rule_title == "CloudTrail logging stopped, deleted or narrowed"


def test_detect_cli_writes_alerts_and_meta(tmp_path, monkeypatch):
    from cdl.cli import main

    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "events.jsonl").write_text(json.dumps(E_STOP) + "\n" + json.dumps(E_LIST) + "\n", encoding="utf-8")
    rules_dir = str(Path("rules").resolve())
    monkeypatch.chdir(tmp_path)
    assert main(["detect", "--ruleset", "custom", "--rules-dir", rules_dir]) == 0
    alerts = [json.loads(l) for l in (tmp_path / "data/alerts/custom.jsonl").read_text(encoding="utf-8").splitlines()]
    meta = json.loads((tmp_path / "data/alerts/custom.meta.json").read_text(encoding="utf-8"))
    assert [a["event_name"] for a in alerts] == ["StopLogging"]
    assert meta["events"] == 2 and meta["rules"] == 13 and meta["rejected"] == []


def test_detection_does_not_reparse_conditions_per_event(monkeypatch):
    # pySigma re-parses on every access to SigmaCondition.parsed, which would dominate the engine-time metric.
    from sigma.conditions import SigmaCondition

    def boom(self):
        raise AssertionError("condition parsed during detection")

    monkeypatch.setattr(SigmaCondition, "parsed", property(boom))
    assert len(run_detection([E_STOP, E_LIST], CUSTOM)[0]) == 1
