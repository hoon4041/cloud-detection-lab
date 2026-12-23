from datetime import datetime, timedelta, timezone

from cdl.attacks.checklist import Technique
from cdl.eval.metrics import EvalResult, evaluate, label_event
from cdl.models import Alert, RunRecord

UTC = timezone.utc
T = datetime(2026, 12, 22, 1, 0, tzinfo=UTC)
ATT = "arn:aws:sts::123456789012:assumed-role/lab-attacker/botocore-9"
ADM = "arn:aws:sts::123456789012:assumed-role/lab-admin/s"
TID = "aws.persistence.iam-backdoor-user"


def s(n):
    return timedelta(seconds=n)


def attack_run(run_id="r1", principal=ATT, detonate=(T + s(60), T + s(70)), status="ok", technique=TID):
    return RunRecord(run_id, "attack", technique, principal,
                     {"warmup": (T, T + s(50)), "detonate": detonate, "cleanup": (T + s(80), T + s(90))}, status)


def benign_run(run_id="b1"):
    return RunRecord(run_id, "benign", None, ADM, {"benign": (T + s(200), T + s(300))}, "ok")


def event(eid="e", arn=ATT, t=None, name="CreateAccessKey"):
    t = t if isinstance(t, str) else (t or T + s(65)).isoformat().replace("+00:00", "Z")
    return {"eventID": eid, "eventName": name, "eventTime": t, "userIdentity": {"arn": arn}}


def alert_on(ev, ruleset="custom", rule="rule-a"):
    return Alert(rule, rule.upper(), ruleset, ev["eventID"],
                 datetime.fromisoformat(ev["eventTime"].replace("Z", "+00:00")), ev["eventName"], ev["userIdentity"]["arn"])


def test_label_matches_any_session_of_role():
    ev = event(arn="arn:aws:sts::123456789012:assumed-role/lab-attacker/aws-go-sdk-1", t=T + s(61))
    assert label_event(ev, [attack_run()]) == ("attack", "r1")


def test_stratus_created_user_counts_as_attacker_in_detonate_window():
    ev = event(arn="arn:aws:iam::123456789012:user/stratus-red-team-get-federation-token-user", t=T + s(65),
               name="GetFederationToken")
    assert label_event(ev, [attack_run()]) == ("attack", "r1")


def test_warmup_events_are_setup_not_attack():
    assert label_event(event(t=T + s(10)), [attack_run()]) == ("setup", "r1")
    assert label_event(event(t=T + s(85)), [attack_run()]) == ("setup", "r1")


def test_event_outside_windows_unlabeled():
    assert label_event(event(t=T + s(1000)), [attack_run()]) == ("unlabeled", None)


def test_other_principal_in_window_is_not_attack():
    assert label_event(event(arn=ADM, t=T + s(65)), [attack_run()]) == ("unlabeled", None)


def test_benign_window_and_principal():
    assert label_event(event(arn=ADM, t=T + s(250)), [attack_run(), benign_run()]) == ("benign", "b1")


def test_grace_seconds_at_window_edges():
    assert label_event(event(t=T + s(72)), [attack_run()], grace_s=5)[0] == "attack"


def test_kst_and_utc_windows_compare_correctly():
    kst = timezone(timedelta(hours=9))
    run = attack_run(detonate=(datetime(2026, 12, 22, 10, 0, tzinfo=kst), datetime(2026, 12, 22, 10, 1, tzinfo=kst)))
    ev = event(t="2026-12-22T01:00:30Z")
    assert label_event(ev, [run])[0] == "attack"


TECHS = {TID: Technique(TID, "T1098.001", "Persistence", ["CreateAccessKey"], "", "", True, 1)}
ATTACK_EV = event("atk", t=T + s(65))
SETUP_EV = event("set", t=T + s(10), name="CreateUser")
BENIGN_EV = event("ben", arn=ADM, t=T + s(250), name="CreateAccessKey")
EVENTS = [ATTACK_EV, SETUP_EV, BENIGN_EV, event("ben2", arn=ADM, t=T + s(260), name="ListUsers")]
META = {"custom": {"events": 4, "rules": 11, "seconds": 0.004, "rejected": []}}


def test_fp_counts_only_benign_events():
    res = evaluate(EVENTS, [attack_run(), benign_run()],
                   {"custom": [alert_on(BENIGN_EV), alert_on(SETUP_EV), alert_on(ATTACK_EV)]}, META, [12.0], TECHS)
    cr = res.rulesets[0]
    assert cr.false_positive_alerts == 1 and cr.techniques_detected == 1 and cr.techniques_total == 1
    assert cr.benign_events == 2 and cr.fp_by_rule == {"RULE-A": ["CreateAccessKey"]}
    assert cr.loaded == 11 and cr.rejected == 0 and cr.engine_ms_per_event == 1.0
    tr = res.techniques["custom"][0]
    assert (tr.runs, tr.detected_runs, tr.rules_fired, tr.attack_id) == (1, 1, ["RULE-A"], "T1098.001")
    assert res.log_latency_s == [12.0]


def test_failed_runs_excluded_from_rate():
    runs = [attack_run(), attack_run("r2", detonate=(T + s(400), T + s(410)), status="failed")]
    res = evaluate(EVENTS, runs, {"custom": []}, META, [], TECHS)
    tr = res.techniques["custom"][0]
    assert (tr.runs, tr.detected_runs, tr.failed_runs) == (1, 0, 1)
    assert res.rulesets[0].techniques_detected == 0


def test_eval_result_roundtrip():
    res = evaluate(EVENTS, [attack_run(), benign_run()], {"custom": [alert_on(ATTACK_EV)]}, META, [], TECHS)
    assert EvalResult.from_dict(res.to_dict()) == res


def test_evaluate_cli_writes_eval_json(tmp_path, monkeypatch):
    import json

    from cdl.cli import main

    monkeypatch.chdir(tmp_path)
    (tmp_path / "data/alerts").mkdir(parents=True)
    (tmp_path / "runs").mkdir()
    (tmp_path / "attacks").mkdir()
    (tmp_path / "attacks/techniques.yaml").write_text(
        "aws.persistence.iam-backdoor-user:\n  attack_id: T1098.001\n  tactic: Persistence\n"
        "  key_events: [CreateAccessKey]\n  prerequisites: x\n  cost: x\n  free_confirmed: true\n  phase: 1\n",
        encoding="utf-8")
    (tmp_path / "data/events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in EVENTS), encoding="utf-8")
    (tmp_path / "data/alerts/custom.jsonl").write_text(json.dumps(alert_on(ATTACK_EV).to_dict()) + "\n", encoding="utf-8")
    (tmp_path / "data/alerts/custom.meta.json").write_text(json.dumps(META["custom"]), encoding="utf-8")
    attack_run().save(tmp_path / "runs")
    benign_run().save(tmp_path / "runs")
    (tmp_path / "runs/r1.latency.json").write_text(json.dumps({"visible_at": "x", "log_latency_s": 300.0}), encoding="utf-8")
    (tmp_path / "runs/b1.latency.json").write_text(
        json.dumps({"visible_at": "x", "log_latency_s": None, "upper_bound_s": 4000.0}), encoding="utf-8")
    assert main(["evaluate"]) == 0
    res = EvalResult.from_dict(json.loads((tmp_path / "data/eval.json").read_text(encoding="utf-8")))
    assert res.rulesets[0].techniques_detected == 1 and res.log_latency_s == [300.0]
    assert res.latency_upper_bound_only == 1
