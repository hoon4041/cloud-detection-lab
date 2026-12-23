import json
from datetime import datetime, timedelta, timezone

from botocore.stub import ANY

import argparse

import pytest

from cdl.collector.lookup import LatencyWatch, Sighting, aware_datetime, collect, latency_record, poll_until_visible
from tests.conftest import stubbed_client

T0 = datetime(2026, 12, 22, 0, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(hours=1)
ATTACKER = "arn:aws:sts::123456789012:assumed-role/lab-attacker/aws-go-sdk-1"


def noop(_):
    pass


def ev(eid, name, minute, arn=ATTACKER):
    record = {"eventID": eid, "eventName": name, "eventTime": (T0 + timedelta(minutes=minute)).isoformat().replace("+00:00", "Z"),
              "userIdentity": {"arn": arn}}
    return {"EventId": eid, "EventName": name, "EventTime": T0, "CloudTrailEvent": json.dumps(record)}


def client_with(*pages, region="us-east-1"):
    c, s = stubbed_client("cloudtrail", region)
    for i, events in enumerate(pages):
        resp = {"Events": events}
        if i < len(pages) - 1:
            resp["NextToken"] = f"tok{i}"
        s.add_response("lookup_events", resp, {"StartTime": ANY, "EndTime": ANY, **({"NextToken": f"tok{i-1}"} if i else {})})
    s.activate()
    return c


def read_ids(path):
    return [json.loads(l)["eventID"] for l in path.read_text().splitlines()]


def test_collect_paginates_and_parses(tmp_path):
    out = tmp_path / "events.jsonl"
    ct = client_with([ev("b", "CreateUser", 2), ev("a", "ListUsers", 1)], [ev("c", "StopLogging", 3)])
    n = collect({"us-east-1": ct}, T0, T1, out, sleep=noop)
    assert n == 3
    lines = [json.loads(l) for l in out.read_text().splitlines()]
    assert [l["eventName"] for l in lines] == ["ListUsers", "CreateUser", "StopLogging"]  # sorted by eventTime


def test_collect_dedupes_by_event_id(tmp_path):
    out = tmp_path / "events.jsonl"
    same = ev("x", "CreateUser", 1)
    collect({"us-east-1": client_with([same]), "ap-northeast-2": client_with([same, ev("y", "PutBucketPolicy", 2)],
                                                                             region="ap-northeast-2")},
            T0, T1, out, sleep=noop)
    n = collect({"us-east-1": client_with([same, ev("z", "DeleteTrail", 3)])}, T0, T1, out, sleep=noop)
    assert n == 1
    ids = read_ids(out)
    assert sorted(ids) == ["x", "y", "z"] and len(ids) == len(set(ids))


def test_poll_returns_first_visible_time():
    c2, s2 = stubbed_client("cloudtrail", "us-east-1")
    s2.add_response("lookup_events", {"Events": [ev("o", "ListUsers", 1, arn="arn:aws:sts::123456789012:assumed-role/lab-admin/s")]})
    s2.add_response("lookup_events", {"Events": [ev("h", "CreateAccessKey", 2)]})
    s2.activate()
    times = iter([T0 + timedelta(seconds=s) for s in (10, 40, 70, 100)])
    seen = poll_until_visible(c2, "assumed-role/lab-attacker", T0, clock=lambda: next(times), sleep=noop)
    assert seen == Sighting(T0 + timedelta(seconds=40), T0 + timedelta(minutes=2), exact=True)


def test_poll_times_out_returns_none():
    c, s = stubbed_client("cloudtrail", "us-east-1")
    for _ in range(3):
        s.add_response("lookup_events", {"Events": []})
    s.activate()
    times = iter([T0 + timedelta(seconds=x) for x in (0, 30, 60, 90)])
    assert poll_until_visible(c, "assumed-role/lab-attacker", T0, timeout_s=60, interval_s=30,
                              clock=lambda: next(times), sleep=noop) is None


def test_poll_checks_every_region_client():
    empty, se = stubbed_client("cloudtrail", "us-east-1")
    se.add_response("lookup_events", {"Events": []})
    se.activate()
    regional, sr = stubbed_client("cloudtrail", "ap-northeast-2")
    sr.add_response("lookup_events", {"Events": [ev("s", "StopLogging", 1)]})
    sr.activate()
    times = iter([T0 + timedelta(seconds=5)])
    assert poll_until_visible([empty, regional], "assumed-role/lab-attacker", T0,
                              clock=lambda: next(times), sleep=noop).seen_at == T0 + timedelta(seconds=5)


def test_event_already_visible_at_first_poll_is_only_an_upper_bound():
    ct = client_with([ev("late", "DeleteTrail", 3), ev("early", "StopLogging", 1)])
    seen = poll_until_visible(ct, "assumed-role/lab-attacker", T0, clock=lambda: T0 + timedelta(minutes=40), sleep=noop)
    assert seen.exact is False
    rec = latency_record(seen)
    assert rec["log_latency_s"] is None and rec["upper_bound_s"] == 39 * 60  # from the earliest event's own time


def test_latency_record_exact_and_timeout():
    exact = Sighting(T0 + timedelta(minutes=5), T0 + timedelta(minutes=1), exact=True)
    assert latency_record(exact)["log_latency_s"] == 240 and latency_record(exact)["upper_bound_s"] is None
    assert latency_record(None) == {"visible_at": None, "log_latency_s": None, "upper_bound_s": None}


def test_latency_watch_polls_in_background():
    c, s = stubbed_client("cloudtrail", "us-east-1")
    s.add_response("lookup_events", {"Events": []})
    s.add_response("lookup_events", {"Events": [ev("h", "StopLogging", 0)]})
    s.activate()
    times = iter([T0 + timedelta(seconds=x) for x in (0, 30)])
    watch = LatencyWatch([c], "assumed-role/lab-attacker", clock=lambda: next(times), sleep=noop)
    watch.start(T0)
    assert watch.wait()["log_latency_s"] == 30


def test_latency_watch_reports_error_instead_of_raising():
    c, s = stubbed_client("cloudtrail", "us-east-1")
    s.add_client_error("lookup_events", "ThrottlingException")
    s.activate()
    watch = LatencyWatch([c], "assumed-role/lab-attacker", clock=lambda: T0, sleep=noop)
    watch.start(T0)
    out = watch.wait()
    assert out["log_latency_s"] is None and "Throttling" in out["error"]


def test_naive_time_rejected_and_offset_kept():
    with pytest.raises(argparse.ArgumentTypeError):
        aware_datetime("2026-12-22T10:00:00")
    assert aware_datetime("2026-12-22T10:00:00+09:00") == T0 + timedelta(hours=1)


def test_collect_cli_refuses_naive_time(capsys):
    from cdl.cli import main

    with pytest.raises(SystemExit):
        main(["collect", "--since", "2026-12-22T10:00:00", "--until", "2026-12-22T11:00:00Z"])
    assert "+09:00" in capsys.readouterr().err
