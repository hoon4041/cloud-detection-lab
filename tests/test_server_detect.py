import json
from datetime import datetime, timedelta, timezone

import pytest

from cdl.cli import main
from cdl.server.detect import ServerAlert, load_events, missing_fields, run_server_detection
from cdl.server.rules import load_server_rules

T0 = datetime(2026, 12, 23, tzinfo=timezone.utc)
FAIL = """
title: failure
name: fail
logsource: {product: linux, service: sshd}
detection: {sel: {outcome: failure}, condition: sel}
"""
NOT_FOUND = """
title: not found
name: nf
level: low
logsource: {category: webserver}
detection: {sel: {sc-status: 404}, condition: sel}
"""
BRUTE = """
title: brute
name: brute
level: medium
correlation: {type: event_count, rules: [fail], group-by: [src], timespan: 5m, condition: {gte: 3}}
"""


def event(second, source="sshd", n=0, **fields):
    base = {"eventID": f"{source}-{second}-{n}", "eventTime": (T0 + timedelta(seconds=second)).isoformat(),
            "source": source, "src": "s1"}
    return {k: v for k, v in {**base, **fields}.items() if v is not None}


def write_events(path, events, trailer=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(e) for e in events] + ([json.dumps({"end": True, "events": len(events)})] if trailer else [])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def rules(tmp_path):
    def _rules(**files):
        d = tmp_path / "rules" / "custom"
        (d / "base").mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (d / (name.replace("base_", "base/") + ".yml")).write_text(text, encoding="utf-8")
        loaded = load_server_rules(d, "custom")
        assert loaded.rejected == []
        return loaded
    return _rules


def test_truncated_file_is_refused(tmp_path):
    with pytest.raises(ValueError, match="incomplete"):
        load_events(write_events(tmp_path / "a", [event(0)], trailer=False))
    path = write_events(tmp_path / "b", [event(0), event(1)])
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[1:]), encoding="utf-8")
    with pytest.raises(ValueError, match="incomplete"):
        load_events(path)
    path.write_text(lines[0][:20], encoding="utf-8")
    with pytest.raises(ValueError, match="incomplete"):
        load_events(path)
    path.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="incomplete"):
        load_events(path)


def test_wrong_encoding_is_explained(tmp_path):
    path = write_events(tmp_path / "a", [event(0)])
    path.write_text(path.read_text(encoding="utf-8"), encoding="utf-16")
    with pytest.raises(ValueError, match="UTF-8"):
        load_events(path)


def test_events_are_sorted_stably(tmp_path):
    path = write_events(tmp_path / "a", [event(5, n=1), event(1, n=1), event(5, n=2), event(1, n=2)])
    assert [e["eventID"] for e in load_events(path)] == ["sshd-1-1", "sshd-1-2", "sshd-5-1", "sshd-5-2"]


def test_rule_only_sees_its_own_source(rules):
    r = rules(nf=NOT_FOUND)
    assert run_server_detection([event(0, "sshd", **{"sc-status": 404})], r) == []
    [a] = run_server_detection([event(0, "webserver", **{"sc-status": 404})], r)
    assert (a.rule_id, a.rule_title, a.ruleset, a.level) == ("nf", "not found", "custom", "low")


def test_single_event_rule_groups_by_source(rules):
    r = rules(fail=FAIL)
    near = run_server_detection([event(0, outcome="failure"), event(300, outcome="failure")], r)
    assert [(a.events, a.group) for a in near] == [(2, {"src": "s1"})]
    assert near[0].start == T0 and near[0].end == T0 + timedelta(seconds=300)
    assert len(run_server_detection([event(0, outcome="failure"), event(301, outcome="failure")], r)) == 2
    assert len(run_server_detection([event(0, outcome="failure"), event(1, outcome="failure", src="s2")], r)) == 2


def test_event_without_src_still_alerts(rules):
    [a] = run_server_detection([event(0, outcome="failure", src=None)], rules(fail=FAIL))
    assert a.group == {} and a.events == 1


def test_base_rules_never_alert(rules):
    r = rules(base_fail=FAIL, brute=BRUTE)
    assert run_server_detection([event(0, outcome="failure")], r) == []
    [a] = run_server_detection([event(i, outcome="failure") for i in range(4)], r)
    assert (a.rule_title, a.events, a.level) == ("brute", 4, "medium")


def test_missing_fields(rules):
    r = rules(a=NOT_FOUND.replace("{sc-status: 404}", "{cs-uri-query: x, cs-method: GET}"))
    assert missing_fields(r.events[0]) == {"cs-uri-query"}


def test_alert_round_trip():
    a = ServerAlert("id", "제목", "custom", "high", {"src": "s"}, T0, T0 + timedelta(seconds=1), 3)
    assert ServerAlert.from_dict(json.loads(json.dumps(a.to_dict()))) == a


def test_cli_writes_alerts_and_meta(rules, tmp_path, monkeypatch, capsys):
    rules(base_fail=FAIL, brute=BRUTE, q=NOT_FOUND.replace("sc-status: 404", "cs-uri-query: x"))
    (tmp_path / "rules/custom/bad.yml").write_text(NOT_FOUND.replace("{sc-status: 404}", "[word]").replace("name: nf", "name: bad"), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    write_events(tmp_path / "data/server/events.jsonl", [event(i, outcome="failure") for i in range(3)])
    assert main(["detect-server", "--ruleset", "custom", "--rules-dir", "rules"]) == 0
    [alert] = (tmp_path / "data/server/alerts/custom.jsonl").read_text(encoding="utf-8").splitlines()
    assert ServerAlert.from_dict(json.loads(alert)).events == 3
    meta = json.loads((tmp_path / "data/server/alerts/custom.meta.json").read_text(encoding="utf-8"))
    assert (meta["events"], meta["rules"], meta["alerts"]) == (3, 2, 1)
    assert "keyword" in meta["rejected"][0]["reason"] and meta["rejected"][0]["path"].endswith("bad.yml")
    assert meta["missing_fields"] == {"not found": ["cs-uri-query"]}


def test_cli_refuses_bad_input(rules, tmp_path, monkeypatch, capsys):
    rules(fail=FAIL)
    monkeypatch.chdir(tmp_path)
    write_events(tmp_path / "data/server/events.jsonl", [event(0)], trailer=False)
    assert main(["detect-server", "--ruleset", "custom", "--rules-dir", "rules"]) == 1
    assert "incomplete" in capsys.readouterr().out and not (tmp_path / "data/server/alerts").exists()
    assert main(["detect-server", "--ruleset", "custom", "--rules-dir", "rules", "--events", "nope.jsonl"]) == 1


def test_cli_refuses_a_missing_rules_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    write_events(tmp_path / "data/server/events.jsonl", [event(0)])
    assert main(["detect-server", "--ruleset", "custom"]) == 1
    assert "no rules" in capsys.readouterr().out
