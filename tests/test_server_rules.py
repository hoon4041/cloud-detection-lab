import textwrap

import pytest

from cdl.engine.rules import load_rules
from cdl.server.rules import load_server_rules

SSHD = "{product: linux, service: sshd}"
WEB = "{category: webserver}"


def event_rule(name, logsource=SSHD, selection="{outcome: failure}", extra=""):
    return f"title: {name}\nname: {name}\nlogsource: {logsource}\ndetection:\n  sel: {selection}\n  condition: sel\n{extra}"


def correlation(name, body, extra=""):
    return f"title: {name}\nname: {name}\ncorrelation:\n{textwrap.indent(textwrap.dedent(body).strip(), '  ')}\n{extra}"


COUNT = """
type: event_count
rules: [fail]
group-by: [src]
timespan: 5m
condition: {gte: 20}
"""


@pytest.fixture
def load(tmp_path):
    def _load(files):
        for name, text in files.items():
            path = tmp_path / f"{name}.yml"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return load_server_rules(tmp_path, "custom")
    return _load


def reasons(rules):
    return {r.path.stem: r.reason for r in rules.rejected}


def test_sources_are_mapped(load):
    rules = load({"a": event_rule("a"), "b": event_rule("b", WEB, "{sc-status: 404}")})
    assert {r.title: r.source for r in rules.events} == {"a": "sshd", "b": "webserver"}
    assert rules.rejected == []


def test_aws_rule_is_rejected_by_server_loader(load):
    rules = load({"a": event_rule("a", "{product: aws, service: cloudtrail}", "{eventName: X}")})
    assert rules.events == [] and "aws/cloudtrail" in reasons(rules)["a"]


def test_server_rule_is_rejected_by_aws_loader(tmp_path):
    (tmp_path / "a.yml").write_text(event_rule("a"), encoding="utf-8")
    loaded, rejected = load_rules(tmp_path, "custom")
    assert loaded == [] and rejected[0].reason == "logsource linux/sshd is not aws/cloudtrail"


def test_base_rules_do_not_alert(load):
    rules = load({"base/fail": event_rule("fail"), "login": event_rule("login"), "brute": correlation("brute", COUNT)})
    assert {r.title: r.alerts for r in rules.events + rules.correlations} == {"fail": False, "login": True, "brute": True}


def test_correlation_fields(load):
    rules = load({"base/fail": event_rule("fail"), "brute": correlation("brute", COUNT, "level: high")})
    [c] = rules.correlations
    assert (c.type, c.seconds, c.op, c.count, c.group_by, c.value_field, c.level) == (
        "event_count", 300, "gte", 20, ("src",), None, "high")
    assert c.refs == (rules.events[0].key,) and rules.events[0].level == "informational"


def test_reference_by_name_or_id(load):
    rule_id = "3f0c1b52-7a7e-4d1c-9b57-0a9d3c1e2f40"
    rules = load({"fail": event_rule("fail", extra=f"id: {rule_id}"),
                  "c1": correlation("c1", COUNT), "c2": correlation("c2", COUNT.replace("[fail]", f"[{rule_id}]"))})
    assert rules.rejected == [] and [c.refs for c in rules.correlations] == [(rule_id,), (rule_id,)]


CHAIN = """
type: temporal_ordered
rules: [zcount, login]
group-by: [src]
timespan: 1h
"""


def test_chained_correlation_is_ordered(load):
    rules = load({"a_chain": correlation("a_chain", CHAIN), "zcount": correlation("zcount", COUNT),
                  "fail": event_rule("fail"), "login": event_rule("login")})
    assert rules.rejected == [] and [c.title for c in rules.correlations] == ["zcount", "a_chain"]
    assert (rules.correlations[1].op, rules.correlations[1].count) == ("gte", 2)


def test_fields_are_collected(load):
    text = event_rule("a", WEB, "{cs-method: GET}").replace("condition: sel", "f: {sc-status: 404}\n  condition: sel and not f")
    assert load({"a": text}).events[0].fields == {"cs-method", "sc-status"}


@pytest.mark.parametrize("body, reason", [
    (COUNT.replace("event_count", "temporal").replace("condition: {gte: 20}", ""), "correlation type"),
    (COUNT.replace("event_count", "value_sum").replace("{gte: 20}", "{gte: 20, field: n}"), "correlation type"),
    (COUNT.replace("gte: 20", "lt: 5"), "operator 'lt'"),
    (COUNT + "aliases: {who: {fail: src}}", "aliases"),
    (COUNT.replace("event_count", "value_count"), "field"),
    (COUNT.replace("event_count", "value_count").replace("{gte: 20}", "{gte: 20, field: [a, b]}"), "field"),
    (COUNT.replace("event_count", "temporal_ordered").replace("[fail]", "[fail, login]").replace("gte: 20", "gte: 1"), "condition"),
    (COUNT.replace("[fail]", "[x]"), "unknown rule 'x'"),
    (COUNT.replace("[fail]", "[bad]"), "rejected rule"),
])
def test_unsupported_correlations_are_rejected_with_a_reason(load, body, reason):
    rules = load({"fail": event_rule("fail"), "login": event_rule("login"),
                  "bad": event_rule("bad", selection="{user|re: x}"), "c": correlation("c", body)})
    assert rules.correlations == [] and reason in reasons(rules)["c"]


def test_circular_references_are_rejected(load):
    rules = load({"a": correlation("a", COUNT.replace("[fail]", "[b]")), "b": correlation("b", COUNT.replace("[fail]", "[a]"))})
    assert rules.correlations == [] and all("circular" in r for r in reasons(rules).values()) and len(rules.rejected) == 2


def test_duplicate_names_and_ids_are_rejected(load):
    rule_id = "3f0c1b52-7a7e-4d1c-9b57-0a9d3c1e2f40"
    rules = load({"a": event_rule("same", extra=f"id: {rule_id}"), "b": event_rule("same"), "c": event_rule("c", extra=f"id: {rule_id}")})
    assert [r.path.stem for r in rules.events] == ["a"]
    assert "duplicate" in reasons(rules)["b"] and "duplicate" in reasons(rules)["c"]


def test_broken_file_is_rejected_not_fatal(load):
    rules = load({"a": event_rule("a"), "b": "title: [", "c": "just text"})
    assert len(rules.events) == 1 and all("parse error" in r for r in reasons(rules).values()) and len(rules.rejected) == 2


def test_same_file_name_in_base_and_top_stays_apart(load):
    rules = load({"base/fail": event_rule("fail"), "fail": event_rule("other")})
    assert len({r.key for r in rules.events}) == 2
