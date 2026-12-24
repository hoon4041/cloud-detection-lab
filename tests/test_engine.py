import textwrap

from sigma.rule import SigmaRule

from cdl.engine.match import rule_matches
from cdl.engine.rules import load_rules

HEADER = """\
title: test rule
id: 5f2c3a4e-0000-4000-8000-000000000001
logsource:
  product: aws
  service: cloudtrail
"""


def rule_with_condition(selections: dict[str, str], condition: str) -> SigmaRule:
    body = "detection:\n"
    for name, fields in selections.items():
        body += f"  {name}:\n" + textwrap.indent(textwrap.dedent(fields), "    ") + "\n"
    body += f"  condition: {condition}\n"
    return SigmaRule.from_yaml(HEADER + body)


def rule(fields: str) -> SigmaRule:
    return rule_with_condition({"selection": fields}, "selection")


def ev(**kw):
    return kw


def write_rule(dir_, name, fields, logsource="  product: aws\n  service: cloudtrail\n"):
    text = HEADER.replace("  product: aws\n  service: cloudtrail\n", logsource)
    text += "detection:\n  selection:\n" + textwrap.indent(fields, "    ") + "\n  condition: selection\n"
    (dir_ / name).write_text(text)


def test_field_equals_case_insensitive():
    assert rule_matches(rule("eventName: stoplogging"), {"eventName": "StopLogging"})
    assert not rule_matches(rule("eventName: stoplogging"), {"eventName": "StartLogging"})


def test_nested_field_and_list_or():
    r = rule("eventName: [CreateUser, CreateLoginProfile]\nuserIdentity.type: AssumedRole")
    assert rule_matches(r, {"eventName": "CreateLoginProfile", "userIdentity": {"type": "AssumedRole"}})
    assert not rule_matches(r, {"eventName": "CreateLoginProfile", "userIdentity": {"type": "IAMUser"}})


def test_contains_startswith_endswith():
    r = rule("eventSource|endswith: '.amazonaws.com'\neventName|contains: Trail\nawsRegion|startswith: ap-")
    assert rule_matches(r, {"eventSource": "cloudtrail.amazonaws.com", "eventName": "DeleteTrail",
                            "awsRegion": "ap-northeast-2"})
    assert not rule_matches(r, {"eventSource": "cloudtrail.amazonaws.com", "eventName": "DeleteTrail",
                                "awsRegion": "us-east-1"})


def test_all_modifier_requires_every_value():
    r = rule("eventName|contains|all: [Put, Policy]")
    assert rule_matches(r, {"eventName": "PutBucketPolicy"})
    assert not rule_matches(r, {"eventName": "PutBucketTagging"})


def test_bool_and_missing_field():
    assert rule_matches(rule("cdl.principal_is_public: true"), {"cdl": {"principal_is_public": True}})
    assert not rule_matches(rule("cdl.principal_is_public: true"), {"cdl": {"principal_is_public": False}})
    assert not rule_matches(rule("cdl.principal_is_public: true"), {"eventName": "X"})


def test_null_matches_missing_or_none():
    r = rule("errorCode: null")
    assert rule_matches(r, {"eventName": "X"}) and rule_matches(r, {"errorCode": None})
    assert not rule_matches(r, {"errorCode": "AccessDenied"})


def test_string_value_matches_bool_event_field():
    assert rule_matches(rule("requestParameters.withDecryption: 'true'"), {"requestParameters": {"withDecryption": True}})


def test_list_valued_event_field_matches_any_element():
    assert rule_matches(rule("cdl.external_accounts: '111111111111'"), {"cdl": {"external_accounts": ["111111111111"]}})


def test_condition_not_and_one_of():
    r = rule_with_condition({"sel_a": "eventName: CreateAccessKey", "filter_self": "cdl.target_is_self: true"},
                            "1 of sel_* and not filter_self")
    assert rule_matches(r, ev(eventName="CreateAccessKey", cdl={"target_is_self": False}))
    assert not rule_matches(r, ev(eventName="CreateAccessKey", cdl={"target_is_self": True}))


def test_all_of_them():
    r = rule_with_condition({"a": "eventName: PutBucketPolicy", "b": "cdl.principal_is_public: true"}, "all of them")
    assert rule_matches(r, ev(eventName="PutBucketPolicy", cdl={"principal_is_public": True}))
    assert not rule_matches(r, ev(eventName="PutBucketPolicy", cdl={"principal_is_public": False}))


def test_custom_rule_loads(tmp_path):
    write_rule(tmp_path, "ok.yml", "eventName: StopLogging")
    loaded, rejected = load_rules(tmp_path, "custom")
    assert rejected == [] and len(loaded) == 1
    assert loaded[0].ruleset == "custom" and loaded[0].title == "test rule"


def test_unsupported_modifier_rejected(tmp_path):
    write_rule(tmp_path, "x.yml", "sourceIPAddress|cidr: 192.0.2.0/24")
    loaded, rejected = load_rules(tmp_path, "custom")
    assert loaded == [] and "cidr" in rejected[0].reason


def test_regex_modifier_rejected(tmp_path):
    write_rule(tmp_path, "x.yml", "eventName|re: '^Stop.*'")
    loaded, rejected = load_rules(tmp_path, "custom")
    assert loaded == [] and "re" in rejected[0].reason


def test_keyword_detection_rejected(tmp_path):
    (tmp_path / "k.yml").write_text(HEADER + "detection:\n  keywords:\n    - StopLogging\n  condition: keywords\n")
    loaded, rejected = load_rules(tmp_path, "custom")
    assert loaded == [] and "keyword" in rejected[0].reason


def test_non_cloudtrail_logsource_rejected(tmp_path):
    write_rule(tmp_path, "w.yml", "EventID: 4688", logsource="  product: windows\n  service: security\n")
    loaded, rejected = load_rules(tmp_path, "custom")
    assert loaded == [] and "logsource" in rejected[0].reason


def test_unparseable_file_rejected(tmp_path):
    (tmp_path / "bad.yml").write_text("title: [unclosed\n")
    loaded, rejected = load_rules(tmp_path, "custom")
    assert loaded == [] and rejected[0].reason


def test_fieldref_contains_compares_two_event_fields():
    r = rule("userIdentity.arn|fieldref|contains: responseElements.accessKey.userName")
    e = {"userIdentity": {"arn": "arn:aws:iam::123456789012:user/Alice"}}
    assert rule_matches(r, {**e, "responseElements": {"accessKey": {"userName": "alice"}}})
    assert not rule_matches(r, {**e, "responseElements": {"accessKey": {"userName": "bob"}}})
    assert not rule_matches(r, {**e, "responseElements": None})


def test_fieldref_without_modifier_needs_full_equality():
    r = rule("a|fieldref: b")
    assert rule_matches(r, {"a": "x", "b": "X"}) and not rule_matches(r, {"a": "xy", "b": "x"})
    assert not rule_matches(r, {"a": "x*", "b": "xyz"}) and not rule_matches(r, {"a": "xyz", "b": "x*"})


def test_fieldref_startswith_endswith():
    assert rule_matches(rule("a|fieldref|startswith: b"), {"a": "xyz", "b": "xy"})
    assert not rule_matches(rule("a|fieldref|startswith: b"), {"a": "xyz", "b": "yz"})
    assert rule_matches(rule("a|fieldref|endswith: b"), {"a": "xyz", "b": "yz"})
    assert not rule_matches(rule("a|fieldref|endswith: b"), {"a": "xyz", "b": "xy"})


def test_fieldref_rule_loads(tmp_path):
    write_rule(tmp_path, "f.yml", "userIdentity.arn|fieldref: requestParameters.userName")
    loaded, rejected = load_rules(tmp_path, "custom")
    assert rejected == [] and len(loaded) == 1
