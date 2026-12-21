from cdl.lab.leftovers import find_leftovers
from tests.conftest import FakeSession, stubbed_client

PREFIXES = ["stratus-red-team", "cdl-benign"]


def empty_session(**overrides):
    iam, iam_s = stubbed_client("iam", "us-east-1")
    ct, ct_s = stubbed_client("cloudtrail")
    s3, s3_s = stubbed_client("s3")
    ssm, ssm_s = stubbed_client("ssm")
    sm, sm_s = stubbed_client("secretsmanager")
    iam_s.add_response("list_users", {"Users": overrides.get("users", [])})
    iam_s.add_response("list_roles", {"Roles": overrides.get("roles", [])})
    ct_s.add_response("describe_trails", {"trailList": overrides.get("trails", [])})
    s3_s.add_response("list_buckets", {"Buckets": overrides.get("buckets", [])})
    ssm_s.add_response("describe_parameters", {"Parameters": overrides.get("params", [])})
    sm_s.add_response("list_secrets", {"SecretList": overrides.get("secrets", [])})
    for s in (iam_s, ct_s, s3_s, ssm_s, sm_s):
        s.activate()
    return FakeSession({"iam": iam, "cloudtrail": ct, "s3": s3, "ssm": ssm, "secretsmanager": sm})


def _user(name):
    return {"UserName": name, "Path": "/", "UserId": "AIDAEXAMPLE0000000", "Arn": f"arn:aws:iam::123456789012:user/{name}",
            "CreateDate": "2026-12-22T00:00:00Z"}


def test_reports_prefixed_leftovers_only():
    sess = empty_session(users=[_user("stratus-red-team-backdoor-u"), _user("alice")])
    assert find_leftovers(sess, PREFIXES, "ap-northeast-2") == ["iam:user:stratus-red-team-backdoor-u"]


def test_prefix_matches_anywhere_in_name_case_insensitive():
    sess = empty_session(params=[{"Name": "/credentials/Stratus-Red-Team/key-1"}, {"Name": "/app/db"}],
                         buckets=[{"Name": "cdl-benign-123456789012-x"}])
    assert find_leftovers(sess, PREFIXES, "ap-northeast-2") == [
        "s3:bucket:cdl-benign-123456789012-x",
        "ssm:parameter:/credentials/Stratus-Red-Team/key-1",
    ]


def test_nothing_left_returns_empty():
    assert find_leftovers(empty_session(), PREFIXES, "ap-northeast-2") == []
