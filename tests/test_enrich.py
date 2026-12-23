import json
from urllib.parse import quote

import pytest

from cdl.collector.enrich import enrich

LAB = "123456789012"
EXT = "111111111111"


def base(name, params, actor_arn=f"arn:aws:sts::{LAB}:assumed-role/lab-attacker/s", actor_type="AssumedRole"):
    return {
        "eventID": "e1",
        "eventName": name,
        "recipientAccountId": LAB,
        "userIdentity": {"type": actor_type, "arn": actor_arn},
        "requestParameters": params,
    }


def bucket_policy_event(policy, wrap):
    return base("PutBucketPolicy", {"bucketName": "b", "bucketPolicy": wrap(policy)})


def trust_policy_event(principal, recipient=LAB, key="policyDocument", name="UpdateAssumeRolePolicy"):
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    rec = base(name, {"roleName": "r", key: json.dumps(doc)})
    rec["recipientAccountId"] = recipient
    return rec


def create_access_key_event(actor, user_name):
    if actor.startswith("user/"):
        rec = base("CreateAccessKey", {} if user_name is None else {"userName": user_name},
                   actor_arn=f"arn:aws:iam::{LAB}:{actor}", actor_type="IAMUser")
        rec["userIdentity"]["userName"] = actor.split("/", 1)[1]
        return rec
    return base("CreateAccessKey", {"userName": user_name})


@pytest.mark.parametrize("principal", ["*", {"AWS": "*"}, {"AWS": ["*"]}])
@pytest.mark.parametrize("wrap", [lambda d: d, json.dumps, lambda d: quote(json.dumps(d))])
def test_enrich_handles_policy_shapes(principal, wrap):
    rec = bucket_policy_event({"Statement": [{"Effect": "Allow", "Principal": principal}]}, wrap)
    assert enrich(rec)["cdl"]["principal_is_public"] is True


def test_external_account_detected():
    rec = trust_policy_event(principal={"AWS": f"arn:aws:iam::{EXT}:root"})
    out = enrich(rec)["cdl"]
    assert out["external_accounts"] == [EXT] and out["has_external_principal"] is True


def test_create_role_uses_assume_role_policy_document_key():
    rec = trust_policy_event(principal={"AWS": EXT}, key="assumeRolePolicyDocument", name="CreateRole")
    assert enrich(rec)["cdl"]["external_accounts"] == [EXT]


def test_same_account_and_service_principals_are_not_external():
    rec = trust_policy_event(principal={"AWS": f"arn:aws:iam::{LAB}:root", "Service": "lambda.amazonaws.com"})
    out = enrich(rec)["cdl"]
    assert out["external_accounts"] == [] and out["principal_is_public"] is False
    assert sorted(out["policy_principals"]) == [f"arn:aws:iam::{LAB}:root", "lambda.amazonaws.com"]


def test_deny_statements_are_ignored():
    rec = bucket_policy_event({"Statement": {"Effect": "Deny", "Principal": "*"}}, json.dumps)
    assert enrich(rec)["cdl"]["principal_is_public"] is False


def test_enrich_null_request_parameters():
    rec = {"eventName": "ListUsers", "requestParameters": None,
           "userIdentity": {"arn": f"arn:aws:iam::{LAB}:user/a"}, "recipientAccountId": LAB}
    out = enrich(rec)["cdl"]
    assert out["principal_is_public"] is False and out["target_is_self"] is None
    assert out["actor_key"] == "user/a"


def test_target_is_self_for_key_rotation():
    assert enrich(create_access_key_event(actor="user/cdl-benign-svc", user_name=None))["cdl"]["target_is_self"] is True
    assert enrich(create_access_key_event(actor="user/cdl-benign-svc", user_name="cdl-benign-svc"))["cdl"]["target_is_self"] is True
    assert enrich(create_access_key_event(actor="assumed-role/lab-attacker", user_name="victim"))["cdl"]["target_is_self"] is False


def test_unparseable_policy_flags_error():
    out = enrich(bucket_policy_event("{not json", wrap=lambda d: d))["cdl"]
    assert out["policy_parse_error"] is True and out["principal_is_public"] is False


def test_enrich_does_not_mutate_input():
    rec = bucket_policy_event({"Statement": [{"Effect": "Allow", "Principal": "*"}]}, json.dumps)
    before = json.dumps(rec, sort_keys=True)
    enrich(rec)
    assert json.dumps(rec, sort_keys=True) == before and "cdl" not in rec


def test_non_dict_request_parameters_do_not_crash():
    rec = {"eventName": "CreateAccessKey", "requestParameters": "HIDDEN_DUE_TO_SECURITY_REASONS",
           "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{LAB}:assumed-role/x/s"}, "recipientAccountId": LAB}
    assert enrich(rec)["cdl"]["target_is_self"] is True


ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
LOG_DELIVERY = "http://acs.amazonaws.com/groups/s3/LogDelivery"


def acl_public(params):
    rec = {"eventName": "PutBucketAcl", "recipientAccountId": LAB, "requestParameters": params,
           "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{LAB}:user/a"}}
    return enrich(rec)["cdl"]["acl_is_public"]


def test_public_acl_detected_in_every_request_shape():
    grant = {"Grantee": {"xsi:type": "Group", "URI": ALL_USERS}, "Permission": "READ"}
    owner = {"Grantee": {"ID": "abc"}, "Permission": "FULL_CONTROL"}
    assert acl_public({"AccessControlPolicy": {"AccessControlList": {"Grant": [owner, grant]}}})
    assert acl_public({"AccessControlPolicy": {"AccessControlList": {"Grant": grant}}})
    assert acl_public({"accessControlList": {"x-amz-grant-read": f'id="abc", uri="{ALL_USERS}"'}})
    assert acl_public({"accessControlList": {"x-amz-grant-write": "uri=" + ALL_USERS.replace("AllUsers", "AuthenticatedUsers")}})
    assert acl_public({"x-amz-acl": "public-read"}) and acl_public({"x-amz-acl": ["public-read-write"]})


def test_private_or_log_delivery_acl_is_not_public():
    assert not acl_public({"x-amz-acl": "private"}) and not acl_public({"x-amz-acl": ["log-delivery-write"]})
    assert not acl_public({"AccessControlPolicy": {"AccessControlList": {"Grant": {"Grantee": {"URI": LOG_DELIVERY}}}}})
    assert not acl_public({"bucketName": "public-read", "acl": ""}) and not acl_public(None)
