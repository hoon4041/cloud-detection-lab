import pytest
from botocore.exceptions import ClientError
from botocore.stub import ANY

from cdl.benign.scenarios import run_benign
from cdl.models import RunRecord
import json

from tests.conftest import LAB, MGMT, FakeSession, stubbed_client


def build(fail_policy=False, interrupt_tagging=False):
    sts, sts_s = stubbed_client("sts")
    s3, s3_s = stubbed_client("s3")
    iam, iam_s = stubbed_client("iam", "us-east-1")
    ssm, ssm_s = stubbed_client("ssm")
    sts_s.add_response("get_caller_identity",
                       {"Account": LAB, "Arn": f"arn:aws:sts::{LAB}:assumed-role/lab-admin/s", "UserId": "AROA:s"})
    s3_s.add_response("create_bucket", {}, {"Bucket": ANY, "CreateBucketConfiguration": ANY})
    s3_s.add_response("put_bucket_tagging", {}, {"Bucket": ANY, "Tagging": ANY})
    if interrupt_tagging:
        s3_s.add_response("delete_bucket", {}, {"Bucket": ANY})
    elif fail_policy:
        s3_s.add_client_error("put_bucket_policy", "AccessDenied")
    else:
        s3_s.add_response("put_bucket_policy", {}, {"Bucket": ANY, "Policy": ANY})
    if not interrupt_tagging:
        s3_s.add_response("delete_bucket", {}, {"Bucket": ANY})
    role = {"Path": "/", "RoleName": "cdl-benign-lambda-role", "RoleId": "AROAEXAMPLE0000000",
            "Arn": f"arn:aws:iam::{LAB}:role/cdl-benign-lambda-role", "CreateDate": "2026-12-22T00:00:00Z"}
    user = {"Path": "/", "UserName": "cdl-benign-svc", "UserId": "AIDAEXAMPLE0000000",
            "Arn": f"arn:aws:iam::{LAB}:user/cdl-benign-svc", "CreateDate": "2026-12-22T00:00:00Z"}
    key = {"UserName": "cdl-benign-svc", "AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Status": "Active",
           "SecretAccessKey": "dummy", "CreateDate": "2026-12-22T00:00:00Z"}
    iam_s.add_response("create_role", {"Role": role}, {"RoleName": "cdl-benign-lambda-role", "AssumeRolePolicyDocument": ANY})
    iam_s.add_response("delete_role", {}, {"RoleName": "cdl-benign-lambda-role"})
    org_role = dict(role, RoleName="cdl-benign-org-trust-role", Arn=f"arn:aws:iam::{LAB}:role/cdl-benign-org-trust-role")
    iam_s.add_response("create_role", {"Role": org_role},
                       {"RoleName": "cdl-benign-org-trust-role", "AssumeRolePolicyDocument": json.dumps(
                           {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{MGMT}:root"}, "Action": "sts:AssumeRole"}]})})
    iam_s.add_response("delete_role", {}, {"RoleName": "cdl-benign-org-trust-role"})
    iam_s.add_response("create_user", {"User": user}, {"UserName": "cdl-benign-svc"})
    iam_s.add_response("create_access_key", {"AccessKey": key}, {"UserName": "cdl-benign-svc"})
    iam_s.add_response("delete_access_key", {}, {"UserName": "cdl-benign-svc", "AccessKeyId": "AKIAIOSFODNN7EXAMPLE"})
    iam_s.add_response("delete_user", {}, {"UserName": "cdl-benign-svc"})
    iam_s.add_response("list_users", {"Users": []})
    iam_s.add_response("get_account_summary", {"SummaryMap": {}})
    ssm_s.add_response("put_parameter", {"Version": 1}, {"Name": "/cdl-benign/app/endpoint", "Value": ANY, "Type": "String", "Overwrite": True})
    ssm_s.add_response("get_parameter", {"Parameter": {"Name": "/cdl-benign/app/endpoint", "Value": "x"}},
                       {"Name": "/cdl-benign/app/endpoint"})
    ssm_s.add_response("delete_parameter", {}, {"Name": "/cdl-benign/app/endpoint"})
    stubs = {"sts": sts_s, "s3": s3_s, "iam": iam_s, "ssm": ssm_s}
    for s in stubs.values():
        s.activate()
    return FakeSession({"sts": sts, "s3": s3, "iam": iam, "ssm": ssm}), stubs


def test_benign_runs_every_step_and_records(cfg, clock, tmp_path):
    sess, stubs = build()
    rec = run_benign(cfg, tmp_path, session=sess, clock=clock)
    for s in stubs.values():
        s.assert_no_pending_responses()
    assert rec.kind == "benign" and rec.status == "ok" and set(rec.phases) == {"benign"}
    assert RunRecord.from_json((tmp_path / f"{rec.run_id}.json").read_text()) == rec


def test_benign_cleans_up_after_failure(cfg, clock, tmp_path):
    sess, stubs = build(fail_policy=True)
    with pytest.raises(ClientError):
        run_benign(cfg, tmp_path, session=sess, clock=clock)
    stubs["s3"].assert_no_pending_responses()  # delete_bucket was still called
    saved = RunRecord.from_json(next(tmp_path.glob("*.json")).read_text())
    assert saved.status == "failed"


def test_benign_interrupt_records_failed(cfg, clock, tmp_path, monkeypatch):
    sess, stubs = build(interrupt_tagging=True)
    s3 = sess.clients["s3"]
    real = s3.put_bucket_tagging

    def interrupted(**kw):
        real(**kw)
        raise KeyboardInterrupt

    monkeypatch.setattr(s3, "put_bucket_tagging", interrupted)
    with pytest.raises(KeyboardInterrupt):
        run_benign(cfg, tmp_path, session=sess, clock=clock)
    saved = RunRecord.from_json(next(tmp_path.glob("*.json")).read_text())
    assert saved.status == "failed" and saved.error == "interrupted"
