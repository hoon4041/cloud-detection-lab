"""Ordinary admin work used as the false-positive baseline: python -m cdl benign.

Some steps deliberately look like attacks (a bucket policy, a new role trust, an
admin issuing an access key to a service user) so that false positives can occur.
Every resource is named with the cdl-benign prefix and deleted in `finally`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import boto3

from cdl.attacks.run import verify_lab_identity
from cdl.config import LabConfig, load_config
from cdl.models import RunRecord

ROLE = "cdl-benign-lambda-role"
ORG_ROLE = "cdl-benign-org-trust-role"
USER = "cdl-benign-svc"
PARAM = "/cdl-benign/app/endpoint"
LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
}


def _bucket_steps(s3, bucket: str, account: str, region: str) -> None:
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    try:
        s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "owner", "Value": "cdl-benign"}]})
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
            }],
        }
        s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    finally:
        s3.delete_bucket(Bucket=bucket)


def _role_steps(iam, org_account: str) -> None:
    iam.create_role(RoleName=ROLE, AssumeRolePolicyDocument=json.dumps(LAMBDA_TRUST))
    iam.delete_role(RoleName=ROLE)
    # A role trusted by another account of the same company: ordinary, but shaped like a backdoor role.
    org_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{org_account}:root"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=ORG_ROLE, AssumeRolePolicyDocument=json.dumps(org_trust))
    iam.delete_role(RoleName=ORG_ROLE)


def _user_steps(iam) -> None:
    iam.create_user(UserName=USER)
    try:
        key = iam.create_access_key(UserName=USER)["AccessKey"]["AccessKeyId"]
        iam.delete_access_key(UserName=USER, AccessKeyId=key)
    finally:
        iam.delete_user(UserName=USER)


def _param_steps(ssm) -> None:
    ssm.put_parameter(Name=PARAM, Value="https://internal.example", Type="String", Overwrite=True)
    try:
        ssm.get_parameter(Name=PARAM)
    finally:
        ssm.delete_parameter(Name=PARAM)


def run_benign(
    cfg: LabConfig,
    runs_dir: Path,
    *,
    session,
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> RunRecord:
    principal = verify_lab_identity(session, cfg)
    t0 = clock()
    rec = RunRecord(f"{t0.strftime('%Y%m%dT%H%M%S')}-benign", "benign", None, principal, {}, "ok")
    bucket = f"cdl-benign-{cfg.lab_account_id}-{t0.strftime('%Y%m%d%H%M%S')}"
    iam = session.client("iam", region_name="us-east-1")
    try:
        _bucket_steps(session.client("s3", region_name=cfg.lab_region), bucket, cfg.lab_account_id, cfg.lab_region)
        _role_steps(iam, cfg.management_account_id)
        _user_steps(iam)
        _param_steps(session.client("ssm", region_name=cfg.lab_region))
        iam.list_users()
        iam.get_account_summary()
    except BaseException as exc:  # incl. Ctrl+C
        rec.status, rec.error = "failed", "interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc)
        raise
    finally:
        rec.phases["benign"] = (t0, clock())
        rec.save(runs_dir)
    return rec


def register(sub) -> None:
    p = sub.add_parser("benign", help="run the benign admin scenario as lab-admin")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    cfg = load_config()
    session = boto3.Session(profile_name=cfg.admin_profile, region_name=cfg.lab_region)
    rec = run_benign(cfg, Path("runs"), session=session)
    print(f"{rec.run_id}: {rec.status}")
    return 0
