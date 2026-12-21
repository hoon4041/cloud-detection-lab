"""List lab resources that a run left behind: python -m cdl leftovers."""

from __future__ import annotations

import boto3

from cdl.config import load_config


def _paged(client, op: str, key: str, **kw) -> list[dict]:
    if client.can_paginate(op):
        return [item for page in client.get_paginator(op).paginate(**kw) for item in page.get(key, [])]
    return getattr(client, op)(**kw).get(key, [])


def find_leftovers(session, prefixes: list[str], region: str) -> list[str]:
    """Resource names containing any prefix (case-insensitive), as '<service>:<kind>:<name>'."""
    wanted = [p.lower() for p in prefixes]
    iam = session.client("iam", region_name="us-east-1")
    found: list[tuple[str, str]] = []
    found += [("iam:user", u["UserName"]) for u in _paged(iam, "list_users", "Users")]
    found += [("iam:role", r["RoleName"]) for r in _paged(iam, "list_roles", "Roles")]
    ct = session.client("cloudtrail", region_name=region)
    found += [("cloudtrail:trail", t["Name"]) for t in ct.describe_trails().get("trailList", [])]
    s3 = session.client("s3", region_name=region)
    found += [("s3:bucket", b["Name"]) for b in s3.list_buckets().get("Buckets", [])]
    ssm = session.client("ssm", region_name=region)
    found += [("ssm:parameter", p["Name"]) for p in _paged(ssm, "describe_parameters", "Parameters")]
    sm = session.client("secretsmanager", region_name=region)
    found += [("secretsmanager:secret", s["Name"]) for s in _paged(sm, "list_secrets", "SecretList")]
    hits = [f"{kind}:{name}" for kind, name in found if any(p in name.lower() for p in wanted)]
    return sorted(hits)


def register(sub) -> None:
    p = sub.add_parser("leftovers", help="fail if lab resources are left behind")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    from cdl.attacks.run import verify_lab_identity

    cfg = load_config()
    session = boto3.Session(profile_name=cfg.admin_profile, region_name=cfg.lab_region)
    verify_lab_identity(session, cfg)
    hits = find_leftovers(session, cfg.resource_prefixes, cfg.lab_region)
    for h in hits:
        print(h)
    if hits:
        return 1
    print("OK: no leftovers")
    return 0
