"""Derived `cdl.*` fields so Sigma rules can express context (public/external principals, self vs other)."""

from __future__ import annotations

import copy
import json
import re
from urllib.parse import unquote

from cdl.models import principal_key

POLICY_KEYS = ("bucketPolicy", "policyDocument", "assumeRolePolicyDocument")
PUBLIC_CANNED_ACLS = {"public-read", "public-read-write", "authenticated-read"}
PUBLIC_GROUP_RE = re.compile(r"acs\.amazonaws\.com/groups/global/(?:AllUsers|AuthenticatedUsers)\b")
SELF_TARGET_EVENTS = {"CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile"}
ACCOUNT_RE = re.compile(r"(?:^|:)(\d{12})(?::|$)")


def _parse_policy(raw) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return None
    for candidate in (raw, unquote(raw)):
        try:
            value = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    return None


def _allow_principals(policy: dict) -> list[str]:
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    out: list[str] = []
    for st in statements:
        if not isinstance(st, dict) or st.get("Effect") != "Allow" or "Principal" not in st:
            continue
        p = st["Principal"]
        if isinstance(p, str):
            out.append(p)
        elif isinstance(p, dict):
            for v in p.values():
                out.extend(v if isinstance(v, list) else [v])
    return [str(x) for x in out]


def _target_is_self(record: dict, params: dict) -> bool | None:
    if record.get("eventName") not in SELF_TARGET_EVENTS:
        return None
    target = params.get("userName")
    if target is None:
        return True
    ident = record.get("userIdentity") or {}
    if ident.get("type") != "IAMUser":
        return False
    caller = ident.get("userName") or (ident.get("arn") or "").rsplit("/", 1)[-1]
    return target == caller


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for v in value.values() if isinstance(value, dict) else value:
            yield from _strings(v)


def _acl_is_public(params: dict) -> bool:
    """CloudTrail records ACLs as a canned name, grant headers or an XML-shaped policy; look in all of them."""
    acl_parts = [v for k, v in params.items() if k.lower().startswith(("x-amz-acl", "x-amz-grant-", "accesscontrol"))]
    return any(s in PUBLIC_CANNED_ACLS or PUBLIC_GROUP_RE.search(s) for s in _strings(acl_parts))


def enrich(record: dict) -> dict:
    out = copy.deepcopy(record)
    params = record.get("requestParameters")
    params = params if isinstance(params, dict) else {}
    principals: list[str] = []
    parse_error = False
    for key in POLICY_KEYS:
        if key in params:
            policy = _parse_policy(params[key])
            if policy is None:
                parse_error = True
            else:
                principals += _allow_principals(policy)
    own = record.get("recipientAccountId")
    external = sorted({m.group(1) for p in principals for m in [ACCOUNT_RE.search(p)] if m and m.group(1) != own})
    out["cdl"] = {
        "actor_key": principal_key((record.get("userIdentity") or {}).get("arn", "")),
        "policy_principals": principals,
        "principal_is_public": "*" in principals,
        "acl_is_public": _acl_is_public(params),
        "external_accounts": external,
        "has_external_principal": bool(external),
        "target_is_self": _target_is_self(record, params),
        "policy_parse_error": parse_error,
    }
    return out
