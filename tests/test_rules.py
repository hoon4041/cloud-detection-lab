import json
import re
from pathlib import Path

import pytest

from cdl.attacks.checklist import load_techniques
from cdl.collector.enrich import enrich
from cdl.engine.match import rule_matches
from cdl.engine.rules import load_rules

FIX = Path("tests/fixtures/events")
CUSTOM, CUSTOM_REJECTED = load_rules(Path("rules/custom"), "custom")
PHASE1_TECHNIQUES = sorted(k for k, v in load_techniques().items() if v.phase == 1)


def fixture_events(stem):
    return [enrich(e) for e in json.loads((FIX / f"{stem}.json").read_text())]


BENIGN = [e for p in sorted(FIX.glob("benign_*.json")) for e in fixture_events(p.stem)]


def hits(events):
    return sorted({r.path.stem for r in CUSTOM for e in events if rule_matches(r.rule, e)})


def test_all_custom_rules_load():
    assert CUSTOM_REJECTED == [] and len(CUSTOM) == 11


@pytest.mark.parametrize("technique", PHASE1_TECHNIQUES)
def test_each_phase1_technique_has_a_matching_custom_rule(technique):
    assert hits(fixture_events(f"attack_{technique}"))


def test_benign_lookalikes_trigger_no_custom_rule():
    assert hits(BENIGN) == []


@pytest.mark.parametrize("stem, rule", [
    # An admin issuing a key to a service user looks exactly like iam-backdoor-user in CloudTrail.
    ("knownfp_admin_provisions_key", "iam_access_key_for_other_user"),
    # A role trusted by another account of the same organization looks like a backdoor role.
    ("knownfp_org_trust_role", "iam_role_trusts_external_account"),
])
def test_known_false_positives_still_fire(stem, rule):
    assert hits(fixture_events(stem)) == [rule]


def expected_count_from_source():
    return int(re.search(r"^files:\s*(\d+)", Path("rules/sigmahq/SOURCE").read_text(), re.M).group(1))


def test_sigmahq_snapshot_loads_with_reasons():
    loaded, rejected = load_rules(Path("rules/sigmahq"), "sigmahq")
    assert len(loaded) + len(rejected) == expected_count_from_source()
    assert len(loaded) > 0
    assert all(r.reason for r in rejected)
    # The two "key/password for another user" rules must take part in the comparison, not count as misses.
    assert {"aws_iam_backdoor_users_keys", "aws_update_login_profile"} <= {r.path.stem for r in loaded}
