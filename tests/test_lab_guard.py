import json
from pathlib import Path

from cdl.attacks.checklist import load_techniques


def test_scp_denies_outside_regions_and_costly_services():
    scp = json.loads(Path("lab/scp-lab-guard.json").read_text())
    stmts = {s["Sid"]: s for s in scp["Statement"]}
    region = stmts["DenyOutsideLabRegions"]
    assert region["Effect"] == "Deny"
    assert set(region["Condition"]["StringNotEquals"]["aws:RequestedRegion"]) == {"ap-northeast-2", "us-east-1"}
    assert "iam:*" in region["NotAction"] and "sts:*" in region["NotAction"]
    costly = set(stmts["DenyCostlyServices"]["Action"])
    assert {"ec2:RunInstances", "rds:*", "sagemaker:*", "bedrock:*"} <= costly
    assert "organizations:LeaveOrganization" in stmts["DenyLeaveOrg"]["Action"]


def test_techniques_match_spec_phase1_list():
    t = load_techniques()
    phase1 = {k for k, v in t.items() if v.phase == 1}
    assert len(phase1) == 15
    assert "aws.defense-evasion.cloudtrail-stop" in phase1
    assert all(v.key_events for v in t.values())
    assert all(v.attack_id.startswith("T") for v in t.values())


def test_free_confirmed_defaults_to_false_when_missing(tmp_path):
    p = tmp_path / "t.yaml"
    p.write_text("aws.x.y:\n  attack_id: T1\n  tactic: t\n  key_events: [A]\n  prerequisites: ''\n  cost: ''\n  phase: 1\n")
    assert load_techniques(p)["aws.x.y"].free_confirmed is False
