import pytest

from cdl.attacks.checklist import Technique
from cdl.attacks.run import NotApprovedError, WrongAccountError, detonate
from cdl.models import RunRecord
from tests.conftest import LAB, MGMT, FakeSession, stubbed_client

TID = "aws.persistence.iam-backdoor-user"


def techniques(confirmed=True, phase=1):
    return {TID: Technique(TID, "T1098.001", "Persistence", ["CreateAccessKey"], "", "", confirmed, phase)}


class FakeRunner:
    def __init__(self, fail_on=None):
        self.calls = []
        self.fail_on = fail_on

    def __call__(self, cmd, env):
        self.calls.append((cmd, env))
        if cmd[-2] == self.fail_on:
            raise RuntimeError(f"stratus {self.fail_on} failed")


def session_for(account):
    sts, stub = stubbed_client("sts")
    stub.add_response(
        "get_caller_identity",
        {"Account": account, "Arn": f"arn:aws:sts::{account}:assumed-role/lab-attacker/s1", "UserId": "AROA:s1"},
    )
    stub.activate()
    return FakeSession({"sts": sts})


def test_refuses_management_account(cfg, clock, tmp_path):
    fake = FakeRunner()
    with pytest.raises(WrongAccountError):
        detonate(TID, cfg, tmp_path, session=session_for(MGMT), runner=fake, clock=clock, techniques=techniques())
    assert fake.calls == []


def test_refuses_unknown_account(cfg, clock, tmp_path):
    fake = FakeRunner()
    with pytest.raises(WrongAccountError):
        detonate(TID, cfg, tmp_path, session=session_for("222222222222"), runner=fake, clock=clock,
                 techniques=techniques())
    assert fake.calls == []


@pytest.mark.parametrize("techs", [techniques(confirmed=False), techniques(phase=2), {}])
def test_refuses_unconfirmed_technique(cfg, clock, tmp_path, techs):
    fake = FakeRunner()
    with pytest.raises(NotApprovedError):
        detonate(TID, cfg, tmp_path, session=session_for(LAB), runner=fake, clock=clock, techniques=techs)
    assert fake.calls == []


def test_runs_three_phases_in_order_with_profile_env(cfg, clock, tmp_path):
    fake = FakeRunner()
    rec = detonate(TID, cfg, tmp_path, session=session_for(LAB), runner=fake, clock=clock, techniques=techniques())
    assert [c[0][-2] for c in fake.calls] == ["warmup", "detonate", "cleanup"]
    assert all(c[0][-1] == TID for c in fake.calls)
    assert all(c[1]["AWS_PROFILE"] == cfg.attacker_profile and c[1]["AWS_REGION"] == cfg.lab_region
               for c in fake.calls)
    assert set(rec.phases) == {"warmup", "detonate", "cleanup"} and rec.status == "ok"
    assert rec.phases["warmup"][1] <= rec.phases["detonate"][0]
    assert rec.principal_arn.endswith("assumed-role/lab-attacker/s1")
    assert (tmp_path / f"{rec.run_id}.json").exists()


def test_cleanup_runs_when_detonate_fails(cfg, clock, tmp_path):
    fake = FakeRunner(fail_on="detonate")
    with pytest.raises(RuntimeError):
        detonate(TID, cfg, tmp_path, session=session_for(LAB), runner=fake, clock=clock, techniques=techniques())
    assert fake.calls[-1][0][-2] == "cleanup"
    saved = RunRecord.from_json(next(tmp_path.glob("*.json")).read_text())
    assert saved.status == "failed" and "detonate" in saved.error
