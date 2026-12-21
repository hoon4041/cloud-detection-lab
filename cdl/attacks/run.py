"""Guarded Stratus Red Team runner: python -m cdl detonate <technique_id>."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import boto3

from cdl.attacks.checklist import Technique, load_techniques
from cdl.config import LabConfig, load_config
from cdl.models import RunRecord

Runner = Callable[[list[str], dict[str, str]], None]


class WrongAccountError(RuntimeError):
    """Credentials do not belong to the lab member account."""


class NotApprovedError(RuntimeError):
    """Technique is not free_confirmed for phase 1."""


def verify_lab_identity(session, cfg: LabConfig) -> str:
    ident = session.client("sts").get_caller_identity()
    account = ident["Account"]
    if account == cfg.management_account_id:
        raise WrongAccountError("refusing to run in the management account")
    if account != cfg.lab_account_id:
        raise WrongAccountError(f"account {account[:4]}… is not the configured lab account")
    return ident["Arn"]


def _subprocess_runner(stratus_cmd: list[str]) -> Runner:
    def run(cmd: list[str], env: dict[str, str]) -> None:
        subprocess.run(cmd, env=os.environ | env, check=True)

    return run


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def detonate(
    technique_id: str,
    cfg: LabConfig,
    runs_dir: Path,
    *,
    session,
    runner: Runner,
    clock: Callable[[], datetime] = _utc_now,
    techniques: dict[str, Technique] | None = None,
) -> RunRecord:
    techniques = load_techniques() if techniques is None else techniques
    tech = techniques.get(technique_id)
    if tech is None or not tech.free_confirmed or tech.phase != 1:
        raise NotApprovedError(f"{technique_id} is not free_confirmed for phase 1 in attacks/techniques.yaml")
    principal = verify_lab_identity(session, cfg)

    env = {"AWS_PROFILE": cfg.attacker_profile, "AWS_REGION": cfg.lab_region}
    started = clock()
    rec = RunRecord(
        run_id=f"{started.strftime('%Y%m%dT%H%M%S')}-{technique_id}",
        kind="attack",
        technique_id=technique_id,
        principal_arn=principal,
        phases={},
        status="ok",
    )
    phase = "warmup"
    try:
        for phase in ("warmup", "detonate"):
            t0 = clock()
            runner(cfg.stratus_cmd + [phase, technique_id], env)
            rec.phases[phase] = (t0, clock())
    except Exception as exc:
        rec.status, rec.error = "failed", f"{phase}: {exc}"
        raise
    finally:
        t0 = clock()
        try:
            runner(cfg.stratus_cmd + ["cleanup", technique_id], env)
        except Exception as exc:
            rec.status = "failed"
            rec.error = (rec.error + "; " if rec.error else "") + f"cleanup: {exc}"
            raise
        finally:
            rec.phases["cleanup"] = (t0, clock())
            rec.save(runs_dir)
    return rec


def register(sub) -> None:
    p = sub.add_parser("detonate", help="run one Stratus technique in the lab account (warmup, detonate, cleanup)")
    p.add_argument("technique_id")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    cfg = load_config()
    session = boto3.Session(profile_name=cfg.attacker_profile, region_name=cfg.lab_region)
    rec = detonate(args.technique_id, cfg, Path("runs"), session=session, runner=_subprocess_runner(cfg.stratus_cmd))
    print(f"{rec.run_id}: {rec.status}")
    return 0
