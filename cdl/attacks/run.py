"""Guarded Stratus Red Team runner: python -m cdl detonate <technique_id>."""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path

import boto3

from cdl.attacks.checklist import Technique, load_techniques
from cdl.config import LabConfig, load_config
from cdl.models import RunRecord, principal_key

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


CRED_VARS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION")


def build_stratus_env(base: Mapping[str, str], creds, region: str) -> dict[str, str]:
    """Child env carrying exactly the verified credentials.

    Any inherited AWS_* variable (keys, profiles, role settings) is dropped: the Go SDK inside Stratus
    would otherwise prefer env keys over a profile and could act in a different account than the one
    verify_lab_identity() checked. WSLENV forwards the variables when stratus_cmd runs through WSL.
    """
    env = {k: v for k, v in base.items() if not k.upper().startswith("AWS_")}
    frozen = creds.get_frozen_credentials()
    env["AWS_ACCESS_KEY_ID"] = frozen.access_key
    env["AWS_SECRET_ACCESS_KEY"] = frozen.secret_key
    if frozen.token:
        env["AWS_SESSION_TOKEN"] = frozen.token
    env["AWS_REGION"] = env["AWS_DEFAULT_REGION"] = region
    forwarded = [v for v in CRED_VARS if v in env]
    existing = [v for v in env.get("WSLENV", "").split(":") if v and v.split("/")[0] not in CRED_VARS]
    env["WSLENV"] = ":".join(existing + forwarded)
    return env


def _subprocess_runner(stratus_cmd: list[str]) -> Runner:
    def run(cmd: list[str], env: dict[str, str]) -> None:
        subprocess.run(cmd, env=env, check=True)  # env is complete: never merge os.environ back in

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
    on_detonate: Callable[[datetime], None] | None = None,
) -> RunRecord:
    techniques = load_techniques() if techniques is None else techniques
    tech = techniques.get(technique_id)
    if tech is None or not tech.free_confirmed or tech.phase != 1:
        raise NotApprovedError(f"{technique_id} is not free_confirmed for phase 1 in attacks/techniques.yaml")
    principal = verify_lab_identity(session, cfg)
    creds = session.get_credentials()
    if creds is None:
        raise WrongAccountError("verified session has no credentials to hand to Stratus")
    env = build_stratus_env(os.environ, creds, cfg.lab_region)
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
            if phase == "detonate" and on_detonate:
                on_detonate(t0)
            runner(cfg.stratus_cmd + [phase, technique_id], env)
            rec.phases[phase] = (t0, clock())
    except BaseException as exc:  # incl. Ctrl+C: an interrupted run must not be recorded as ok
        reason = "interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc)
        rec.status, rec.error = "failed", f"{phase}: {reason}"
        raise
    finally:
        t0 = clock()
        try:
            runner(cfg.stratus_cmd + ["cleanup", technique_id], env)
        except BaseException as exc:
            rec.status = "failed"
            reason = "interrupted" if isinstance(exc, KeyboardInterrupt) else str(exc)
            rec.error = (rec.error + "; " if rec.error else "") + f"cleanup: {reason}"
            raise
        finally:
            rec.phases["cleanup"] = (t0, clock())
            rec.save(runs_dir)
    return rec


def register(sub) -> None:
    p = sub.add_parser("detonate", help="run one Stratus technique in the lab account (warmup, detonate, cleanup)")
    p.add_argument("technique_id")
    p.add_argument("--latency", action="store_true",
                   help="also measure how long the log takes to appear (waits up to 30 min after cleanup)")
    p.set_defaults(func=_cli)


def _cli(args) -> int:
    cfg = load_config()
    session = boto3.Session(profile_name=cfg.attacker_profile, region_name=cfg.lab_region)
    watch = None
    if args.latency:
        from cdl.collector.lookup import LatencyWatch, latency_clients, save_latency

        # Built before the attack: a broken admin profile must fail here, not halfway through a technique.
        watch = LatencyWatch(latency_clients(cfg), principal_key(verify_lab_identity(session, cfg)))
    rec = detonate(args.technique_id, cfg, Path("runs"), session=session, runner=_subprocess_runner(cfg.stratus_cmd),
                   on_detonate=watch.start if watch else None)
    print(f"{rec.run_id}: {rec.status}")
    if watch:
        print("cleanup done; waiting for the log to appear in event history")
        save_latency(Path("runs"), rec.run_id, watch.wait())
    return 0
