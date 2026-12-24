# 클라우드 공격·탐지 랩: 0~1단계 구현 계획

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 실습용 AWS 멤버 계정에서 Stratus Red Team 공격과 정상 작업을 실행하고, CloudTrail 이벤트 기록을 수집하고, 직접 만든 Sigma 매칭 엔진으로 내 규칙과 SigmaHQ 규칙을 돌려, 기법별 탐지율·오탐·지연 결과 표를 README에 싣는다.

**Architecture:** Python 패키지 `cdl` 하나에 기능별 하위 모듈을 둔다: attacks, benign, collector, engine, eval, lab. CLI는 `python -m cdl <명령>` 하나로 모은다. AWS를 바꾸는 명령은 사용자가 직접 실행하고, 개발과 테스트는 botocore Stubber와 가짜 실행기로 오프라인에서 한다.

**Tech Stack:** Python 3.12, boto3/botocore(Stubber), pySigma, PyYAML, pytest, Stratus Red Team(외부 CLI), git

**Spec:** `docs/superpowers/specs/2026-12-21-cloud-detection-lab-design.md`

**범위:** 설계 6.10의 0단계(준비)와 1단계(수집·탐지). 정상 시나리오는 1단계 결과 표의 오탐 열을 채우는 데 필요해서 여기에 포함한다. 2단계의 상관 규칙·공개 데이터셋·실제 계정 이력, 3단계 AI 요약, 4단계 마무리는 별도 계획으로 한다.

## Global Constraints

- Python 3.12. 의존성은 `boto3`, `pySigma`, `PyYAML`, 개발용 `pytest`만 쓴다. 다른 의존성이 필요하면 계획을 고치고 나서 추가한다.
- 리전은 `ap-northeast-2`(실습)와 `us-east-1`(IAM·STS 글로벌 이벤트)만 쓴다.
- 로그는 CloudTrail `LookupEvents`(이벤트 기록)로만 가져온다. Trail, CloudTrail Lake, Cost Explorer API는 쓰지 않는다. 단, Stratus 기법이 스스로 만드는 Trail은 예외다.
- 공격은 멤버 계정에서만 실행한다. 관리 계정 ID로 확인된 자격 증명으로는 어떤 명령도 실행하지 않는다.
- AI 코딩 도구(구현 에이전트)는 실제 AWS 명령(`detonate`, `benign`, `collect`, `latency`, `leftovers`)을 실행하지 않는다. 사용자가 runbook대로 실행한다. 에이전트는 Stubber와 가짜 실행기로만 테스트한다.
- 자격 증명, 계정 ID, 원본 로그는 커밋하지 않는다. `data/`, `runs/`, `lab.toml`은 `.gitignore`에 넣는다.
- 지원하지 않는 Sigma 기능을 쓴 규칙은 로드 단계에서 거부하고 이유를 남긴다. 조용히 건너뛰지 않는다.
- README의 숫자는 `python -m cdl report`가 만든 출력에서만 옮긴다.
- 문서는 한국어로 쓰고, README 맨 위에 영어 요약 한 단락을 둔다. 코드, 주석, 커밋 메시지는 영어로 쓴다.
- 모든 시각은 timezone-aware UTC `datetime`이다.
- 커밋 메시지 끝에 다음 줄을 붙인다: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`

## Review Focus

1. **관리 계정 프로필로 공격을 실행하려는 경우.** 사용자가 프로필 이름을 잘못 줘도 실행 전에 거부해야 한다. → Task 3의 `test_refuses_management_account`, `test_refuses_unknown_account`
2. **Stratus가 detonate 중간에 실패하는 경우.** 백도어가 남지 않게 cleanup은 반드시 실행되고, run 기록은 `failed`로 남아야 한다. → Task 3의 `test_cleanup_runs_when_detonate_fails`
3. **CloudTrail 레코드 모양이 제각각인 경우.** `requestParameters`가 null이거나, 정책 문서가 JSON 문자열·URL 인코딩 문자열·객체 중 하나로 오거나, Principal이 `"*"`·`{"AWS": "*"}`·목록으로 올 수 있다. 이런 레코드에서 엔진이 죽지 않고 판정해야 한다. → Task 6의 `test_enrich_handles_policy_shapes`, `test_enrich_null_request_parameters`
4. **같은 이벤트를 두 번 수집하는 경우.** 수집 구간이 겹치거나 두 리전에서 같은 이벤트가 올 수 있다. 중복이 탐지율과 오탐 수를 부풀리면 안 된다. → Task 5의 `test_collect_dedupes_by_event_id`
5. **assumed-role 세션 이름이 매번 다른 경우.** 같은 역할(`lab-attacker`)이 세션마다 다른 ARN으로 기록된다. 정답 라벨이 이것 때문에 빠지면 안 된다. → Task 1의 `test_principal_key_assumed_role`, Task 10의 `test_label_matches_any_session_of_role`

---

## 파일 구조

```
cloud-detection-lab/
├─ pyproject.toml
├─ .gitignore
├─ lab.example.toml              설정 예시 (실제 lab.toml은 git 제외)
├─ README.md
├─ cdl/
│  ├─ __init__.py
│  ├─ __main__.py                → cli.main()
│  ├─ cli.py                     argparse 하위 명령 등록
│  ├─ models.py                  RunRecord, Alert, principal_key
│  ├─ config.py                  LabConfig 로드
│  ├─ lab/secretscan.py          커밋 전 비밀 검사
│  ├─ lab/leftovers.py           잔여 리소스 점검
│  ├─ attacks/checklist.py       기법 점검표 로드
│  ├─ attacks/run.py             Stratus 실행 래퍼
│  ├─ benign/scenarios.py        정상 작업 시나리오
│  ├─ collector/lookup.py        LookupEvents 수집, 가시화 지연 측정
│  ├─ collector/enrich.py        파생 필드(cdl.*) 추가
│  ├─ engine/match.py            탐지 항목·조건 매칭
│  ├─ engine/rules.py            규칙 로드, 거부 사유
│  ├─ engine/detect.py           이벤트 → 경보
│  ├─ eval/metrics.py            라벨링과 지표
│  └─ eval/report.py             결과 표 Markdown, README 삽입
├─ attacks/techniques.yaml       기법 점검표
├─ lab/scp-lab-guard.json        멤버 계정 SCP
├─ rules/custom/*.yml
├─ rules/sigmahq/                SigmaHQ aws/cloudtrail 고정본 + SOURCE
├─ docs/runbook.md
├─ scripts/pre-commit
├─ results/                      report 출력 (커밋)
├─ data/  runs/                  (git 제외)
└─ tests/  (fixtures/events/*.json 포함)
```

---

### Task 1: 프로젝트 뼈대, 공통 모델, 비밀 검사

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `lab.example.toml`, `cdl/__init__.py`, `cdl/__main__.py`, `cdl/cli.py`, `cdl/models.py`, `cdl/config.py`, `cdl/lab/__init__.py`, `cdl/lab/secretscan.py`, `scripts/pre-commit`
- Test: `tests/test_models.py`, `tests/test_secretscan.py`

**Interfaces:**
- Produces:
  - `models.principal_key(arn: str) -> str`: `arn:aws:sts::A:assumed-role/R/S` → `"assumed-role/R"`, `arn:aws:iam::A:user/U` → `"user/U"`, `arn:aws:iam::A:role/R` → `"assumed-role/R"`, `arn:aws:iam::A:root` → `"root"`, 그 밖에는 ARN 그대로
  - `models.Phase = tuple[datetime, datetime]`
  - `@dataclass models.RunRecord(run_id: str, kind: Literal["attack","benign"], technique_id: str | None, principal_arn: str, phases: dict[str, Phase], status: Literal["ok","failed"], error: str | None = None)`
    - `.to_json() -> str`, `RunRecord.from_json(s: str) -> RunRecord`
    - `.save(runs_dir: Path) -> Path`: `runs/<run_id>.json`에 저장
    - phases 키: attack은 `warmup`, `detonate`, `cleanup`, benign은 `benign`
  - `@dataclass(frozen=True) models.Alert(rule_id: str, rule_title: str, ruleset: Literal["custom","sigmahq"], event_id: str, event_time: datetime, event_name: str, actor_arn: str)`, `.to_dict()`, `Alert.from_dict(d)`
  - `@dataclass config.LabConfig(management_account_id: str, lab_account_id: str, attacker_profile: str, admin_profile: str, lab_region: str = "ap-northeast-2", global_region: str = "us-east-1", stratus_cmd: list[str] = ["stratus"], resource_prefixes: list[str] = ["stratus-red-team", "cdl-benign"])`
    - `config.load_config(path: Path = Path("lab.toml")) -> LabConfig` (`tomllib` 사용)
  - `secretscan.scan_text(text: str) -> list[str]`: 찾은 항목 설명 목록
  - `python -m cdl.lab.secretscan --staged`: 스테이징된 파일을 검사하고, 발견하면 종료 코드 1

- [ ] **Step 1: 실패하는 테스트 작성**

```python
# tests/test_models.py
def test_principal_key_assumed_role():
    a = principal_key("arn:aws:sts::123456789012:assumed-role/lab-attacker/botocore-session-1")
    b = principal_key("arn:aws:sts::123456789012:assumed-role/lab-attacker/aws-go-sdk-99")
    assert a == b == "assumed-role/lab-attacker"

def test_principal_key_user_and_root():
    assert principal_key("arn:aws:iam::123456789012:user/alice") == "user/alice"
    assert principal_key("arn:aws:iam::123456789012:root") == "root"

def test_runrecord_roundtrip_keeps_utc():
    t0 = datetime(2026, 12, 22, 1, 0, tzinfo=timezone.utc)
    r = RunRecord("r1", "attack", "aws.persistence.iam-backdoor-user",
                  "arn:aws:sts::123456789012:assumed-role/lab-attacker/s",
                  {"detonate": (t0, t0 + timedelta(seconds=5))}, "ok")
    back = RunRecord.from_json(r.to_json())
    assert back == r and back.phases["detonate"][0].tzinfo is not None

# tests/test_secretscan.py
def test_finds_access_key_and_account_id():
    found = scan_text(f"key={key} acct {acct}")  # key, acct built at runtime
    assert len(found) == 2

def test_ignores_documentation_placeholders():
    assert scan_text("123456789012 111111111111 AKIAIOSFODNN7EXAMPLE") == []
```

- [ ] **Step 2: 실패 확인** — Run: `pytest tests/test_models.py tests/test_secretscan.py -v`, Expected: FAIL (모듈 없음)

- [ ] **Step 3: 구현**
  - `pyproject.toml`: 패키지 `cdl`, `requires-python = ">=3.12"`, 의존성은 Global Constraints대로
  - `.gitignore`: `data/`, `runs/`, `lab.toml`, `.venv/`, `__pycache__/`
  - `lab.example.toml`: LabConfig의 모든 키를 가짜 값으로
  - `cli.py`: `main(argv=None)`가 하위 명령 레지스트리에 위임한다. 이후 Task들이 `register(subparsers)`로 명령을 추가한다.
  - `secretscan` 패턴:
    - `\b(AKIA|ASIA)[0-9A-Z]{16}\b`
    - `\b\d{12}\b`
    - `aws_secret_access_key\s*=`
    - 허용 목록: `123456789012`, `111111111111`, `AKIAIOSFODNN7EXAMPLE`
  - `scripts/pre-commit`: `python -m cdl.lab.secretscan --staged`를 실행하는 셸 스크립트

- [ ] **Step 4: 통과 확인** — Run: `pytest -v`, Expected: PASS

- [ ] **Step 5: 커밋** — `git init` 후 `cp scripts/pre-commit .git/hooks/pre-commit`, `git add -A`, `git commit -m "chore: scaffold cdl package, models, secret scan"`

---

### Task 2: 실습 계정 가드 (SCP, 기법 점검표, runbook)

**Files:**
- Create: `lab/scp-lab-guard.json`, `attacks/techniques.yaml`, `cdl/attacks/__init__.py`, `cdl/attacks/checklist.py`, `docs/runbook.md`
- Test: `tests/test_lab_guard.py`

**Interfaces:**
- Produces:
  - `@dataclass checklist.Technique(id: str, attack_id: str, tactic: str, key_events: list[str], prerequisites: str, cost: str, free_confirmed: bool, phase: int)`
  - `checklist.load_techniques(path: Path = Path("attacks/techniques.yaml")) -> dict[str, Technique]`

- [ ] **Step 1: 실패하는 테스트 작성**

```python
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

def test_free_confirmed_defaults_to_false_when_missing(tmp_path):
    p = tmp_path / "t.yaml"
    p.write_text("aws.x.y:\n  attack_id: T1\n  tactic: t\n  key_events: [A]\n  prerequisites: ''\n  cost: ''\n  phase: 1\n")
    assert load_techniques(p)["aws.x.y"].free_confirmed is False
```

- [ ] **Step 2: 실패 확인** — Run: `pytest tests/test_lab_guard.py -v`, Expected: FAIL

- [ ] **Step 3: 파일 작성**
  - `scp-lab-guard.json`: 세 Statement를 둔다.
    - `DenyOutsideLabRegions`: NotAction에 글로벌 서비스 `iam:*`, `sts:*`, `organizations:*`, `budgets:*`, `support:*`, `cloudfront:*`, `route53:*`
    - `DenyCostlyServices`: `ec2:RunInstances`, `ec2:CreateVolume`, `ec2:CreateNatGateway`, `rds:*`, `sagemaker:*`, `bedrock:*`, `eks:*`, `redshift:*`, `es:*`, `elasticloadbalancing:*`, `lambda:CreateFunction`
    - `DenyLeaveOrg`
  - `techniques.yaml`:
    - 설계 6.2 표의 15개 기법을 `phase: 1`로 넣고, ATT&CK ID와 전술, `key_events`를 표 그대로 적는다.
    - `prerequisites`와 `cost`는 각 기법의 Stratus 문서(`https://stratus-red-team.cloud/attack-techniques/AWS/<id>/`)를 읽고 채운다.
    - `free_confirmed`는 모두 `false`로 둔다. 사용자가 runbook의 확인 단계에서 직접 `true`로 바꾼다.
  - `runbook.md` (한국어): 사용자가 그대로 따라 할 순서를 쓴다.
    1. 조직과 멤버 계정 생성
    2. SCP 정책 타입 활성화 후 `scp-lab-guard.json`을 멤버 계정에 연결
    3. 멤버 계정에 역할 `lab-attacker`(AdministratorAccess)와 `lab-admin`(PowerUserAccess + IAM 키 교체·역할 생성 권한)을 만들고, 관리 계정에서만 넘겨받을 수 있게 신뢰 정책 설정
    4. 로컬 `~/.aws/config`에 `role_arn` + `source_profile` 방식으로 프로필 두 개 등록
    5. 관리 계정에서 AWS Budgets 1달러 알림 설정
    6. Stratus 설치(Windows 바이너리 / WSL / Docker 중 되는 것을 `stratus_cmd`에 기록)
    7. `lab.toml` 작성
    8. 기법별 무료 확인과 `free_confirmed` 변경
    9. 실행 순서: `detonate` → `leftovers` → `benign` → `collect` → `latency` → `detect` → `evaluate` → `report`

- [ ] **Step 4: 통과 확인** — Run: `pytest tests/test_lab_guard.py -v`, Expected: PASS
- [ ] **Step 5: 커밋** — `git commit -m "feat: add lab SCP guard, technique checklist, runbook"`

---

### Task 3: Stratus 실행 래퍼 (`python -m cdl detonate`)

**Files:**
- Create: `cdl/attacks/run.py`
- Modify: `cdl/cli.py` (명령 등록)
- Test: `tests/test_attack_run.py`

**Interfaces:**
- Consumes: `LabConfig`, `RunRecord`, `load_techniques`
- Produces:
  - `run.verify_lab_identity(session: boto3.Session, cfg: LabConfig) -> str`: 호출자 ARN을 돌려준다. 계정이 `management_account_id`이면 `WrongAccountError`, `lab_account_id`가 아니면 `WrongAccountError`
  - `run.detonate(technique_id: str, cfg: LabConfig, runs_dir: Path, *, session: boto3.Session, runner: Callable[[list[str], dict[str, str]], None], clock: Callable[[], datetime]) -> RunRecord`
    - 순서: 점검표 확인 → 신원 확인 → `warmup` → `detonate` → `cleanup`. 단계마다 시작·종료 시각을 기록한다.
    - `runner(cmd, env)`의 env에는 `AWS_PROFILE=cfg.attacker_profile`, `AWS_REGION=cfg.lab_region`을 넣는다.
    - cleanup은 `finally`에서 실행한다. 실패하면 `status="failed"`와 `error`를 기록하고, run 기록을 저장한 뒤 예외를 다시 던진다.
    - `free_confirmed`가 아니거나 `phase != 1`이면 `NotApprovedError`
  - CLI: `python -m cdl detonate <technique_id>`

- [ ] **Step 1: 실패하는 테스트 작성** (STS는 Stubber, runner는 호출을 기록하는 가짜)

```python
def test_refuses_management_account(cfg, stub_identity):
    stub_identity(account=cfg.management_account_id)
    with pytest.raises(WrongAccountError):
        detonate(TID, cfg, tmp, session=sess, runner=fake, clock=clk)
    assert fake.calls == []

def test_refuses_unknown_account(cfg, stub_identity): ...      # 다른 12자리 → WrongAccountError, runner 호출 없음

def test_refuses_unconfirmed_technique(cfg, techniques_unconfirmed): ...   # NotApprovedError

def test_runs_three_phases_in_order_with_profile_env(cfg, stub_identity):
    rec = detonate(TID, cfg, tmp, session=sess, runner=fake, clock=clk)
    assert [c[0][-2] for c in fake.calls] == ["warmup", "detonate", "cleanup"]
    assert all(c[1]["AWS_PROFILE"] == cfg.attacker_profile for c in fake.calls)
    assert set(rec.phases) == {"warmup", "detonate", "cleanup"} and rec.status == "ok"
    assert (tmp / f"{rec.run_id}.json").exists()

def test_cleanup_runs_when_detonate_fails(cfg, stub_identity):
    fake.fail_on = "detonate"
    with pytest.raises(RuntimeError):
        detonate(TID, cfg, tmp, session=sess, runner=fake, clock=clk)
    assert fake.calls[-1][0][-2] == "cleanup"
    saved = RunRecord.from_json(next(tmp.glob("*.json")).read_text())
    assert saved.status == "failed" and "detonate" in saved.error
```

- [ ] **Step 2: 실패 확인** — Run: `pytest tests/test_attack_run.py -v`, Expected: FAIL
- [ ] **Step 3: 구현** — 시그니처는 위대로 한다. 실제 runner는 `subprocess.run(cfg.stratus_cmd + [phase, technique_id], env=os.environ | env, check=True)`. `run_id`는 `"{UTC yyyymmddTHHMMSS}-{technique_id}"`.
- [ ] **Step 4: 통과 확인** — Run: `pytest tests/test_attack_run.py -v`, Expected: PASS
- [ ] **Step 5: 커밋** — `git commit -m "feat: add guarded stratus run wrapper"`

---

### Task 4: 잔여 리소스 점검과 정상 시나리오

**Files:**
- Create: `cdl/lab/leftovers.py`, `cdl/benign/__init__.py`, `cdl/benign/scenarios.py`
- Modify: `cdl/cli.py` (`leftovers`, `benign` 등록)
- Test: `tests/test_leftovers.py`, `tests/test_benign.py`

**Interfaces:**
- Consumes: `LabConfig`, `RunRecord`, `verify_lab_identity`
- Produces:
  - `leftovers.find_leftovers(session: boto3.Session, prefixes: list[str], region: str) -> list[str]`: `"iam:user:<name>"` 형식의 목록
    - 대상: IAM 사용자·역할(이름 접두사), 접두사 사용자의 접근 키, CloudTrail Trail, S3 버킷, SSM 파라미터, Secrets Manager 시크릿
  - CLI `python -m cdl leftovers`: 결과가 있으면 출력하고 종료 코드 1, 없으면 `OK: no leftovers` 출력 후 0
  - `scenarios.run_benign(cfg: LabConfig, runs_dir: Path, *, session: boto3.Session, clock) -> RunRecord`: `kind="benign"`, phases `{"benign": ...}`. 실행 전에 `verify_lab_identity`로 확인한다.
  - 시나리오 단계 (리소스 이름은 모두 `cdl-benign-` 접두사):
    1. 버킷 생성 → 태그 → 같은 계정만 허용하는 버킷 정책 → 삭제
    2. `lambda.amazonaws.com`을 신뢰하는 역할 생성 → 삭제
    3. 사용자 `cdl-benign-svc` 생성 → 자기 키 교체(CreateAccessKey → DeleteAccessKey) → 사용자 삭제
    4. SecureString이 아닌 일반 파라미터 생성 → 조회 → 삭제
    5. `ListUsers`, `GetAccountSummary` 조회
  - 중간에 실패해도 만든 리소스는 `finally`에서 지운다.

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_reports_prefixed_leftovers_only(stubbed_clients):
    # list_users → ["stratus-red-team-backdoor-u", "alice"], 나머지 서비스는 빈 결과
    assert find_leftovers(sess, ["stratus-red-team", "cdl-benign"], "ap-northeast-2") == ["iam:user:stratus-red-team-backdoor-u"]

def test_benign_cleans_up_after_failure(stubbed_admin):
    # put_bucket_policy에서 오류를 내도록 Stubber 설정 → delete_bucket이 호출돼야 함
    with pytest.raises(ClientError):
        run_benign(cfg, tmp, session=sess, clock=clk)
    stubbed_admin.s3.assert_no_pending_responses()   # delete_bucket까지 소비됨

def test_benign_lookalikes_present(recording_session):
    run_benign(cfg, tmp, session=recording_session, clock=clk)
    assert {"CreateAccessKey", "CreateRole", "PutBucketPolicy"} <= set(recording_session.operations)
```

- [ ] **Step 2: 실패 확인** — Run: `pytest tests/test_leftovers.py tests/test_benign.py -v`, Expected: FAIL
- [ ] **Step 3: 구현** — 시그니처와 단계는 위대로 한다. 페이지가 있는 API는 paginator를 쓴다.
- [ ] **Step 4: 통과 확인** — Run: 같은 명령, Expected: PASS
- [ ] **Step 5: 커밋** — `git commit -m "feat: add leftover checker and benign scenario"`

---

### Task 5: 이벤트 수집과 가시화 지연 (`collect`, `latency`)

**Files:**
- Create: `cdl/collector/__init__.py`, `cdl/collector/lookup.py`
- Modify: `cdl/cli.py`
- Test: `tests/test_collect.py`

**Interfaces:**
- Consumes: `LabConfig`, `RunRecord`, `principal_key`
- Produces:
  - `lookup.collect(clients: dict[str, CloudTrailClient], start: datetime, end: datetime, out_path: Path, *, sleep=time.sleep) -> int`
    - 리전마다 `lookup_events`를 페이지 끝까지 호출한다. 호출 사이에는 `sleep(0.5)`를 둔다(초당 2회 제한).
    - 각 응답의 `CloudTrailEvent` 문자열을 파싱한다. `out_path`의 기존 레코드와 합친 뒤 `eventID`로 중복을 제거한다.
    - `eventTime` 순으로 JSON Lines를 다시 쓰고, 새로 추가된 개수를 돌려준다.
  - `lookup.poll_until_visible(client, principal: str, since: datetime, *, timeout_s: int = 1800, interval_s: int = 30, clock, sleep) -> datetime | None`
    - `since` 이후 이벤트 중 `principal_key(userIdentity.arn) == principal`인 것이 처음 보이는 시각(clock 기준)을 돌려준다.
  - CLI:
    - `python -m cdl collect --since <ISO> --until <ISO>`: `data/events.jsonl`에 저장. 두 리전 클라이언트는 `admin_profile`로 만든다.
    - `python -m cdl latency <run_id>`: `us-east-1`에서 폴링하고 `runs/<run_id>.latency.json`에 `{"visible_at": ISO, "log_latency_s": float}`을 저장

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_collect_paginates_and_parses(stub_ct):
    # 첫 응답에 NextToken, 두 번째 응답에서 종료. 총 3개 이벤트
    n = collect({"us-east-1": ct}, T0, T1, out, sleep=lambda s: None)
    lines = out.read_text().splitlines()
    assert n == 3 and json.loads(lines[0])["eventName"] == "CreateUser"

def test_collect_dedupes_by_event_id(stub_ct_two_regions):
    collect(two_region_clients, T0, T1, out, sleep=noop)   # 같은 eventID가 두 리전에 모두 있음
    collect(two_region_clients_again, T0, T1, out, sleep=noop)   # 재수집
    ids = [json.loads(l)["eventID"] for l in out.read_text().splitlines()]
    assert len(ids) == len(set(ids))

def test_poll_returns_first_visible_time(stub_ct_empty_then_hit):
    assert poll_until_visible(ct, "assumed-role/lab-attacker", T0, clock=clk, sleep=noop) == clk_value_at_second_poll

def test_poll_times_out_returns_none(stub_ct_always_empty): ...
```

- [ ] **Step 2: 실패 확인** — Run: `pytest tests/test_collect.py -v`, Expected: FAIL
- [ ] **Step 3: 구현** — 시그니처대로 한다. `lookup_events`는 `StartTime`·`EndTime`만 쓰고 필터는 걸지 않는다(조건 하나 제한 때문에 로컬에서 거름).
- [ ] **Step 4: 통과 확인** — Run: `pytest tests/test_collect.py -v`, Expected: PASS
- [ ] **Step 5: 커밋** — `git commit -m "feat: add lookup-events collector and visibility latency"`

---

### Task 6: 파생 필드 추가 (enrich)

설계 6.5의 "문맥 규칙"을 Sigma로 쓸 수 있게, 원본 레코드에 `cdl` 아래 파생 필드를 붙인다. Sigma 규칙은 이 필드를 일반 필드처럼 매칭한다.

**Files:**
- Create: `cdl/collector/enrich.py`, `tests/fixtures/events/` (가명 처리한 최소 레코드)
- Test: `tests/test_enrich.py`

**Interfaces:**
- Produces: `enrich.enrich(record: dict) -> dict` (입력을 바꾸지 않고 새 dict를 돌려준다). 추가하는 필드:
  - `cdl.actor_key`: `principal_key(userIdentity.arn)`
  - `cdl.policy_principals: list[str]`: 버킷 정책(`requestParameters.bucketPolicy`)이나 신뢰 정책(`requestParameters.policyDocument`, UpdateAssumeRolePolicy/CreateRole)에서 Allow 문의 Principal을 펼친 값
  - `cdl.principal_is_public: bool`: 위 값 중 `"*"`가 있음
  - `cdl.external_accounts: list[str]`: Principal에 나온 12자리 계정 중 `recipientAccountId`와 다른 것
  - `cdl.has_external_principal: bool`
  - `cdl.target_is_self: bool | None`: CreateAccessKey·CreateLoginProfile·UpdateLoginProfile에서 `requestParameters.userName`이 없거나 호출자 사용자 이름과 같으면 True. 다른 이벤트는 None
  - `cdl.policy_parse_error: bool`
- 정책 문서 파싱 순서: dict면 그대로 → 문자열이면 `json.loads` → 실패하면 `urllib.parse.unquote` 후 `json.loads` → 그래도 실패하면 `policy_parse_error=True`. 예외는 던지지 않는다.

- [ ] **Step 1: 실패하는 테스트 작성**

```python
@pytest.mark.parametrize("principal", ["*", {"AWS": "*"}, {"AWS": ["*"]}])
def test_enrich_handles_policy_shapes(principal):
    for wrap in (lambda d: d, json.dumps, lambda d: quote(json.dumps(d))):
        rec = bucket_policy_event({"Statement": [{"Effect": "Allow", "Principal": principal}]}, wrap)
        assert enrich(rec)["cdl"]["principal_is_public"] is True

def test_external_account_detected():
    rec = trust_policy_event(principal={"AWS": "arn:aws:iam::111111111111:root"}, recipient="123456789012")
    assert enrich(rec)["cdl"]["external_accounts"] == ["111111111111"]

def test_enrich_null_request_parameters():
    rec = {"eventName": "ListUsers", "requestParameters": None,
           "userIdentity": {"arn": "arn:aws:iam::123456789012:user/a"}, "recipientAccountId": "123456789012"}
    out = enrich(rec)["cdl"]
    assert out["principal_is_public"] is False and out["target_is_self"] is None

def test_target_is_self_for_key_rotation():
    assert enrich(create_access_key_event(actor="user/cdl-benign-svc", user_name=None))["cdl"]["target_is_self"] is True
    assert enrich(create_access_key_event(actor="assumed-role/lab-attacker", user_name="victim"))["cdl"]["target_is_self"] is False

def test_unparseable_policy_flags_error():
    assert enrich(bucket_policy_event("{not json", wrap=lambda d: d))["cdl"]["policy_parse_error"] is True
```

- [ ] **Step 2: 실패 확인** — Run: `pytest tests/test_enrich.py -v`, Expected: FAIL
- [ ] **Step 3: 구현** — 시그니처와 파싱 순서는 위대로 한다.
- [ ] **Step 4: 통과 확인** — Run: `pytest tests/test_enrich.py -v`, Expected: PASS
- [ ] **Step 5: 커밋** — `git commit -m "feat: add contextual enrichment fields"`

---

### Task 7: Sigma 매칭 엔진

**Files:**
- Create: `cdl/engine/__init__.py`, `cdl/engine/match.py`, `cdl/engine/rules.py`
- Test: `tests/test_engine.py`

**Interfaces:**
- Produces:
  - `@dataclass rules.LoadedRule(id: str, title: str, ruleset: str, path: Path, rule: "sigma.rule.SigmaRule")`
  - `@dataclass rules.Rejected(path: Path, reason: str)`
  - `rules.load_rules(dir: Path, ruleset: Literal["custom","sigmahq"]) -> tuple[list[LoadedRule], list[Rejected]]`
    - `logsource`가 `product: aws, service: cloudtrail`이 아니면 거부
    - 파싱 오류, 지원하지 않는 기능이면 거부 (사유 문자열 포함)
  - `match.rule_matches(rule: SigmaRule, event: dict) -> bool`
  - 지원 범위:
    - 필드 경로: 점으로 구분한 중첩(`userIdentity.type`, `cdl.principal_is_public`). 값이 목록이면 원소 중 하나라도 맞으면 참
    - 값: 문자열 일치(대소문자 무시, Sigma 기본), 와일드카드 `*`·`?`(contains·startswith·endswith가 pySigma에서 바뀐 형태), 숫자, bool, null(필드 없음 또는 None)
    - 값 목록은 OR, `|all`은 AND, 같은 selection 안의 필드들은 AND
    - 조건: and, or, not, 괄호, `1 of x*`, `all of x*`, `1 of them`, `all of them`
  - 거부 대상: `re`, `cidr`, `base64*`, `windash`, `expand`, 필드 없는 키워드 탐지, 집계·상관 규칙. 사유에 기능 이름을 적는다.
  - pySigma가 파싱한 조건 트리(`SigmaRule.detection.parsed_condition` → `.parsed`)를 재귀로 평가한다. 정확한 클래스 이름은 설치된 pySigma 버전에서 확인하고, `rules.py` 위쪽 주석에 버전을 적는다.

- [ ] **Step 1: 실패하는 테스트 작성** (규칙은 YAML 문자열 → `SigmaRule.from_yaml`)

```python
def test_field_equals_case_insensitive():
    assert rule_matches(rule("eventName: stoplogging"), {"eventName": "StopLogging"})

def test_nested_field_and_list_or():
    r = rule("eventName: [CreateUser, CreateLoginProfile]\n    userIdentity.type: AssumedRole")
    assert rule_matches(r, {"eventName": "CreateLoginProfile", "userIdentity": {"type": "AssumedRole"}})
    assert not rule_matches(r, {"eventName": "CreateLoginProfile", "userIdentity": {"type": "IAMUser"}})

def test_contains_and_endswith():
    assert rule_matches(rule("eventSource|endswith: '.amazonaws.com'\n    eventName|contains: Trail"),
                        {"eventSource": "cloudtrail.amazonaws.com", "eventName": "DeleteTrail"})

def test_bool_and_missing_field():
    assert rule_matches(rule("cdl.principal_is_public: true"), {"cdl": {"principal_is_public": True}})
    assert not rule_matches(rule("cdl.principal_is_public: true"), {"eventName": "X"})

def test_condition_not_and_one_of():
    r = rule_with_condition(selections={"sel_a": "eventName: CreateAccessKey", "filter_self": "cdl.target_is_self: true"},
                            condition="1 of sel_* and not filter_self")
    assert rule_matches(r, ev(eventName="CreateAccessKey", cdl={"target_is_self": False}))
    assert not rule_matches(r, ev(eventName="CreateAccessKey", cdl={"target_is_self": True}))

def test_unsupported_modifier_rejected(tmp_path):
    write_rule(tmp_path, "x.yml", "sourceIPAddress|cidr: 192.0.2.0/24")
    loaded, rejected = load_rules(tmp_path, "custom")
    assert loaded == [] and "cidr" in rejected[0].reason

def test_non_cloudtrail_logsource_rejected(tmp_path): ...
```

- [ ] **Step 2: 실패 확인** — Run: `pytest tests/test_engine.py -v`, Expected: FAIL
- [ ] **Step 3: 구현** — 시그니처와 지원 범위는 위대로 한다. 와일드카드는 `fnmatch.fnmatchcase`에 소문자로 맞춘 값을 넣어 판정한다.
- [ ] **Step 4: 통과 확인** — Run: `pytest tests/test_engine.py -v`, Expected: PASS
- [ ] **Step 5: 커밋** — `git commit -m "feat: add sigma matcher for cloudtrail json"`

---

### Task 8: 내 규칙 작성과 SigmaHQ 규칙 고정본

**Files:**
- Create: `rules/custom/*.yml` (아래 표), `rules/sigmahq/` (복사본 + `SOURCE`), `tests/fixtures/events/attack_*.json`, `tests/fixtures/events/benign_*.json`
- Test: `tests/test_rules.py`

**Interfaces:**
- Consumes: `load_rules`, `rule_matches`, `enrich`

내 규칙 (파일 하나에 규칙 하나). `tags`에 ATT&CK 기법을 단다.

| 파일 | 대상 기법 | 핵심 조건 |
|---|---|---|
| `cloudtrail_logging_tampered.yml` | cloudtrail-stop, -delete, -event-selectors | eventName이 StopLogging·DeleteTrail·PutEventSelectors 중 하나 |
| `cloudtrail_bucket_lifecycle.yml` | cloudtrail-lifecycle-rule | eventName이 PutBucketLifecycle (Trail 버킷인지 확인하는 것은 2단계 상관 규칙에서) |
| `iam_access_key_for_other_user.yml` | iam-backdoor-user | CreateAccessKey and `cdl.target_is_self: false` |
| `iam_login_profile_for_other_user.yml` | iam-create-user-login-profile, iam-update-user-login-profile | Create/UpdateLoginProfile and `cdl.target_is_self: false` |
| `iam_admin_policy_attached.yml` | iam-create-admin-user | AttachUserPolicy·AttachRolePolicy and `requestParameters.policyArn|endswith: '/AdministratorAccess'` |
| `iam_role_trusts_external_account.yml` | iam-backdoor-role, iam-create-backdoor-role | CreateRole·UpdateAssumeRolePolicy and `cdl.has_external_principal: true` |
| `sts_federation_token.yml` | sts-federation-token | GetFederationToken |
| `s3_bucket_policy_public_or_external.yml` | s3-backdoor-bucket-policy | PutBucketPolicy and (`cdl.principal_is_public: true` or `cdl.has_external_principal: true`) |
| `ssm_securestring_decrypted_read.yml` | ssm-retrieve-securestring-parameters | GetParameter·GetParameters and `requestParameters.withDecryption: true` |
| `secretsmanager_secret_read.yml` | secretsmanager-retrieve-secrets | GetSecretValue·BatchGetSecretValue |
| `ses_enumeration.yml` | ses-enumerate | eventSource `ses.amazonaws.com`, eventName이 `Get*`·`List*` |

- [ ] **Step 1: 테스트 작성**
  - 고정 이벤트(`tests/fixtures/events/`):
    - `attack_*.json`: 15개 기법 각각의 핵심 이벤트. Stratus 문서와 CloudTrail 공식 예시를 보고 가명 계정 `123456789012`로 만든다.
    - `benign_*.json`: Task 4 정상 시나리오의 닮은꼴 이벤트(자기 키 교체, lambda 신뢰 역할, 같은 계정 버킷 정책)
  - 테스트:

```python
def test_all_custom_rules_load():
    loaded, rejected = load_rules(Path("rules/custom"), "custom")
    assert rejected == [] and len(loaded) == 11

@pytest.mark.parametrize("technique", PHASE1_TECHNIQUES)
def test_each_phase1_technique_has_a_matching_custom_rule(technique):
    events = [enrich(e) for e in fixture_events(f"attack_{technique}")]
    assert any(rule_matches(r.rule, e) for r in CUSTOM for e in events)

def test_benign_lookalikes_trigger_no_custom_rule():
    hits = [(r.id, e["eventName"]) for r in CUSTOM for e in BENIGN if rule_matches(r.rule, e)]
    assert hits == []

def test_sigmahq_snapshot_loads_with_reasons():
    loaded, rejected = load_rules(Path("rules/sigmahq"), "sigmahq")
    assert len(loaded) + len(rejected) == expected_count_from_SOURCE()
    assert all(r.reason for r in rejected)
```

- [ ] **Step 2: 실패 확인** — Run: `pytest tests/test_rules.py -v`, Expected: FAIL
- [ ] **Step 3: 작성**
  - 위 표대로 규칙을 쓴다.
  - SigmaHQ `rules/cloud/aws/cloudtrail/*.yml`을 특정 커밋에서 복사한다(`git clone --depth 1 --filter=blob:none --sparse` 후 sparse-checkout).
  - `rules/sigmahq/SOURCE`에 저장소 URL, 커밋 해시, 파일 수, 라이선스(DRL 1.1)를 적는다.
- [ ] **Step 4: 통과 확인** — Run: `pytest tests/test_rules.py -v`, Expected: PASS. 고정 이벤트에서 맞지 않는 규칙이 있으면 규칙을 고친다(테스트를 약하게 만들지 않는다).
- [ ] **Step 5: 커밋** — `git commit -m "feat: add custom cloudtrail rules and pinned sigmahq snapshot"`

---

### Task 9: 탐지 실행 (`python -m cdl detect`)

**Files:**
- Create: `cdl/engine/detect.py`
- Modify: `cdl/cli.py`
- Test: `tests/test_detect.py`

**Interfaces:**
- Consumes: `load_rules`, `rule_matches`, `enrich`, `Alert`
- Produces:
  - `detect.run_detection(events: Iterable[dict], rules: list[LoadedRule]) -> tuple[list[Alert], DetectStats]`
  - `@dataclass DetectStats(events: int, rules: int, seconds: float)`. `seconds`는 `time.perf_counter` 기준이고, enrich를 포함한 처리 시간이다.
  - CLI `python -m cdl detect --ruleset custom|sigmahq`:
    - 입력: `data/events.jsonl`
    - 출력: `data/alerts/<ruleset>.jsonl`, `data/alerts/<ruleset>.meta.json`(`DetectStats` + 거부 목록)

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_alerts_only_for_matching_events():
    alerts, stats = run_detection([E_STOP, E_LIST], CUSTOM)   # E_LIST = ListUsers (어떤 규칙에도 안 맞음)
    assert [(a.rule_id, a.event_id) for a in alerts] == [(RID_TAMPER, E_STOP["eventID"])]
    assert stats.events == 2 and stats.rules == len(CUSTOM) and stats.seconds >= 0

def test_alert_fields_from_event():
    a = run_detection([E_STOP], CUSTOM)[0][0]
    assert a.event_name == "StopLogging" and a.event_time.tzinfo is not None and a.ruleset == "custom"
```

- [ ] **Step 2~4:** 실패 확인 → 구현 → 통과 확인 (`pytest tests/test_detect.py -v`)
- [ ] **Step 5: 커밋** — `git commit -m "feat: add detect command"`

---

### Task 10: 라벨링과 지표 (`python -m cdl evaluate`)

**Files:**
- Create: `cdl/eval/__init__.py`, `cdl/eval/metrics.py`
- Modify: `cdl/cli.py`
- Test: `tests/test_metrics.py`

**Interfaces:**
- Consumes: `RunRecord`, `Alert`, `principal_key`, `Technique`
- Produces:
  - `metrics.label_event(event: dict, runs: list[RunRecord], grace_s: int = 5) -> tuple[Literal["attack","setup","benign","unlabeled"], str | None]`: 두 번째 값은 run_id
    - 이벤트 주체가 run 주체와 같은 역할이어야 한다(`principal_key` 기준).
    - `detonate` 구간 ±grace → `"attack"`
    - `warmup`·`cleanup` 구간 → `"setup"` (탐지율과 오탐에서 모두 제외)
    - benign run의 `benign` 구간 → `"benign"`
  - `@dataclass TechniqueResult(technique_id: str, attack_id: str, runs: int, detected_runs: int, rules_fired: list[str])`
  - `@dataclass RulesetResult(ruleset: str, loaded: int, rejected: int, techniques_detected: int, techniques_total: int, benign_events: int, false_positive_alerts: int, fp_by_rule: dict[str, list[str]], engine_ms_per_event: float)`
  - `@dataclass EvalResult(techniques: dict[str, list[TechniqueResult]], rulesets: list[RulesetResult], log_latency_s: list[float])`: techniques 키는 ruleset
  - `metrics.evaluate(events: list[dict], runs: list[RunRecord], alerts_by_ruleset: dict[str, list[Alert]], meta_by_ruleset: dict[str, dict], latencies: list[float], techniques: dict[str, Technique]) -> EvalResult`
    - run 하나는 그 run의 attack 이벤트에 경보가 하나 이상 걸리면 탐지 성공
    - 기법 탐지는 그 기법의 run 중 하나 이상 성공. 상태가 `failed`인 run은 제외하고 개수만 따로 센다.
  - CLI: `python -m cdl evaluate` → `data/eval.json`

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_label_matches_any_session_of_role():
    ev = event(arn="arn:aws:sts::123456789012:assumed-role/lab-attacker/aws-go-sdk-1", t=T_DET + s(1))
    assert label_event(ev, [attack_run(principal="arn:aws:sts::123456789012:assumed-role/lab-attacker/botocore-9")]) == ("attack", "r1")

def test_warmup_events_are_setup_not_attack(): ...
def test_event_outside_windows_unlabeled(): ...

def test_kst_and_utc_windows_compare_correctly():
    kst = timezone(timedelta(hours=9))
    run = attack_run(detonate=(datetime(2026,12,22,10,0,tzinfo=kst), datetime(2026,12,22,10,1,tzinfo=kst)))
    ev = event(t="2026-12-22T01:00:30Z")
    assert label_event(ev, [run])[0] == "attack"

def test_fp_counts_only_benign_events():
    res = evaluate(EVENTS, RUNS, {"custom": [alert_on(BENIGN_EV), alert_on(SETUP_EV), alert_on(ATTACK_EV)]}, META, [], TECHS)
    cr = res.rulesets[0]
    assert cr.false_positive_alerts == 1 and cr.techniques_detected == 1

def test_failed_runs_excluded_from_rate(): ...
```

- [ ] **Step 2~4:** 실패 확인 → 구현 → 통과 확인 (`pytest tests/test_metrics.py -v`)
- [ ] **Step 5: 커밋** — `git commit -m "feat: add labeling and evaluation metrics"`

---

### Task 11: 결과 표와 README (`python -m cdl report`)

**Files:**
- Create: `cdl/eval/report.py`, `README.md`
- Modify: `cdl/cli.py`
- Test: `tests/test_report.py`

**Interfaces:**
- Consumes: `EvalResult`
- Produces:
  - `report.render_markdown(result: EvalResult) -> str`: 한국어 표 네 개를 만든다.
    1. 기법별 탐지: 기법, ATT&CK, 실행 수, 내 규칙(✅/❌ + 걸린 규칙), SigmaHQ(✅/❌)
    2. 규칙 세트 요약: 로드·거부 규칙 수, 탐지 기법 X/N, 정상 이벤트 수, 오탐 경보 수
    3. 오탐 상세: 규칙, 정상 이벤트 이름
    4. 지연: 로그 가시화 지연 중앙값·최댓값(초), 엔진 처리 시간(ms/이벤트)
  - `report.update_readme(readme: Path, block: str) -> None`: `<!-- results:start -->`와 `<!-- results:end -->` 사이를 바꾼다. 표지가 없으면 `ValueError`.
  - CLI `python -m cdl report`: `results/phase1.md` 작성 + README 갱신
  - README 구성:
    - 맨 위 영어 요약 한 단락
    - 무엇인가 / 왜(직무 연결)
    - 구조도(설계 6.1)
    - 실행 방법(runbook 링크)
    - 결과(표지 사이)
    - 한계: 이벤트 기록은 관리 이벤트만 남는다, 1단계 기법 범위, 정상 시나리오가 스크립트라는 점

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_render_has_technique_row_and_fp_total():
    md = render_markdown(SAMPLE_RESULT)
    assert "| aws.persistence.iam-backdoor-user | T1098.001 | 2 | ✅" in md
    assert "오탐 경보" in md

def test_update_readme_replaces_only_marked_block(tmp_path):
    p = tmp_path / "README.md"
    p.write_text("intro\n<!-- results:start -->\nold\n<!-- results:end -->\noutro\n")
    update_readme(p, "NEW")
    assert p.read_text() == "intro\n<!-- results:start -->\nNEW\n<!-- results:end -->\noutro\n"

def test_update_readme_without_markers_raises(tmp_path): ...
```

- [ ] **Step 2~4:** 실패 확인 → 구현 → 통과 확인 (`pytest tests/test_report.py -v`)
- [ ] **Step 5: 커밋** — `git commit -m "feat: add results report and README"`

---

### Task 12: 실제 실행 (사용자가 수행)

에이전트는 이 Task의 AWS 명령을 실행하지 않는다. 사용자가 실행한 출력을 받아 문제를 분석하고 규칙을 고치는 것만 돕는다.

- [ ] **Step 1: 준비(0단계)** — runbook 1~8을 따른다.
  - 확인 1: `python -m cdl detonate aws.defense-evasion.cloudtrail-stop` 실행 → `runs/`에 `status: ok` 기록
  - 확인 2: `python -m cdl leftovers` 출력이 `OK: no leftovers`
- [ ] **Step 2: 전체 실행**
  - `free_confirmed: true`인 기법마다 `detonate`를 2회 실행한다. 1회차에는 `--latency`를 붙인다(지연은 공격과 동시에 재야 한다). 회차마다 `leftovers`가 `OK`여야 한다.
  - `benign`을 3회 실행한다.
  - 마지막 실행 30분 뒤에 `collect --since <첫 실행 전> --until <지금>`을 실행한다. 시각에는 시간대를 붙인다(`+09:00`).
- [ ] **Step 3: 탐지와 보고**
  - `detect --ruleset custom` → `detect --ruleset sigmahq` → `evaluate` → `report`
  - 확인: `results/phase1.md`에 `free_confirmed: true`인 기법마다 한 행이 있고, README 결과 블록이 갱신됨
- [ ] **Step 4: 공개 전 점검**
  - `python -m cdl.lab.secretscan` 전체 실행 결과가 비어 있어야 한다.
  - `git status`에 `data/`, `runs/`, `lab.toml`이 없어야 한다.
- [ ] **Step 5: 커밋** — `git add results/ README.md attacks/techniques.yaml` 후 `git commit -m "docs: add phase 1 results"`
