# 실행 순서 (runbook)

AWS를 실제로 바꾸는 명령은 모두 **재훈 님이 직접** 실행합니다. 코딩 도구에는 `lab-attacker` 자격 증명을 주지 않습니다.
명령은 저장소 루트에서 가상환경 Python으로 실행합니다 (`.venv\Scripts\python -m cdl ...`).

## 0. 준비 (한 번만)

### 1) 조직과 실습용 멤버 계정
- 무료 플랜이 끝나 닫힌 계정은 먼저 유료 플랜으로 바꿔야 합니다. 바꾼 직후 예전에 만든 리소스가 남아 있는지 확인하고, 5)의 예산 알림부터 만듭니다.
- 루트 사용자는 역할 전환을 할 수 없습니다. 관리 계정에 관리자 권한 IAM 사용자(또는 IAM Identity Center 사용자)를 만들고 3)과 4)에서 그 사용자를 씁니다.
1. 기존 계정(관리 계정)으로 콘솔 로그인 → **AWS Organizations** → 조직 생성(모든 기능).
2. **AWS 계정 추가 → AWS 계정 생성**: 이름 `cloud-detection-lab`, 새 이메일. 역할 이름은 기본값 `OrganizationAccountAccessRole` 유지.
3. 새 계정 ID(12자리)를 메모합니다. 어디에도 커밋하지 않습니다.

### 2) SCP 연결
1. Organizations → **정책 → 서비스 제어 정책 → 활성화**.
2. 정책 생성 → `lab/scp-lab-guard.json` 내용을 붙여 넣기 → 이름 `lab-guard`.
3. `lab-guard`를 **실습 멤버 계정에만** 연결합니다. 관리 계정에는 SCP가 적용되지 않으므로, 관리 계정에서는 아무것도 실행하지 않습니다.

### 3) 실습 계정 안의 역할 두 개
관리 계정에서 멤버 계정으로 역할 전환(`OrganizationAccountAccessRole`)한 뒤 IAM에서:
- `lab-attacker`: 권한 `AdministratorAccess` (Stratus가 사용자·역할·Trail을 만들고 지우려면 필요)
- `lab-admin`: 권한 `PowerUserAccess` + `IAMFullAccess` (정상 시나리오가 역할·사용자·키를 만들고 지움)
- 두 역할의 신뢰 정책: 관리 계정의 `arn:aws:iam::<관리계정ID>:root`만 허용

### 4) 로컬 프로필 (`%USERPROFILE%\.aws\config`)
```ini
[profile mgmt]
region = ap-northeast-2
# 관리 계정 자격 증명은 aws configure --profile mgmt 또는 SSO로 설정

[profile lab-attacker]
role_arn = arn:aws:iam::<실습계정ID>:role/lab-attacker
source_profile = mgmt
region = ap-northeast-2

[profile lab-admin]
role_arn = arn:aws:iam::<실습계정ID>:role/lab-admin
source_profile = mgmt
region = ap-northeast-2
```
확인: `aws sts get-caller-identity --profile lab-attacker` → Account가 실습 계정 ID여야 합니다.

### 5) 예산 알림
관리 계정 → **Billing → Budgets → 예산 생성** → 비용 예산, 월 `1 USD`, 실제 비용 80%·100%에서 이메일 알림.

### 6) Stratus Red Team 설치
`https://github.com/DataDog/stratus-red-team` 릴리스에서 Windows 바이너리를 받거나, WSL 또는 Docker 이미지를 씁니다. 되는 방식을 `lab.toml`의 `stratus_cmd`에 적습니다. 예: `["stratus"]`, `["wsl", "stratus"]`.

`detonate`는 계정 확인에 쓴 자격 증명만 환경 변수로 Stratus에 넘기고, 셸에 남아 있던 `AWS_*` 변수는 지웁니다. Windows 바이너리와 WSL은 따로 할 일이 없습니다. Docker는 변수를 직접 넘겨야 하고, 단계마다 컨테이너가 새로 뜨므로 상태 폴더도 연결해야 정리(cleanup)가 됩니다(이미지 이름과 경로는 Stratus 공식 문서에서 확인):
```toml
stratus_cmd = ["docker", "run", "--rm", "-e", "AWS_ACCESS_KEY_ID", "-e", "AWS_SECRET_ACCESS_KEY", "-e", "AWS_SESSION_TOKEN", "-e", "AWS_REGION", "-v", "C:/Users/<이름>/.stratus-red-team:/root/.stratus-red-team", "ghcr.io/datadog/stratus-red-team"]
```

### 7) `lab.toml`
`lab.example.toml`을 `lab.toml`로 복사하고 실제 값(관리·실습 계정 ID, 프로필 이름)을 넣습니다. `lab.toml`은 git에 올라가지 않습니다.

### 8) 기법별 무료 확인
`attacks/techniques.yaml`의 각 기법에서 `prerequisites`와 `cost`를 읽고, 괜찮은 기법만 `free_confirmed: true`로 바꿉니다.
- `secretsmanager-retrieve-secrets`는 무료가 아닙니다(시크릿 개수 × 일할 요금, 몇 센트). 넣을지 직접 정합니다.
- 확인하지 않은 기법은 `detonate`가 실행을 거부합니다.

## 1. 실행 순서

```powershell
.venv\Scripts\python -m cdl detonate aws.defense-evasion.cloudtrail-stop --latency   # 기법마다 1회차: 로그 지연도 잰다
.venv\Scripts\python -m cdl detonate aws.defense-evasion.cloudtrail-stop             # 2회차
.venv\Scripts\python -m cdl leftovers                                      # 매번 "OK: no leftovers" 확인
.venv\Scripts\python -m cdl benign                                         # 3회
# 마지막 실행 30분 뒤. 시각에는 시간대가 꼭 필요합니다 (한국 시간은 +09:00)
.venv\Scripts\python -m cdl collect --since 2026-12-22T09:00:00+09:00 --until 2026-12-22T15:00:00+09:00
.venv\Scripts\python -m cdl detect --ruleset custom
.venv\Scripts\python -m cdl detect --ruleset sigmahq
.venv\Scripts\python -m cdl evaluate
.venv\Scripts\python -m cdl report
```

**로그 지연은 `detonate --latency`로만 잽니다.** 공격이 시작되는 순간부터 뒤에서 30초마다 조회하고, 정리가 끝난 뒤에도 로그가 보일 때까지(최대 30분) 기다립니다. 나중에 `latency <run_id>`를 실행하면 로그가 이미 보이므로 실제 지연을 알 수 없고, 상한값(`upper_bound_s`)만 기록되어 결과 표의 중앙값에서 빠집니다.

`leftovers`가 무언가를 출력하면 다음 실행 전에 실습 계정인지 확인한 뒤 `stratus cleanup --all`을 실행하고, 그래도 남으면 콘솔에서 지웁니다. 이 명령은 `cdl`의 계정 확인을 거치지 않으니 먼저 아래 출력의 Account가 실습 계정 ID인지 보세요.

```powershell
Remove-Item Env:AWS_ACCESS_KEY_ID, Env:AWS_SECRET_ACCESS_KEY, Env:AWS_SESSION_TOKEN -ErrorAction SilentlyContinue; $env:AWS_PROFILE = "lab-attacker"; aws sts get-caller-identity
```

## 2. 공개 전 점검
- `.venv\Scripts\python -m cdl.lab.secretscan` 출력이 비어 있어야 합니다.
- `git status`에 `data/`, `runs/`, `lab.toml`이 보이지 않아야 합니다.
