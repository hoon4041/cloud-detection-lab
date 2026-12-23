# cloud-detection-lab — AWS CloudTrail 탐지 실험실

> **English summary.** A small, reproducible detection-engineering lab for AWS. Real attack techniques are
> detonated with Stratus Red Team in an isolated AWS Organizations member account, the resulting CloudTrail
> management events are pulled for free through `LookupEvents`, and two rule sets are run over them: 13 Sigma
> rules written for this lab and a pinned snapshot of SigmaHQ's AWS CloudTrail rules. A small Python Sigma
> matcher, a contextual enrichment step (external/public principals, "key created for someone else"), and
> run-window ground-truth labels turn this into numbers: per-technique detection, false-positive alerts on
> scripted benign admin work, log-visibility latency and engine time. Every number in the results table is
> produced by a script from log data; nothing is typed by hand.
>
> **Status:** both rule sets are scored on 54 labeled public CloudTrail datasets (Splunk `attack_data`).
> The live detonation part is implemented and tested offline but has not been run on AWS yet.

> **진행 상태 (2026-12-23):** 공개 CloudTrail 데이터셋 54개로 규칙을 채점했습니다. 실제 AWS에서 공격을 재현하는
> 부분은 구현과 오프라인 테스트까지 끝났고, 아직 실행하지 않았습니다.

## 무엇인가

AWS 계정에서 **실제 공격 기법을 재현하고 → CloudTrail 로그를 모으고 → 직접 만든 Sigma 규칙으로 탐지하고 →
그 성능을 숫자로 재는** 실험실입니다.

- **공격 재현:** [Stratus Red Team](https://stratus-red-team.cloud/)으로 1단계 기법 15개를 실행합니다
  (로깅 무력화, IAM 백도어, 외부 계정 신뢰, 버킷 정책 백도어, 비밀 값 조회, SES 정찰 등).
- **정상 작업:** 관리자가 평소 하는 일(버킷 만들기, Lambda 역할과 같은 조직 계정이 쓰는 역할 만들기, 서비스 사용자 키 발급, 파라미터 읽기)을
  스크립트로 실행해, 규칙이 정상 작업에도 울리는지(오탐) 잽니다.
- **탐지:** 내 규칙 13개와 SigmaHQ 공개 규칙(커밋 고정본)을 같은 로그에 돌려 비교합니다.
- **평가:** 실행 기록(누가, 언제, 어떤 단계)을 정답으로 삼아 경보를 대조합니다.

## 왜 만들었나 (직무 연결)

보안관제·클라우드 보안·탐지 엔지니어 업무의 핵심은 "어떤 공격이 어떤 로그를 남기는지 알고, 그것을 잡는 규칙을
만들고, 그 규칙이 정상 작업에서 얼마나 시끄러운지 아는 것"입니다. 이 저장소는 그 과정을 처음부터 끝까지
재현 가능하게 보여 줍니다.

- **규칙을 직접 씁니다.** 예를 들어 `CreateAccessKey`는 흔한 이벤트라 그대로 잡으면 오탐이 넘칩니다.
  그래서 "호출한 사람과 키를 받는 사람이 다른가"를 보강 필드(`cdl.target_is_self`)로 계산해 규칙에 씁니다.
- **숫자로 증명합니다.** 탐지율, 오탐 수, 로그 지연을 측정하고, 알려진 오탐도 숨기지 않고 표에 남깁니다.
- **공개 규칙과 비교합니다.** SigmaHQ 규칙이 잡는 것과 놓치는 것을 같은 데이터로 보여 줍니다.

## 구조

```
[공격 재현]  Stratus Red Team ── 실습 계정에서 기법 실행 (warmup → detonate → cleanup)
[정상 작업]  benign 시나리오 스크립트 ── 다른 IAM 주체로 평범한 관리 작업 실행
      │                       (실행 기록: run_id, 기법, 단계별 시작·종료 시각, 실행 주체)
      ▼
[수집]  collector ── LookupEvents (us-east-1 + ap-northeast-2) → data/events.jsonl
      ▼
[보강]  enrich ── 정책 문서 해석 → 공개/외부 주체, 자기 자신 대상 여부 등 cdl.* 필드
      ▼
[탐지]  내 Sigma 규칙 + SigmaHQ AWS 규칙 ── 매칭 엔진 → data/alerts/*.jsonl
      ▼
[평가]  실행 기록(정답)과 경보 대조 → 탐지율 · 오탐 · 지연
      ▼
[보고]  results/phase1.md, 아래 결과 표
```

| 폴더 | 내용 |
|---|---|
| `cdl/attacks` | 기법 점검표 로드, 실습 계정 확인 후 Stratus 실행(정리 단계는 항상 실행) |
| `cdl/benign` | 정상 관리 작업 시나리오 |
| `cdl/collector` | `LookupEvents` 수집(중복 제거), 로그 지연 측정, 보강 필드 |
| `cdl/engine` | Sigma 규칙 로더(지원하지 않는 기능은 이유와 함께 거부), 매칭 엔진, `detect` |
| `cdl/eval` | 정답 라벨링, 지표, 결과 표 |
| `cdl/public` | 공개 데이터셋 다운로드(커밋·해시 고정)와 채점 |
| `cdl/lab` | 잔여 리소스 점검, 커밋 전 비밀 정보 검사 |
| `rules/custom` | 이 실험실의 규칙 13개 |
| `rules/sigmahq` | SigmaHQ `rules/cloud/aws/cloudtrail` 고정본(DRL 1.1, 출처는 `SOURCE`) |
| `lab/scp-lab-guard.json` | 실습 계정에 거는 SCP(리전 제한, 비싼 서비스 차단) |

## 실행 방법

준비(실습용 멤버 계정, SCP, 역할 두 개, 예산 알림, Stratus 설치)와 실행 순서는
[docs/runbook.md](docs/runbook.md)에 있습니다. 요약하면 다음과 같습니다.

```
.venv\Scripts\python -m cdl detonate <technique-id> --latency   # 기법 실행 → 정리, 로그 지연 측정
.venv\Scripts\python -m cdl leftovers                   # 잔여 리소스가 없는지 확인
.venv\Scripts\python -m cdl benign                      # 정상 작업
.venv\Scripts\python -m cdl collect --since ... --until ...
.venv\Scripts\python -m cdl detect --ruleset custom
.venv\Scripts\python -m cdl detect --ruleset sigmahq
.venv\Scripts\python -m cdl evaluate
.venv\Scripts\python -m cdl report                      # 아래 결과 표를 갱신
```

공개 데이터셋 채점은 AWS 계정 없이 됩니다(약 42MB 다운로드, 해시 확인).

```
.venv\Scripts\python -m cdl fetch-public
.venv\Scripts\python -m cdl evaluate-public            # results/public.md와 아래 결과 표를 갱신
```

AWS 없이 테스트만 돌리려면 `.venv\Scripts\python -m pytest -q`를 실행합니다. 테스트는 저장된 샘플 로그와
가짜 AWS 응답만 씁니다.

## 결과

### 공개 데이터셋으로 검증

Splunk가 공개한 [attack_data](https://github.com/splunk/attack_data)의 CloudTrail 원본 로그로 두 규칙 세트를 채점했습니다.

- **정답을 먼저 정했습니다.** 데이터셋마다 어떤 이벤트가 공격인지 [datasets/public.yaml](datasets/public.yaml)에 적어
  커밋한 뒤 규칙을 돌렸습니다. 공격이 아닌 배경 이벤트에 울린 경보는 탐지로 세지 않습니다.
- **고치기 전 결과를 남겼습니다.** 이 데이터를 보기 전에 쓴 규칙의 첫 결과를 따로 보관하고, 놓친 2건을 보고 고친 뒤의
  결과와 나란히 적었습니다.
- **"행위 지정" 열은 첫 채점 뒤에 추가했습니다.** SigmaHQ의 `AWS STS AssumeRole Misuse`는 역할로 실행한 이벤트면
  무엇을 했든 울려서, 모든 경보를 세면 탐지율이 부풀려집니다. 그래서 이벤트 이름을 지정한 규칙이 잡은 경우를 두
  규칙 세트에 같은 기준으로 따로 셌고, 원래 숫자도 함께 남겼습니다.

<!-- public:start -->
#### 규칙을 고치기 전과 후

| 내 규칙 | 고치기 전 | 고친 후 |
|---|---|---|
| 규칙 수 | 11 | 13 |
| 내 규칙이 노리는 행위 (데이터셋 9개) | 7 | 9 |
| 노리지 않지만 이벤트 하나로 보이는 공격 (데이터셋 31개) | 0 | 0 |
| 여러 이벤트를 묶어야 보이는 공격 (데이터셋 14개) | 2 | 2 |
| 전체 (데이터셋 54개) | 9 | 11 |
| 정답이 아닌 이벤트에 울린 경보 | 5 | 5 |

- 새로 잡은 데이터셋: T1530/aws_s3_public_bucket, T1562.008/update_cloudtrail
- 더 이상 못 잡는 데이터셋: 없음

#### 현재 규칙과 SigmaHQ 비교

| 데이터셋 묶음 | 데이터셋 수 | 내 규칙 (행위 지정) | SigmaHQ (행위 지정) | 내 규칙 (모든 경보) | SigmaHQ (모든 경보) |
|---|---|---|---|---|---|
| 내 규칙이 노리는 행위 | 9 | 9 | 4 | 9 | 7 |
| 노리지 않지만 이벤트 하나로 보이는 공격 | 31 | 0 | 9 | 0 | 23 |
| 여러 이벤트를 묶어야 보이는 공격 | 14 | 2 | 6 | 2 | 11 |
| 전체 | 54 | 11 | 19 | 11 | 41 |

✅ 행위(eventName)를 지정한 규칙이 공격 이벤트를 잡음 · △ 누가 호출했는지만 보는 규칙이 울림(예: 역할로 실행한 모든 이벤트) · ❌ 울린 규칙 없음

내 규칙이 노리는 행위의 상세 결과:

| 데이터셋 | 내 규칙 | SigmaHQ |
|---|---|---|
| T1078/aws_createaccesskey | ✅ Access key created for a different IAM user | ✅ AWS IAM Backdoor Users Keys, AWS STS AssumeRole Misuse |
| T1078/aws_createloginprofile | ✅ Console password created or changed for a different IAM user | ❌ |
| T1078/aws_updateloginprofile | ✅ Console password created or changed for a different IAM user | ✅ AWS User Login Profile Was Modified |
| T1098.003/aws_iam_role_created_with_external_trust | ✅ IAM role trust policy grants an external AWS account | ❌ |
| T1530/aws_s3_public_bucket | ✅ S3 bucket made public through an ACL | △ AWS STS AssumeRole Misuse |
| T1555.006/aws_anomalous_secrets_manager_batch_retrieval | ✅ Secrets Manager secret value retrieved | △ AWS STS AssumeRole Misuse |
| T1562.008/put_bucketlifecycle | ✅ S3 lifecycle rule set on a bucket (possible CloudTrail log expiry) | △ AWS STS AssumeRole Misuse |
| T1562.008/stop_delete_cloudtrail | ✅ CloudTrail logging stopped, deleted or narrowed | ✅ AWS CloudTrail Important Change |
| T1562.008/update_cloudtrail | ✅ CloudTrail trail settings changed | ✅ AWS CloudTrail Important Change |
<!-- public:end -->

읽는 법:

- **7/9가 처음 본 데이터에서의 성적이고, 9/9는 놓친 로그를 보고 고친 뒤의 성적입니다.** 고친 규칙이 새 데이터에서도
  이만큼 잡는다는 뜻은 아닙니다.
- 추가한 규칙은 두 개입니다.
  - `s3_bucket_acl_public`: ACL로 버킷을 공개하면 울립니다. CloudTrail에 ACL이 기록되는 모양이 여러 가지라, 보강 필드
    `cdl.acl_is_public`이 이름·헤더·정책 형태를 모두 확인합니다. 비공개 ACL과 로그 전달용 ACL에는 울리지 않습니다.
  - `cloudtrail_trail_updated`: `UpdateTrail`을 **중간 등급의 검토용 경보**로 올립니다. 공개 데이터의 해당 이벤트는
    모든 리전과 글로벌 서비스 이벤트를 기록하도록 설정한 요청이라, 요청 값만 보면 해로워 보이지 않습니다. 이벤트에
    이전 설정이 없어 나쁜 변경인지 구분할 수 없으므로, 높은 등급인 "로깅 무력화" 규칙에 넣지 않았습니다.
- 넓이는 SigmaHQ가 앞섭니다. 내 규칙은 13개라 노리지 않은 공격은 거의 잡지 못합니다.
- 전체 표와 배경 이벤트에 울린 경보 수는 [results/public.md](results/public.md)에 있습니다.

### 직접 재현한 공격

<!-- results:start -->
아직 실제 AWS 실행 결과가 없습니다. 실행 후 `python -m cdl report`가 이 자리를 표로 채웁니다.
<!-- results:end -->

## 한계

- **공개 데이터셋 결과는 데이터셋 단위입니다.** 공격 이벤트 중 하나라도 잡으면 탐지로 셉니다. "내 규칙이 노리는 행위"는
  직접 고른 묶음이라 그 비율을 전체 탐지율로 읽으면 안 됩니다. 배경 이벤트가 정상인지 확인된 데이터가 아니어서
  오탐률은 잴 수 없고, 로그 지연도 알 수 없습니다.
- **관리 이벤트만 봅니다.** 무료인 CloudTrail 이벤트 기록(`LookupEvents`)에는 관리 이벤트만 남습니다.
  S3 객체 읽기·삭제 같은 데이터 이벤트를 쓰는 공격은 이 실험실에서 탐지할 수 없습니다.
- **1단계 기법 범위가 좁습니다.** Stratus의 AWS 기법 중 무료로 실행할 수 있는 15개만 다룹니다.
  EC2·Lambda·EKS가 필요한 기법은 SCP로 막혀 있어 포함하지 않습니다.
- **정상 작업이 스크립트입니다.** 오탐 수는 스크립트로 만든 정상 작업 기준이라 실제 운영 환경보다 좋게 나올 수
  있습니다. 관리자가 서비스 사용자에게 키를 발급하는 작업(`iam_access_key_for_other_user`)과 같은 조직의
  계정을 신뢰하는 역할 생성(`iam_role_trusts_external_account`)은 **알려진 오탐**으로 그대로 남겨 두었습니다.
- **SigmaHQ 규칙 일부는 거부됩니다.** 매칭 엔진이 지원하지 않는 기능(정규식 `re` 등)을 쓰는 규칙은 조용히
  넘기지 않고 이유와 함께 거부하며, 그 수를 결과 표에 적습니다.
- **로그 지연은 이벤트 기록 기준입니다.** 실시간 스트리밍이 아니라 수 분 단위로 늦게 보이는 이벤트 기록을
  조회한 값입니다. 공격과 동시에 30초 간격으로 조회해 재며, 조회를 시작했을 때 이미 보인 로그는 상한값만 알 수
  있으므로 중앙값에서 빼고 그 수를 표에 적습니다.

## 라이선스

공개 데이터셋은 Splunk `attack_data`(Apache-2.0)이며, 로그 원본은 저장소에 넣지 않고 내려받아 씁니다.

`rules/sigmahq`의 규칙은 SigmaHQ의 [Detection Rule License 1.1](rules/sigmahq/LICENSE)을 따르며 수정하지
않았습니다.
