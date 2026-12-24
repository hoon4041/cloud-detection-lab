# 운영 서버 로그 탐지: 1~3단계 구현 계획

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 서버의 SSH·웹 로그를 가명 처리해 가져오는 스크립트, Sigma 상관 규칙 엔진, 규칙 8개, 사람이 확인하는 도구를 가짜 로그만으로 완성한다.

**Architecture:** 서버용 코드는 새 패키지 `cdl/server/`에 두고 기존 AWS 경로(`cdl/engine/detect.py`, `load_rules`)의 동작은 바꾸지 않는다. 조건 매칭(`cdl/engine/match.py`)과 지원 기능 검사만 함께 쓴다. 서버에서 실행하는 `server/sanitize.py`는 `cdl`을 가져오지 않는 독립 파일이다.

**Tech Stack:** Python 3.12+ (PC), Python 3.8+ 표준 라이브러리 (서버 스크립트), pySigma 2.5.0, PyYAML, pytest

**Spec:** `docs/superpowers/specs/2026-12-23-server-log-detection-design.md`

**범위:** 설계 8절의 1~3단계. 4단계(실제 로그)는 설계 3절의 조건이 끝난 뒤 사람이 실행한다. 5단계(클라우드 감사 로그)는 따로 설계한다.

## Global Constraints

- 이 저장소는 공개다. 코드, 문서, 테스트, 커밋 메시지에 서비스 이름, 주소, 계정 이름, 서버 구성, 클라우드 업체에서만 쓰는 계정 이름을 적지 않는다.
- 구현 에이전트는 서버에 접속하지 않고 접속 키를 다루지 않는다. 실제 로그를 읽거나 가져오지 않는다. 테스트 로그는 모두 직접 만든다.
- 테스트의 IP는 `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`만 쓴다. 다른 주소가 필요하면 실행 중에 문자열을 이어 붙여 만든다.
- 기존 AWS 결과는 한 글자도 바뀌지 않아야 한다. `rules/custom`(13개)과 `rules/sigmahq`(58개)는 건드리지 않는다.
- 지원하지 않는 Sigma 기능을 쓴 규칙은 이유를 적고 거부한다. 조용히 건너뛰지 않는다.
- `server/sanitize.py`는 표준 라이브러리만 쓰고, Python 3.8 문법을 지키고, 서버에 파일을 만들지 않는다. 메시지는 영어 ASCII로만 쓴다(Windows 콘솔에서 글자가 깨지지 않게).
- 규칙, 기준값, 확인 기준은 실제 로그를 보기 전에 커밋한다.
- 새 의존성을 추가하지 않는다. `data/`는 git에서 제외된 상태를 유지한다.
- 모든 시각은 timezone-aware UTC `datetime`이다. Python에서 파일을 쓸 때 `encoding="utf-8", newline="\n"`을 준다(CSV는 Task 9 참고).
- 문서는 한국어, 코드·주석·커밋 메시지는 영어로 쓴다. 커밋 메시지 끝에 `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`을 붙인다.
- `server-logs` 브랜치에서 작업한다. push와 main 병합은 사용자가 요청할 때만 한다.
- 테스트: `.venv/Scripts/python -m pytest -q` · 비밀 검사: `.venv/Scripts/python -m cdl.lab.secretscan`

## 설계에서 비어 있어 이 계획에서 정한 것

1. **비밀번호 로그인을 끈 서버의 실패 횟수.** 이런 서버에는 `Failed password` 줄이 없고 인증 전에 끊긴 기록만 남는다. `Connection closed by authenticating|invalid user ... [preauth]` 같은 줄을 실패 1건(`method: none`)으로 센다. 같은 연결에서 `Failed` 줄을 이미 셌으면 다시 세지 않는다. `Invalid user` 줄은 뒤이은 줄과 겹치므로 세지 않는다.
2. **단일 이벤트 규칙의 경보 묶기.** 창이 없으므로 같은 출발지에서 5분 동안 조용해질 때까지를 경보 하나로 묶는다. SigmaHQ 규칙에도 똑같이 적용한다.
3. **시간 창의 끝.** "5분 안"은 정확히 300초 차이까지 포함한다. 같은 초의 이벤트는 로그에 적힌 순서를 따른다.
4. **"실패 뒤 성공" 규칙의 시간.** 1시간 안에 실패 5번이 채워진 시점부터 1시간 안의 성공을 본다. 첫 실패부터 성공까지는 최대 2시간이다.
5. **재료 규칙.** 상관 규칙에만 쓰이고 스스로 경보를 내지 않는 규칙은 `rules/server/custom/base/`에 둔다. 위치로 구분하며 Sigma의 `generate` 값은 보지 않는다.
6. **전송이 끊긴 파일.** 출력 마지막 줄에 `{"end": true, "events": N}`을 쓰고, 이 줄이 없거나 수가 다르면 PC에서 읽기를 거부한다.
7. **숨김 경로.** 서비스 접두사 아래라도 `.`으로 시작하는 구간이 있으면(`/api/.env`, `/api/../x`) `/api/*`로 줄이지 않는다. 줄이면 공격 흔적이 사라진다.
8. **SigmaHQ 비교의 한계.** 고정한 커밋의 14개 중 8개는 필드 없는 키워드 규칙이라 거부되고, 5개는 지운 쿼리 문자열이 필요하다. 실제로 울릴 수 있는 것은 `web_susp_useragents` 1개다. 설계대로 수를 그대로 적는다.

## Review Focus

1. **사용자 이름에 가짜 IP를 넣은 SSH 시도.** `Failed password for invalid user a from 192.0.2.1 port 1 ssh2 from 203.0.113.5 port 2 ssh2`에서 출발지는 마지막 주소여야 한다. → Task 5 `test_username_cannot_spoof_source`
2. **모든 웹 요청의 출발지가 같은 사설 주소로 찍힌 로그**(앞단 프록시나 컨테이너). 서로 다른 사람이 한 출발지로 묶여 규칙이 잘못 울린다. `--check`에서 비율로 알려야 한다. → Task 6 `test_check_reports_private_source_share`
3. **공격자가 넣은 User-Agent가 엑셀에서 수식으로 실행되는 경우.** 확인용 CSV의 칸이 `=`, `+`, `-`, `@`로 시작하면 막아야 한다. → Task 9 `test_csv_cells_cannot_become_formulas`
4. **전송 중 연결이 끊긴 파일.** 일부만 받은 로그로 결과를 내면 안 된다. → Task 4 `test_truncated_file_is_refused`
5. **깨진 웹 요청.** 인터넷에 열린 서버에는 `"\x16\x03\x01" 400` 같은 줄이 흔하다. 해석 실패로 세어 멈추거나 내용을 그대로 내보내면 안 된다. → Task 5 `test_web_garbage_request_keeps_only_status`

---

## 파일 구조

| 파일 | 역할 | Task |
|---|---|---|
| `cdl/lab/secretscan.py` (수정) | IP 주소 검사 추가 | 1 |
| `cdl/engine/rules.py` (수정) | 기능 검사를 로그 종류 검사와 분리 | 2 |
| `cdl/server/rules.py` | 서버 규칙·상관 규칙 로드 | 2 |
| `cdl/server/correlate.py` | 시간 창 계산, 경보 묶기 | 3 |
| `cdl/server/detect.py` | 이벤트 읽기, 규칙 실행, `detect-server` | 4 |
| `server/sanitize.py` | 서버에서 실행하는 정리 스크립트 | 5, 6 |
| `rules/server/custom/`, `rules/server/custom/base/` | 규칙 8개와 재료 규칙 | 7 |
| `rules/server/sigmahq/` | SigmaHQ 규칙 14개(수정 없음), LICENSE, SOURCE | 8 |
| `cdl/server/review.py` | 확인용 표본과 집계, `review-server` | 9 |
| `docs/server-runbook.md` | 사람이 실행할 순서와 확인 기준 | 10 |

---

### Task 1: 비밀 검사에 IP 주소 추가

**Files:**
- Modify: `cdl/lab/secretscan.py`, `tests/test_engine.py:105`, `docs/superpowers/plans/2026-12-21-cloud-detection-lab-phase0-1.md:463`
- Test: `tests/test_secretscan.py`

**Interfaces:**
- Produces: `scan_text(text: str) -> list[str]`가 `"ip address: <앞 6글자>..."`도 돌려준다.

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_finds_public_and_private_ip_addresses():
    v4, private, v6 = "8.8." + "4.4", "10.1." + "2.3", "2606:4700:" + ":1111"
    assert len(scan_text(f"a {v4} b {private} c [{v6}]:443")) == 3


def test_ignores_documentation_ip_ranges():
    assert scan_text("192.0.2.1 198.51.100.7/24 203.0.113.10 2001:db8::5 2001:db8::/32") == []


def test_ignores_things_that_only_look_like_addresses():
    assert scan_text("v7.0.2 01:02:03 arn:aws:iam::123456789012:root x[::2] 999.1.1.1 a::b") == []
```

- [ ] **Step 2: 실패 확인** — `.venv/Scripts/python -m pytest tests/test_secretscan.py -q` → 첫 번째 테스트만 FAIL
- [ ] **Step 3: 구현** — 아래 정규식으로 후보를 찾고 `ipaddress`로 검증한다. 문서용 4개 대역은 무시한다. IPv6는 비어 있지 않은 묶음이 3개 이상일 때만 주소로 본다(`::`, `a::b`는 코드에 흔하다).

```python
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?![\w:])")
```

브라우저 UA에 들어가는 네 자리 버전 번호도 걸린다. 예외를 만들지 말고 테스트에서 쓰지 않는다.
- [ ] **Step 4: 기존 파일의 사설 대역 예시 두 곳을 `192.0.2.0/24`로 바꾼다** (`tests/test_engine.py:105`, 이전 계획 문서 463행)
- [ ] **Step 5: 확인** — 전체 테스트 PASS, `python -m cdl.lab.secretscan; echo $?` → 출력 없이 `0`
- [ ] **Step 6: Commit** — `feat: refuse IP addresses in the pre-commit scan`

---

### Task 2: 서버 규칙 로더

**Files:**
- Modify: `cdl/engine/rules.py`
- Create: `cdl/server/__init__.py`, `cdl/server/rules.py`
- Test: `tests/test_server_rules.py`

**Interfaces:**
- Consumes: `condition_trees`, `Rejected`
- Produces:

```python
# cdl/engine/rules.py — load_rules and its rejection messages stay as they are
def unsupported_feature(rule: SigmaRule, trees: list) -> str | None   # the part of _unsupported after the logsource check

# cdl/server/rules.py
SOURCES = {(None, "linux", "sshd"): "sshd", ("webserver", None, None): "webserver"}  # (category, product, service)

@dataclass(frozen=True)
class EventRule:
    key: str            # Sigma id, or the file stem
    title: str
    level: str          # lower case; "informational" when the rule has none
    ruleset: str
    path: Path
    alerts: bool        # False under base/
    source: str
    trees: list
    fields: frozenset[str]

@dataclass(frozen=True)
class CorrelationRule:
    key: str
    title: str
    level: str
    ruleset: str
    path: Path
    alerts: bool
    type: str           # event_count | value_count | temporal_ordered
    refs: tuple[str, ...]        # keys of the referenced rules, in order
    group_by: tuple[str, ...]
    seconds: int
    op: str             # gte | gt
    count: int
    value_field: str | None

@dataclass
class ServerRules:
    events: list[EventRule]
    correlations: list[CorrelationRule]   # a rule always comes after the rules it references
    rejected: list[Rejected]

def load_server_rules(dir: Path, ruleset: str) -> ServerRules   # reads dir/*.yml and dir/base/*.yml, one rule per file
```

- [ ] **Step 1: 실패하는 테스트 작성** — `tmp_path`에 YAML을 쓰는 도우미를 두고 아래를 확인한다.

| 테스트 | 확인할 것 |
|---|---|
| `test_sources_are_mapped` | `linux/sshd` → `"sshd"`, `category: webserver` → `"webserver"` |
| `test_aws_rule_is_rejected_by_server_loader` | 거부 이유에 `aws/cloudtrail`이 들어 있다 |
| `test_server_rule_is_rejected_by_aws_loader` | `load_rules`의 이유가 `"logsource linux/sshd is not aws/cloudtrail"` 그대로다 |
| `test_base_rules_do_not_alert` | `base/` 아래는 `alerts is False`, 위는 `True` |
| `test_correlation_fields` | `timespan: 5m`, `gte: 20`, `group-by: [src]` → `seconds == 300`, `op == "gte"`, `count == 20`, `group_by == ("src",)` |
| `test_reference_by_name_or_id` | 두 방법 모두 같은 `key`로 이어진다 |
| `test_chained_correlation_is_ordered` | 파일 이름 순서와 상관없이 참조되는 규칙이 앞에 온다 |
| `test_fields_are_collected` | `cs-method`와 `sc-status`를 쓰는 규칙 → `fields == {"cs-method", "sc-status"}` |

거부는 표 하나로 `parametrize`한다. 이유에 다음 글자가 들어 있어야 한다.

| 입력 | 이유에 포함 |
|---|---|
| `type: temporal`, `type: value_sum` | `correlation type` |
| `condition: {lt: 5}` | `operator 'lt'` |
| `aliases`가 있음 | `aliases` |
| `value_count`에 `field`가 없거나 목록 | `field` |
| `temporal_ordered`에 `condition: {gte: 1}` (규칙 2개) | `condition` |
| 없는 규칙을 참조 | `unknown rule 'x'` |
| 거부된 규칙을 참조 | `rejected rule` |
| 서로를 참조 | `circular` |
| `name`이나 `id`가 겹침 | `duplicate` |

- [ ] **Step 2: 실패 확인** — `pytest tests/test_server_rules.py -q` → `ModuleNotFoundError: cdl.server`
- [ ] **Step 3: 구현** — YAML 최상위에 `correlation`이 있으면 `SigmaCorrelationRule.from_dict`, 아니면 `SigmaRule.from_dict`로 읽는다. 참조는 pySigma의 `resolve` 대신 직접 `name`·`id` 사전으로 찾는다. pySigma는 조건 없는 `temporal_ordered`에 `gte: 규칙 수`를 채우므로 그 값만 받는다. 파싱 오류는 `load_rules`처럼 `parse error: ...`로 거부한다.
- [ ] **Step 4: 확인** — 전체 테스트 PASS
- [ ] **Step 5: AWS 결과가 그대로인지 확인** — `.venv/Scripts/python -m cdl evaluate-public` 뒤 `git diff --exit-code README.md results` → 차이 없음(종료 코드 0). `data/public`이 없으면 먼저 `python -m cdl fetch-public`을 실행한다(공개 데이터, AWS 접속 없음).
- [ ] **Step 6: Commit** — `feat: load sshd, webserver and correlation rules`

---

### Task 3: 상관 계산과 경보 묶기

**Files:**
- Create: `cdl/server/correlate.py`
- Test: `tests/test_correlate.py`

**Interfaces:**
- Consumes: `CorrelationRule`
- Produces:

```python
@dataclass(frozen=True)
class Hit:
    fields: dict        # the event, or {group-by name: value} for a correlation hit
    start: datetime
    end: datetime       # time of the completing event; chained rules use this as the hit's time
    seq: int            # position of the completing event in the time-sorted log
    first: int          # positions within this rule's own input for the group
    last: int

@dataclass(frozen=True)
class Episode:
    fields: dict
    start: datetime
    end: datetime
    events: int

def group_key(fields: dict, names: tuple[str, ...]) -> tuple[str, ...] | None    # None if any field is absent
def correlate(rule: CorrelationRule, inputs: list[list[Hit]]) -> list[Hit]       # inputs[i] belongs to rule.refs[i]
def episodes(hits: list[Hit], names: tuple[str, ...], quiet_seconds: int) -> list[Episode]
```

- [ ] **Step 1: 실패하는 테스트 작성** — `at(seconds, **fields) -> Hit` 도우미로 입력을 만든다. `event_count`는 5분·20번이다.

```python
def test_threshold_boundary():
    assert run([0] * 19) == []
    assert len(run([0] * 20)) == 1


def test_window_includes_exactly_the_timespan():
    assert len(run([0] * 19 + [300])) == 1
    assert run([0] * 19 + [301]) == []


def test_continuous_attack_is_one_alert():
    [e] = run([i * 14 for i in range(100)])
    assert e.events == 100 and seconds(e.end - e.start) == 99 * 14


def test_quiet_period_starts_a_new_alert():
    assert [e.events for e in run([i * 10 for i in range(20)] + [1000 + i * 10 for i in range(20)])] == [20, 20]
```

나머지 테스트:

| 테스트 | 확인할 것 |
|---|---|
| `test_groups_do_not_mix` | 두 출발지가 10번씩이면 울리지 않는다 |
| `test_event_without_group_field_is_not_counted` | `src`가 없는 20건 → 없음 |
| `test_event_matching_two_refs_counts_once` | 같은 `seq`가 두 입력에 있어도 1건 |
| `test_value_count_counts_distinct_values` | 같은 값 20번 → 없음, 서로 다른 값 5개 → 1건, 값이 창 밖으로 나가면 빠진다 |
| `test_value_count_ignores_absent_value` | 값 필드가 없는 이벤트는 세지 않는다 |
| `test_ordered_requires_order` | A 뒤 B → 울림, B 뒤 A → 없음 |
| `test_ordered_same_second_uses_log_order` | 같은 시각이면 `seq`가 작은 쪽이 먼저다 |
| `test_ordered_uses_latest_start` | A(0초), A(3000초), B(4000초), 1시간 → 울림 |
| `test_one_event_cannot_fill_two_steps` | 같은 `seq`가 A와 B 둘 다에 맞아도 혼자서는 울리지 않는다 |
| `test_chained_count_then_event` | 실패 5번이 채워진 뒤 3600초에 성공 → 울림, 3601초 → 없음, 실패 4번 → 없음 |

- [ ] **Step 2: 실패 확인** — `pytest tests/test_correlate.py -q` → import 오류
- [ ] **Step 3: 구현**
  - `event_count`, `value_count`: 입력을 합쳐 `seq`로 중복을 없애고 `(end, seq)`로 정렬한다. 그룹마다 `deque`로 창을 유지하며 `h.end - 창의 첫 end > seconds`이면 앞에서 뺀다. 조건이 맞는 이벤트마다 Hit 하나를 낸다. `value_count`는 창 안의 값별 개수를 `Counter`로 관리한다.
  - `temporal_ordered`: `(end, seq, -ref 순서)`로 정렬한다. 그룹마다 `best[i]`에 "i번째까지 순서대로 맞은 사슬 중 가장 늦은 시작"을 둔다. `best[0]`은 항상 새 Hit으로 바꾸고, `best[i]`는 `best[i-1]`이 있고 창 안일 때 이어받는다. 마지막 단계가 맞으면 Hit을 낸다. 이때 `first == last ==` 그 그룹에서 낸 Hit의 번호다.
  - `episodes`: 그룹마다 `end` 간격이 `quiet_seconds` 이하이면 합친다. `events = last - first + 1`, 결과는 `(start, end)` 순이다.
- [ ] **Step 4: 확인** — 전체 테스트 PASS
- [ ] **Step 5: Commit** — `feat: evaluate count and sequence correlations over sliding windows`

---

### Task 4: 서버 이벤트 탐지와 `detect-server`

**Files:**
- Create: `cdl/server/detect.py`
- Modify: `cdl/cli.py` (`COMMAND_MODULES`에 `"cdl.server.detect"`)
- Test: `tests/test_server_detect.py`

**Interfaces:**
- Consumes: `load_server_rules`, `correlate`, `episodes`, `trees_match`
- Produces:

```python
SINGLE_EVENT_QUIET = 300
EVENT_FIELDS = {
    "sshd": {"outcome", "method", "user", "user_valid"} | COMMON,
    "webserver": {"cs-method", "cs-uri-stem", "sc-status", "cs-user-agent"} | COMMON,
}   # COMMON = {"eventID", "eventTime", "source", "src", "src_known"}

@dataclass(frozen=True)
class ServerAlert:
    rule_id: str; rule_title: str; ruleset: str; level: str
    group: dict[str, str]; start: datetime; end: datetime; events: int
    def to_dict(self) -> dict
    @classmethod
    def from_dict(cls, d: dict) -> ServerAlert

def load_events(path: Path) -> list[dict]                      # without the trailer, sorted by time then file order
def run_server_detection(events: list[dict], rules: ServerRules) -> list[ServerAlert]
def missing_fields(rule: EventRule) -> set[str]                # rule.fields - EVENT_FIELDS[rule.source]
```

- [ ] **Step 1: 실패하는 테스트 작성**

| 테스트 | 확인할 것 |
|---|---|
| `test_truncated_file_is_refused` | 마지막 줄이 없을 때와 `events` 수가 다를 때 모두 `ValueError`, 메시지에 `incomplete` |
| `test_wrong_encoding_is_explained` | UTF-16 파일 → `ValueError`, 메시지에 `UTF-8` |
| `test_events_are_sorted_stably` | 시각순, 같은 시각은 파일 순서 |
| `test_rule_only_sees_its_own_source` | `sc-status: 404`만 보는 웹 규칙은 `source: sshd` 이벤트에 울리지 않는다 |
| `test_single_event_rule_groups_by_source` | 같은 `src`의 300초 간격 2건 → 경보 1개(`events == 2`), 301초 간격 → 2개 |
| `test_event_without_src_still_alerts` | `src`가 없어도 단일 규칙은 울리고 `group == {}` |
| `test_base_rules_never_alert` | `base/` 규칙의 경보는 없지만 그것을 참조하는 상관 규칙은 울린다 |
| `test_alert_round_trip` | `from_dict(to_dict(a)) == a` |
| `test_cli_writes_alerts_and_meta` | 아래 파일 두 개와 종료 코드 0 |

- [ ] **Step 2: 실패 확인** — import 오류
- [ ] **Step 3: 구현** — 상관 규칙의 `quiet_seconds`는 그 규칙의 `seconds`다. 단일 규칙은 `src`로 묶되 `src`가 없는 이벤트끼리도 한 그룹으로 둔다.
  - 명령: `detect-server --ruleset custom|sigmahq [--rules-dir rules/server] [--events data/server/events.jsonl]`
  - 출력: `data/server/alerts/<ruleset>.jsonl`, `data/server/alerts/<ruleset>.meta.json`. meta의 키는 `events`, `rules`(경보를 내는 규칙 수), `alerts`, `rejected`(`path`, `reason`), `missing_fields`(`{규칙 제목: [필드]}`)다.
- [ ] **Step 4: 확인** — 전체 테스트 PASS
- [ ] **Step 5: Commit** — `feat: detect-server runs rules over sanitized server logs`

---

### Task 5: 로그 해석과 가명 처리 함수

**Files:**
- Create: `server/sanitize.py`
- Test: `tests/test_sanitize.py` (`importlib.util.spec_from_file_location`으로 불러온다)

**Interfaces:**
- Produces:

```python
UNRELATED, PARSED, UNKNOWN = "unrelated", "parsed", "unknown"

class SshReader:                                    # one instance per pass: remembers connections already counted
    def __init__(self, tz=None): ...                # tz=None means the server's own time zone
    def read(self, line: str, mtime: datetime) -> tuple[str, list[dict]]
def read_web(line: str) -> tuple[str, list[dict]]
def parse_time(text: str, mtime: datetime, tz=None) -> datetime    # aware UTC
def mask_ip(ip: str, key: bytes) -> str
def mask_path(target: str, prefixes: list[str]) -> str | None
def mask_agent(agent: str) -> str | None
def clean(raw: dict, number: int, key: bytes, known: set[str], prefixes: list[str]) -> dict
```

`raw`는 메모리 안에서만 쓰는 값이다. SSH: `time, ip, outcome, method, user, user_valid`. 웹: `time, ip, request, status, agent`.

- [ ] **Step 1: SSH 테스트 작성**

| 테스트 | 확인할 것 |
|---|---|
| `test_iso_and_classic_headers` | `2026-12-23T01:02:03.123456+09:00 host sshd[1]: ...`와 `Dec 23 01:02:03 host sshd[1]: ...`(tz=+09:00) 모두 UTC `2026-12-22T16:02:03` |
| `test_year_rollover` | 수정 시각이 2027-01-02일 때 `Dec 31` → 2026년, `Jan  1` → 2027년 |
| `test_leap_day_without_year` | 수정 시각 2028-03-01, `Feb 29` → 2028년 |
| `test_sshd_session_process` | `sshd-session[1]`도 읽는다. `CRON`, `systemd-logind`는 `UNRELATED` |
| `test_repeated_message_expands` | `message repeated 5 times: [ Failed password ... ]` → 5건 |
| `test_username_cannot_spoof_source` | Review Focus 1의 줄 → `ip == "203.0.113.5"` |
| `test_invalid_user_line_is_not_counted_twice` | `Invalid user` + `Failed password for invalid user` + `Connection closed by invalid user ... [preauth]` (같은 IP·포트) → 1건 |
| `test_key_only_server_counts_preauth_close` | `Connection closed by authenticating user root 203.0.113.5 port 4 [preauth]`만 있으면 실패 1건, `method == "none"` |
| `test_reused_port_is_a_new_connection` | 닫힌 뒤 같은 IP·포트로 다시 시도 → 2건 |
| `test_accepted_publickey` | 뒤에 `: ED25519 SHA256:...`가 붙어도 `outcome == "success"`, `method == "publickey"` |
| `test_unknown_sshd_message` | 처음 보는 문장 → `(UNKNOWN, [])` |

- [ ] **Step 2: 웹·가명 처리 테스트 작성**

| 테스트 | 확인할 것 |
|---|---|
| `test_web_combined_format` | 메서드, 경로, 상태(정수), UA, 시간대가 맞다. 뒤에 다른 칸이 붙어도 읽는다 |
| `test_web_garbage_request_keeps_only_status` | `"\x16\x03\x01" 400`과 빈 요청 → `PARSED`, `clean` 결과에 `cs-method`와 `cs-uri-stem`이 없고 원문도 없다 |
| `test_unknown_method_is_other` | `SECRETWORD /x` → `cs-method == "<other>"` |
| `test_query_and_absolute_url_are_dropped` | `GET http://host.example/a?token=abc` → `/a` |
| `test_connect_target_is_dropped` | `CONNECT host.example:443` → 경로 없음 |
| `test_service_prefix` | `["/api"]`: `/api`, `/api/user/kim` → `/api/*`, `/apix` → `/apix`, `/api/.env` → `/api/.env` |
| `test_path_masks` | UUID → `<uuid>`, `/u/1234567` → `/u/<num>`, 글자와 숫자가 섞인 20자 이상 → `<token>`, `a@b.example` → `<email>`, IP → `<ip>` |
| `test_path_and_agent_are_cut_at_200` | 가린 뒤에 200자로 자른다 |
| `test_agent_masks` | 이메일과 IP를 가린다. `Chrome/` 뒤의 네 자리 버전은 남긴다(버전 문자열은 테스트에서 이어 붙여 만든다). `-`는 `None` |
| `test_ip_hash` | 16자리 16진수, 같은 키면 같고 다른 키면 다르다. `::ffff:203.0.113.5`는 `203.0.113.5`와 같다 |
| `test_usernames` | `root` → `root`, `kim.personal` → `<other>`, `Root` → `<other>` |
| `test_src_known` | 키 인증 IP 집합에 있으면 `True` |
| `test_script_is_python38_and_stdlib_only` | `ast.parse(src, feature_version=(3, 8))` 성공, import가 모두 `sys.stdlib_module_names`에 있다 |

- [ ] **Step 3: 실패 확인** — 파일 없음 오류
- [ ] **Step 4: 구현** — 아래 정규식은 위 형태의 줄로 시험한 것이다. 그대로 쓴다.

```python
HEAD = re.compile(r"^(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) \S+ ([\w.\-/()]+)(?:\[\d+\])?: (.*)$")
REPEATED = re.compile(r"^message repeated (\d{1,5}) times: \[ (.*)\]$")
FAILED = re.compile(r"^Failed (\S+) for (invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?(?:: .*)?$")
ACCEPTED = re.compile(r"^Accepted (\S+) for (.*) from (\S+) port (\d+)(?: ssh2)?(?:: .*)?$")
CLOSED = re.compile(r"^(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) (authenticating|invalid) user (.*) (\S+) port (\d+)(?:: .*)?(?: \[preauth\])?$")
WEB = re.compile(r'^(\S+) \S+ .*? \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (?:\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')
REQUEST = re.compile(r"^([A-Z]+) (.*?)(?: HTTP/\d(?:\.\d)?)?$")
```

정한 값:
  - `Failed none`은 기록을 만들지 않는다. 다른 방법을 시도하지 않고 끊기면 닫힘 줄이 1건으로 센다.
  - 이미 센 연결은 `(ip, port)`로 기억하고 닫힘 줄에서 지운다. 닫힘 줄이 없는 로그에 대비해 가장 오래된 것부터 버려 10,000개를 넘지 않는다.
  - 방법 이름: `password`, `publickey`, `none`, `keyboard-interactive/pam` → `keyboard-interactive`, 나머지 → `other`.
  - 연도: 수정 시각의 연도로 읽고, 수정 시각보다 1일 넘게 뒤면 한 해 앞으로 본다. 날짜가 없는 해(2월 29일)도 한 해 앞을 시도한다.
  - 알려진 메시지(아래로 시작하면 `PARSED`, 기록 없음): `Invalid user `, `Connection closed by `, `Connection reset by `, `Connection from `, `Disconnected from `, `Disconnecting `, `Received disconnect from `, `Received signal `, `Server listening on `, `pam_unix(`, `PAM `, `Postponed `, `Unable to negotiate with `, `Bad protocol version identification `, `Did not receive identification string from `, `kex_exchange_identification: `, `kex_protocol_error: `, `banner exchange: `, `ssh_dispatch_run_fatal: `, `error: `, `fatal: `, `Starting session: `, `Close session: `, `User child is on pid `, `Transferred: `, `Timeout, client not responding`, `Protocol major versions differ`, `reverse mapping checking getaddrinfo `, `Address `, `Authentication refused: `, `userauth_pubkey: `, `User `, `drop connection `, `beginning MaxStartups`, `exited MaxStartups`, `subsystem request for `
  - 흔한 이름(대소문자 구분): `root admin administrator user test testuser guest demo support operator backup dev developer deploy sysadmin server web webmaster www www-data ftp ftpuser git jenkins docker ansible vagrant ubuntu debian centos ec2-user pi oracle postgres mysql mongodb redis elastic hadoop spark nginx apache tomcat nagios zabbix minecraft steam`
  - 허용하는 웹 메서드: `GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT PROPFIND`
  - 경로를 가리는 순서: 쿼리·조각·호스트 제거 → 접두사 축약 → UUID → 이메일(`%40` 포함) → IP → 토큰 → 6자리 이상 숫자 → 200자 자르기. UA는 UUID·이메일·IP·토큰(32자 이상)만 가린다.
  - 해석할 수 없는 IP 문자열도 원문을 내보내지 않고 소문자로 바꿔 HMAC한다.
- [ ] **Step 5: 확인** — 전체 테스트 PASS
- [ ] **Step 6: Commit** — `feat: parse and pseudonymise ssh and web log lines`

---

### Task 6: 정리 스크립트 실행부

**Files:**
- Modify: `server/sanitize.py`
- Test: `tests/test_sanitize_cli.py`

**Interfaces:**
- Consumes: Task 5의 함수, Task 4의 `load_events`
- Produces: `main(argv: list[str], out, err, key: bytes | None = None, tz=None) -> int`

```
python3 - --ssh-log FILE [FILE ...] --web-log FILE [FILE ...] (--service-prefix /p)... | --no-service-prefix [--check]
```

종료 코드: 0 정상 · 2 인자·파일·권한·Python 버전 문제 · 3 해석률 95% 미만 또는 해석할 줄이 없음. 0이 아니면 표준 출력은 비어 있다.

- [ ] **Step 1: 실패하는 테스트 작성**

| 테스트 | 확인할 것 |
|---|---|
| `test_nothing_personal_survives` | 아래 설명 |
| `test_output_loads_in_detector` | 결과 파일을 `load_events`로 읽을 수 있고 이벤트 수와 `eventID`(중복 없음)가 맞다 |
| `test_same_ip_links_ssh_and_web` | 두 로그의 같은 IP → 같은 `src`. 두 번 실행하면 값이 다르다(key를 주지 않을 때) |
| `test_known_source_found_later_in_log` | 키 로그인 성공이 로그 끝에 있어도 앞선 이벤트의 `src_known`이 `True` |
| `test_gz_and_rotation_order` | `.gz`를 읽고, 여러 파일은 수정 시각이 오래된 것부터 읽는다 |
| `test_low_parse_rate_stops_without_output` | 한쪽만 94%여도 코드 3, 출력 없음, stderr에는 비율과 개수만 있다. 95%면 통과 |
| `test_no_relevant_lines_stops` | sshd 줄이 하나도 없으면 코드 3 |
| `test_unreadable_file_stops` | 없는 파일과 권한 없는 파일(`open`을 `PermissionError`로 바꿔치기) → 코드 2, 권한을 올리는 방법을 실행하지 않는다 |
| `test_prefix_choice_is_required` | `--web-log`가 있는데 접두사 선택이 없으면 코드 2 |
| `test_check_prints_counts_only` | 파일 수, 줄 수, 해석률만 나온다. 아래 표식이 하나도 없다 |
| `test_check_reports_private_source_share` | 사설 IP(실행 중에 만든 문자열)가 웹 요청의 3/4이면 `private_src=75.0%` |
| `test_undecodable_bytes_do_not_crash` | 잘못된 UTF-8 바이트가 있어도 끝까지 읽고 출력은 ASCII다 |

`test_nothing_personal_survives`는 표식(canary)을 넣은 가짜 로그를 쓴다: IPv4·IPv6 출발지, 개인 사용자 이름, 사용자 이름 칸의 비밀번호, 접두사 아래 닉네임, 쿼리의 토큰, Referer 주소, 경로의 UUID·이메일·긴 토큰·전화번호 길이의 숫자, UA의 이메일, nginx의 `$remote_user`, 해석 못 한 줄의 문장, 호스트 이름, 키 지문. 정상 실행, `--check`, 해석률 실패의 표준 출력과 표준 오류 **모두**에 표식이 하나도 없어야 한다.

- [ ] **Step 2: 실패 확인** — `main`이 없다는 오류
- [ ] **Step 3: 구현**
  - 첫 번째 읽기: 로그 종류별 해석률, 키 인증 성공 IP, 사설 IP 비율. 두 번째 읽기: 새 `SshReader`로 다시 읽으며 한 줄씩 쓴다. SSH 파일을 먼저, 웹 파일을 나중에 읽는다.
  - 해석률 = `PARSED ÷ (PARSED + UNKNOWN)`. 빈 줄은 세지 않는다.
  - `--check` 출력 형식: `ssh files=2 lines=1234 relevant=1200 parsed=99.8% private_src=0.0%` (웹도 같은 형식)
  - 사설 IP 판단에 `ip.is_private`를 쓰지 않는다. 문서용 대역도 `True`가 된다. `ipaddress.ip_network((10 << 24, 8))`처럼 숫자로 만든 사설 대역 3개와 `fc00::/7`, `is_loopback`으로 판단한다.
  - 파일은 바이너리로 열어 `errors="replace"`로 읽고 `json.dumps(..., ensure_ascii=True)`로 쓴다. 마지막 줄은 `{"end": true, "events": N}`이다.
  - 키는 `secrets.token_bytes(32)`이고 출력하지 않는다. `os.nice(10)`은 있을 때만 부른다. 예외의 원문(로그 내용이 섞일 수 있다)은 출력하지 않고 종류 이름만 적는다.
- [ ] **Step 4: 표준 입력으로 실행되는지 확인** — `subprocess.run([sys.executable, "-", "--check", ...], stdin=파일)` 테스트를 추가하고 전체 테스트 PASS
- [ ] **Step 5: Commit** — `feat: sanitize logs on the server in two passes without storing anything`

---

### Task 7: 규칙 8개

**Files:**
- Create: `rules/server/custom/*.yml` 8개, `rules/server/custom/base/*.yml` 4개
- Test: `tests/test_server_custom_rules.py`

**Interfaces:**
- Consumes: `load_server_rules`, `run_server_detection`
- Produces: 아래 파일 이름과 `name`(파일 이름과 같다)

| 파일 | 종류 | 조건 | level |
|---|---|---|---|
| `base/ssh_failure` | 이벤트 | `outcome: failure` | - |
| `base/ssh_failure_common_name` | 이벤트 | `outcome: failure`, `user`가 `<other>`가 아님 | - |
| `base/web_not_found` | 이벤트 | `sc-status: 404` | - |
| `base/ssh_failures_before_login` | event_count | `ssh_failure`, `src`, 1h, gte 5 | - |
| `ssh_brute_force` | event_count | `ssh_failure`, `src`, 5m, gte 20 | medium |
| `ssh_many_usernames` | value_count | `ssh_failure_common_name`, `src`, 10m, `user` gte 5 | medium |
| `ssh_password_login` | 이벤트 | `outcome: success`, `method`: `password` 또는 `keyboard-interactive` | medium |
| `ssh_login_after_failures` | temporal_ordered | `ssh_failures_before_login` → `ssh_password_login`, `src`, 1h | high |
| `web_sensitive_path` | 이벤트 | 아래 경로 목록 | low |
| `web_sensitive_path_ok` | 이벤트 | 같은 목록, `sc-status: 200` | high |
| `web_scan` | value_count | `web_not_found`, `src`, 5m, `cs-uri-stem` gte 20 | medium |
| `web_scan_then_ssh` | temporal_ordered | `web_scan` → `ssh_failure`, `src`, 1h | medium |

경로 목록 (`cs-uri-stem|contains`): `/.env`, `/.git/`, `/.aws/`, `/.ssh/`, `/.svn/`, `/.htpasswd`, `/.DS_Store`, `/wp-login.php`, `/wp-config.php`, `/xmlrpc.php`, `/phpmyadmin`, `/phpinfo.php`, `/actuator/env`, `/actuator/heapdump`, `/server-status`, `/cgi-bin/`, `/vendor/phpunit/`, `/boaform/`, `/HNAP1`, `/id_rsa`, `/backup.sql`, `/dump.sql`, `/solr/admin`, `/manager/html`, `/telescope/requests`, `/etc/passwd`

- [ ] **Step 1: 실패하는 테스트 작성** — 원본 형태의 가짜 로그 줄 → `sanitize.main` → `load_events` → `run_server_detection`으로 처음부터 끝까지 확인한다. 도우미 `fired(ssh_lines, web_lines) -> set[str]`은 울린 규칙의 파일 이름을 돌려준다. 접두사는 `/api`다.

| 규칙 | 울려야 함 | 울리면 안 됨 |
|---|---|---|
| `ssh_brute_force` | 300초 안에 실패 20번 | 19번 · 20번이지만 301초에 걸침 · 두 출발지에 10번씩 |
| `ssh_many_usernames` | 600초 안에 흔한 이름 5개 | 4개 · 드문 이름 10개 · 5번째가 601초 |
| `ssh_password_login` | 비밀번호 성공, keyboard-interactive 성공 | 키 성공 |
| `ssh_login_after_failures` | 실패 5번 뒤 비밀번호 성공 | 실패 4번 뒤 성공 · 성공 뒤 실패 5번 · 실패 5번 뒤 키 성공 · 다른 출발지의 성공 |
| `web_sensitive_path` | `/.env` 404, `/api/.env` 404 | `/environment` · `/.well-known/security.txt` |
| `web_sensitive_path_ok` | `/.git/config` 200 | 같은 경로 403, 404, 301 |
| `web_scan` | 300초 안에 서로 다른 404 경로 20개 | 19개 · 같은 경로 50번 · `/api/` 아래 서로 다른 경로 50개 |
| `web_scan_then_ssh` | 스캔 뒤 3600초 안에 SSH 실패 | SSH 실패 뒤 스캔 · 다른 출발지 · 3601초 뒤 |

추가 테스트:
  - `test_exactly_eight_alerting_rules`: 거부 0개, 경보를 내는 규칙 8개, 등급이 표와 같다
  - `test_both_sensitive_path_rules_share_one_list`: 두 파일의 경로 목록이 같다
  - `test_normal_operation_is_quiet`: 키 로그인 3번, 정상 페이지·API 200 요청 100건, 404 3건 → 아무것도 울리지 않는다
- [ ] **Step 2: 실패 확인** — 규칙이 없어 FAIL
- [ ] **Step 3: 규칙 작성** — 기존 `rules/custom/*.yml`과 같은 형식(`id`는 새 UUID, `author: cloud-detection-lab`, `date: 2026-12-24`, `tags`, `falsepositives`). ATT&CK 태그: 무차별 대입 `t1110.001`, 여러 이름 `t1110.003`, 비밀번호 로그인 `t1078`, 실패 뒤 성공 `t1110`과 `t1078`, 경로·스캔 `t1595.003`, 스캔 뒤 SSH `t1595`와 `t1110`. `web_sensitive_path_ok`의 `falsepositives`에 모든 경로에 200을 주는 웹 화면을 적는다.
- [ ] **Step 4: 확인** — 전체 테스트 PASS
- [ ] **Step 5: Commit** — `feat: add eight ssh and web rules with thresholds fixed before seeing real logs`

---

### Task 8: SigmaHQ 서버 규칙

**Files:**
- Create: `rules/server/sigmahq/` (규칙 14개, `LICENSE`, `SOURCE`)
- Test: `tests/test_server_sigmahq.py`

**Interfaces:**
- Consumes: `load_server_rules`, `missing_fields`, `run_server_detection`

- [ ] **Step 1: 실패하는 테스트 작성**

```python
def test_snapshot_coverage_is_known():
    rules = load_server_rules(Path("rules/server/sigmahq"), "sigmahq")
    assert len(rules.events) + len(rules.rejected) == 14 == expected_count_from_source()
    assert len(rules.rejected) == 8 and all("keyword" in r.reason for r in rules.rejected)
    assert [r.path.stem for r in rules.events if not missing_fields(r)] == ["web_susp_useragents"]
```

`expected_count_from_source`는 `rules/server/sigmahq/SOURCE`의 `files:` 값을 읽는 이 테스트 파일의 도우미다.

`test_scanner_user_agent_fires`: UA `sqlmap/1.7`은 울리고 `Mozilla/5.0`은 울리지 않는다.
- [ ] **Step 2: 실패 확인**
- [ ] **Step 3: 규칙 복사** — `rules/sigmahq/SOURCE`에 적힌 커밋 `5ba74f214919cf937f1f1c37ea0044940913eca0`의 `rules/linux/builtin/sshd`(1개)와 `rules/web/webserver_generic`(13개)을 수정 없이 받는다. `SOURCE`는 기존 형식에 `path:`를 두 줄, `files: 14`로 적고 `LICENSE`는 `rules/sigmahq/LICENSE`를 복사한다.
- [ ] **Step 4: 확인** — 전체 테스트 PASS, 비밀 검사 0. IP에 걸리는 규칙이 있으면 규칙을 고치지 말고 멈춰 보고한다.
- [ ] **Step 5: Commit** — `feat: add the SigmaHQ sshd and webserver rules at the pinned commit`

---

### Task 9: 사람이 확인하는 도구

**Files:**
- Create: `cdl/server/review.py`
- Modify: `cdl/cli.py` (`"cdl.server.review"`)
- Test: `tests/test_server_review.py`

**Interfaces:**
- Consumes: `ServerAlert`, `load_events`, `data/server/alerts/custom.jsonl`
- Produces:

```python
SEED, LIMIT = 20261224, 100
VERDICTS = ("공격 시도", "정상", "모르겠음")

def sample_alerts(alerts: list[ServerAlert], limit: int = LIMIT, seed: int = SEED) -> list[ServerAlert]
def sample_missed(events: list[dict], alerts: list[ServerAlert], limit: int = LIMIT, seed: int = SEED) -> list[dict]
def write_csv(path: Path, header: list[str], rows: list[list[str]]) -> None
def render_review(alert_rows: list[dict], missed_rows: list[dict], totals: dict[str, int], reviewers: int) -> str
```

- `review-server --sample`: `data/server/review_alerts.csv`(`rule,level,src,src_known,start,end,events,examples,verdict,fallback_page`)와 `data/server/review_missed.csv`(`source,src,time,detail,verdict`)를 쓴다. `examples`는 경보 구간 안 같은 출발지의 서로 다른 사용자 이름이나 `메서드 경로 상태`를 5개까지 담는다.
- `review-server --score --reviewers N`: 집계 표를 화면에만 출력한다. README는 4단계에서 다룬다.

- [ ] **Step 1: 실패하는 테스트 작성**

| 테스트 | 확인할 것 |
|---|---|
| `test_all_alerts_when_under_limit` | 100건 → 100건 모두 |
| `test_large_sets_are_split_by_rule` | 규칙별 500·30·5건 → 65·30·5건 |
| `test_sampling_is_repeatable` | 두 번 실행한 결과가 같다 |
| `test_missed_excludes_alerted_periods` | SSH 실패와 웹 4xx만 뽑고, 같은 출발지의 경보 구간(시작·끝 포함)에 든 것은 뺀다 |
| `test_csv_cells_cannot_become_formulas` | `=1+1`, `+x`, `-x`, `@x`로 시작하는 칸 앞에 `'`를 붙인다 |
| `test_sample_does_not_overwrite` | 파일이 이미 있으면 코드 1, 내용 그대로 |
| `test_score_requires_every_verdict` | 빈칸이나 다른 말이 있으면 코드 1과 행 번호 |
| `test_score_table` | 공격 6·정상 2·모르겠음 2 → `75% (6/8)`, 모르겠음 2. 공격과 정상이 모두 0이면 `-` |
| `test_fallback_pages_are_counted` | `web_sensitive_path_ok`에서 `fallback_page`가 `y`인 수를 따로 적는다 |
| `test_score_prints_no_individual_data` | 출력에 `src` 값, 경로, 날짜가 없다. 확인한 사람 수와 "탐지율이 아님" 문장이 있다 |

- [ ] **Step 2: 실패 확인** — import 오류
- [ ] **Step 3: 구현** — 표본은 규칙마다 한 건씩 돌아가며 자리를 나누고(남은 규칙끼리 똑같이), 규칙 안에서는 `random.Random(seed)`로 뽑는다. CSV는 엑셀에서 한글이 보이도록 `encoding="utf-8-sig", newline=""`로 쓴다.
- [ ] **Step 4: 확인** — 전체 테스트 PASS
- [ ] **Step 5: Commit** — `feat: sample alerts for manual review and score the verdicts`

---

### Task 10: 실행 안내와 확인 기준

**Files:**
- Create: `docs/server-runbook.md`
- Test: `tests/test_server_runbook.py`

- [ ] **Step 1: 실패하는 테스트 작성** — `test_runbook_commands_parse`: 안내서의 `python -m cdl ...` 명령을 모두 `build_parser().parse_args`로 해석할 수 있다. `test_runbook_has_placeholders_only`: 접속 대상은 `<서버>`뿐이고 `scan_text` 결과가 비어 있다.
- [ ] **Step 2: 실패 확인** — 파일 없음
- [ ] **Step 3: 안내서 작성** — 순서대로 담는다.
  1. 시작 조건 체크리스트(설계 3절)와 "서버 명령은 사람이 실행한다"
  2. `--check` 실행. PowerShell 5.1은 `<`를 지원하지 않고 `>`는 파일 인코딩을 바꾸므로 `cmd /c`로 감싼다.

     ```powershell
     cmd /c "ssh <서버> python3 - --check --ssh-log <SSH 로그> --web-log <웹 로그> --service-prefix <접두사> < server\sanitize.py"
     ```
  3. 결과 읽는 법: 해석률 95% 미만이면 멈춘다. `private_src`가 높으면 웹 출발지가 실제 접속자가 아니므로 웹 규칙 결과를 쓰지 않는다. 권한이 없다고 나오면 서버 관리자와 방법을 정한다. 로그가 파일이 아니라 journald에만 있으면 아직 지원하지 않는다.
  4. 접두사 고르는 법: 닉네임이나 번호가 들어가는 서비스 경로는 모두 접두사로 준다. 짧은 닉네임은 자동으로 가려지지 않는다.
  5. 가져오기(`> data\server\events.jsonl`을 `cmd /c` 안에 넣는다), `detect-server` 두 번, 첫 결과 보관, `review-server --sample`, `--score`
  6. **확인 기준** (실제 로그를 보기 전에 정한 것)
     - 공격 시도: 없는 계정이나 흔한 이름으로 반복한 로그인, 서비스에 없는 민감한 경로 요청, 알려진 스캐너 UA
     - 정상: 운영자나 이용자의 행동으로 설명되는 것. `src_known`은 참고만 하고 이것만으로 정하지 않는다
     - 모르겠음: 남은 정보로 정할 수 없는 것
     - `fallback_page`: 없는 경로에도 200을 주는 화면이면 `y`
  7. 침입 흔적이나 열려 있는 민감한 경로를 찾으면 팀에 먼저 알리고, 고치기 전에는 관련 숫자를 공개하지 않는다
  8. 확인이 끝나거나 30일이 지나면 `data\server`를 지운다
- [ ] **Step 4: 전체 확인**
  - 전체 테스트 PASS, 비밀 검사 0
  - `python -m cdl evaluate-public` 뒤 `git diff --exit-code README.md results` → 차이 없음
  - 가짜 로그로 `sanitize → detect-server(custom, sigmahq) → review-server --sample → 판정 입력 → --score`를 임시 폴더에서 한 번 실행
- [ ] **Step 5: Commit** — `docs: add the server log runbook and review criteria`

---

## 설계와 대조

| 설계 | Task |
|---|---|
| 5.1 정리 스크립트, `--check`, 두 번 읽기, 지우는 항목 | 5, 6 |
| 5.2 이벤트 형식, 시각·반복·프로세스 이름 | 5 |
| 5.3 로그 종류 구분, 상관 규칙 3종과 연결, 경보 묶기 | 2, 3, 4 |
| 5.4 규칙 8개와 기준값, SigmaHQ 비교 | 7, 8 |
| 6 평가 1·2·4·5·6번 (3·7번은 실제 로그가 있는 4단계) | 7, 9, 10 |
| 7 보관·공개, IP 비밀 검사 | 1, 9, 10 |
| 3 시작 조건 | 10 (사람이 확인) |
