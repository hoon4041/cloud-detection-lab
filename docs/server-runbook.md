# 서버 로그 탐지 실행 안내

설계: [운영 서버 로그 탐지 설계](superpowers/specs/2026-12-23-server-log-detection-design.md)

이 저장소는 공개다. 여기에 실제 서버 주소, 로그 위치, 서비스 이름을 적지 않는다. `<...>`는 실행할 때 바꿔 넣는 자리다.

## 0. 시작하기 전에

아래가 모두 끝나야 실제 로그를 가져온다. **서버에 접속하는 명령은 사람이 직접 실행한다.** AI 코딩 도구에 접속 키를 주거나 대신 실행하게 하지 않는다.

- [ ] 팀원에게 목적, 가져오는 항목, 보관 기간(최대 30일), 공개 범위(집계 숫자만)를 알리고 동의를 받았다
- [ ] 접속 IP를 보안 분석에 쓰는 것이 서비스의 개인정보 문서와 맞는지 팀에서 확인했다
- [ ] 서버 이용 약관과 내 접속 권한에 문제가 없다
- [ ] 규칙과 확인 기준이 커밋되어 있고, 로그를 보기 전의 커밋 번호를 적어 두었다

## 1. 점검만 하기

로그 내용은 나오지 않고 개수만 나온다. PowerShell은 `<`를 지원하지 않고 `>`로 저장하면 글자 형식이 바뀌므로 `cmd /c`로 감싼다.

```powershell
cmd /c "ssh <서버> python3 - --check --ssh-log <SSH로그> --web-log <웹로그> --service-prefix <접두사> < server\sanitize.py"
```

```
ssh files=2 lines=1234 relevant=1200 parsed=99.8% private_src=0.0% top_src=31.5%
web files=2 lines=5678 relevant=5678 parsed=100.0% private_src=0.0% top_src=4.2%
```

- **parsed**가 95%보다 낮으면 멈춘다. 로그 형식이 다르다는 뜻이므로 스크립트를 먼저 고친다.
- **private_src**(사설 주소의 비율)나 **top_src**(가장 많이 나온 주소 하나의 비율)가 웹에서 100%에 가까우면 앞단 프록시나 컨테이너 때문에 실제 접속자의 IP가 안 보이는 것이다. 서로 다른 사람이 한 출발지로 묶이므로 웹 규칙의 결과를 쓰지 않는다.
- `cannot read ...: PermissionError`가 나오면 서버 관리자와 읽는 방법을 정한다. 스크립트는 스스로 권한을 올리지 않는다.
- SSH 로그가 파일로 없고 journald에만 있는 서버는 아직 지원하지 않는다.
- 순환된 로그는 `<로그>*`처럼 한꺼번에 줄 수 있다. `.gz`도 읽는다.

### 접두사 고르기

닉네임, 번호, 코드가 들어가는 서비스 경로는 **모두** 접두사로 준다. 여러 개면 `--service-prefix`를 반복한다. 그 아래 경로는 `/접두사/*`로 줄어든다. 예외로 `.env`, `.git`, `..`처럼 정해 둔 공격 흔적의 이름만 `/접두사/*/.git/*`처럼 남긴다.

접두사로 주지 않은 경로에서는 UUID, 이메일, IP, 긴 숫자, 난수, 한글처럼 영어가 아닌 글자만 자동으로 가린다. **영어로 된 짧은 닉네임은 가려지지 않는다.** 경로에 개인정보가 전혀 없다고 확인했을 때만 `--no-service-prefix`를 쓴다.

## 2. 가져오기

```powershell
New-Item -ItemType Directory -Force data\server
```

```powershell
cmd /c "ssh <서버> python3 - --ssh-log <SSH로그> --web-log <웹로그> --service-prefix <접두사> < server\sanitize.py > data\server\events.jsonl"
```

가져온 뒤 파일을 열어 개인정보가 보이지 않는지 확인한다. 보이면 파일을 지우고 접두사를 고쳐 다시 가져온다. 전송이 중간에 끊긴 파일은 다음 단계에서 거부된다.

## 3. 탐지

```powershell
.venv\Scripts\python -m cdl detect-server --ruleset custom
```

```powershell
.venv\Scripts\python -m cdl detect-server --ruleset sigmahq
```

첫 결과는 그대로 보관한다. 규칙을 고치면 고치기 전과 후를 나란히 적는다.

```powershell
Copy-Item -Recurse data\server\alerts data\server\alerts_first
```

등급이 `high`인 경보(`SSH password login after repeated failures`, `Sensitive path answered with 200`)를 가장 먼저 본다. 침입 흔적이나 열려 있는 파일이면 7번으로 간다.

## 4. 사람이 확인하기

```powershell
.venv\Scripts\python -m cdl review-server --sample
```

`data\server\review_alerts.csv`와 `data\server\review_missed.csv`의 `verdict` 칸을 모두 채운다. 엑셀로 열어도 된다.

### 확인 기준 (실제 로그를 보기 전에 정함)

- **공격 시도**: 없는 계정이나 흔한 이름으로 되풀이한 로그인, 서비스에 없는 민감한 경로 요청, 알려진 스캐너의 User-Agent. 성공했는지는 상관없다.
- **정상**: 운영자나 이용자, 검색 엔진의 행동으로 설명된다. `src_known`(키로 로그인한 적이 있는 출발지)은 참고만 하고, 이것만으로 정상이라고 하지 않는다.
- **모르겠음**: 남은 정보로는 정할 수 없다. 억지로 고르지 않는다.
- `fallback_page` 칸: 없는 경로에도 200을 주는 화면 때문에 울렸으면 `y`를 적는다.

기준을 바꾸고 싶으면 바꾼 이유와 시점을 결과에 함께 적는다.

## 5. 집계

```powershell
.venv\Scripts\python -m cdl review-server --score --reviewers 1
```

규칙별 숫자만 화면에 나온다. 공개하는 것은 기간의 길이, 이벤트 수, 이 표뿐이다. 출발지, 경로, 정확한 날짜는 공개하지 않는다.

SigmaHQ 규칙은 14개 중 1개만 울릴 수 있으므로(설계 5.4절) 경보 수를 비교해 어느 쪽이 낫다고 적지 않는다.

## 6. 지우기

확인이 끝나거나 가져온 지 30일이 지나면 로그와 확인 파일을 모두 지운다. 되돌릴 수 없으므로 집계 결과를 옮겨 적은 뒤에 한다.

```powershell
Remove-Item -Recurse -Confirm data\server
```

## 7. 문제를 찾았을 때

로그인에 성공한 공격이나 열려 있는 민감한 파일을 찾으면 **팀에 먼저 알리고 고친다.** 고치기 전에는 그 사실을 짐작할 수 있는 숫자도 공개하지 않는다. 출발지 IP는 되돌릴 수 없게 바뀌어 있으므로, 차단이 필요하면 서버의 원본 로그에서 같은 시각을 찾는다.
