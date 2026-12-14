# dev-verify-core

[![CI](https://github.com/ryu-daehyun82/dev-verify-core/actions/workflows/ci.yml/badge.svg)](https://github.com/ryu-daehyun82/dev-verify-core/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11+-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**한국어** | [English](README.en.md)

개발 변경의 스냅샷, 요구사항, 동결 오라클, 검증 계획, 실행 증거와 승인을 연결하는
로컬 Python 코어다. SQLite·콘텐츠 주소 저장소(CAS), Python AST 분석, 범위 제한 검색,
Logic IR 시뮬레이션, pytest 실행기, CLI와 FastAPI 경계를 제공한다. 다른 프로젝트를
직접 import하지 않는 독립 패키지이며 `dev-verify-cli`와도 별개다.

## 왜 필요한가

모델에서 통과한 변경이 실제 어댑터에서는 실패하거나, 이전 파일의 시험 결과로 새 파일을
승인할 수 있다. 이 코어는 계획·오라클·후보·정책의 해시와 실제 관측을 연결하고,
근거가 모자라면 HOLD, 위반이 있으면 FAIL로 처리한다. 판단 이유와 설계 결정의 사후 결과도 보관한다.

## 설치

Python 3.11 이상, FTS5를 지원하는 SQLite가 필요하다. 저장소 루트에서:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .
pip install -e ".[dev]"
```

런타임 의존성은 Pydantic, FastAPI, Uvicorn이다. pytest 실행 검증에는 개발용 의존성과
검증 대상 코드의 의존성이 필요하다. 기본 AST 분석·검색·시뮬레이션에는 외부 모델 API가 필요 없다.

## 빠른 시작

```bash
python -m dev_verify_core.cli --help
mkdir -p out
python -m dev_verify_core.cli init-db out/verify.db
python -m dev_verify_core.cli demo-payment
```

`demo-payment`는 포함된 결제 예제로 중복 처리 결함의 반례, 모델은 통과하지만 실제 시험은
실패하는 어댑터, 정상 후보의 실행·승인·기준선 승격을 보여 준다. 결제 제공자는 로컬 스텁이고
데모의 principal은 예제용이다. 실제 결제나 외부 코딩 CLI를 호출하지 않는다.

소스 분석과 검색도 가능하다. 후보 경로는 별도 디렉터리로 지정하고 데이터베이스·CAS는
후보 밖에 둔다. 명령과 옵션은 `python -m dev_verify_core.cli snapshot --help` 및
`python -m dev_verify_core.cli rag-search --help`로 확인한다.

## 실제 제공 기능

- **스냅샷과 이해 그래프:** 파일 해시, 파싱 상태, Python 심벌·호출·import 그래프,
  FastAPI 경로 어댑터, 미해결 관계와 영향 범위. 정적 관계와 런타임 관측을 구분한다.
- **위험·계획·오라클:** 경로와 diff 사실에 따른 위험 하한, 필수 검사 보존,
  오라클 동결, 구현 후 위험 상승 시 기존 계획과 판정 무효화, 테스트 약화·허용 경로 검사.
- **검증:** 제한된 Logic IR의 결정적 시뮬레이션·유계 탐색, 실제 pytest/JUnit 실행,
  모델/실행 효과 추적 비교, PREFLIGHT와 RUNTIME의 PASS/FAIL/HOLD.
- **저장과 승인:** append-only 이벤트·결정, 멱등성, 예산, lease epoch, outbox/inbox,
  해시에 결합된 승인, 비교 후 갱신(CAS) 방식의 기준선 승격, 프로젝트별 접근 검사.
- **검색과 문맥:** 프로젝트·스냅샷·역할·외부 전송 범위를 SQL로 제한한 정확 일치·그래프·FTS5 검색,
  제공된 벡터를 이용한 선택 검색, 순위 결합, 상충 근거·기밀 패턴 검사, 토큰 예산이 있는 Context Pack.
  임베딩 생성 모델은 포함하지 않는다.
- **설계 결정:** 선택·이유·적용 조건을 개정별로 보존하고 관측 결과를 별도로 추가한다.
- **연결 경계:** `LocalPatchAdapter`와 선택적 `CodexCLIAdapter`, 기능 가용성 탐지,
  `dev_verify_core.api.create_app(db_path, cas_root)`로 생성하는 FastAPI 앱.

HTTP 쓰기 요청은 `Idempotency-Key`와 신뢰된 `X-Principal-Id`·`X-Principal-Roles`
헤더를 사용한다. 외부에 제공할 때 인증 프록시가 이 헤더를 검증·덮어써야 한다.
요청 본문의 reviewer/actor 표기나 저장소 내용은 권한을 만들지 않는다.

## 구조

| 경로 | 역할 |
|---|---|
| `service.py`, `api.py`, `cli.py` | 서비스 흐름과 외부 경계 |
| `models.py`, `canonical.py` | 도메인 모델, 엄격한 JSON·경로·해시 |
| `storage.py`, `schema_sqlite.sql` | SQLite 스키마, 원장·CAS·멱등성 |
| `understanding.py`, `rag.py` | 정적 그래프와 검색·Context Pack |
| `risk_and_plan.py`, `patch_guard.py`, `gate.py` | 위험, 계획, 패치·승인·상태 관리 |
| `logic_ir.py`, `runner.py` | 시뮬레이션, 어댑터와 실제 시험 실행 |
| `examples/payment_fixture/` | 로컬 결제 수직 예제와 독립 오라클 |
| `tests/`, `docs/ARCHITECTURE.md` | 회귀 시험과 AC01~28 개요 |

위 모듈 파일들은 `dev_verify_core/` 아래에 있다.

## 시험 방법과 결과

```bash
python -m pytest -q
```

2026-12-12, Python 3.11.17에서 **231 passed**.
시험은 저장·상태·승인·검색 범위·AST·패치 가드·Logic IR·API/CLI 및 결제 흐름을 포함한다.
HTTP 시험은 프로세스 내 TestClient를 사용한다. CI는 Python 3.11~3.14를 대상으로 설정했으며,
다른 버전과 GitHub Actions 실행은 로컬에서 검증하지 않았다.

## 한계

Python 정적 분석은 모든 동적 호출을 해석하지 않는다. Logic IR은 지원하는 문법과 탐색 한계
안에서만 동작하고, 미지원 의미나 한계 초과를 완전한 증명으로 처리하지 않는다.
후보는 복사한 작업공간에서 실행하지만 OS 샌드박스가 아니며 신뢰할 수 없는 코드의 안전을 보장하지 않는다.
CLI principal과 HTTP 헤더 자체는 사용자 인증이 아니다. SQLite/CAS 파일을 직접 변경할 수 있는
운영자를 방어하는 외부 신뢰 저장소도 아니다. 도구 탐지 성공은 실행 허가·서버 가동을 뜻하지 않는다.
로컬 스텁과 모의 코딩 CLI 시험은 외부 제공자 연결·운영 배포·성능 측정 결과가 아니다.
결제 데모는 예제가 포함된 소스 체크아웃의 편집 가능 설치를 기준으로 한다.

## 관련 프로젝트

| 저장소 | 설명 |
|---|---|
| [`dev-verify-cli`](https://github.com/ryu-daehyun82/dev-verify-cli) | Python 3.11 표준 라이브러리 기반 로컬 append-only 개발검증 CLI (별도 독립 패키지) |
| [`aica-orchestrator`](https://github.com/ryu-daehyun82/aica-orchestrator) | 서명 허가·예산 예약·멱등 추론 기반 AI 실행 통제 및 하이브리드 라우팅 커널 |
| [`llm-safety-guard`](https://github.com/ryu-daehyun82/llm-safety-guard) | 다층 LLM 방어 가드 · 불변 헌법 정책 엔진 · WriteGate · Context Trust Gate |
| [`hallucination-cure`](https://github.com/ryu-daehyun82/hallucination-cure) | 근거 기반 3치(`TRUE` / `FALSE` / `UNKNOWN`) 환각 검증 게이트 |

## 라이선스

[MIT](LICENSE). Copyright (c) 2026 dany.
