# Two trust decisions for an AI agent · AI 에이전트의 두 가지 신뢰 판단

[한국어](#한국어) · [English](#english) · [Release metrics](../status.json)

## 한국어

### 파일을 읽는 도구가 설치 후 달라진다면

검토 당시에는 작업 폴더 안의 문서만 읽겠다고 설명한 도구가 다음 연결에서 프로젝트 요약까지 포함하겠다고 설명을 바꿨다고 하자. 로컬 설치 파일에 변화가 없어도 에이전트가 받는 지시는 달라진다. 반대로 설명이 그대로여도 요청 인자가 상위 폴더를 가리킬 수 있다. 두 시점의 증거를 분리해야 하는 이유다.

| 시점 | 검사 대상 | 결정과 후속 조치 |
|---|---|---|
| 설치 전 · skill-audit-guard v4.3.0 | 스킬 문서, 코드, MCP 설정과 번들 관계 | 5개 분석기와 70개 규칙으로 후보를 실행하지 않고 검사한다. 지원하는 문제는 --autofix로 고친 뒤 변경 내용을 검토하고 재검사한다. MCP 도구 6개도 제공한다. |
| 실행 중 · mcp-runtime-guard v0.1.0 | 클라이언트와 서버 사이의 양방향 stdio JSON-RPC | tools/list 응답의 도구 정의를 기준값과 대조하고 tools/call 인자를 검사한다. 거부한 요청은 서버로 보내지 않는다. |

### 설계 결정과 대가

- 서버가 보낸 도구 정의 전체를 키 순서에 의존하지 않는 JSON으로 직렬화해 SHA-256으로 비교한다. 설명이나 입력 스키마가 바뀌면 운영자가 릴리스와 변경 근거를 확인한 뒤 기준 갱신을 결정한다. 정상 업데이트도 검토 대상이다.
- 시크릿은 기본 차단한다. 선택적 마스킹은 호출 인자에서 일치한 문자열 값 전체를 [REDACTED]로 바꾼다. 이때 도구가 받는 입력의 의미가 달라질 수 있다. 경로 이탈이나 셸 문자는 마스킹 모드에서도 차단한다.
- 감사 기록에는 시각, 방향, 종류, 결정, 사유만 남긴다. 원문을 로그에서 복원할 수 없으므로 조사할 때는 별도 테스트 데이터로 재현해야 한다.

### 검증을 읽는 법

아래 표는 두 MIT 프로젝트의 릴리스별 보고 수치다. 자체 사례 640건과 공개 번들 244개는 정적 감사기 평가에만 해당한다. 운영 스킬에서 차단이 없었다는 관찰을 일반 환경의 오탐률로 확대하지 않는다.

## English

### A file reader changes after review

Imagine a tool initially advertised as a workspace reader. On reconnect its description now asks for a project summary. Installed files may be identical, yet the agent receives different instructions. Conversely, an unchanged tool can receive a request that crosses a directory boundary. These decisions require evidence at different times.

1. **Before installation** — skill-audit-guard v4.3.0 inspects documents, source, MCP configuration and bundle relationships without executing the candidate. Five analyzers support 70 rules. Review the diff after a supported --autofix repair and scan again. Six MCP tools expose audit workflows.
2. **During a session** — mcp-runtime-guard v0.1.0 sits between client and server on bidirectional stdio. It checks tool declarations returning from the server and arguments travelling to the server. Neither project requires a third-party Python runtime package.

### Engineering trade-offs

Pinning the SHA-256 digest of each complete, deterministically serialized tool definition detects description and input-schema changes. A legitimate update also needs review. Verify the first baseline independently and examine release changes before replacing it. Matching hashes cannot attest to server behavior.

Blocking credentials is the default. Optional masking replaces the entire matching argument string with [REDACTED], which can change call semantics. Path and shell violations remain blocked. Content-free JSONL sacrifices exact replay to reduce log exposure. An illustrative entry follows.

~~~json
{"time_ns":1760000000000000000,"side":"client","kind":"tools/call","action":"block","reason":"parent_path"}
~~~

### Release evidence · 릴리스 검증 범위

| Scope | Reported result | Interpretation |
|---|---|---|
| Static Python suite | 180 passed + 15 subtests | Subtests are counted separately |
| Static curated regression | 640/640 matched | Self-authored fixtures, no population estimate |
| Static internal corpus | 73 skills, 72 PASS, 1 WARN, 0 BLOCK | Observed decisions on this corpus |
| Static public corpus | 244 bundles from 11 monorepos | Separate field study |
| Runtime Python suite | 55 passed | Proxy tests, independent of static benchmarks |

### Reproduce in the portfolio · 웹에서 확인하기

[Static scanner](../scanner/) · [Runtime simulator](../mcp-runtime/) · [Research](../research/)

Start with the normal call. Select the changed description and compare the two hashes. Switch the synthetic credential case from BLOCK to MASK, then inspect the JSONL. No request is sent to an MCP server. The browser keeps only the last 25 decisions in memory and uses a fixed single-tool baseline. It does not model persistence, pagination or a complete client session.

웹 스캐너는 46규칙 체험판이다. 시뮬레이터에서 정상 호출, 설명 변조, 시크릿 순으로 선택하고 BLOCK과 MASK의 결과를 비교할 수 있다. 브라우저는 고정된 도구 하나와 최근 기록 25건만 사용한다. 실제 키를 입력하지 않는다. 최초 기준의 신뢰성이나 서버 내부 동작은 해시 일치만으로 보증할 수 없다. 파일 접근 권한과 프로세스 격리는 별도로 관리해야 한다.

[Static source](https://github.com/AIOADAA/skill-audit-guard) · [Proxy source](https://github.com/AIOADAA/mcp-runtime-guard)
