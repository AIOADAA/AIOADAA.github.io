(function () {
  "use strict";

  function readSavedLang() {
    try {
      const saved = localStorage.getItem("dohyeon_lang");
      return saved === "ko" || saved === "en" ? saved : "en";
    } catch {
      return "en";
    }
  }

  function saveLang(next) {
    try {
      localStorage.setItem("dohyeon_lang", next);
    } catch {}
  }

  let lang = readSavedLang();
  let currentTab = "sag";

  const SNIPPETS = {
    sag: `$ skill-audit-guard audit ./untrusted-skill --format json
{
  "scanner": "skill-audit-guard v4.8.0",
  "rules": 74,
  "mode": "static-only, offline, non-executing",
  "verdict": "BLOCK",
  "checks": ["python_ast", "ast_taint_csu", "shell_and_js", "mcp_scanner", "bundle_graph"],
  "autofix": "--autofix --dry-run --format diff"
}

# Test & benchmark verification
# 405 passed + 15 subtests · Wave 6 Hardened · Ruff 0 errors · 0/83 skills BLOCK`,
    mrg: `$ mcp-runtime-guard wrap --mode block --server "python server.py"
[GUARD] policy: sha256 tool-schema pinning ENABLED
[GUARD] request/response secret masking ENABLED
[BLOCK] tools/call -> path traversal (../../.env)
[BLOCK] tools/list -> tool description drift detected (sha256 mismatch)
[ALLOW] tools/call -> ./workspace/notes.md

# Verification: 287 passed (112 subtests), 3 xfailed · 85/85 bench (55/55 deny, 0/30 FP)
# v0.6.0 Wave 6 HTTP/SSE guard · p50 0.07ms · 0 runtime deps`,
    abl: `$ python scripts/run_study.py   # 8 flagship repos · 884,082 stars · 1,340 units
[COMPARE] v4.3.0 baseline  ->  v4.4.0 calibrated (identical commit SHAs)
  security_findings : 2,010  ->  1,966  (-44, -2.2%)
  sec_block_units   :   208  ->    199  (15.5% -> 14.9%, -4.3%)
  hardcoded_secret  :    99  ->     55  (-44, -44.4% | units 32 -> 18)
  ssrf_test_fixture : BLOCK  ->   WARN  (no false-blocking unit tests)
  true_pos_retained :   4/4  ->    4/4  (100% recall on reviewed patterns)

[LONGITUDINAL] v4.3.0 -> v4.7.0 closed-loop calibration + v4.8.0 clean-room holdout
  sec_findings_v470 : 1,951  ->  1,238  (-36.5% | BLOCK units 208 -> 159, -23.6%)
  blind_proxy_eval  : 3,600 judgments (v4.6 n=600 kappa=0.6113; v4.7 n=600 bin=0.6643)
  holdout100_v24    : pairs 5/50 -> 8/50 (TP 18->21, FP 13->13, 0 added FP, FPR 26.0%)`,
  };

  // Keep the snapshot available under connect-src 'none'. Tests compare it with data/summary.json.
  const REPOS = [
    { repo: "obra/superpowers", stars: 341057, units_scanned: 15, sec_pass_count: 10, sec_block_count: 3 },
    { repo: "anthropics/skills", stars: 210024, units_scanned: 20, sec_pass_count: 8, sec_block_count: 7 },
    { repo: "modelcontextprotocol/servers", stars: 93021, units_scanned: 18, sec_pass_count: 8, sec_block_count: 10 },
    { repo: "ComposioHQ/awesome-claude-skills", stars: 81947, units_scanned: 400, units_capped: true, sec_pass_count: 391, sec_block_count: 6 },
    { repo: "wshobson/agents", stars: 43967, units_scanned: 186, sec_pass_count: 130, sec_block_count: 53 },
    { repo: "github/awesome-copilot", stars: 42284, units_scanned: 400, units_capped: true, sec_pass_count: 302, sec_block_count: 79 },
    { repo: "PatrickJS/awesome-cursorrules", stars: 41259, units_scanned: 257, sec_pass_count: 238, sec_block_count: 19 },
    { repo: "openai/skills", stars: 30523, units_scanned: 44, sec_pass_count: 5, sec_block_count: 22 },
  ];

  const I18N = {
    en: {
      ctaShield: "Try Claude Shield ↗",
      shieldDemo: "Try Simulator ↗",
      caseStudy: "Case study: Static vs. runtime MCP checks →",
      p12Title: "claude-code-mcp-shield",
      p12Tag: "CLAUDE CODE HOOK · MIT · v1.3.0",
      p12Desc: "Offline PreToolUse and PostToolUse hooks (<5ms) enforce three built-in team policies: strict-enterprise, startup-balanced and ci-readonly. The zero-dependency auditor generates an executive HTML security report with inline CSS, escapes untrusted text to prevent XSS and redacts detected secrets. The composite GitHub Action exports SARIF 2.1.0.",
      p12Meta: "118/118 Tests passed · CI 3/3",
      p13Tag: "MCP RESEARCH · v0.3.0",
      p13Title: "mcp-sec-coscientist",
      p13Desc: "Runs an offline hypothesis, experiment and verification loop with no external runtime dependencies, plus strict-allowlist trace replay (replay-eval). Exports SARIF 2.1.0, Markdown and JSON. Optional Nebius and Upstage adapters receive only aggregate counts.",
      p13Results: "live-bench (40 synthetic cases): F1 1.0000. With no retuning, holdout-eval (30 synthetic cases): F1 0.7333 [Wilson 95% CI 0.5324–0.8691]. TP 11 · FP 4 · TN 11 · FN 4. The failure taxonomy covers all eight errors. The authors knew the rules when writing the cases, so the evaluation was not independently blinded.",
      p13Meta: "76/76 Tests passed · CI 6/6 · Ubuntu/Windows × Python 3.11/3.12/3.13",
      btnLang: "KR",
      btnCopy: "Copy snippet",
      btnCopied: "Copied",
      navResearch: "Research",
      navArch: "Architecture",
      navTools: "Tools",
      navAblation: "Ablation",
      navTimeline: "Timeline",
      navCtf: "Offensive & CTF",
      navAbout: "About",
      eyebrow: "INFOSEC RESEARCHER // CHOSUN UNIVERSITY · @AIOADAA",
      heroTitle: 'dohyeon2233 — <span>AI Agent &amp; MCP</span> Security.',
      heroLead:
        '<strong>Dohyeon Kim</strong> · B.S. student in <strong>Dept. of Information Security, Chosun University</strong>. Building reproducible static &amp; runtime security tooling, running empirical measurements on open-source agent ecosystems, and practicing offensive vulnerability analysis.',
      ctaStudy: "Empirical Study 2027 ↗",
      ctaScanner: "Try Static Scanner ↗",
      ctaRuntime: "Try MCP Guard ↗",
      ctaContact: "Contact & Bio",
      kpi1: "Combined GitHub stars sampled across 8 public repos (1,340 units · 4,308 files)",
      kpi2: "8 public repos: sag v4.8 (405+15) · mrg v0.6 (287+112) · aak v2.2 (178) · bench v2.4 (291+9) · action (132) · sgc v1.1 (234) · inspector (84) · Dual-Key 220 defects",
      kpi3: "hardcoded-secret matches fell 99→55 in v4.4.0 (4/4 reviewed patterns retained)",
      kpi4: "Gwangju InfoSec Center Director's Award (Honam Hackathon · Team 0xDEADBEEF)",
      termTitle: "Interactive Verification Console",
      termSub: "Inspect exact reproducible CLI outputs from the live MIT repositories.",
      archTitle: "2-Tier Verification & 5-Model Consensus Architecture",
      archSub: "Deterministic zero-token policy gates sit above isolated verification sandboxes and a 5-family cross-check panel.",
      archT1Tag: "TIER 1 · DETERMINISTIC POLICY & VERIFICATION COORDINATOR",
      archT1Title: "Static AST Gate · Runtime JSON-RPC Proxy · Zero-Token Evidence Critic",
      archT1Desc: "Enforces fail-closed SHA-256 manifest locks, secret-leak scrubbing, and reproducible exit gates before any agent or tool output is accepted.",
      archB1Tag: "TIER 2A · ISOLATED SANDBOX",
      archB1Title: "Ephemeral --network none Lab",
      archB1Desc: "Read-only container verification for cryptography, TLS 1.3 DFIR, and static analysis backed by 11 reusable playbooks.",
      archB2Tag: "TIER 2B · 5-MODEL CONSENSUS",
      archB2Title: "Cross-Family Blind Triage Panel",
      archB2Desc: "5 independent model families concurrently cross-check static alerts and holdout cases (3,600 blind proxy judgments).",
      archB3Tag: "TIER 2C · 24/7 OSS TELEMETRY",
      archB3Title: "Continuous CVE & Drift Radar",
      archB3Desc: "Automated daily static regression scans across 12 public MCP packages with YARA, Sigma, and SARIF 2.1.0 validation.",
      archB4Tag: "TIER 2D · REPRODUCIBLE CI",
      archB4Title: "Multi-OS Release & Quality Gate",
      archB4Desc: "1,620+ automated tests across Ubuntu and Windows (Python 3.11–3.13), 4-viewport WCAG AA checks, and strict CSP.",
      projectsTitle: "Security Research & Open-Source Tooling",
      projectsSub: "Pure security engineering — zero commercial product clutter.",
      p1Desc:
        "Purposive static-only audit of 1,340 units (4,308 files) across 8 flagship open-source repositories (884,082 stars). Documents empty-allowlist policy dominance (82.4%), qualitative n=30 failure modes, and a reproducible v4.3.0 → v4.4.0 ablation with full Threats to Validity.",
      p2Desc:
        "Zero-dependency offline static triage for AI agent skills, plugins, and MCP configs. 74 built-in rules plus v4.8.0 clean-room finite-set {C,S,U} local AST taint, executable-identifier spoof defense, and trusted-region directive checks; closed-loop v4.7.0 empirical FP calibration (-36.5% security findings, -23.6% BLOCK vs v4.3), SARIF 2.1.0, and a 6-tool MCP server.",
      p3Desc:
        "Bidirectional stdio JSON-RPC security proxy for Model Context Protocol servers. Enforces SHA-256 tool-schema rug-pull pinning, batch blocking, Unicode Cf/NFKC spoof defense, UNC/device & realpath symlink containment, v0.6.0 clean-room HTTP/1.1 POST framing/Origin/SSE stream-binding guard, and 85-case benchmark (55/55 deny · 0/30 FP).",
      p4Desc:
        "Hands-on offensive vulnerability analysis across web, crypto, forensics, and AI agent red-teaming. Recipient of the Gwangju Information Security Support Center Director's Award at the 2026 Honam Regional Information Security Hackathon.",
      p9Title: "mcp-soc-detection-rules",
      p9Desc:
        "Static and runtime detection rules (5 YARA, 6 Sigma) covering 4 real published MCP CVEs (CVE-2025-6514, CVE-2025-49596, CVE-2025-53109, CVE-2025-53110) and obfuscated indirect-prompt egress, with Elastic KQL, Splunk SPL, and Sentinel KQL query translations plus live pySigma and yara-python CI validation.",
      p10Title: "fastapi-devsecops-gate-demo",
      p10Desc:
        "FastAPI reference service hardened with non-root Docker (UID 100) and a 4-gate GitHub Actions CI/CD security pipeline (strict PEP 508/440 dependency pinning, AST SAST, secret scan, and OpenAPI==CycloneDX SBOM 1.2.0) with reproducible FAIL → PATCH → PASS evidence.",
      p11Title: "mcp-vuln-lab",
      p11Desc:
        "Eight zero-dependency Python modules: 5 vulnerable-vs-patched sandboxes for real MCP CVEs (CVE-2025-53110, CVE-2025-53109, CVE-2025-6514, CVE-2025-49596) and tool rug-pull poisoning, plus 3 defensive static guards for untrusted-URL egress (Lab 06), URL parser differentials (Lab 07), and JSON duplicate-key signature envelopes (Lab 08), with WRITEUP_KR.md guides and Ubuntu Linux CI (--strict-symlink, $GITHUB_STEP_SUMMARY).",
      ablTitle: "Empirical Corpus & v4.3.0 → v4.4.0 Ablation",
      ablSub: "Same 8 repositories, identical commit SHAs, 1,340 units, 4,308 files. Zero third-party code executed.",
      tblHead: "8 Flagship Repositories (v4.4.0 Security-Signal View)",
      barsHead: "FP-Calibration Impact (v4.3.0 → v4.4.0)",
      barPolicy: "Policy/Hygiene share (empty allowlist)",
      barDefaultBlock: "Default policy BLOCK units",
      barSec430: "Security-signal BLOCK (v4.3.0)",
      barSec440: "Security-signal BLOCK (v4.4.0)",
      barSecret: "hardcoded-secret matches (99→55)",
      barRetention: "Reviewed pattern retention (BLOCK)",
      rigorNote:
        '<strong>Methodological rigor:</strong> Two large collections (<code>ComposioHQ/awesome-claude-skills</code>, <code>github/awesome-copilot</code>) were capped at 400 units each. The 82.4% policy/hygiene share reflects an empty domain allowlist rather than a false-positive rate. The n=30 manual review is qualitative and does not generalize to corpus-wide precision/recall. <code>mcp-runtime-guard v0.6.0</code> was evaluated separately (287 passed + 112 subtests + 85-case synthetic adversarial benchmark: 55/55 deny, 0/30 false blocks, plus HTTP/1.1 &amp; SSE transport guards), not in this static snapshot. Multi-model blind triage (3,600 judgments) is LLM-assisted proxy triage, not human ground truth.',
      tlTitle: "Milestones & Awards",
      tlSub: "Year-by-year log of verified research releases, open-source tooling, and competition awards.",
      tl1Title: "Empirical Study 2027, Paper Draft V2 & skill-audit-guard v4.8.0",
      tl1Desc:
        "Static-only audit of 8 flagship public repositories (884,082 stars · 1,340 units · 4,308 files) with 4-release FP calibration (-36.5% security findings, -23.6% BLOCK vs v4.3), 3,600 blind 3-model proxy judgments, clean-room {C,S,U} AST taint, and 405+15 tests.",
      tl2Title: "mcp-runtime-guard v0.6.0 & agent-audit-kit v2.2.0",
      tl2Desc:
        "Bidirectional stdio JSON-RPC & HTTP/1.1 POST/Origin/SSE stream-binding guard (287 passed + 112 subtests, 85/85 adversarial bench: 55/55 deny, 0/30 FP) plus OWASP ASI01–ASI10 virtual archive containment (178 tests; blind holdout100_v24 matched pairs 5/50 → 8/50).",
      tlCertTitle: "Google AI Professional Certificate (8/8 Courses)",
      tlCertDesc:
        "Completed all 8 courses covering AI Fundamentals, Brainstorming & Planning, Research & Insights, Writing & Communicating, Content Creation, Data Analysis, and App Building & Deployment (Coursera · MOEL Korea, 2026-12-27).",
      tlCertVerify: "Verify Professional Certificate (T7JMMKEERCW2) ↗",
      tlCredlyBadge: "Credly Digital Badge ↗",
      tlCertDrawer: "View all 8 verified Coursera course certificates",
      tlDaconTag: "TRAINING · DACON",
      tlDaconTitle: "2026 Honam InfoSec Hackathon Pre-Training (3/3 Certificates)",
      tlDaconDesc:
        "Completed all 3 official DACON pre-training tracks for the 2026 Honam Regional Information Security Hackathon: CTF Pre-Training (Web, System, Forensics, Reversing, Crypto), Agentic AI Basics (Beginner), and Agentic AI Basics (Intermediate) · Team 0xDEADBEEF (2026-12-01).",
      tl3Title: "Gwangju InfoSec Center Director's Award (광주정보보호지원센터장상)",
      tl3Desc:
        "2026 Honam Regional Information Security Hackathon (2026 호남지역 정보보호 해커톤 대회) · Team 0xDEADBEEF, Chosun University (2026-11-07).",
      aboutTitle: "Profile & Contact",
      aboutSub: "Open to security research grants, vulnerability disclosure collaborations, and InfoSec engineering roles.",
      about1Label: "IDENTITY & EDUCATION",
      about1Desc:
        'Handle: <code>dohyeon2233</code> · GitHub: <code>@AIOADAA</code><br/>B.S. Student, Dept. of Information Security, Chosun University (조선대학교 정보보안전공)',
      about2Label: "VERIFIED AWARD",
      about2Desc:
        '2026 Honam Regional Information Security Hackathon (2026 호남지역 정보보호 해커톤 대회)<br/>Team <code>0xDEADBEEF</code> · 2026-11-07',
      about3Label: "CONTACT",
      about3Desc:
        'GitHub: <a href="https://github.com/AIOADAA" target="_blank" rel="noopener noreferrer">github.com/AIOADAA</a><br/>Research focus: AI Agent Security · MCP Supply Chain · Static/Runtime Analysis · CTF',
    },
    ko: {
      ctaShield: "Claude Shield 체험 ↗",
      shieldDemo: "시뮬레이터 체험 ↗",
      caseStudy: "사례 연구: MCP 정적 분석과 런타임 검사 →",
      p12Title: "claude-code-mcp-shield",
      p12Tag: "CLAUDE CODE 훅 · MIT · v1.3.0",
      p12Desc: "오프라인 PreToolUse·PostToolUse 훅(<5ms)에 팀 정책 프리셋 3종(strict-enterprise, startup-balanced, ci-readonly)을 적용할 수 있습니다. 외부 의존성 없이 인라인 CSS를 담은 경영진용 HTML 보안 감사 보고서를 생성합니다. XSS를 막기 위해 입력값을 이스케이프하고 탐지한 비밀정보를 가립니다. 복합 GitHub Action은 SARIF 2.1.0을 출력합니다.",
      p12Meta: "테스트 118/118 통과 · CI 3/3",
      p13Tag: "MCP 연구 · v0.3.0",
      p13Title: "mcp-sec-coscientist",
      p13Desc: "외부 런타임 의존성 없이 오프라인에서 가설 수립, 실험, 검증을 반복하고, 엄격 허용목록 기반 트레이스 리플레이(replay-eval)를 수행합니다. 보고서는 SARIF 2.1.0, Markdown, JSON으로 저장합니다. 선택 사항인 Nebius·Upstage 어댑터에는 집계 수치만 전송합니다.",
      p13Results: "live-bench(합성 사례 40건): F1 1.0000. 규칙을 조정하지 않고 평가한 holdout-eval(합성 사례 30건): F1 0.7333 [Wilson 95% CI 0.5324–0.8691]. TP 11 · FP 4 · TN 11 · FN 4. 오판 8건을 모두 유형별로 기록했습니다. 작성자가 규칙을 아는 상태에서 사례를 만들었으므로 독립적인 블라인드 평가로 볼 수 없습니다.",
      p13Meta: "테스트 76/76 통과 · CI 6/6 · Ubuntu/Windows × Python 3.11/3.12/3.13",
      btnLang: "EN",
      btnCopy: "코드 복사",
      btnCopied: "복사됨",
      navResearch: "연구 콘솔",
      navArch: "아키텍처",
      navTools: "보안 도구",
      navAblation: "절제 실험",
      navTimeline: "연혁·수상",
      navCtf: "해킹·CTF",
      navAbout: "프로필",
      eyebrow: "INFOSEC RESEARCHER // CHOSUN UNIVERSITY · @AIOADAA",
      heroTitle: 'dohyeon2233 — <span>AI 에이전트 보안</span> 연구 &amp; 도구.',
      heroLead:
        '<strong>김도현 (Dohyeon Kim)</strong> · <strong>조선대학교 정보보안전공</strong>. 판매·상업 페이지를 완전히 분리한 순수 보안 연구 포트폴리오입니다. 정적·런타임 방어 도구 개발, 공개 생태계 실측 연구, 취약점 분석/CTF 활동을 기록합니다.',
      ctaStudy: "2027 실증 연구 ↗",
      ctaScanner: "정적 스캐너 체험 ↗",
      ctaRuntime: "MCP 런타임 가드 ↗",
      ctaContact: "프로필·연락처",
      kpi1: "공개 저장소 8곳 총 스타 수 (1,340유닛 · 4,308파일 정적 분석)",
      kpi2: "8개 공개 저장소: sag v4.8 (405+15) · mrg v0.6 (287+112) · aak v2.2 (178) · bench v2.4 (291+9) · action (132) · sgc v1.1 (234) · inspector (84) · Dual-Key 220건 수정",
      kpi3: "v4.4.0 hardcoded-secret 탐지 99→55건 감소 (핵심 패턴 4/4 유지)",
      kpi4: "2026 호남지역 정보보호 해커톤 광주정보보호지원센터장상 (Team 0xDEADBEEF)",
      termTitle: "실측 검증 콘솔",
      termSub: "실제 공개 저장소 CLI 실행·검증 출력을 그대로 확인할 수 있습니다.",
      archTitle: "2단 자율 검증 & 5-모델 교차 합의 아키텍처",
      archSub: "결정론적 0토큰 정책 게이트 아래 격리 검증 샌드박스와 5종 이종 모델 교차 검증 패널을 배치한 트리 구조입니다.",
      archT1Tag: "TIER 1 · 결정론적 정책 & 검증 코디네이터",
      archT1Title: "정적 AST 게이트 · 런타임 JSON-RPC 프록시 · 0토큰 증빙 비평기",
      archT1Desc: "모든 에이전트·도구 출력을 승인하기 전 SHA-256 매니페스트 잠금, 시크릿 유출 차단, 재현 가능한 테스트 종료 코드를 강제합니다.",
      archB1Tag: "TIER 2A · 격리 샌드박스",
      archB1Title: "일회용 --network none 검증 랩",
      archB1Desc: "외부 통신이 차단된 읽기 전용 컨테이너에서 암호학·TLS 1.3 포렌식·정적 분석을 검증하고 재사용 플레이북 11종을 축적합니다.",
      archB2Tag: "TIER 2B · 5-모델 교차 합의",
      archB2Title: "이종 5대 모델 블라인드 판정 패널",
      archB2Desc: "서로 다른 5개 모델 계열이 정적 탐지 시그널과 홀드아웃 케이스를 동시 교차 검증해 단일 모델 편향을 줄입니다(3,600건 판정).",
      archB3Tag: "TIER 2C · 24시간 OSS 레이더",
      archB3Title: "상시 CVE & 스키마 드리프트 관제",
      archB3Desc: "공개 MCP 패키지 12종 대상 일간 정적 회귀 스캔과 YARA·Sigma·SARIF 2.1.0 탐지 규칙 검증을 자동 수행합니다.",
      archB4Tag: "TIER 2D · 재현성 CI 게이트",
      archB4Title: "멀티 OS 릴리스 & 웹 품질 검증",
      archB4Desc: "Ubuntu·Windows(Python 3.11–3.13) 1,620+ 자동 테스트, 4개 해상도 WCAG AA 대비·넘침 검사, 엄격 CSP를 상시 강제합니다.",
      projectsTitle: "보안 연구 & 오픈소스 도구",
      projectsSub: "판매용 앱·외주 견적 없이 순수 보안·연구 결과물만 전시합니다.",
      p1Desc:
        "공개 오픈소스 저장소 8곳(총 884,082스타 · 1,340유닛 · 4,308파일)을 외부 코드 실행 없이 정적 스캔한 실측 연구입니다. 빈 허용목록 정책 비중(82.4%), 수동 검토 30건 실패 유형, v4.3.0 → v4.4.0 재현 절제 실험과 타당성 위협(Threats to Validity)을 투명하게 공개합니다.",
      p2Desc:
        "AI 에이전트 스킬·플러그인·MCP 설정을 오프라인·무의존성으로 정적 점검하는 오픈소스 스캐너입니다. 74개 규칙과 v4.8.0 유한집합 {C,S,U} 로컬 AST taint, 실행 식별자 스푸핑 방어, 신뢰 영역 지시문 검사를 지원하며 v4.7.0 오탐 보정(v4.3 대비 보안 탐지 -36.5%, BLOCK -23.6%), SARIF 2.1.0, 6도구 MCP 서버를 제공합니다.",
      p3Desc:
        "Model Context Protocol 서버용 양방향 stdio JSON-RPC 보안 프록시입니다. SHA-256 스키마 고정, 배치 차단, Unicode Cf/NFKC 스푸핑 방어, UNC/디바이스 및 realpath 심볼릭 링크 격리, v0.6.0 HTTP/1.1 POST 프레이밍/Origin/SSE 스트림 바인딩 가드를 지원하며 85케이스 적대적 벤치마크(55/55 차단 · 정상 오탐 0/30)를 통과했습니다.",
      p4Desc:
        "웹·암호·포렌식·AI 에이전트 레드팀 취약점 분석을 실습하는 공간입니다. 2026 호남지역 정보보호 해커톤 대회에서 광주정보보호지원센터장상(Team 0xDEADBEEF)을 수상했습니다.",
      p9Title: "mcp-soc-detection-rules",
      p9Desc:
        "실제 공개된 MCP CVE 4건(CVE-2025-6514, CVE-2025-49596, CVE-2025-53109, CVE-2025-53110)과 간접 프롬프트 우회 아웃바운드를 다루는 YARA 5종·Sigma 6종(총 11개) 탐지 규칙 모음입니다. Elastic KQL·Splunk SPL·Sentinel KQL 쿼리 변환과 pySigma·yara-python 자동 CI 검증을 제공합니다.",
      p10Title: "fastapi-devsecops-gate-demo",
      p10Desc:
        "non-root Docker(UID 100)와 GitHub Actions 4중 보안 게이트(PEP 508/440 의존성 버전 고정, AST 정적 분석, 비밀정보 스캔, OpenAPI==CycloneDX SBOM 1.2.0)를 적용한 FastAPI 데모 저장소입니다. 취약 상태 FAIL → 패치 → PASS 재현 증거를 포함합니다.",
      p11Title: "mcp-vuln-lab",
      p11Desc:
        "실제 MCP CVE 4건(CVE-2025-53110, CVE-2025-53109, CVE-2025-6514, CVE-2025-49596)과 도구 러그풀 중독 샌드박스 5종, 그리고 비신뢰 URL 아웃바운드(Lab 06)·단일 파싱 URL 파서 차분(Lab 07)·JSON 중복 키 HMAC 서명 검증(Lab 08) 정적 방어 모듈 3종까지 담은 무의존성 Python 8종 모음입니다. 한국어 WRITEUP_KR.md 해설과 Ubuntu Linux CI(--strict-symlink, $GITHUB_STEP_SUMMARY) 검증을 포함합니다.",
      ablTitle: "8대 저장소 실측 & v4.3.0 → v4.4.0 절제 실험",
      ablSub: "동일 커밋 해시 · 1,340유닛 · 4,308파일 대상, 외부 코드 무실행 정적 분석.",
      tblHead: "8대 플래그십 저장소 (v4.4.0 보안 시그널 기준)",
      barsHead: "오탐 보정 효과 (v4.3.0 → v4.4.0)",
      barPolicy: "정책·위생 규칙 비중 (빈 허용목록 기준)",
      barDefaultBlock: "기본 정책 BLOCK 유닛 비율",
      barSec430: "보안 시그널 BLOCK (v4.3.0)",
      barSec440: "보안 시그널 BLOCK (v4.4.0)",
      barSecret: "hardcoded-secret 탐지 감소 (99→55)",
      barRetention: "검토 핵심 패턴 BLOCK 유지율",
      rigorNote:
        '<strong>연구 범위 및 한계 안내:</strong> 대형 모음 저장소 2곳(<code>ComposioHQ/awesome-claude-skills</code>, <code>github/awesome-copilot</code>)은 각 400유닛 상한으로 샘플링했습니다. 82.4% 정책·위생 비중은 오탐률이 아니라 도메인 허용목록이 비어 있는 기본 정책 특성을 뜻합니다. 수동 검토(n=30)는 정성 분석이며 전체 코퍼스 정밀도·재현율로 일반화하지 않습니다. <code>mcp-runtime-guard v0.6.0</code>은 별도 검증(287개 테스트 + 112 서브테스트 + 85케이스 적대적 벤치마크: 55/55 차단, 오탐 0/30, HTTP/1.1·SSE 전송 가드)했습니다. 다중 모델 블라인드 판정(3,600건)은 인간 정답이 아닌 LLM 보조 프록시 판정입니다.',
      tlTitle: "연혁 & 수상 기록",
      tlSub: "검증된 보안 연구 발표, 오픈소스 릴리스, 대회 수상을 연도별로 쌓아갑니다.",
      tl1Title: "2027 실증 연구 · Paper Draft V2 & skill-audit-guard v4.8.0",
      tl1Desc:
        "8대 공개 저장소(884,082스타 · 1,340유닛 · 4,308파일) 정적 스캔, 4단계 오탐 보정(v4.3 대비 보안 탐지 -36.5%, BLOCK -23.6%), 3,600건 블라인드 프록시 판정, 클린룸 {C,S,U} AST taint, 405+15 테스트.",
      tl2Title: "mcp-runtime-guard v0.6.0 & agent-audit-kit v2.2.0",
      tl2Desc:
        "양방향 stdio JSON-RPC 및 HTTP/1.1 POST·Origin·SSE 스트림 바인딩 가드(287+112 테스트, 85케이스 55/55 차단 · 오탐 0/30)와 OWASP ASI01–ASI10 가상 아카이브 격리(178 테스트 · holdout100_v24 매칭페어 5/50 → 8/50).",
      tlCertTitle: "Google AI 전문 자격증 취득 (8/8 전 강좌 완주)",
      tlCertDesc:
        "Coursera · MOEL Korea 공식 8개 강좌(AI 기초, 기획, 리서치, 문서·콘텐츠, 데이터 분석, 앱 빌드·디버깅·배포) 전 과정 수료 (2026-12-27).",
      tlCertVerify: "통합 전문 자격증 공식 검증 (T7JMMKEERCW2) ↗",
      tlCredlyBadge: "Credly 디지털 배지 확인 ↗",
      tlCertDrawer: "개별 8개 수료증 검증 링크 펼치기",
      tlDaconTag: "사전교육 수료 · DACON",
      tlDaconTitle: "2026 호남지역 정보보호 해커톤 사전교육 수료 (3/3 과정)",
      tlDaconDesc:
        "DACON 주관 2026 호남지역 정보보호 해커톤 공식 사전교육 3개 과정 전량 수료: CTF 해커톤 사전 교육(웹·시스템·포렌식·리버싱·암호), 에이전틱 기초 초급, 에이전틱 기초 중급 · Team 0xDEADBEEF (2026-12-01).",
      tl3Title: "광주정보보호지원센터장상 수상",
      tl3Desc:
        "2026 호남지역 정보보호 해커톤 대회 · Team 0xDEADBEEF (조선대학교, 2026-11-07).",
      aboutTitle: "프로필 & 연락처",
      aboutSub: "보안 연구 그랜트, 취약점 분석·대회 협업, 정보보안 엔지니어링 관련 연락 환영합니다.",
      about1Label: "소속 & 신원",
      about1Desc:
        '핸들: <code>dohyeon2233</code> · GitHub: <code>@AIOADAA</code><br/>조선대학교 정보보안전공 재학 (B.S. Student, Dept. of Information Security)',
      about2Label: "검증된 수상 내역",
      about2Desc:
        '2026 호남지역 정보보호 해커톤 대회<br/>Team <code>0xDEADBEEF</code> · 2026-11-07',
      about3Label: "연락처",
      about3Desc:
        'GitHub: <a href="https://github.com/AIOADAA" target="_blank" rel="noopener noreferrer">github.com/AIOADAA</a><br/>연구 분야: AI 에이전트 보안 · MCP 공급망 · 정적/런타임 분석 · CTF',
    },
  };

  function renderTerminal() {
    const pre = document.getElementById("term-output");
    if (pre) pre.textContent = SNIPPETS[currentTab] || "";
  }

  function renderTable(repos) {
    const tbody = document.getElementById("repo-tbody");
    if (!tbody) return;
    tbody.innerHTML = "";
    repos.forEach((r) => {
      const tr = document.createElement("tr");
      const name = r.units_capped ? `${r.repo}*` : r.repo;
      const cells = [
        [name, "mono"],
        [Number(r.stars).toLocaleString(), "num"],
        [String(r.units_scanned), "num"],
        [String(r.sec_pass_count), "num mint-text"],
        [String(r.sec_block_count), "num"],
      ];
      cells.forEach(([txt, cls]) => {
        const td = document.createElement("td");
        td.className = cls;
        td.textContent = txt;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  function renderBars() {
    const wrap = document.getElementById("ablation-bars");
    if (!wrap) return;
    const dict = I18N[lang];
    wrap.innerHTML = "";
    const rows = [
      { label: dict.barPolicy, val: "82.4%", pct: 82.4, cls: "amber" },
      { label: dict.barDefaultBlock, val: "61.9% (829)", pct: 61.9, cls: "coral" },
      { label: dict.barSec430, val: "15.5% (208)", pct: 15.5, cls: "coral" },
      { label: dict.barSec440, val: "14.9% (199)", pct: 14.9, cls: "" },
      { label: dict.barSecret, val: "-44.4% (99→55)", pct: 44.4, cls: "" },
      { label: dict.barRetention, val: "4/4 (100%)", pct: 100, cls: "" },
    ];
    rows.forEach((item) => {
      const box = document.createElement("div");
      box.className = "bar-item";
      const lbl = document.createElement("label");
      const s1 = document.createElement("span");
      s1.textContent = item.label;
      const s2 = document.createElement("span");
      s2.textContent = item.val;
      lbl.appendChild(s1);
      lbl.appendChild(s2);
      const track = document.createElement("div");
      track.className = "track";
      const fill = document.createElement("div");
      fill.className = `fill ${item.cls}`.trim();
      fill.style.width = `${item.pct}%`;
      track.appendChild(fill);
      box.appendChild(lbl);
      box.appendChild(track);
      wrap.appendChild(box);
    });
  }

  const HTML_I18N_KEYS = new Set([
    "heroTitle",
    "heroLead",
    "rigorNote",
    "about1Desc",
    "about2Desc",
    "about3Desc",
  ]);

  function applyLang() {
    const dict = I18N[lang];
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (!dict[k]) return;
      if (HTML_I18N_KEYS.has(k)) {
        el.innerHTML = dict[k];
      } else {
        el.textContent = dict[k];
      }
    });
    const btn = document.getElementById("btn-lang");
    if (btn) btn.textContent = dict.btnLang;
    document.documentElement.lang = lang;
    renderBars();
  }

  document.getElementById("btn-lang")?.addEventListener("click", () => {
    lang = lang === "en" ? "ko" : "en";
    saveLang(lang);
    applyLang();
  });

  document.querySelectorAll(".term-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".term-tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      currentTab = btn.getAttribute("data-tab") || "sag";
      renderTerminal();
    });
  });

  document.getElementById("btn-copy")?.addEventListener("click", (e) => {
    const btn = e.currentTarget;
    navigator.clipboard?.writeText(SNIPPETS[currentTab] || "").then(() => {
      btn.textContent = I18N[lang].btnCopied;
      setTimeout(() => { btn.textContent = I18N[lang].btnCopy; }, 1200);
    }).catch(() => {});
  });

  function initReveal() {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches || !("IntersectionObserver" in window)) return;
    const targets = document.querySelectorAll(".card, .panel, .tl-item, .about-card, .arch-root, .arch-node");
    if (!targets.length) return;
    targets.forEach((el) => el.classList.add("reveal"));
    document.documentElement.classList.add("has-reveal");
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.06 });
    targets.forEach((el) => io.observe(el));
  }

  renderTerminal();
  renderTable(REPOS);
  applyLang();
  initReveal();
})();
