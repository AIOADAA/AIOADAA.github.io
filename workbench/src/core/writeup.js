/**
 * Module 3 Core — Dreamhack/CTF Vulnerability Checklists & Writeup Studio
 * Category analysis checklists, educational templates, Markdown & JSON serialization.
 */

export const CATEGORIES = ["Pwnable", "Web", "Reversing", "Crypto", "Forensics"];

export const CHECKLISTS = {
  Pwnable: {
    summary: "메모리 보호 기법(checksec) 파악 후 입력 경계·포인터 수명·스택/힙 레이아웃을 추적합니다.",
    items: [
      "file / checksec으로 아키텍처(x86/x64), NX, PIE, Stack Canary, RELRO 상태 확인",
      "입력 함수(gets, scanf, read, strcpy)의 버퍼 크기 vs 실제 읽기 바이트 비교",
      "PIE/ASLR 활성 시 Leak 벡터(Format String, 미초기화 버퍼, GOT/Libc 주소) 먼저 확보",
      "오프셋 계산(De Bruijn 패턴) 후 스택 16바이트 정렬(movaps ret 가젯) 점검",
      "힙 문제: 청크 크기, Free 이후 포인터 초기화(UAF/Double Free), tcache/fastbin 버전 확인",
    ],
    template: "원인: 스택 버퍼 크기 대비 과도한 read() 입력으로 RET 덮어쓰기 가능.\n방어: 경계 검사 추가, Canary/PIE/Full RELRO 활성화.",
  },
  Web: {
    summary: "요청-응답 전체 흐름에서 신뢰 경계(입력 검증·인증/인가·서버 측 요청)를 점검합니다.",
    items: [
      "HTTP 요청 파라미터·헤더·쿠키·JWT(alg: none, kid, 권한 클레임) 전수 확인",
      "DB 쿼리 문자열 결합 여부(SQLi) 및 템플릿 엔진 사용자 입력 렌더링 여부(SSTI)",
      "URL/파일 경로 입력의 내부망 접근(SSRF) 및 Path Traversal(../) 필터 우회 여부",
      "인가(IDOR): 다른 사용자 ID/리소스 번호로 교체 시 소유권 검증 누락 여부",
      "클라이언트 측 XSS/CSRF/CSP 정책 및 파일 업로드 확장자·MIME 이중 검증 확인",
    ],
    template: "원인: 사용자 입력이 Prepared Statement 없이 SQL 쿼리에 직접 결합됨.\n방어: 바인딩 파라미터 사용 및 최소 권한 DB 계정 적용.",
  },
  Reversing: {
    summary: "정적 구조(문자열·심볼·제어흐름)로 핵심 비교 루틴을 좁힌 뒤 동적 검증으로 확인합니다.",
    items: [
      "file / strings / readelf로 패킹(UPX 등), 스트립 여부, 주요 상수·문자열 식별",
      "디컴파일러에서 main 및 핵심 검증 함수(check/verify)의 입력 길이·조건식 추출",
      "안티 디버깅(ptrace, IsDebuggerPresent, 타이밍 체크) 우회 지점 확인",
      "단순 산술·XOR·테이블 치환 루틴은 역연산 스크립트 또는 Z3 솔버로 모델링",
      "동적 디버거(gdb/x64dbg)로 분기 직전 레지스터·메모리 상태 교차 검증",
    ],
    template: "원인: 입력 바이트마다 고정 상수 XOR 후 정적 배열과 비교하는 구조.\n학습 포인트: 역연산 파이프라인으로 원문 복구.",
  },
  Crypto: {
    summary: "암호 알고리즘 자체보다 파라미터 선택, 난수 시드, 오라클 누출, 패딩 오류에 집중합니다.",
    items: [
      "RSA: 작은 지수 e(e=3), 공통 모듈러스, 근접 소수(Fermat), 작은 d(Wiener) 여부 확인",
      "대칭키: ECB 블록 반복 패턴, CBC Padding Oracle, CTR/GCM Nonce 재사용 점검",
      "고전/스트림 암호: 단일·반복키 XOR(빈도·해밍 거리), Caesar/치환 암호 분석",
      "PRNG/해시: 시간 기반 시드, LCG 상태 복구, Length Extension Attack 가능 여부",
      "수학적 구조(모듈러 연산·다항식·격자)를 SageMath/Python으로 정식화",
    ],
    template: "원인: CTR 모드에서 동일 Nonce가 두 평문에 재사용되어 C1 ^ C2 = P1 ^ P2 노출.\n방어: 메시지마다 CSPRNG 기반 고유 Nonce 생성.",
  },
  Forensics: {
    summary: "원본 해시를 보존한 상태에서 파일 시그니처, 네트워크 스트림, 타임라인 아티팩트를 추출합니다.",
    items: [
      "file / exiftool / binwalk / strings로 파일 매직 바이트, 메타데이터, 첨부 파일 확인",
      "PCAP: 프로토콜 계층 통계 → HTTP/TCP 스트림 재조합 → DNS/ICMP 은닉 데이터 확인",
      "디스크/로그: 타임라인 정렬, 삭제 파일($MFT), 셸 히스토리·웹 액세스 로그 교차 추적",
      "메모리 덤프: 프로세스 트리, 네트워크 연결, 커맨드라인, 클립보드·환경변수 추출",
      "이미지/오디오: LSB, 색상 평면, 청크 CRC/크기 변조, 스펙트로그램 확인",
    ],
    template: "원인: PNG IEND 청크 뒤에 ZIP 아카이브가 단순 결합되어 은닉됨.\n도구: binwalk / hexdump 오프셋 기반 분리 추출.",
  },
};

export function createSampleWriteups() {
  return [
    {
      id: "wu-sample-1",
      platform: "Dreamhack",
      title: "basic_exploitation_000 (샘플)",
      category: "Pwnable",
      difficulty: "Level 1",
      tags: ["BOF", "Stack", "Shellcode"],
      rootCause: "scanf(\"%141s\", buf)가 128바이트 스택 버퍼 크기를 초과해 반환 주소(RET)를 덮어쓸 수 있음.",
      mistake: "32비트 스택 프레임에서 SFP(4B)를 빼먹고 128바이트만 채워 오프셋이 4바이트 어긋남.",
      defensePatch: "입력 길이를 버퍼 크기 이하로 제한하고 NX/Stack Canary 보호 기법을 활성화.",
      notes: "De Bruijn 패턴으로 정확한 오프셋(132)을 검증한 뒤 해결.",
      createdAt: "2026-12-08T10:00:00+09:00",
      updatedAt: "2026-12-08T10:00:00+09:00",
    },
    {
      id: "wu-sample-2",
      platform: "Dreamhack",
      title: "jwt-alg-none-lab (샘플)",
      category: "Web",
      difficulty: "Level 2",
      tags: ["JWT", "Auth-Bypass", "alg-none"],
      rootCause: "JWT 검증 라이브러리가 헤더의 alg: none을 허용해 서명 없는 관리자 토큰을 신뢰함.",
      mistake: "끝부분 점(.)을 생략해 2파트 토큰으로 전송해서 파서에서 400 에러가 발생함.",
      defensePatch: "서버 측에서 허용 알고리즘(예: RS256)을 명시적 화이트리스트로 고정하고 alg: none 거부.",
      notes: "모듈 2 JWT 점검기에서 ALG_NONE CRITICAL 경고를 바로 확인 가능.",
      createdAt: "2026-12-08T11:30:00+09:00",
      updatedAt: "2026-12-08T11:30:00+09:00",
    },
  ];
}

export function normalizeWriteup(input, existingId = null) {
  const now = new Date().toISOString();
  const rawTags = Array.isArray(input.tags)
    ? input.tags
    : String(input.tags || "")
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);

  return {
    id: existingId || input.id || `wu-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    platform: String(input.platform || "Dreamhack").trim() || "Dreamhack",
    title: String(input.title || "").trim(),
    category: CATEGORIES.includes(input.category) ? input.category : "Pwnable",
    difficulty: String(input.difficulty || "Level 1").trim(),
    tags: rawTags,
    rootCause: String(input.rootCause || "").trim(),
    mistake: String(input.mistake || "").trim(),
    defensePatch: String(input.defensePatch || "").trim(),
    notes: String(input.notes || "").trim(),
    createdAt: input.createdAt || now,
    updatedAt: now,
  };
}

export function serializeWriteupMarkdown(entry) {
  const tagsLine = (entry.tags || []).length ? entry.tags.map((t) => `\`${t}\``).join(", ") : "—";
  return [
    `# [${entry.platform}] ${entry.title}`,
    "",
    "| 항목 | 내용 |",
    "|---|---|",
    `| 플랫폼 | ${entry.platform} |`,
    `| 카테고리 | ${entry.category} |`,
    `| 난이도 | ${entry.difficulty || "—"} |`,
    `| 취약점 태그 | ${tagsLine} |`,
    `| 기록 시각 | ${entry.updatedAt || entry.createdAt || "—"} |`,
    "",
    "## 1. 핵심 원인 (Root Cause)",
    entry.rootCause || "_미작성_",
    "",
    "## 2. 막혔던 실수 & 디버깅 포인트 (Mistakes)",
    entry.mistake || "_미작성_",
    "",
    "## 3. 방어 및 패치 방안 (Defense & Patch)",
    entry.defensePatch || "_미작성_",
    "",
    "## 4. 추가 메모 (Notes)",
    entry.notes || "_없음_",
    "",
  ].join("\n");
}

export function exportDatabaseJson(entries) {
  return JSON.stringify(
    {
      schema: "doflow-ctf-workbench-writeups-v1",
      exportedAt: new Date().toISOString(),
      count: entries.length,
      entries,
    },
    null,
    2
  );
}

export function importDatabaseJson(rawText) {
  const parsed = JSON.parse(String(rawText || ""));
  const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed.entries) ? parsed.entries : null;
  if (!list) {
    throw new Error("유효한 Writeup JSON 백업 형식이 아닙니다.");
  }
  return list
    .map((item) => normalizeWriteup(item, item && item.id ? String(item.id) : null))
    .filter((item) => item.title.length > 0);
}
