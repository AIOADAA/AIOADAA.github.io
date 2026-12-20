(() => {
  "use strict";

  const Scanner = window.SkillScanner;
  const SAMPLES = window.SkillSamples;
  if (!Scanner || !SAMPLES) return;

  const $ = (id) => document.getElementById(id);
  const els = {
    src: $("src"),
    bars: $("bars"),
    gutter: $("gutter"),
    editor: $("editor"),
    meta: $("editor-meta"),
    allow: $("allow-domains"),
    note: $("sample-note"),
    score: $("score"),
    verdict: $("sc-verdict"),
    verdictKo: $("sc-verdict-ko"),
    scoreNum: $("sc-score"),
    meter: $("sc-meter"),
    meterFill: $("sc-meter-fill"),
    raw: $("sc-raw"),
    stBlock: $("st-block"),
    stWarn: $("st-warn"),
    stExit: $("st-exit"),
    hash: $("sc-hash"),
    fCount: $("f-count"),
    fList: $("findings-list"),
    fEmpty: $("findings-empty"),
    recsList: $("recs-list"),
    recsLead: $("recs-lead"),
    ruleCount: $("rule-count"),
    btnScan: $("btn-scan"),
    btnAutofix: $("btn-autofix"),
    btnClear: $("btn-clear"),
    btnCopy: $("btn-copy-json"),
    btnFixPlan: $("btn-copy-fixplan"),
    btnSarif: $("btn-download-sarif"),
    btnSbom: $("btn-download-sbom"),
    btnBadge: $("btn-copy-badge"),
    badgePreview: $("sc-badge-preview"),
    dropzone: $("dropzone"),
    fileInput: $("file-skill"),
    fileStatus: $("file-status"),
    ghInput: $("gh-repo-input"),
    ghBtn: $("btn-gh-fetch"),
    ghStatus: $("gh-status"),
    ghPickerRow: $("gh-picker-row"),
    ghSelect: $("gh-file-select"),
  };
  const tabs = Array.from(document.querySelectorAll("[data-sample]"));

  const VERDICT_KO = {
    PASS: "통과 · 규칙에 걸린 줄이 없습니다",
    WARN: "주의 · 사람이 확인한 뒤 사용하세요",
    BLOCK: "차단 · 설치하지 마세요",
    EMPTY: "검사할 내용이 없습니다",
  };

  const NEXT_STEP = {
    BLOCK: "BLOCK 항목이 모두 사라질 때까지 설치하지 마세요. 격리된 staging 폴더에서 아래 권고대로 고친 뒤 다시 검사합니다.",
    WARN: "치명적인 규칙에는 걸리지 않았지만 확인이 필요한 항목이 있습니다. 아래 권고를 반영하고 다시 검사하세요.",
    PASS: "",
  };

  let state = { sampleId: null, filename: "SKILL.md", report: null, hash: null, seq: 0, timer: 0 };

  /* ------------------------------------------------------------------
     helpers
     ------------------------------------------------------------------ */
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function fmtBytes(n) {
    if (n < 1024) return `${n} B`;
    return `${(n / 1024).toFixed(1)} KiB`;
  }

  async function sha256Hex(text) {
    try {
      if (!window.crypto || !crypto.subtle) return null;
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
      return Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    } catch (_) {
      return null;
    }
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {
      /* fall through */
    }
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    } catch (_) {
      return false;
    }
  }

  /* ------------------------------------------------------------------
     editor: gutter + highlight bars (스크롤 동기화)
     ------------------------------------------------------------------ */
  function metrics() {
    const cs = getComputedStyle(els.src);
    return {
      lh: parseFloat(cs.lineHeight) || 24,
      pt: parseFloat(cs.paddingTop) || 12,
    };
  }

  function syncScroll() {
    const y = `translateY(${-els.src.scrollTop}px)`;
    els.bars.style.transform = y;
    els.gutter.style.transform = y;
  }

  function renderGutter(lineCount) {
    const n = Math.max(1, lineCount);
    let out = "";
    for (let i = 1; i <= n; i++) out += (i === 1 ? "" : "\n") + i;
    els.gutter.textContent = out;
  }

  function renderBars(report) {
    const { lh, pt } = metrics();
    const worst = new Map();
    report.findings.forEach((f) => {
      const prev = worst.get(f.line);
      if (!prev || (prev === "WARN" && f.severity === "BLOCK")) worst.set(f.line, f.severity);
    });
    const frag = document.createDocumentFragment();
    worst.forEach((sev, line) => {
      const bar = el("div", `bar ${sev === "BLOCK" ? "bar-block" : "bar-warn"}`);
      bar.dataset.line = String(line);
      bar.style.top = `${pt + (line - 1) * lh}px`;
      frag.appendChild(bar);
    });
    els.bars.replaceChildren(frag);
  }

  function flashLine(line) {
    const { lh, pt } = metrics();
    const target = Math.max(0, pt + (line - 1) * lh - els.src.clientHeight / 3);
    els.src.scrollTop = target;
    syncScroll();
    const flash = el("div", "bar bar-flash");
    flash.style.top = `${pt + (line - 1) * lh}px`;
    els.bars.appendChild(flash);
    setTimeout(() => flash.remove(), 1500);
    els.editor.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  /* ------------------------------------------------------------------
     results
     ------------------------------------------------------------------ */
  function renderScore(report) {
    const verdict = report.verdict;
    els.score.dataset.verdict = verdict;
    els.verdict.textContent = verdict === "EMPTY" ? "—" : verdict;
    els.verdictKo.textContent = VERDICT_KO[verdict];
    els.scoreNum.textContent = String(report.score);
    els.meter.setAttribute("aria-valuenow", String(report.score));
    els.meterFill.style.width = `${report.score}%`;
    els.stBlock.textContent = String(report.counts.BLOCK);
    els.stWarn.textContent = String(report.counts.WARN);
    els.stExit.textContent = report.empty ? "—" : String(report.exitCode);

    if (report.empty) {
      els.raw.textContent = "위험 점수 · 높을수록 위험";
    } else if (report.rawScore > 100) {
      els.raw.textContent = `위험 점수 · 원점수 ${report.rawScore} → 상한 100 적용`;
    } else if (verdict === "PASS" && !report.hasHeading) {
      els.raw.textContent = "위험 점수 0 · 단, 제목(# …)이 없어 smoke 미통과 (종료 코드 1)";
    } else {
      els.raw.textContent = "위험 점수 · 높을수록 위험";
    }
    els.hash.textContent = report.empty ? "sha256 —" : "sha256 계산 중…";
  }

  function renderFindings(report) {
    const items = report.findings.slice().sort((a, b) => a.line - b.line || (a.severity === "BLOCK" ? -1 : 1));
    els.fCount.textContent = String(items.length);
    els.fEmpty.hidden = items.length > 0;
    els.fEmpty.textContent = report.empty
      ? "SKILL.md를 붙여넣거나 샘플을 선택하세요."
      : "탐지된 위험 줄이 없습니다.";

    const frag = document.createDocumentFragment();
    items.forEach((f) => {
      const meta = Scanner.ruleById(f.rule);
      const li = el("li");
      const btn = el("button", "finding");
      btn.type = "button";
      btn.setAttribute("aria-label", `${f.line}번째 줄, ${f.severity}, ${f.rule}. 클릭하면 해당 줄로 이동`);

      const ln = el("span", "finding-line", `L${f.line}`);
      const top = el("span", "finding-top");
      top.append(
        el("span", `sev ${f.severity === "BLOCK" ? "sev-block" : "sev-warn"}`, f.severity),
        el("span", "finding-rule", f.rule),
        el("span", "finding-title", meta ? meta.title : "읽을 수 없는 입력")
      );
      const code = el("span", "finding-code", f.text.trim() || "(빈 줄)");

      btn.append(ln, top, code);
      btn.addEventListener("click", () => flashLine(f.line));
      li.appendChild(btn);
      frag.appendChild(li);
    });
    els.fList.replaceChildren(frag);
  }

  function renderRecs(report) {
    const frag = document.createDocumentFragment();

    if (report.empty) {
      els.recsLead.textContent = "스킬 파일을 검사하면 규칙별 수정 방법이 여기에 나타납니다.";
      els.recsList.replaceChildren(el("li", "rec-ok", "아직 검사한 내용이 없습니다."));
      return;
    }

    const recs = Scanner.buildRecommendations(report);

    if (!recs.length) {
      els.recsLead.textContent = "고칠 항목이 없습니다.";
      const msg = report.hasHeading
        ? "규칙에 걸린 줄이 없습니다. 다만 PASS는 정적 검사 통과일 뿐 안전 보증이 아닙니다. 설치 전에 내용을 직접 읽고, 격리된 폴더에서 먼저 사용해 보세요."
        : "규칙에 걸린 줄은 없지만 Markdown 제목(# 제목)이 없습니다. CLI는 제목이 없는 SKILL.md를 smoke 미통과(종료 코드 1)로 처리합니다.";
      els.recsList.replaceChildren(el("li", "rec-ok", msg));
      return;
    }

    els.recsLead.textContent =
      `${recs.length}가지 규칙에서 ${report.findings.length}건이 탐지되었습니다. ` + (NEXT_STEP[report.verdict] || "");

    recs.forEach((r) => {
      const li = el("li", "rec");

      const meta = el("div", "rec-meta");
      const head = el("div");
      head.append(el("span", `sev ${r.severity === "BLOCK" ? "sev-block" : "sev-warn"}`, r.severity));
      if (r.source === "web") head.append(el("span", "rec-source", "웹 보조 규칙"));
      meta.append(
        head,
        el("h3", "rec-title", r.title),
        el("p", "rec-id", r.rule),
        el("p", "rec-lines", `해당 줄 ${r.lines.map((n) => `L${n}`).join(", ")}`)
      );

      const body = el("div", "rec-body");
      const whyH = el("h3", null, "왜 위험한가");
      const why = el("p", null, r.why);
      const fixH = el("h3", null, "이렇게 고치세요");
      const fix = el("p", "rec-fix", r.fix);
      body.append(whyH, why, fixH, fix);
      if (r.example) {
        const pre = el("pre", "rec-example mono", r.example);
        body.append(pre);
      }

      li.append(meta, body);
      frag.appendChild(li);
    });
    els.recsList.replaceChildren(frag);
  }

  function renderMeta(report, text) {
    const lines = text === "" ? 0 : text.split("\n").length;
    els.meta.textContent = `${lines}줄 · ${fmtBytes(report.bytes)}`;
    return lines;
  }

  /* ------------------------------------------------------------------
     main render
     ------------------------------------------------------------------ */
  function render() {
    const text = els.src.value;
    const allowedHosts = Scanner.parseAllowedHosts(els.allow.value);
    const report = Scanner.scan(text, { allowedHosts });
    state.report = report;
    state.hash = null;

    const lines = renderMeta(report, text);
    renderGutter(lines);
    renderBars(report);
    syncScroll();
    renderScore(report);
    if (els.badgePreview && typeof Scanner.toBadgeSvg === "function") {
      els.badgePreview.innerHTML = report.empty ? "" : Scanner.toBadgeSvg(report);
    }
    renderFindings(report);
    renderRecs(report);

    const seq = ++state.seq;
    if (!report.empty) {
      sha256Hex(text).then((hex) => {
        if (seq !== state.seq) return;
        state.hash = hex;
        els.hash.textContent = hex ? `sha256 ${hex}` : "sha256 — (이 환경에서는 계산할 수 없음)";
      });
    }
  }

  function scheduleRender() {
    clearTimeout(state.timer);
    state.timer = setTimeout(render, 160);
  }

  /* ------------------------------------------------------------------
     samples
     ------------------------------------------------------------------ */
  function setPressed(id) {
    tabs.forEach((t) => t.setAttribute("aria-pressed", t.dataset.sample === id ? "true" : "false"));
  }

  /* 샘플을 불러오면 첫 탐지 줄이 화면 위쪽에 오도록 에디터를 스크롤한다 */
  function revealFirstFinding() {
    const report = state.report;
    if (!report || !report.findings.length) return;
    const first = Math.min.apply(null, report.findings.map((f) => f.line));
    const { lh } = metrics();
    els.src.scrollTop = Math.max(0, (first - 3) * lh);
    syncScroll();
  }

  function loadSample(id, opts) {
    const sample = SAMPLES.find((s) => s.id === id);
    if (!sample) return;
    state.sampleId = id;
    els.src.value = sample.text;
    els.src.scrollTop = 0;
    els.src.scrollLeft = 0;
    setPressed(id);
    els.note.textContent = sample.note;
    clearTimeout(state.timer);
    render();
    revealFirstFinding();
    if (!opts || opts.updateHash !== false) {
      try {
        history.replaceState(null, "", `#${id}`);
      } catch (_) {
        /* file:// 등에서는 무시 */
      }
    }
  }

  function markCustom() {
    if (state.sampleId) {
      state.sampleId = null;
      setPressed(null);
      els.note.textContent = "직접 입력한 텍스트를 검사하고 있습니다. 입력과 동시에 결과가 갱신됩니다.";
      try {
        history.replaceState(null, "", location.pathname + location.search);
      } catch (_) {
        /* ignore */
      }
    }
  }

  /* ------------------------------------------------------------------
     events
     ------------------------------------------------------------------ */
  tabs.forEach((t) => t.addEventListener("click", () => loadSample(t.dataset.sample)));

  els.src.addEventListener("scroll", syncScroll, { passive: true });
  els.src.addEventListener("input", () => {
    const current = SAMPLES.find((s) => s.id === state.sampleId);
    if (!current || current.text !== els.src.value) markCustom();
    scheduleRender();
  });
  els.src.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      render();
    }
  });

  els.allow.addEventListener("input", scheduleRender);

  els.btnScan.addEventListener("click", () => {
    clearTimeout(state.timer);
    render();
  });

  els.btnClear.addEventListener("click", () => {
    markCustom();
    els.src.value = "";
    els.src.scrollTop = 0;
    els.note.textContent = "입력을 비웠습니다. 샘플을 선택하거나 SKILL.md를 붙여넣으세요.";
    render();
    els.src.focus();
  });

  els.btnCopy.addEventListener("click", async () => {
    if (!state.report || state.report.empty) return;
    const json = JSON.stringify(Scanner.toCliJson(state.report, state.hash), null, 2);
    const ok = await copyText(json);
    els.btnCopy.textContent = ok ? "복사했습니다" : "복사하지 못했습니다";
    setTimeout(() => {
      els.btnCopy.textContent = "리포트 JSON 복사";
    }, 1600);
  });

  /* SARIF 2.1.0 다운로드 */
  if (els.btnSarif) {
    els.btnSarif.addEventListener("click", () => {
      if (!state.report || state.report.empty) return;
      const sarifObj = Scanner.toSarif(state.report, {
        artifactUri: state.filename || "SKILL.md",
        sha256: state.hash,
      });
      const blob = new Blob([JSON.stringify(sarifObj, null, 2)], {
        type: "application/sarif+json;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      const baseName = (state.filename || "SKILL.md").replace(/[^a-zA-Z0-9._-]+/g, "_").replace(/\.[^.]+$/, "") || "skill";
      const a = document.createElement("a");
      a.href = url;
      a.download = `${baseName}.skill-audit-guard.sarif`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  /* SBOM JSON 다운로드 (v3.0.0) */
  if (els.btnSbom && typeof Scanner.toSbom === "function") {
    els.btnSbom.addEventListener("click", () => {
      if (!state.report || state.report.empty) return;
      const sbomObj = Scanner.toSbom(state.report, {
        artifactUri: state.filename || "SKILL.md",
        sha256: state.hash,
      });
      const blob = new Blob([JSON.stringify(sbomObj, null, 2)], {
        type: "application/json;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      const baseName = (state.filename || "SKILL.md").replace(/[^a-zA-Z0-9._-]+/g, "_").replace(/\.[^.]+$/, "") || "skill";
      const a = document.createElement("a");
      a.href = url;
      a.download = `${baseName}.skill-audit-sbom.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }

  /* 수정 플랜 Markdown 복사 (v3.4.0) */
  if (els.btnFixPlan && typeof Scanner.toFixPlan === "function") {
    els.btnFixPlan.addEventListener("click", async () => {
      if (!state.report || state.report.empty) return;
      const md = Scanner.toFixPlan(state.report, { artifactUri: state.filename || "SKILL.md" });
      const ok = await copyText(md);
      els.btnFixPlan.textContent = ok ? "수정 플랜 복사됨" : "복사 실패";
      setTimeout(() => {
        els.btnFixPlan.textContent = "수정 플랜 복사";
      }, 1600);
    });
  }

  /* 1-클릭 자동 안전 정화 (v4.3.0) */
  if (els.btnAutofix && typeof Scanner.autoFix === "function") {
    els.btnAutofix.addEventListener("click", () => {
      const current = els.src.value || "";
      if (!current.trim()) return;
      const beforeGrade = state.report ? Scanner.securityGrade(state.report).grade : "—";
      const res = Scanner.autoFix(current);
      if (!res.changed) {
        els.btnAutofix.textContent = "정화 대상 없음";
        if (els.note) {
          els.note.textContent = "자동 정화 가능한 패턴(유니코드·유사문자·숨김 HTML·안전 역직렬화·MCP 설정)이 없습니다. 남은 항목은 수동 수정 플랜을 참고하세요.";
        }
        setTimeout(() => {
          els.btnAutofix.textContent = "자동 안전 정화";
        }, 1800);
        return;
      }
      els.src.value = res.fixedText;
      clearTimeout(state.timer);
      render();
      const afterGrade = state.report ? Scanner.securityGrade(state.report).grade : "—";
      const summary = res.actions.map((a) => a.rule).join(", ");
      els.btnAutofix.textContent = `정화 완료 (${res.actions.length}건)`;
      if (els.note) {
        els.note.textContent = `자동 안전 정화 ${res.actions.length}건 적용 · 등급 ${beforeGrade} → ${afterGrade} (${summary})`;
      }
      setTimeout(() => {
        els.btnAutofix.textContent = "자동 안전 정화";
      }, 2200);
    });
  }

  /* SVG 보안 등급 배지 복사 (v3.0.0) */
  if (els.btnBadge && typeof Scanner.toBadgeSvg === "function") {
    els.btnBadge.addEventListener("click", async () => {
      if (!state.report || state.report.empty) return;
      const svg = Scanner.toBadgeSvg(state.report);
      const ok = await copyText(svg);
      els.btnBadge.textContent = ok ? "SVG 복사됨" : "복사 실패";
      setTimeout(() => {
        els.btnBadge.textContent = "SVG 배지 복사";
      }, 1600);
    });
  }

  /* 로컬 SKILL.md 파일 선택 & 드래그앤드롭 (서버 전송 0) */
  async function loadLocalFile(file) {
    if (!file) return;
    if (file.size > Scanner.MAX_BYTES) {
      if (els.fileStatus) {
        els.fileStatus.textContent = `${file.name} (${fmtBytes(file.size)}) — 512 KiB 상한 초과`;
      }
      return;
    }
    const text = await file.text();
    markCustom();
    state.filename = file.name || "SKILL.md";
    els.src.value = text;
    els.src.scrollTop = 0;
    if (els.fileStatus) {
      els.fileStatus.textContent = `불러옴: ${file.name} (${fmtBytes(file.size)} · 로컬 메모리 처리)`;
    }
    els.note.textContent = `로컬 파일(${file.name})을 브라우저 안에서 정적 검사했습니다. 외부 전송은 없습니다.`;
    render();
  }

  if (els.fileInput) {
    els.fileInput.addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      loadLocalFile(file);
      els.fileInput.value = "";
    });
  }

  if (els.dropzone) {
    ["dragenter", "dragover"].forEach((evt) => {
      els.dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        els.dropzone.classList.add("is-dragover");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      els.dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        els.dropzone.classList.remove("is-dragover");
      });
    });
    els.dropzone.addEventListener("drop", (e) => {
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      loadLocalFile(file);
    });
  }

  /* 공개 GitHub 저장소/URL 직접 불러오기 & 브라우저 정적 감사 (백엔드 서버 0) */
  let ghContext = { repo: "", branch: "main", files: [] };

  async function fetchGhRawFile(repo, branch, path) {
    const rawUrl = `https://raw.githubusercontent.com/${repo}/${encodeURIComponent(branch)}/${path
      .split("/")
      .map(encodeURIComponent)
      .join("/")}`;
    if (els.ghStatus) els.ghStatus.textContent = `불러오는 중: ${repo}/${path} ...`;
    const resp = await fetch(rawUrl);
    if (!resp.ok) throw new Error(`GitHub 파일 조회 실패 (HTTP ${resp.status})`);
    const text = await resp.text();
    if (text.length > Scanner.MAX_BYTES) throw new Error("512 KiB 파일 상한 초과");
    markCustom();
    state.filename = path.split("/").pop() || "SKILL.md";
    els.src.value = text;
    els.src.scrollTop = 0;
    if (els.ghStatus) {
      els.ghStatus.textContent = `감사 완료: ${repo}@${branch} → ${path} (${fmtBytes(text.length)})`;
    }
    els.note.textContent = `GitHub 공개 저장소(${repo} / ${path})를 브라우저에서 직접 읽어 정적 검사했습니다.`;
    render();
  }

  async function handleGitHubFetch() {
    if (!els.ghInput) return;
    const raw = els.ghInput.value.trim();
    if (!raw) {
      if (els.ghStatus) els.ghStatus.textContent = "예: anthropics/skills 또는 GitHub SKILL.md URL을 입력하세요.";
      return;
    }
    if (els.ghBtn) els.ghBtn.disabled = true;
    if (els.ghPickerRow) els.ghPickerRow.hidden = true;
    try {
      const blobMatch = /^https?:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/blob\/([^/]+)\/(.+)$/.exec(raw);
      if (blobMatch) {
        ghContext = { repo: blobMatch[1], branch: blobMatch[2], files: [blobMatch[3]] };
        await fetchGhRawFile(blobMatch[1], blobMatch[2], blobMatch[3]);
        return;
      }
      const repoMatch = /^(?:https?:\/\/github\.com\/)?([\w.-]+\/[\w.-]+?)(?:\.git|\/)?$/.exec(raw);
      if (!repoMatch) {
        throw new Error("형식 오류: owner/repo 또는 github.com/.../blob/... URL을 입력하세요.");
      }
      const repo = repoMatch[1];
      if (els.ghStatus) els.ghStatus.textContent = `저장소 트리 조회 중: ${repo} ...`;
      const infoResp = await fetch(`https://api.github.com/repos/${repo}`, {
        headers: { Accept: "application/vnd.github+json" },
      });
      if (!infoResp.ok) throw new Error(`GitHub 저장소 조회 실패 (HTTP ${infoResp.status})`);
      const info = await infoResp.json();
      const branch = info.default_branch || "main";
      const treeResp = await fetch(
        `https://api.github.com/repos/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
        { headers: { Accept: "application/vnd.github+json" } }
      );
      if (!treeResp.ok) throw new Error(`GitHub 파일 목록 조회 실패 (HTTP ${treeResp.status})`);
      const tree = await treeResp.json();
      const candidates = (tree.tree || [])
        .filter((it) => it.type === "blob" && (it.size || 0) <= Scanner.MAX_BYTES)
        .map((it) => it.path)
        .filter((p) => /(?:^|\/)(?:skill\.md|mcp\.json|claude_desktop_config\.json)$/i.test(p))
        .slice(0, 64);
      if (!candidates.length) {
        throw new Error(`${repo}에서 SKILL.md 또는 mcp.json 파일을 찾지 못했습니다.`);
      }
      ghContext = { repo, branch, files: candidates };
      if (candidates.length > 1 && els.ghSelect && els.ghPickerRow) {
        els.ghSelect.replaceChildren(
          ...candidates.map((p) => {
            const opt = document.createElement("option");
            opt.value = p;
            opt.textContent = p;
            return opt;
          })
        );
        els.ghPickerRow.hidden = false;
      }
      await fetchGhRawFile(repo, branch, candidates[0]);
    } catch (err) {
      if (els.ghStatus) {
        els.ghStatus.textContent = `오류: ${err && err.message ? err.message : String(err)}`;
      }
    } finally {
      if (els.ghBtn) els.ghBtn.disabled = false;
    }
  }

  if (els.ghBtn) {
    els.ghBtn.addEventListener("click", handleGitHubFetch);
  }
  if (els.ghInput) {
    els.ghInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        handleGitHubFetch();
      }
    });
  }
  if (els.ghSelect) {
    els.ghSelect.addEventListener("change", () => {
      if (ghContext.repo && els.ghSelect.value) {
        fetchGhRawFile(ghContext.repo, ghContext.branch, els.ghSelect.value).catch((err) => {
          if (els.ghStatus) els.ghStatus.textContent = `오류: ${err.message || err}`;
        });
      }
    });
  }

  window.addEventListener("hashchange", () => {
    const id = location.hash.slice(1);
    if (SAMPLES.some((s) => s.id === id) && id !== state.sampleId) loadSample(id, { updateHash: false });
  });

  /* ------------------------------------------------------------------
     config binding (repo link, year)
     ------------------------------------------------------------------ */
  function bindConfig() {
    const CFG = window.DOFLOW_CONFIG || {
      links: {
        github: "https://github.com/AIOADAA",
        skillAuditGuardRepo: "https://github.com/AIOADAA/skill-audit-guard",
      },
      copyrightYear: "2026",
    };
    document.querySelectorAll("[data-config-href]").forEach((a) => {
      const key = a.getAttribute("data-config-href");
      if (CFG.links && CFG.links[key]) a.setAttribute("href", CFG.links[key]);
    });
    const y = $("copyright-year");
    if (y && CFG.copyrightYear) y.textContent = CFG.copyrightYear;
  }

  /* ------------------------------------------------------------------
     init
     ------------------------------------------------------------------ */
  bindConfig();
  els.ruleCount.textContent = String(Scanner.RULES.length);
  const initial = location.hash.slice(1);
  loadSample(SAMPLES.some((s) => s.id === initial) ? initial : "env-theft", { updateHash: false });
})();
