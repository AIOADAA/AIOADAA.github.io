(function () {
  "use strict";

  let summaryData = null;
  let sampleData = [];
  let lang = "ko";
  let repoMode = "sec";
  let ruleMode = "sec";

  const I18N = {
    ko: {
      eyebrow: "EMPIRICAL SECURITY STUDY // STATIC-ONLY · NON-EXECUTING",
      title: "AI 에이전트 & MCP 생태계 보안 실태 연구 2027",
      kpi1: "조사 저장소 총 GitHub 스타 (8곳)",
      kpi2: "스캔 유닛 / 실제 파일 (오류 0건)",
      kpi3: "정책·위생 규칙 비중 (허용 목록 미설정)",
      kpi4: "규칙 분리 + v4.4 보정 시 BLOCK 비중",
      tblTitle: "8대 플래그십 저장소 비교",
      modeSec: "보안 시그널 기준 (권장)",
      modeRaw: "기본 정책 기준 (전체)",
      thRepo: "저장소",
      thEco: "생태계",
      thStars: "스타",
      thUnits: "유닛",
      thFiles: "파일",
      thHits: "탐지 수",
      capNote: "* ComposioHQ/awesome-claude-skills 및 github/awesome-copilot은 재현 시간 일관성을 위해 400유닛 상한 적용. 링크 인덱스 전용 저장소(VoltAgent/awesome-agent-skills)는 투명하게 제외했습니다.",
      rulesTitle: "상위 탐지 규칙 분포",
      rulesSec: "순수 보안 시그널 TOP 12",
      rulesAll: "위생 포함 전체 TOP 12",
      stdTitle: "OWASP LLM / MCP · CWE 표준 매핑 (상위 10)",
      fpTitle: "선별 BLOCK 사례 정성 검토 (n=30) · 타당성 한계",
      tpHead: "문맥 검토가 필요한 코드 패턴 (n=30 정성 검토)",
      fpHead: "v4.3.0 → v4.4.0 실증 오탐(FP) 보정 결과",
      sampleHead: "마스킹된 대표 BLOCK 샘플 (자동 시크릿 제거 완료)",
      btnLang: "EN",
    },
    en: {
      eyebrow: "EMPIRICAL SECURITY STUDY // STATIC-ONLY · NON-EXECUTING",
      title: "State of AI Agent & MCP Ecosystem Security 2027",
      kpi1: "Combined GitHub stars (8 repos)",
      kpi2: "Audited units / files (0 errors)",
      kpi3: "Policy/hygiene rule share (empty allowlist)",
      kpi4: "BLOCK share (security rules + v4.4)",
      tblTitle: "8 Flagship Repository Comparison",
      modeSec: "Security Signals (Recommended)",
      modeRaw: "Raw Default Policy",
      thRepo: "Repository",
      thEco: "Ecosystem",
      thStars: "Stars",
      thUnits: "Units",
      thFiles: "Files",
      thHits: "Hits",
      capNote: "* ComposioHQ/awesome-claude-skills and github/awesome-copilot are capped at 400 units for deterministic runtime. Link-only index VoltAgent/awesome-agent-skills was transparently excluded.",
      rulesTitle: "Top Triggered Rules",
      rulesSec: "Security Signals Top 12",
      rulesAll: "All Rules (incl. Hygiene) Top 12",
      stdTitle: "OWASP LLM / MCP & CWE Mapping (Top 10)",
      fpTitle: "Qualitative Review of Selected BLOCK Alerts (n=30)",
      tpHead: "Patterns Requiring Contextual Review (n=30)",
      fpHead: "Empirical v4.3.0 → v4.4.0 FP Ablation Results",
      sampleHead: "Sanitized Representative BLOCK Samples (Secrets Redacted)",
      btnLang: "KO",
    },
  };

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v));
    }
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function renderRepos() {
    const tbody = document.getElementById("repo-tbody");
    if (!tbody || !summaryData) return;
    tbody.innerHTML = "";
    summaryData.repositories.forEach((r) => {
      const tr = el("tr");
      const p = repoMode === "sec" ? r.sec_pass_count : r.pass_count;
      const w = repoMode === "sec" ? r.sec_warn_count : r.warn_count;
      const b = repoMode === "sec" ? r.sec_block_count : r.block_count;
      const hits = repoMode === "sec" ? r.security_findings : r.total_findings;
      const label = r.units_capped ? r.repo + "*" : r.repo;
      tr.appendChild(el("td", { class: "mono" }, label));
      tr.appendChild(el("td", null, r.ecosystem));
      tr.appendChild(el("td", { class: "num" }, r.stars.toLocaleString()));
      tr.appendChild(el("td", { class: "num" }, String(r.units_scanned)));
      tr.appendChild(el("td", { class: "num" }, r.files_scanned.toLocaleString()));
      tr.appendChild(el("td", { class: "num" }, String(p)));
      tr.appendChild(el("td", { class: "num" }, String(w)));
      tr.appendChild(el("td", { class: "num" }, String(b)));
      tr.appendChild(el("td", { class: "num" }, hits.toLocaleString()));
      tbody.appendChild(tr);
    });
  }

  function renderBars(containerId, rows, labelKey, countKey, mode) {
    const wrap = document.getElementById(containerId);
    if (!wrap || !rows.length) return;
    wrap.innerHTML = "";
    const maxVal = Math.max(...rows.map((x) => x[countKey]), 1);
    rows.forEach((item) => {
      const row = el("div", { class: "bar-row" });
      const lbl = el("div", { class: "mono" }, item[labelKey]);
      if (item.is_hygiene) {
        lbl.appendChild(el("span", { class: "pill pill-hygiene", style: "margin-left:0.4rem;" }, "hygiene"));
      }
      const track = el("div", { class: "bar-track" });
      const fillClass = item.is_hygiene ? "bar-fill hygiene" : mode === "block" ? "bar-fill block" : "bar-fill";
      const fill = el("div", { class: fillClass });
      fill.style.width = Math.max(2, (item[countKey] / maxVal) * 100).toFixed(1) + "%";
      track.appendChild(fill);
      const cnt = el("div", { class: "mono", style: "text-align:right;font-weight:600;" }, item[countKey].toLocaleString());
      row.appendChild(lbl);
      row.appendChild(track);
      row.appendChild(cnt);
      wrap.appendChild(row);
    });
  }

  function renderRules() {
    if (!summaryData) return;
    const rows = (ruleMode === "sec" ? summaryData.top_security_rules : summaryData.top_rules).slice(0, 12);
    renderBars("rules-bars", rows, "rule", "count", ruleMode === "sec" ? "block" : "std");
  }

  function renderStandards() {
    if (!summaryData) return;
    renderBars("standards-bars", summaryData.top_standards.slice(0, 10), "standard", "count", "std");
  }

  function renderSamples() {
    const wrap = document.getElementById("sample-list");
    if (!wrap) return;
    wrap.innerHTML = "";
    sampleData.slice(0, 10).forEach((s) => {
      const card = el("div", { class: "sample-item" });
      const meta = el("div", { class: "sample-meta" });
      meta.appendChild(el("span", { class: "pill pill-block" }, s.rule));
      meta.appendChild(el("span", { class: "mono" }, `${s.repo} · ${s.unit}/${s.path}:${s.line}`));
      card.appendChild(meta);
      card.appendChild(el("code", { class: "sample-code" }, s.snippet || "(line unavailable)"));
      wrap.appendChild(card);
    });
  }

  function applyLang() {
    const dict = I18N[lang];
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const k = node.getAttribute("data-i18n");
      if (dict[k]) node.textContent = dict[k];
    });
    const btn = document.getElementById("btn-lang");
    if (btn) btn.textContent = dict.btnLang;
    document.documentElement.lang = lang;
  }

  document.getElementById("btn-lang")?.addEventListener("click", () => {
    lang = lang === "ko" ? "en" : "ko";
    applyLang();
  });
  document.getElementById("btn-mode-sec")?.addEventListener("click", (e) => {
    repoMode = "sec";
    e.currentTarget.classList.add("active");
    document.getElementById("btn-mode-raw")?.classList.remove("active");
    renderRepos();
  });
  document.getElementById("btn-mode-raw")?.addEventListener("click", (e) => {
    repoMode = "raw";
    e.currentTarget.classList.add("active");
    document.getElementById("btn-mode-sec")?.classList.remove("active");
    renderRepos();
  });
  document.getElementById("btn-rules-sec")?.addEventListener("click", (e) => {
    ruleMode = "sec";
    e.currentTarget.classList.add("active");
    document.getElementById("btn-rules-all")?.classList.remove("active");
    renderRules();
  });
  document.getElementById("btn-rules-all")?.addEventListener("click", (e) => {
    ruleMode = "all";
    e.currentTarget.classList.add("active");
    document.getElementById("btn-rules-sec")?.classList.remove("active");
    renderRules();
  });

  Promise.all([
    fetch("./data/summary.json").then((r) => r.json()),
    fetch("./data/audit_samples.json").then((r) => r.json()).catch(() => []),
  ])
    .then(([sum, samples]) => {
      summaryData = sum;
      sampleData = samples;
      renderRepos();
      renderRules();
      renderStandards();
      renderSamples();
    })
    .catch((err) => {
      console.error("Failed to load study data:", err);
    });
})();
