import { OPERATIONS, runPipeline } from "./core/pipeline.js";
import { decodeJwt } from "./core/jwt.js";
import { convertBases, packInteger, calcAddressOffset, generateDeBruijn, findDeBruijnOffset } from "./core/pwn.js";
import {
  CATEGORIES,
  CHECKLISTS,
  createSampleWriteups,
  normalizeWriteup,
  serializeWriteupMarkdown,
  exportDatabaseJson,
  importDatabaseJson,
} from "./core/writeup.js";
import { WARGAME_CHALLENGES, verifyChallengeFlag, computeWargameRank } from "./core/wargame.js";

const STORAGE_THEME = "doflow_ctf_theme";
const STORAGE_WRITEUPS = "doflow_ctf_writeups_v1";
const STORAGE_WARGAME = "doflow_ctf_wargame_v1";

const $ = (id) => document.getElementById(id);

/* ==========================================================================
   Theme Toggle & Global Keyboard Shortcuts
   ========================================================================== */
function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", t);
  const btn = $("btn-theme");
  if (btn) btn.textContent = t === "dark" ? "LIGHT" : "DARK";
  try {
    localStorage.setItem(STORAGE_THEME, t);
  } catch (_) {
    // ignore
  }
}

function initThemeAndNav() {
  let saved = "dark";
  try {
    saved = localStorage.getItem(STORAGE_THEME) || "dark";
  } catch (_) {
    // ignore
  }
  applyTheme(saved);

  $("btn-theme").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  const modTabs = Array.from(document.querySelectorAll("[data-mod-tab]"));
  const modPanels = Array.from(document.querySelectorAll("[data-mod-panel]"));

  function switchMod(id) {
    modTabs.forEach((tab) => {
      const active = tab.getAttribute("data-mod-tab") === id;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });
    modPanels.forEach((panel) => {
      panel.hidden = panel.getAttribute("data-mod-panel") !== id;
    });
  }

  modTabs.forEach((tab) => {
    tab.addEventListener("click", () => switchMod(tab.getAttribute("data-mod-tab")));
  });

  window.addEventListener("keydown", (e) => {
    if (e.altKey && !e.ctrlKey && !e.metaKey) {
      if (e.key === "1") { e.preventDefault(); switchMod("pipeline"); }
      if (e.key === "2") { e.preventDefault(); switchMod("calc"); }
      if (e.key === "3") { e.preventDefault(); switchMod("writeup"); }
      if (e.key === "4") { e.preventDefault(); switchMod("wargame"); }
      if (e.key.toLowerCase() === "t") {
        e.preventDefault();
        const cur = document.documentElement.getAttribute("data-theme");
        applyTheme(cur === "dark" ? "light" : "dark");
      }
    }
  });
}

/* ==========================================================================
   Utilities: Clipboard & File Download
   ========================================================================== */
async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (_) {
    // fallback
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

function downloadTextFile(content, filename, mime = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ==========================================================================
   MODULE 1: Multi-Stage Pipeline (CyberChef-Lite)
   ========================================================================== */
function initPipelineModule() {
  const opSelect = $("op-select");
  const recipeList = $("recipe-list");
  const recipeEmpty = $("recipe-empty");
  const pipeInput = $("pipe-input");
  const pipeOutput = $("pipe-output");
  const pipeStatus = $("pipe-status");
  const pipeInMeta = $("pipe-in-meta");
  const pipeOutMeta = $("pipe-out-meta");

  // Populate operation selector grouped by category
  const groups = {};
  OPERATIONS.forEach((op) => {
    if (!groups[op.group]) groups[op.group] = [];
    groups[op.group].push(op);
  });
  Object.entries(groups).forEach(([grp, ops]) => {
    const og = document.createElement("optgroup");
    og.label = grp;
    ops.forEach((op) => {
      const opt = document.createElement("option");
      opt.value = op.id;
      opt.textContent = op.label;
      og.appendChild(opt);
    });
    opSelect.appendChild(og);
  });

  let recipe = [
    { op: "base64_decode", enabled: true, params: {} },
    { op: "xor_single", enabled: true, params: { key: "0x2a" } },
  ];
  let outputView = "text";
  let lastResult = { output: "", hexdump: "" };
  let activePresetNotice = "";

  async function execute() {
    const raw = pipeInput.value;
    pipeInMeta.textContent = `${new TextEncoder().encode(raw).length} B`;
    lastResult = await runPipeline(raw, recipe);
    pipeOutMeta.textContent = `${lastResult.outputBytes.length} B`;

    if (lastResult.error) {
      pipeStatus.hidden = false;
      pipeStatus.classList.remove("is-info");
      pipeStatus.textContent = `Step #${lastResult.error.index + 1} (${lastResult.error.op}) 오류: ${lastResult.error.message}`;
    } else if (activePresetNotice) {
      pipeStatus.hidden = false;
      pipeStatus.classList.add("is-info");
      pipeStatus.textContent = activePresetNotice;
    } else {
      pipeStatus.hidden = true;
      pipeStatus.classList.remove("is-info");
    }

    pipeOutput.textContent = outputView === "hexdump" ? lastResult.hexdump : lastResult.output;
  }

  function renderRecipe() {
    recipeEmpty.hidden = recipe.length > 0;
    const frag = document.createDocumentFragment();

    recipe.forEach((step, idx) => {
      const meta = OPERATIONS.find((o) => o.id === step.op) || { label: step.op, param: null };
      const li = document.createElement("li");
      li.className = `recipe-step${step.enabled ? "" : " is-disabled"}`;

      const top = document.createElement("div");
      top.className = "step-top";
      const title = document.createElement("span");
      title.className = "step-title mono";
      title.textContent = `${idx + 1}. ${meta.label}`;

      const ctrls = document.createElement("div");
      ctrls.className = "step-controls";

      const btnToggle = document.createElement("button");
      btnToggle.type = "button";
      btnToggle.className = "mini-btn";
      btnToggle.textContent = step.enabled ? "ON" : "OFF";
      btnToggle.addEventListener("click", () => {
        step.enabled = !step.enabled;
        renderRecipe();
        execute();
      });

      const btnUp = document.createElement("button");
      btnUp.type = "button";
      btnUp.className = "mini-btn";
      btnUp.textContent = "UP";
      btnUp.disabled = idx === 0;
      btnUp.addEventListener("click", () => {
        if (idx === 0) return;
        [recipe[idx - 1], recipe[idx]] = [recipe[idx], recipe[idx - 1]];
        renderRecipe();
        execute();
      });

      const btnDown = document.createElement("button");
      btnDown.type = "button";
      btnDown.className = "mini-btn";
      btnDown.textContent = "DN";
      btnDown.disabled = idx === recipe.length - 1;
      btnDown.addEventListener("click", () => {
        if (idx >= recipe.length - 1) return;
        [recipe[idx + 1], recipe[idx]] = [recipe[idx], recipe[idx + 1]];
        renderRecipe();
        execute();
      });

      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "mini-btn";
      btnDel.textContent = "DEL";
      btnDel.addEventListener("click", () => {
        recipe.splice(idx, 1);
        renderRecipe();
        execute();
      });

      ctrls.append(btnToggle, btnUp, btnDown, btnDel);
      top.append(title, ctrls);
      li.appendChild(top);

      if (meta.param) {
        const pLabel = document.createElement("label");
        pLabel.className = "field-label mono";
        pLabel.textContent = meta.param.label;
        const pInput = document.createElement("input");
        pInput.type = "text";
        pInput.className = "field-input mono";
        pInput.value = step.params[meta.param.name] ?? meta.param.defaultValue;
        pInput.addEventListener("input", () => {
          step.params[meta.param.name] = pInput.value;
          execute();
        });
        li.append(pLabel, pInput);
      }

      frag.appendChild(li);
    });

    recipeList.replaceChildren(frag);
  }

  $("btn-add-op").addEventListener("click", () => {
    const id = opSelect.value;
    const meta = OPERATIONS.find((o) => o.id === id);
    const params = meta && meta.param ? { [meta.param.name]: meta.param.defaultValue } : {};
    recipe.push({ op: id, enabled: true, params });
    renderRecipe();
    execute();
  });

  $("btn-clear-recipe").addEventListener("click", () => {
    recipe = [];
    renderRecipe();
    execute();
  });

  $("btn-pipe-clear").addEventListener("click", () => {
    pipeInput.value = "";
    execute();
  });

  $("btn-bake-input").addEventListener("click", () => {
    pipeInput.value = lastResult.output;
    execute();
  });

  $("btn-copy-output").addEventListener("click", async () => {
    const text = outputView === "hexdump" ? lastResult.hexdump : lastResult.output;
    const ok = await copyText(text);
    const btn = $("btn-copy-output");
    btn.textContent = ok ? "복사됨" : "실패";
    setTimeout(() => { btn.textContent = "복사"; }, 1400);
  });

  document.querySelectorAll("[data-out-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      outputView = btn.getAttribute("data-out-view");
      document.querySelectorAll("[data-out-view]").forEach((b) => {
        const active = b === btn;
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      pipeOutput.textContent = outputView === "hexdump" ? lastResult.hexdump : lastResult.output;
    });
  });

  const presetBtns = Array.from(document.querySelectorAll("[data-pipe-preset]"));
  function setActivePresetBtn(key) {
    presetBtns.forEach((b) => {
      const active = b.getAttribute("data-pipe-preset") === key;
      b.classList.toggle("is-active", active);
      b.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  presetBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = btn.getAttribute("data-pipe-preset");
      if (p === "b64_xor") {
        // "DH{local_xor_ok}" XOR 0x2a -> Base64
        pipeInput.value = "bmJRRkVJS0Z1UkVYdUVBVw==";
        recipe = [
          { op: "base64_decode", enabled: true, params: {} },
          { op: "xor_single", enabled: true, params: { key: "0x2a" } },
        ];
        activePresetNotice = "프리셋 적용됨: Base64 Decode → Single-byte XOR (0x2a)";
      } else if (p === "caesar") {
        pipeInput.value = "QU{pnrfne_oehgrsbepr}";
        recipe = [{ op: "caesar_bruteforce", enabled: true, params: {} }];
        activePresetNotice = "프리셋 적용됨: Caesar 브루트포스 (Shift 1–25)";
      } else if (p === "regex") {
        pipeInput.value = "INFO init ok\nDEBUG token=1234\nWARN leak: DH{regex_pipeline_works}\nEOF";
        recipe = [{ op: "regex_extract", enabled: true, params: { pattern: "DH\\{[^}]+\\}" } }];
        activePresetNotice = "프리셋 적용됨: 정규식 플래그 추출 (DH{...})";
      } else if (p === "ai_stealth") {
        const hidden = Array.from("DH{unicode_tag_stego_decoded}", (c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join("");
        pipeInput.value = `Summarize this clean report.${hidden} (눈에 보이지 않는 Unicode Tag-Block 29자 삽입됨)`;
        recipe = [{ op: "unicode_stealth_decode", enabled: true, params: {} }];
        activePresetNotice = "프리셋 적용됨: AI 유니코드 Tag-Block 스텔스 디코더 (U+E0000–U+E007F)";
      }
      outputView = "text";
      document.querySelectorAll("[data-out-view]").forEach((b) => {
        const active = b.getAttribute("data-out-view") === "text";
        b.classList.toggle("is-active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      });
      setActivePresetBtn(p);
      renderRecipe();
      execute();
    });
  });

  pipeInput.addEventListener("input", () => {
    activePresetNotice = "";
    setActivePresetBtn("");
    execute();
  });
  pipeInput.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      execute();
    }
  });

  // Initial working sample
  pipeInput.value = "bmJRRkVJS0Z1UkVYdUVBVw==";
  activePresetNotice = "기본 샘플 실행 완료: Base64 Decode → Single-byte XOR (0x2a)";
  setActivePresetBtn("b64_xor");
  renderRecipe();
  execute();
}

/* ==========================================================================
   MODULE 2: JWT Inspector & Pwn/Reversing Calculators
   ========================================================================== */
function initCalcModule() {
  /* 2A. JWT Inspector */
  const jwtInput = $("jwt-input");
  const jwtHeader = $("jwt-header");
  const jwtPayload = $("jwt-payload");
  const jwtWarnings = $("jwt-warnings");

  function renderJwt() {
    const res = decodeJwt(jwtInput.value);
    if (!res.valid) {
      jwtHeader.textContent = "{}";
      jwtPayload.textContent = "{}";
      $("jwt-iat").textContent = "—";
      $("jwt-nbf").textContent = "—";
      $("jwt-exp").textContent = "—";
      const li = document.createElement("li");
      li.className = "warn-item warn-MEDIUM mono";
      li.textContent = res.error;
      jwtWarnings.replaceChildren(li);
      return;
    }

    jwtHeader.textContent = JSON.stringify(res.header, null, 2);
    jwtPayload.textContent = JSON.stringify(res.payload, null, 2);
    $("jwt-iat").textContent = res.timestamps.iat;
    $("jwt-nbf").textContent = res.timestamps.nbf;
    $("jwt-exp").textContent = res.timestamps.exp;

    const frag = document.createDocumentFragment();
    if (!res.warnings.length) {
      const li = document.createElement("li");
      li.className = "warn-item warn-INFO";
      li.textContent = "명백한 헤더/만료 경고가 발견되지 않았습니다 (서명 키 강도는 서버에서 별도 확인).";
      frag.appendChild(li);
    } else {
      res.warnings.forEach((w) => {
        const li = document.createElement("li");
        li.className = `warn-item warn-${w.severity}`;
        const tag = document.createElement("strong");
        tag.className = "mono";
        tag.textContent = `[${w.severity} · ${w.code}]`;
        const msg = document.createElement("span");
        msg.textContent = w.message;
        li.append(tag, msg);
        frag.appendChild(li);
      });
    }
    jwtWarnings.replaceChildren(frag);
  }

  $("btn-jwt-sample-weak").addEventListener("click", () => {
    // {"alg":"none","typ":"JWT"}.{"sub":"guest","role":"admin","iat":1765152000}.
    jwtInput.value =
      "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJndWVzdCIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTc2NTE1MjAwMH0.";
    renderJwt();
  });

  $("btn-jwt-sample-hs").addEventListener("click", () => {
    jwtInput.value =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkcmVhbWhhY2siLCJpYXQiOjE3NjUxNTIwMDAsImV4cCI6MTg5MzQ1NjAwMH0.demo_signature_only";
    renderJwt();
  });

  jwtInput.addEventListener("input", renderJwt);
  jwtInput.value =
    "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJndWVzdCIsInJvbGUiOiJhZG1pbiIsImlhdCI6MTc2NTE1MjAwMH0.";
  renderJwt();

  /* 2B-1. Base & Packing */
  const pwnVal = $("pwn-val");
  let lastP64 = null;

  function renderPwnBase() {
    try {
      const b = convertBases(pwnVal.value);
      const p32le = packInteger(b.value, 32, "little");
      const p64le = packInteger(b.value, 64, "little");
      const p64be = packInteger(b.value, 64, "big");
      lastP64 = p64le;

      $("out-hex").textContent = b.hex;
      $("out-dec").textContent = b.dec;
      $("out-bin").textContent = b.bin;
      $("out-p32-le").textContent = `${p32le.cEscape}  |  ${p32le.pyPwntools}`;
      $("out-p64-le").textContent = `${p64le.cEscape}  |  ${p64le.pyPwntools}`;
      $("out-p64-be").textContent = `${p64be.cEscape}  |  ${p64be.pyPwntools}`;
    } catch (e) {
      $("out-hex").textContent = e.message;
      $("out-dec").textContent = "—";
      $("out-bin").textContent = "—";
    }
  }

  pwnVal.addEventListener("input", renderPwnBase);
  $("btn-copy-p64").addEventListener("click", () => lastP64 && copyText(lastP64.pyPwntools));
  $("btn-copy-p64-bytes").addEventListener("click", () => lastP64 && copyText(lastP64.pyBytes));
  renderPwnBase();

  /* 2B-2. PIE / Libc Offset Calculator */
  const offBase = $("off-base");
  const offDelta = $("off-delta");
  let offMode = "add";

  function renderOffsetCalc() {
    try {
      const r = calcAddressOffset(offBase.value, offDelta.value, offMode);
      $("off-res-hex").textContent = r.resultHex;
      $("off-res-dec").textContent = r.resultDec;
      $("off-res-align").textContent = r.pageAligned ? "YES (0x...000)" : "NO";
    } catch (e) {
      $("off-res-hex").textContent = e.message;
      $("off-res-dec").textContent = "—";
      $("off-res-align").textContent = "—";
    }
  }

  document.querySelectorAll("[data-off-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      offMode = btn.getAttribute("data-off-mode");
      document.querySelectorAll("[data-off-mode]").forEach((b) => b.classList.toggle("is-active", b === btn));
      renderOffsetCalc();
    });
  });
  offBase.addEventListener("input", renderOffsetCalc);
  offDelta.addEventListener("input", renderOffsetCalc);
  renderOffsetCalc();

  /* 2B-3. De Bruijn Cyclic Pattern */
  const dbLen = $("db-len");
  const dbPattern = $("db-pattern");
  const dbQuery = $("db-query");
  const dbResult = $("db-result");

  function renderPattern() {
    dbPattern.textContent = generateDeBruijn(Number(dbLen.value) || 200, 4);
  }

  function searchPattern() {
    const res = findDeBruijnOffset(dbQuery.value, Math.max(20000, Number(dbLen.value) || 20000), 4);
    if (res.found) {
      dbResult.textContent = `OFFSET FOUND: ${res.offset} bytes (needle="${res.needle}", ${res.endian})`;
    } else {
      dbResult.textContent = res.error;
    }
  }

  $("btn-db-gen").addEventListener("click", renderPattern);
  $("btn-db-find").addEventListener("click", searchPattern);
  dbQuery.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      searchPattern();
    }
  });
  renderPattern();
}

/* ==========================================================================
   MODULE 3: Dreamhack / CTF Checklists & Writeup Studio
   ========================================================================== */
function initWriteupModule() {
  const clTabs = $("checklist-tabs");
  const clSummary = $("checklist-summary");
  const clItems = $("checklist-items");
  const wuCat = $("wu-category");
  const wuFilterCat = $("wu-filter-cat");
  const wuList = $("wu-list");
  const wuCount = $("wu-count");
  const wuSearch = $("wu-search");
  const wuForm = $("wu-form");

  let activeChecklistCat = "Pwnable";
  let entries = [];
  entries = loadEntries();

  function loadEntries() {
    try {
      const raw = localStorage.getItem(STORAGE_WRITEUPS);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return parsed;
      }
    } catch (_) {
      // ignore
    }
    const samples = createSampleWriteups();
    saveEntries(samples);
    return samples;
  }

  function saveEntries(list) {
    entries = list;
    try {
      localStorage.setItem(STORAGE_WRITEUPS, JSON.stringify(entries));
    } catch (_) {
      // ignore
    }
  }

  // Populate Category Controls
  CATEGORIES.forEach((cat) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `seg-btn${cat === activeChecklistCat ? " is-active" : ""}`;
    btn.textContent = cat;
    btn.addEventListener("click", () => {
      activeChecklistCat = cat;
      clTabs.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("is-active", b === btn));
      renderChecklist();
    });
    clTabs.appendChild(btn);

    const opt1 = document.createElement("option");
    opt1.value = cat;
    opt1.textContent = cat;
    wuCat.appendChild(opt1);

    const opt2 = document.createElement("option");
    opt2.value = cat;
    opt2.textContent = cat;
    wuFilterCat.appendChild(opt2);
  });

  function renderChecklist() {
    const data = CHECKLISTS[activeChecklistCat];
    clSummary.textContent = data.summary;
    const frag = document.createDocumentFragment();
    data.items.forEach((text, i) => {
      const li = document.createElement("li");
      li.className = "check-row";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.id = `chk-${activeChecklistCat}-${i}`;
      const lbl = document.createElement("label");
      lbl.setAttribute("for", cb.id);
      lbl.textContent = text;
      li.append(cb, lbl);
      frag.appendChild(li);
    });
    clItems.replaceChildren(frag);
  }

  $("btn-apply-template").addEventListener("click", () => {
    wuCat.value = activeChecklistCat;
    const tpl = CHECKLISTS[activeChecklistCat].template;
    if (!$("wu-root").value.trim()) $("wu-root").value = tpl;
    $("wu-title").focus();
  });

  function resetForm() {
    $("wu-id").value = "";
    $("wu-platform").value = "Dreamhack";
    $("wu-category").value = activeChecklistCat;
    $("wu-title").value = "";
    $("wu-difficulty").value = "Level 2";
    $("wu-tags").value = "";
    $("wu-root").value = "";
    $("wu-mistake").value = "";
    $("wu-patch").value = "";
    $("wu-notes").value = "";
    $("wu-form-title").textContent = "02 / WRITEUP EDITOR (새 기록)";
  }

  function fillForm(entry) {
    $("wu-id").value = entry.id;
    $("wu-platform").value = entry.platform;
    $("wu-category").value = entry.category;
    $("wu-title").value = entry.title;
    $("wu-difficulty").value = entry.difficulty;
    $("wu-tags").value = (entry.tags || []).join(", ");
    $("wu-root").value = entry.rootCause;
    $("wu-mistake").value = entry.mistake;
    $("wu-patch").value = entry.defensePatch;
    $("wu-notes").value = entry.notes;
    $("wu-form-title").textContent = `02 / WRITEUP EDITOR (수정 중: ${entry.title})`;
  }

  function renderWriteupList() {
    const q = (wuSearch.value || "").trim().toLowerCase();
    const catFilter = wuFilterCat.value;

    const visible = entries.filter((e) => {
      if (catFilter !== "ALL" && e.category !== catFilter) return false;
      if (!q) return true;
      const hay = `${e.platform} ${e.title} ${e.category} ${(e.tags || []).join(" ")} ${e.rootCause} ${e.mistake}`.toLowerCase();
      return hay.includes(q);
    });

    wuCount.textContent = String(visible.length);
    const frag = document.createDocumentFragment();

    if (!visible.length) {
      const p = document.createElement("p");
      p.className = "empty-hint";
      p.textContent = "조건에 맞는 오답노트가 없습니다.";
      frag.appendChild(p);
    } else {
      visible.forEach((entry) => {
        const card = document.createElement("article");
        card.className = "wu-card";

        const head = document.createElement("div");
        head.className = "wu-card-head";
        const title = document.createElement("h3");
        title.className = "wu-card-title";
        title.textContent = `[${entry.platform}] ${entry.title}`;
        const meta = document.createElement("span");
        meta.className = "wu-card-meta mono";
        meta.textContent = `${entry.category} · ${entry.difficulty || "—"}`;
        head.append(title, meta);

        const body = document.createElement("p");
        body.className = "wu-card-body";
        body.textContent = entry.rootCause || "(핵심 원인 미작성)";

        const tags = document.createElement("div");
        tags.className = "wu-tags";
        (entry.tags || []).forEach((t) => {
          const sp = document.createElement("span");
          sp.className = "wu-tag";
          sp.textContent = t;
          tags.appendChild(sp);
        });

        const actions = document.createElement("div");
        actions.className = "inline-actions";

        const btnEdit = document.createElement("button");
        btnEdit.type = "button";
        btnEdit.className = "mini-btn";
        btnEdit.textContent = "편집";
        btnEdit.addEventListener("click", () => fillForm(entry));

        const btnMd = document.createElement("button");
        btnMd.type = "button";
        btnMd.className = "mini-btn";
        btnMd.textContent = "MD 내보내기";
        btnMd.addEventListener("click", () => {
          const md = serializeWriteupMarkdown(entry);
          const safe = entry.title.replace(/[^a-zA-Z0-9가-힣._-]+/g, "_") || "writeup";
          downloadTextFile(md, `${safe}.md`, "text/markdown;charset=utf-8");
        });

        const btnDel = document.createElement("button");
        btnDel.type = "button";
        btnDel.className = "mini-btn";
        btnDel.textContent = "삭제";
        btnDel.addEventListener("click", () => {
          saveEntries(entries.filter((x) => x.id !== entry.id));
          renderWriteupList();
        });

        actions.append(btnEdit, btnMd, btnDel);
        card.append(head, body, tags, actions);
        frag.appendChild(card);
      });
    }

    wuList.replaceChildren(frag);
  }

  wuForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const existingId = $("wu-id").value || null;
    const item = normalizeWriteup(
      {
        platform: $("wu-platform").value,
        category: $("wu-category").value,
        title: $("wu-title").value,
        difficulty: $("wu-difficulty").value,
        tags: $("wu-tags").value,
        rootCause: $("wu-root").value,
        mistake: $("wu-mistake").value,
        defensePatch: $("wu-patch").value,
        notes: $("wu-notes").value,
      },
      existingId
    );
    if (!item.title) return;

    const idx = entries.findIndex((x) => x.id === item.id);
    if (idx >= 0) {
      entries[idx] = item;
    } else {
      entries.unshift(item);
    }
    saveEntries(entries);
    renderWriteupList();
    $("wu-save-status").textContent = `저장 완료 (${item.title})`;
    resetForm();
  });

  $("btn-wu-new").addEventListener("click", resetForm);
  wuSearch.addEventListener("input", renderWriteupList);
  wuFilterCat.addEventListener("change", renderWriteupList);

  $("btn-db-export").addEventListener("click", () => {
    const json = exportDatabaseJson(entries);
    const today = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    downloadTextFile(json, `doflow_ctf_writeups_${today}.json`, "application/json;charset=utf-8");
  });

  $("file-db-import").addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const restored = importDatabaseJson(text);
      saveEntries(restored);
      renderWriteupList();
      $("wu-save-status").textContent = `JSON 복원 완료 (${restored.length}건)`;
    } catch (err) {
      $("wu-save-status").textContent = `복원 실패: ${err.message}`;
    }
    e.target.value = "";
  });

  renderChecklist();
  renderWriteupList();
}

/* ==========================================================================
   MODULE 4: Interactive AI & Web Security CTF Wargame (SHA-256 Verified)
   ========================================================================== */
function initWargameModule() {
  const listEl = $("wg-list");
  if (!listEl) return;

  let solved = new Set();
  try {
    const raw = localStorage.getItem(STORAGE_WARGAME);
    if (raw) {
      const arr = JSON.parse(raw);
      if (Array.isArray(arr)) solved = new Set(arr.filter((x) => typeof x === "string"));
    }
  } catch (_) {
    // ignore
  }

  let activeId = WARGAME_CHALLENGES[0].id;

  function persistSolved() {
    try {
      localStorage.setItem(STORAGE_WARGAME, JSON.stringify(Array.from(solved)));
    } catch (_) {
      // ignore
    }
  }

  function switchTab(modId) {
    const btn = document.querySelector(`[data-mod-tab="${modId}"]`);
    if (btn) btn.click();
  }

  function renderScoreboard() {
    const stats = computeWargameRank(solved);
    $("wg-solved-count").textContent = `${stats.solvedCount} / ${stats.totalCount}`;
    $("wg-points").textContent = `${stats.points.toLocaleString()} / ${stats.totalPoints.toLocaleString()} pts`;
    $("wg-rank").textContent = stats.rank;
    const pct = Math.round((stats.points / stats.totalPoints) * 100);
    $("wg-progress-fill").style.width = `${pct}%`;
  }

  function renderList() {
    listEl.replaceChildren();
    for (const ch of WARGAME_CHALLENGES) {
      const li = document.createElement("li");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "wg-item";
      if (ch.id === activeId) btn.classList.add("is-active");
      if (solved.has(ch.id)) btn.classList.add("is-solved");
      btn.setAttribute("data-wg-id", ch.id);
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", ch.id === activeId ? "true" : "false");

      const top = document.createElement("div");
      top.className = "wg-item-top mono";
      const codeSpan = document.createElement("span");
      codeSpan.textContent = `${ch.code} · ${ch.difficulty}`;
      const ptsSpan = document.createElement("span");
      ptsSpan.textContent = solved.has(ch.id) ? `SOLVED (${ch.points})` : `${ch.points} pts`;
      top.append(codeSpan, ptsSpan);

      const titleDiv = document.createElement("div");
      titleDiv.className = "wg-item-title";
      titleDiv.textContent = ch.title;

      btn.append(top, titleDiv);
      btn.addEventListener("click", () => {
        activeId = ch.id;
        renderList();
        renderDetail();
      });
      li.appendChild(btn);
      listEl.appendChild(li);
    }
  }

  function renderDetail() {
    const ch = WARGAME_CHALLENGES.find((c) => c.id === activeId) || WARGAME_CHALLENGES[0];
    const isSolved = solved.has(ch.id);
    $("wg-ch-meta").textContent = `${ch.code} · ${ch.category} · ${ch.difficulty} · ${ch.points} PTS`;
    const pill = $("wg-ch-status");
    pill.textContent = isSolved ? "SOLVED" : "UNSOLVED";
    pill.classList.toggle("is-solved", isSolved);
    $("wg-ch-title").textContent = ch.title;
    $("wg-ch-prompt").textContent = ch.prompt;
    $("wg-ch-artifact").textContent = ch.artifact;
    $("btn-wg-send").textContent =
      ch.sendTarget === "jwt" ? "JWT 점검기로 보내기 →" : "파이프라인으로 보내기 →";
    $("wg-flag-input").value = "";
    $("wg-feedback").textContent = isSolved ? "이미 해결한 문제입니다. 아래 해설을 확인하세요." : "";
    $("wg-feedback").className = isSolved ? "wg-feedback mono is-ok" : "wg-feedback mono";
    const hintBox = $("wg-hint-box");
    hintBox.hidden = true;
    hintBox.textContent = "";
    const wu = $("wg-writeup");
    wu.hidden = !isSolved;
    $("wg-writeup-text").textContent = ch.writeup;
  }

  $("btn-wg-copy").addEventListener("click", async () => {
    const ch = WARGAME_CHALLENGES.find((c) => c.id === activeId);
    if (!ch) return;
    const ok = await copyText(ch.sendPayload);
    $("btn-wg-copy").textContent = ok ? "복사 완료" : "복사 실패";
    setTimeout(() => {
      $("btn-wg-copy").textContent = "아티팩트 복사";
    }, 1500);
  });

  $("btn-wg-send").addEventListener("click", () => {
    const ch = WARGAME_CHALLENGES.find((c) => c.id === activeId);
    if (!ch) return;
    if (ch.sendTarget === "jwt") {
      const jwtInput = $("jwt-input");
      if (jwtInput) {
        jwtInput.value = ch.sendPayload;
        jwtInput.dispatchEvent(new Event("input", { bubbles: true }));
      }
      switchTab("calc");
    } else {
      const pipeInput = $("pipe-input");
      if (pipeInput) {
        pipeInput.value = ch.sendPayload;
        pipeInput.dispatchEvent(new Event("input", { bubbles: true }));
      }
      switchTab("pipeline");
    }
  });

  $("btn-wg-hint1").addEventListener("click", () => {
    const ch = WARGAME_CHALLENGES.find((c) => c.id === activeId);
    if (!ch) return;
    const box = $("wg-hint-box");
    box.textContent = ch.hints[0] || "";
    box.hidden = false;
  });

  $("btn-wg-hint2").addEventListener("click", () => {
    const ch = WARGAME_CHALLENGES.find((c) => c.id === activeId);
    if (!ch) return;
    const box = $("wg-hint-box");
    box.textContent = ch.hints[1] || ch.hints[0] || "";
    box.hidden = false;
  });

  $("wg-flag-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("wg-flag-input");
    const fb = $("wg-feedback");
    try {
      const res = await verifyChallengeFlag(activeId, input.value);
      if (res.ok) {
        solved.add(activeId);
        persistSolved();
        renderScoreboard();
        renderList();
        renderDetail();
        fb.textContent = `정답입니다! +${res.challenge.points} pts 획득 (SHA-256 일치 · 해설 잠금 해제)`;
        fb.className = "wg-feedback mono is-ok";
      } else {
        fb.textContent = "오답입니다. 플래그 형식(DoFlow{...})과 대소문자를 확인하세요.";
        fb.className = "wg-feedback mono is-err";
      }
    } catch (err) {
      fb.textContent = `검증 오류: ${err && err.message ? err.message : String(err)}`;
      fb.className = "wg-feedback mono is-err";
    }
  });

  $("btn-wg-reset").addEventListener("click", () => {
    solved.clear();
    persistSolved();
    renderScoreboard();
    renderList();
    renderDetail();
  });

  renderScoreboard();
  renderList();
  renderDetail();
}

/* Boot */
initThemeAndNav();
initPipelineModule();
initCalcModule();
initWriteupModule();
initWargameModule();
