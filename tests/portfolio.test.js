import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";

const ROOT = path.resolve(import.meta.dirname, "..");
const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
const appJs = fs.readFileSync(path.join(ROOT, "app.js"), "utf8");
const shieldHtml = fs.readFileSync(path.join(ROOT, "claude-shield/index.html"), "utf8");
const shieldJs = fs.readFileSync(path.join(ROOT, "claude-shield/shield.js"), "utf8");
const shieldCss = fs.readFileSync(path.join(ROOT, "claude-shield/shield.css"), "utf8");

test("contains required pure security researcher identity and links", () => {
  for (const token of [
    "dohyeon2233",
    "Chosun University",
    "skill-audit-guard",
    "mcp-runtime-guard",
    "agent-security-study-2027",
    "0xDEADBEEF",
    "gimul9999@gmail.com",
    'id="timeline"',
    "2026.12",
    "2026.11",
  ]) {
    assert.ok(html.includes(token), `missing expected token: ${token}`);
  }
});

test("excludes commercial sales clutter and teammates' real names", () => {
  for (const [label, content] of [["index.html", html], ["app.js", appJs],
    ["claude-shield/index.html", shieldHtml], ["shield.js", shieldJs], ["shield.css", shieldCss]]) {
    for (const forbidden of ["StoryShorts", "QuantLab", "10초 견적", "크몽", "썰 쇼츠", "DoFlow"]) {
      assert.ok(!content.includes(forbidden), `unexpected commercial/old brand string in ${label}: ${forbidden}`);
    }
    for (const name of ["안해찬", "윤 산", "윤산", "노동현"]) {
      assert.ok(!content.includes(name), `unexpected teammate real name in ${label}`);
    }
  }
});

test("provides Korean translations for project cards, rigor note, and timeline", () => {
  for (const key of ["p1Desc", "p2Desc", "p3Desc", "p4Desc", "rigorNote", "tlTitle"]) {
    assert.ok(html.includes(`data-i18n="${key}"`), `missing data-i18n="${key}" in index.html`);
    assert.ok(appJs.includes(`${key}:`), `missing translation key ${key} in app.js`);
  }
  const koBlock = appJs.split("ko: {")[1] || "";
  for (const koSnippet of [
    "공개 오픈소스 저장소 8곳",
    "오프라인·무의존성으로 정적 점검",
    "양방향 stdio JSON-RPC 보안 프록시",
    "광주정보보호지원센터장상(Team 0xDEADBEEF)",
    "연구 범위 및 한계 안내",
    "연혁 & 수상 기록",
  ]) {
    assert.ok(koBlock.includes(koSnippet), `missing Korean copy in app.js: ${koSnippet}`);
  }
  assert.ok(appJs.includes("localStorage.setItem(\"dohyeon_lang\""), "missing language persistence");
});

test("includes 12 equal-width project cards with EN/KO copy and CI details for cards 9–12", () => {
  const grid = html.split('<div class="cards">')[1].split("</section>")[0];
  const cards = grid.match(/<article class="card(?: card-wide)?"[^>]*>[\s\S]*?<\/article>/g) ?? [];
  assert.equal(cards.length, 12);
  assert.ok(!grid.includes("card-wide"));
  assert.match(html, /href="\.\/claude-shield\/"[^>]*>Try Claude Shield ↗/);
  assert.ok(cards[7].includes("safe-game-compressor"));
  const en = appJs.match(/en: \{([\s\S]*?)\n    \},/)?.[1] ?? "";
  const ko = appJs.match(/ko: \{([\s\S]*?)\n    \}/)?.[1] ?? "";
  for (const [number, repo, token, ...details] of [
    [9, "mcp-soc-detection-rules", "CVE-2025-53109", "V1.5", "11 Rules (5 YARA · 6 Sigma)", "pySigma & yara-python CI Green"],
    [10, "fastapi-devsecops-gate-demo", "CycloneDX SBOM", "V1.2", "OpenAPI==SBOM 1.2.0", "18/18 Tests"],
    [11, "mcp-vuln-lab", "CVE-2025-6514", "V1.2", "15/15 Tests", "--strict-symlink"],
    [12, "claude-code-mcp-shield", "PreToolUse", "CLAUDE CODE HOOK · MIT · V1.0.0", "hookSpecificOutput",
      "Win + Ubuntu CI Green", 'data-i18n="p12Title"', 'href="./claude-shield/"', "https://github.com/AIOADAA/claude-code-mcp-shield"],
  ]) {
    const card = cards[number - 1];
    for (const detail of details) assert.ok(card.includes(detail), `missing ${detail} in ${repo}`);
    const key = `p${number}Desc`;
    assert.ok(card.includes(`>${repo}</h3>`));
    const copy = card.match(new RegExp(`<p data-i18n="${key}">([^<]+)</p>`))?.[1];
    assert.ok(copy?.includes(token), `missing ${token} in HTML ${key}`);
    for (const [lang, block] of [["en", en], ["ko", ko]]) {
      assert.ok(block.includes(`p${number}Title: "${repo}"`), `missing ${repo} in ${lang}`);
      const desc = block.match(new RegExp(`${key}:\\s*"([^"]+)"`))?.[1];
      assert.ok(desc?.includes(token), `missing ${token} in ${lang}.${key}`);
      if (lang === "en") assert.equal(desc, copy);
      else assert.match(desc, /[가-힣]/);
    }
  }
});

test("Shield's six buttons produce hook JSON, audit findings or silent success", () => {
  for (const token of ["hookSpecificOutput", "payload-input", "btn-run", "btn-lang", "shield.js", "shield.css", "connect-src 'none'"]) {
    assert.ok(shieldHtml.includes(token), token);
  }
  const { check, presets } = vm.runInNewContext(`${shieldJs}\n({ check, presets })`, { URL });
  const keys = [...shieldHtml.matchAll(/data-preset="(\w+)"/g)].map(match => match[1]);
  assert.deepEqual(keys, ["key", "metadata", "hex", "role", "config", "tests"]);
  const results = keys.map(key => check(presets[key].hook_event_name || "audit-config", JSON.stringify(presets[key])));
  assert.deepEqual(results.map(r => r.decision), ["DENY", "DENY", "DENY", "WARNING", "FINDINGS", "PASS"]);
  assert.deepEqual(results.map(r => r.rule), ["file.private", "shell.local", "shell.local", "response.role", "config.npx", "—"]);
  for (const result of results.slice(0, 3)) {
    const out = result.output.hookSpecificOutput;
    assert.equal(out.hookEventName, "PreToolUse");
    assert.equal(out.permissionDecision, "deny");
    assert.ok(out.permissionDecisionReason.startsWith(result.rule + ":"));
  }
  const post = results[3].output.hookSpecificOutput;
  assert.equal(post.hookEventName, "PostToolUse");
  assert.match(post.additionalContext, /WARNING.*response.role/);
  assert.equal(results[4].output[0].rule, "config.npx");
  assert.equal(results[5].output, undefined);
  assert.equal(check("PreToolUse", "{").decision, "INVALID");
  assert.equal(check("PreToolUse", JSON.stringify(presets.role)).decision, "INVALID");
  const read = { ...presets.key, tool_input: { file_path: "README.md" } };
  assert.equal(check("PreToolUse", JSON.stringify(read)).decision, "PASS");
  assert.equal(check("PostToolUse", JSON.stringify({ ...presets.role, tool_response: ["\u202e"] })).rule, "response.unicode");
  const web = { tool_name: "WebFetch", tool_input: { url: "https://127.0.0.1" } };
  assert.equal(check("PreToolUse", JSON.stringify(web)).layer, "egress");
  presets.config.mcpServers.docs.args[1] = "docs@1.2.3";
  assert.equal(check("audit-config", JSON.stringify(presets.config)).decision, "PASS");
});

test("bundled empirical JSON data parses and totals match", () => {
  const summary = JSON.parse(fs.readFileSync(path.join(ROOT, "data/summary.json"), "utf8"));
  const ablation = JSON.parse(fs.readFileSync(path.join(ROOT, "data/ablation_v430_vs_v440.json"), "utf8"));
  assert.equal(summary.total_repos, 8);
  assert.equal(summary.total_units, 1340);
  assert.equal(ablation.after_v440.sec_verdicts.BLOCK, 199);
  assert.equal(ablation.true_positive_retention.every((x) => x.retained_block), true);
});

test("research page includes accessible matched-pair explorer and Paper Draft V2 link", () => {
  const studyHtml = fs.readFileSync(path.join(ROOT, "research/empirical-study-2027/index.html"), "utf8");
  for (const token of [
    'id="paired-results"',
    "v4.7.0 / v0.5.0 / v2.1.0",
    "v4.8.0 / v0.6.0 / v2.2.0",
    "5 / 13 / 32 / 0",
    "8 / 13 / 29 / 0",
    "26%",
    'aria-live="polite"',
    "prefers-reduced-motion",
    "PAPER_DRAFT_V2_SUMMARY.md",
    "LLM-assisted proxy triage, not human ground truth",
  ]) {
    assert.ok(studyHtml.includes(token), `missing expected study token: ${token}`);
  }
  for (const name of ["안해찬", "윤 산", "윤산", "노동현"]) {
    assert.ok(!studyHtml.includes(name), `unexpected teammate real name in study HTML`);
  }
});

test("homepage pipeline, terminal tabs, and snippets reflect v4.8.0 and v0.6.0 with paired-results CTA", () => {
  for (const token of [
    "skill-audit-guard v4.8.0",
    "mcp-runtime-guard v0.6.0",
    'href="./research/empirical-study-2027/#paired-results"',
  ]) {
    assert.ok(html.includes(token), `missing expected homepage token: ${token}`);
  }
  for (const token of [
    "skill-audit-guard v4.8.0",
    "v0.6.0 Wave 6 HTTP/SSE guard",
    "405 passed + 15 subtests",
    "287 passed (112 subtests)",
  ]) {
    assert.ok(appJs.includes(token), `missing expected app.js token: ${token}`);
  }
});

test("no stale version contradictions remain and Google AI cert + study EN translations are present", () => {
  const studyHtml = fs.readFileSync(path.join(ROOT, "research/empirical-study-2027/index.html"), "utf8");
  const studyJs = fs.readFileSync(path.join(ROOT, "research/empirical-study-2027/study.js"), "utf8");
  const auditKitHtml = fs.readFileSync(path.join(ROOT, "audit-kit/index.html"), "utf8");
  const runtimeHtml = fs.readFileSync(path.join(ROOT, "mcp-runtime/index.html"), "utf8");

  for (const [label, text] of [
    ["index.html", html],
    ["app.js", appJs],
    ["studyHtml", studyHtml],
    ["auditKitHtml", auditKitHtml],
    ["runtimeHtml", runtimeHtml],
  ]) {
    for (const stale of ["v0.2.0", "v0.3.0", "AGENT-AUDIT-KIT v2.0.0", "884,011", "273 passed"]) {
      assert.ok(!text.includes(stale), `stale string "${stale}" still present in ${label}`);
    }
  }
  assert.ok(html.includes("Google AI Professional Certificate"), "missing Google AI cert in index.html");
  assert.ok(appJs.includes("Google AI Professional Certificate"), "missing Google AI cert in app.js");
  for (const certId of [
    "T7JMMKEERCW2",
    "8CHT8BW7GHVA",
    "LFMHASPWZQT1",
    "4KR4VTI6OGJ0",
    "1L1L5RR3CR0X",
    "0H2SC8GR3M8E",
    "555QWB433DYQ",
    "3KTYNSVXYAEG",
    "WEUIO70GQ8UX",
  ]) {
    assert.ok(html.includes(certId), `missing verified Coursera ID ${certId} in index.html`);
  }
  assert.ok(studyJs.includes("byline:") && studyJs.includes("lead:"), "missing byline/lead i18n keys in study.js");
});
