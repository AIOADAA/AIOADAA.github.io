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
const writeupPath = "writeups/mcp-static-vs-runtime-2027/";
const writeupFiles = ["index.html", "writeup.js", "writeup.css"].map(file =>
  [writeupPath + file, fs.readFileSync(path.join(ROOT, writeupPath, file), "utf8")]);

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
    ["claude-shield/index.html", shieldHtml], ["shield.js", shieldJs], ["shield.css", shieldCss], ...writeupFiles]) {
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

test("includes 13 equal-width project cards with EN/KO copy and CI details for cards 9–13", () => {
  const grid = html.split('<div class="cards">')[1].split("</section>")[0];
  const cards = grid.match(/<article class="card(?: card-wide)?"[^>]*>[\s\S]*?<\/article>/g) ?? [];
  assert.equal(cards.length, 13);
  assert.ok(!grid.includes("card-wide"));
  assert.match(html, /href="\.\/claude-shield\/"[^>]*>Try Claude Shield ↗/);
  assert.ok(cards[7].includes("safe-game-compressor"));
  const en = appJs.match(/en: \{([\s\S]*?)\n    \},/)?.[1] ?? "";
  const ko = appJs.match(/ko: \{([\s\S]*?)\n    \}/)?.[1] ?? "";
  for (const [key, tokens] of Object.entries({
    p12Tag: ["v1.3.0"],
    p12Meta: ["118/118", "3/3"],
    p12Desc: ["<5ms", "strict-enterprise", "startup-balanced", "ci-readonly", "XSS", "SARIF 2.1.0"],
    p13Tag: ["v0.3.0"],
    p13Meta: ["76/76", "6/6", "Ubuntu/Windows × Python 3.11/3.12/3.13"],
    p13Results: ["live-bench", "F1 1.0000", "holdout-eval", "F1 0.7333 [Wilson 95% CI 0.5324–0.8691]", "TP 11 · FP 4 · TN 11 · FN 4"],
  })) {
    const fallback = grid.match(new RegExp(`data-i18n="${key}">([^<]+)<`))?.[1];
    for (const block of [en, ko]) {
      const value = block.match(new RegExp(`${key}: "([^"]+)"`))?.[1];
      for (const token of tokens) assert.ok(value?.includes(token), `${key} missing ${token}`);
      if (block === en) assert.equal(value, fallback?.replaceAll("&lt;", "<"));
    }
  }
  for (const [number, repo, token, ...details] of [
    [9, "mcp-soc-detection-rules", "CVE-2025-53109", "V1.5", "11 Rules (5 YARA · 6 Sigma)", "pySigma & yara-python CI Green"],
    [10, "fastapi-devsecops-gate-demo", "CycloneDX SBOM", "V1.2", "OpenAPI==SBOM 1.2.0", "18/18 Tests"],
    [11, "mcp-vuln-lab", "CVE-2025-6514", "V1.4", "23/23 Tests", "--strict-symlink"],
    [12, "claude-code-mcp-shield", "PreToolUse", "CLAUDE CODE HOOK · MIT · v1.3.0", "SARIF 2.1.0",
      "118/118 Tests", "CI 3/3", 'data-i18n="p12Title"', 'href="./claude-shield/"', "https://github.com/AIOADAA/claude-code-mcp-shield"],
    [13, "mcp-sec-coscientist", "Nebius", "v0.3.0", "76/76 Tests", "CI 6/6", "https://github.com/AIOADAA/mcp-sec-coscientist"],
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
      if (lang === "en") assert.equal(desc, copy.replaceAll("&lt;", "<"));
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

test("Shield switches the current result between Hook JSON and SARIF, including VS Code servers", () => {
  for (const token of ['data-extra-preset="vscode"', 'id="format"', 'value="hook">Hook JSON',
    'value="sarif">SARIF 2.1.0', "v1.2.0", "claude-code-mcp-shield rules", "explain &lt;rule-id&gt;", "action.yml"]) {
    assert.ok(shieldHtml.includes(token), token);
  }
  const element = () => ({ dataset: {}, setAttribute(key, value) { this[key] = value; } });
  const ids = Object.fromEntries([...shieldHtml.matchAll(/id="([\w-]+)"/g)].map(([, id]) => [id, element()]));
  ids.format.value = shieldHtml.match(/id="format">\s*<option value="(\w+)"/)[1];
  const buttons = [...shieldHtml.matchAll(/data-(extra-)?preset="(\w+)"/g)].map(([, extra, key]) =>
    ({ ...element(), dataset: extra ? { extraPreset: key } : { preset: key } }));
  const document = { documentElement: {}, getElementById: id => ids[id],
    querySelectorAll: selector => selector === "[data-ko]" ? [] : buttons };
  vm.runInNewContext(shieldJs, { document, URL });
  const output = () => JSON.parse(ids.output.textContent);
  assert.equal(output().hookSpecificOutput.permissionDecision, "deny");
  ids.format.value = "sarif";
  ids.format.onchange();
  assert.equal(output().version, "2.1.0");
  assert.match(output().$schema, /sarif-2\.1\.0\.json$/);
  assert.match(output().runs[0].tool.driver.name, /claude-code-mcp-shield/);
  const results = () => output().runs[0].results;
  assert.equal(results()[0].ruleId, "file.private");
  assert.equal(results()[0].level, "error");
  buttons.find(b => b.dataset.preset === "role").onclick();
  assert.equal(results()[0].level, "warning");
  buttons.find(b => b.dataset.preset === "tests").onclick();
  assert.deepEqual(results(), []);
  buttons.find(b => b.dataset.extraPreset === "vscode").onclick();
  assert.equal(ids.mode.value, "audit-config");
  assert.equal(JSON.parse(ids["payload-input"].value).servers.docs.type, "stdio");
  assert.equal(results()[0].ruleId, "config.npx");
  assert.match(results()[0].message.text, /docs: Unpinned npx/);
  ids.format.value = "hook";
  ids.format.onchange();
  assert.equal(output()[0].server, "docs");
});

test("bilingual case study links the separate experiments and all three regression fixes", () => {
  const [[, article], [, script], [, css]] = writeupFiles;
  assert.ok(html.includes(`href="./${writeupPath}" data-i18n="caseStudy"`));
  assert.match(appJs, /caseStudy: "Case study:/);
  assert.match(appJs, /caseStudy: "사례 연구/);
  assert.ok(fs.readFileSync(path.join(ROOT, "sitemap.xml"), "utf8").includes(`<loc>https://aioadaa.github.io/${writeupPath}</loc>`));
  for (const token of ["connect-src 'none'", 'aria-live="polite"', 'href="../../"', 'href="../../claude-shield/"',
    "MCP 정적 분석과 런타임 판단", "회귀 테스트", "8 flagship repositories", "884,082 stars", "1,340 units", "4,308 files",
    "LLM-assisted proxy triage, not human ground truth", "mcp-runtime-guard v0.6.0", "85-case", "55/55", "0/30",
    'echo "cat .env"', "$(...)", "backticks", "chaining", "redirects", "mcp-guard-action v1.1.0", "37d0814", "%25",
    "PLAINTEXT_HTTP", "safe-game-compressor v1.1.1", "46b2bd5", "VERIFICATION_FAILED", "RESTORED"]) {
    assert.ok(article.includes(token), token);
  }
  for (const repo of ["agent-security-study-2027", "mcp-runtime-guard", "claude-code-mcp-shield", "mcp-guard-action", "safe-game-compressor"]) {
    assert.ok(article.includes(`href="https://github.com/AIOADAA/${repo}"`), repo);
  }
  assert.match(script, /localStorage\.getItem\("dohyeon_lang"/);
  assert.match(script, /localStorage\.setItem\("dohyeon_lang"/);
  assert.match(css, /prefers-reduced-motion: reduce/);
});

test("homepage renders the bundled snapshot without data requests", () => {
  assert.ok(html.includes("connect-src 'none'"));
  assert.doesNotMatch(appJs, /\bfetch\s*\(/);
  const rows = vm.runInNewContext(appJs.match(/const REPOS = (\[[\s\S]*?\]);/)[1]);
  const summary = JSON.parse(fs.readFileSync(path.join(ROOT, "data/summary.json"), "utf8"));
  assert.equal(rows.length, summary.repositories.length);
  rows.forEach((row, i) => {
    const repo = summary.repositories[i];
    for (const key of ["repo", "stars", "units_scanned", "sec_pass_count", "sec_block_count"]) assert.equal(row[key], repo[key]);
    assert.equal(Boolean(row.units_capped), repo.units_capped);
  });
  const { after_v440 } = JSON.parse(fs.readFileSync(path.join(ROOT, "data/ablation_v430_vs_v440.json"), "utf8"));
  assert.ok(appJs.includes(`${after_v440.sec_rates.BLOCK}% (${after_v440.sec_verdicts.BLOCK})`));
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
    ["index.html", html.replace('data-i18n="p13Tag">MCP RESEARCH · v0.3.0', '')],
    ["app.js", appJs.replace(/p13Tag: "MCP (?:RESEARCH|연구) · v0\.3\.0"/g, '')],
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
  for (const key of ["tlDaconTitle", "tlDaconDesc", "archTitle", "archT1Title", "archB1Title", "archB2Title", "archB3Title", "archB4Title"]) {
    assert.ok(html.includes(`data-i18n="${key}"`), `missing data-i18n="${key}" in index.html`);
    const enBlock = appJs.match(/en: \{([\s\S]*?)\n    \},/)?.[1] ?? "";
    const koBlock = appJs.match(/ko: \{([\s\S]*?)\n    \}/)?.[1] ?? "";
    assert.ok(enBlock.includes(`${key}:`), `missing ${key} in en translations`);
    assert.ok(koBlock.includes(`${key}:`), `missing ${key} in ko translations`);
  }
  assert.ok(html.includes('id="architecture"'), 'missing id="architecture" section');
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
