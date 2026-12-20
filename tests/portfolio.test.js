import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

const ROOT = path.resolve(import.meta.dirname, "..");
const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");

test("contains required pure security researcher identity and links", () => {
  for (const token of [
    "dohyeon2233",
    "Chosun University",
    "skill-audit-guard",
    "mcp-runtime-guard",
    "agent-security-study-2027",
    "0xDEADBEEF",
    "gimul9999@gmail.com",
  ]) {
    assert.ok(html.includes(token), `missing expected token: ${token}`);
  }
});

test("excludes commercial sales clutter and teammates' real names", () => {
  for (const forbidden of ["StoryShorts", "QuantLab", "10초 견적", "크몽", "썰 쇼츠", "DoFlow"]) {
    assert.ok(!html.includes(forbidden), `unexpected commercial/old brand string: ${forbidden}`);
  }
  for (const name of ["안해찬", "윤 산", "윤산", "노동현"]) {
    assert.ok(!html.includes(name), `unexpected teammate real name in public HTML`);
  }
});

test("bundled empirical JSON data parses and totals match", () => {
  const summary = JSON.parse(fs.readFileSync(path.join(ROOT, "data/summary.json"), "utf8"));
  const ablation = JSON.parse(fs.readFileSync(path.join(ROOT, "data/ablation_v430_vs_v440.json"), "utf8"));
  assert.equal(summary.total_repos, 8);
  assert.equal(summary.total_units, 1340);
  assert.equal(ablation.after_v440.sec_verdicts.BLOCK, 199);
  assert.equal(ablation.true_positive_retention.every((x) => x.retained_block), true);
});
