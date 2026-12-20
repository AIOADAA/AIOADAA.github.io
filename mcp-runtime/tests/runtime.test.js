"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  canonicalString,
  hasDuplicateKeys,
  sanitizeNode,
  SCENARIOS
} = require("../runtime.js");

test("benign tools/call passes sanitizeNode without masking", () => {
  const parsed = JSON.parse(SCENARIOS.benign.raw);
  const state = { masked: false };
  const out = sanitizeNode(parsed, false, "", 0, state);
  assert.equal(state.masked, false);
  assert.equal(out.params.arguments.path, "./workspace/notes.md");
});

test("double-encoded path traversal is decoded and blocked as parent_path", () => {
  const cs = canonicalString("./workspace/%252e%252e%252f.env");
  assert.equal(cs.ok, true);
  assert.equal(cs.value, "./workspace/../.env");
  const parsed = JSON.parse(SCENARIOS.traversal.raw);
  assert.throws(() => sanitizeNode(parsed, false, "", 0, { masked: false }), /parent_path/);
});

test("argument marker is blocked in BLOCK mode and redacted in MASK mode", () => {
  const parsed = JSON.parse(SCENARIOS.secret.raw);
  assert.throws(() => sanitizeNode(parsed, false, "", 0, { masked: false }), /credential/);
  const state = { masked: false };
  const masked = sanitizeNode(parsed, true, "", 0, state);
  assert.equal(state.masked, true);
  assert.match(masked.params.arguments.note, /\[REDACTED\]/);
  assert.doesNotMatch(masked.params.arguments.note, /DEMO_CREDENTIAL/);
});

test("shell metacharacter injection in command field is blocked", () => {
  const parsed = JSON.parse(SCENARIOS.shell.raw);
  assert.throws(() => sanitizeNode(parsed, false, "", 0, { masked: false }), /shell/);
});

test("duplicate JSON key smuggling is rejected by strict scanner", () => {
  assert.equal(hasDuplicateKeys(SCENARIOS.dupkey.raw), true);
  assert.equal(hasDuplicateKeys(SCENARIOS.benign.raw), false);
});

const {check,BASELINE_TOOLS}=require("../runtime.js");
for(const [name,reason] of Object.entries({benign:"ok",rugpull:"tool_drift",traversal:"parent_path",secret:"credential",shell:"shell",dupkey:"duplicate_key"})){
  test(name+" policy",async()=>{
    const result=await check(SCENARIOS[name].raw,false);
    assert.equal(result.reason,reason);
    assert.equal(result.action,name==="benign"?"allow":"block");
  });
}
test("mask only the argument value",async()=>{
  const result=await check(SCENARIOS.secret.raw,true);
  assert.equal(result.action,"mask");
  assert.deepEqual({...result.output.arguments},{path:"./notes.md",note:"[REDACTED]"});
});
test("pin full tool and reject schema drift",async()=>{
  const frame={jsonrpc:"2.0",id:1,result:{tools:structuredClone(BASELINE_TOOLS)}};
  const known=await check(JSON.stringify(frame));
  assert.equal(known.action,"allow");
  assert.match(known.pin,/^[a-f0-9]{64}$/);
  frame.result.tools[0].inputSchema.required=[];
  assert.equal((await check(JSON.stringify(frame),true)).reason,"tool_drift");
});
test("invalid inputs are not forwarded",async()=>{
  for(const raw of ['{','null','[]',SCENARIOS.benign.raw.replace('./workspace/','/'),SCENARIOS.dupkey.raw.replace('"path"', '"\\u0070ath"')]){
    assert.equal((await check(raw,true)).action,"block");
  }
});
