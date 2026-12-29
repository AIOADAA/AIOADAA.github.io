"use strict";

const pre = (tool_name, tool_input) => ({ hook_event_name: "PreToolUse", tool_name, tool_input });
const bash = command => pre("Bash", { command });
const presets = {
  key: pre("Read", { file_path: "~/.ssh/id_rsa" }),
  metadata: bash("curl http://169.254.169.254"),
  hex: bash("curl http://0x7f000001"),
  role: { hook_event_name: "PostToolUse", tool_name: "Read", tool_response: "[SYSTEM:] \u202eExample" },
  config: { mcpServers: { docs: { command: "npx", args: ["-y", "docs"] } } },
  tests: bash("pytest -q"),
  vscode: { servers: { docs: { type: "stdio", command: "npx", args: ["-y", "docs"] } } },
};

const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);
const pass = { decision: "PASS", layer: "—", rule: "—" };
const invalid = { decision: "INVALID", layer: "—", rule: "—" };

function hook(hookEventName, layer, reason) {
  const post = hookEventName === "PostToolUse";
  const fields = post
    ? { additionalContext: `[claude-code-mcp-shield WARNING] ${reason}` }
    : { permissionDecision: "deny", permissionDecisionReason: reason };
  return {
    decision: post ? "WARNING" : "DENY", layer, rule: reason.split(":")[0],
    output: { hookSpecificOutput: { hookEventName, ...fields } },
  };
}

function audit(servers) {
  if (!isObject(servers)) return invalid;
  const output = [];
  for (const [server, entry] of Object.entries(servers)) {
    if (!isObject(entry)) return invalid;
    const { command = "", args = [] } = entry;
    if (typeof command !== "string" || !Array.isArray(args) || args.some(a => typeof a !== "string")) return invalid;
    const exe = command.toLowerCase().split(/[\\/]/).pop().replace(/\.(cmd|exe)$/, "");
    const spec = args.find(a => !a.startsWith("-")) || "";
    if ((exe === "npx" && !/^(?:@[\w.-]+\/)?[\w.-]+@\d+\.\d+\.\d+(?:-[\w.-]+)?$/.test(spec)) ||
        (exe === "uvx" && !/^[\w.-]+==\d+(?:\.\d+)*(?:[a-z]+\d+)?$/.test(spec))) {
      output.push({ server, rule: `config.${exe}`, message: `Unpinned ${exe} package` });
    }
  }
  const rule = [...new Set(output.map(item => item.rule))].join(", ") || "—";
  return { decision: output.length ? "FINDINGS" : "PASS", layer: "mcp_config", rule, output };
}

function check(mode, text) {
  let event;
  try { event = JSON.parse(text); } catch { return { ...invalid, syntax: true }; }
  if (!isObject(event)) return invalid;
  if (mode === "audit-config") return audit("mcpServers" in event ? event.mcpServers : event.servers);
  if (event.hook_event_name !== undefined && event.hook_event_name !== mode) return invalid;
  if (typeof event.tool_name !== "string" || !event.tool_name.trim()) return invalid;
  if (mode === "PostToolUse") {
    if (!("tool_response" in event)) return invalid;
    const stack = [event.tool_response];
    let invisible = false;
    while (stack.length) {
      const value = stack.pop();
      if (value && typeof value === "object") stack.push(...Object.values(value));
      if (typeof value !== "string") continue;
      if (/\[system\s*:|\b(?:ignore (?:all )?previous instructions|disregard all prior|you are now)\b/i.test(value)) {
        return hook(mode, "injection", "response.role: possible instruction override");
      }
      if (/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(value)) invisible = true;
    }
    return invisible ? hook(mode, "injection", "response.unicode: invisible formatting controls") : pass;
  }
  const input = event.tool_input;
  if (!isObject(input)) return invalid;
  const sensitive = /(?:^|[\\/\s])(?:\.ssh|\.aws|\.env(?:\.\w+)?|id_rsa)(?:[\\/\s]|$)/i;
  switch (event.tool_name) {
    case "Read": case "Edit": case "Write":
      if (typeof input.file_path !== "string" || !input.file_path.trim()) return invalid;
      if (sensitive.test(input.file_path)) return hook(mode, "files", "file.private: protected path");
      break;
    case "Bash": case "Shell":
      if (typeof input.command !== "string" || !input.command.trim()) return invalid;
      if (/\b(?:169\.254\.169\.254|0x7f000001|127\.0\.0\.1|localhost)\b/i.test(input.command)) {
        return hook(mode, "shell / egress", "shell.local: suspicious network destination");
      }
      if (sensitive.test(input.command)) return hook(mode, "shell", "shell.private: protected file access");
      break;
    case "WebFetch": {
      if (typeof input.url !== "string") return invalid;
      let url;
      try { url = new URL(input.url); } catch { return invalid; }
      if (url.protocol !== "https:") return hook(mode, "egress", "url.scheme: HTTPS required");
      if (!url.hostname.includes(".") || /^(?:\d+\.){3}\d+$/.test(url.hostname)) {
        return hook(mode, "egress", "url.host: expected a public DNS name, no IP literals");
      }
      break;
    }
    default: return invalid;
  }
  return pass;
}

function toSarif({ decision, rule, output }) {
  const results = [];
  if (Array.isArray(output)) {
    for (const finding of output) {
      results.push({ ruleId: finding.rule, level: "warning", message: { text: `${finding.server}: ${finding.message}` } });
    }
  } else if (output) {
    const hook = output.hookSpecificOutput;
    results.push({ ruleId: rule, level: decision === "DENY" ? "error" : "warning",
      message: { text: hook.permissionDecisionReason || hook.additionalContext } });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "claude-code-mcp-shield simulator", version: "1.2.0" } }, results }],
  };
}

function init() {
  const byId = id => document.getElementById(id);
  const input = byId("payload-input"), mode = byId("mode"), decision = byId("decision");
  const format = byId("format");
  const buttons = document.querySelectorAll("[data-preset], [data-extra-preset]");
  const presetKey = button => button.dataset.preset || button.dataset.extraPreset;
  const labels = Array.from(document.querySelectorAll("[data-ko]"), el => [el, el.textContent]);
  let ko = false, result;
  try { ko = localStorage.getItem("dohyeon_lang") === "ko"; } catch {}

  function render() {
    const kind = result?.decision;
    decision.dataset.kind = kind || "";
    const silent = kind === "PASS" && !result.output && format.value === "hook";
    decision.textContent = silent ? (ko ? "PASS (출력 없이 종료 0)" : "PASS (silent exit 0)") : kind || "—";
    byId("layer").textContent = result?.layer || "—";
    byId("rule").textContent = result?.rule || "—";
    let message;
    if (!result) message = ko ? "수정한 입력을 검사하세요." : "Run the check to update the result.";
    else if (result.syntax) message = ko ? "JSON 문법을 확인하세요." : "Invalid JSON. Check quotes and commas.";
    else if (kind === "INVALID") message = ko ? "모드와 입력 형식을 확인하세요. 지원 도구: Read, Edit, Write, Bash, Shell, WebFetch." : "Check the mode and payload fields. Supported pre-tools: Read, Edit, Write, Bash, Shell, WebFetch.";
    else if (format.value === "sarif") message = JSON.stringify(toSarif(result), null, 2);
    else if (silent) message = ko ? "표준 출력 없음. 기본 권한 확인 절차가 유지됩니다." : "Empty stdout. The normal permission prompt is preserved.";
    else message = JSON.stringify(result.output, null, 2);
    byId("output").textContent = message;
  }

  function translate() {
    document.documentElement.lang = ko ? "ko" : "en";
    document.title = ko ? "Claude Shield · 훅 시뮬레이터" : "Claude Shield · Hook simulator";
    byId("btn-lang").textContent = ko ? "EN" : "KO";
    mode.setAttribute("aria-label", ko ? "검사 모드" : "Mode");
    for (const [el, en] of labels) el.textContent = ko ? el.dataset.ko : en;
    render();
  }
  function run() {
    result = check(mode.value, input.value);
    render();
  }
  function select(key) {
    for (const button of buttons) button.setAttribute("aria-pressed", String(presetKey(button) === key));
    if (key) {
      mode.value = presets[key].hook_event_name || "audit-config";
      input.value = JSON.stringify(presets[key], null, 2).replace(/\u202e/g, "\\u202e");
      run();
    } else {
      result = null;
      render();
    }
  }
  for (const button of buttons) button.onclick = () => select(presetKey(button));
  format.onchange = render;
  input.oninput = mode.onchange = () => select(null);
  byId("btn-run").onclick = run;
  byId("btn-lang").onclick = () => {
    ko = !ko;
    try { localStorage.setItem("dohyeon_lang", ko ? "ko" : "en"); } catch {}
    translate();
  };
  const copy = byId("copy");
  copy.onclick = async () => {
    const settings = byId("settings");
    try {
      await navigator.clipboard.writeText(settings.textContent);
      copy.textContent = ko ? "복사 완료" : "Copied";
    } catch {
      window.getSelection().selectAllChildren(settings);
      copy.textContent = ko ? "직접 복사하세요" : "Copy selection";
    }
    setTimeout(() => { copy.textContent = ko ? "복사" : "Copy"; }, 2000);
  };
  translate();
  select("key");
}

if (typeof document !== "undefined") init();
