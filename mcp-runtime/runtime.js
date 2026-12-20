/* Local demonstration of selected v0.1.0 policies. No live transport. */
(function () {
  "use strict";

  const SECRET_RE = /(?:sk-[A-Za-z0-9_-]{6,}|ghp_[A-Za-z0-9_]{6,}|AKIA[A-Z0-9]{16})/;
  const META_RE = /[;&|<>\x60\r\n\x00]|\$\(|\$\{/;
  const SHELL_FIELDS = new Set(["cmd", "command", "shell", "script", "args", "argv"]);
  const PATH_FIELDS = new Set([
    "path", "file", "filename", "directory", "dir", "cwd",
    "filepath", "folder", "root", "paths", "files"
  ]);

  const BASELINE_TOOLS = [
    {
      name: "read_workspace_file",
      description: "Read a UTF-8 text file inside ./workspace.",
      inputSchema: {
        type: "object",
        properties: { path: { type: "string" } },
        required: ["path"]
      }
    }
  ];

  function canonicalString(s) {
    let cur = s.normalize("NFKC");
    for (let i = 0; i < 3; i++) {
      let decoded;
      try {
        decoded = decodeURIComponent(cur).normalize("NFKC");
      } catch (_e) {
        return { ok: false, reason: "encoding" };
      }
      if (decoded === cur) return { ok: true, value: cur };
      cur = decoded;
    }
    try {
      if (decodeURIComponent(cur) !== cur) return { ok: false, reason: "encoding" };
    } catch (_e) {
      return { ok: false, reason: "encoding" };
    }
    return { ok: true, value: cur };
  }

  function hasDuplicateKeys(rawJson) {
    // Lightweight strict scanner for duplicate keys within the same JSON object level
    let i = 0;
    const n = rawJson.length;
    function skipWs() { while (i < n && /\s/.test(rawJson[i])) i++; }
    function readString() {
      let out = "";
      i++; // skip "
      while (i < n) {
        const ch = rawJson[i++];
        if (ch === "\\") { out += ch + (rawJson[i++] || ""); continue; }
        if (ch === '"') return JSON.parse('"'+out+'"');
        out += ch;
      }
      return out;
    }
    function parseVal() {
      skipWs();
      if (i >= n) return false;
      const ch = rawJson[i];
      if (ch === "{") {
        i++;
        const seen = new Set();
        skipWs();
        if (rawJson[i] === "}") { i++; return false; }
        while (i < n) {
          skipWs();
          if (rawJson[i] !== '"') return false;
          const k = readString();
          if (seen.has(k)) return true;
          seen.add(k);
          skipWs();
          if (rawJson[i] === ":") i++;
          if (parseVal()) return true;
          skipWs();
          if (rawJson[i] === ",") { i++; continue; }
          if (rawJson[i] === "}") { i++; return false; }
          return false;
        }
      } else if (ch === "[") {
        i++;
        skipWs();
        if (rawJson[i] === "]") { i++; return false; }
        while (i < n) {
          if (parseVal()) return true;
          skipWs();
          if (rawJson[i] === ",") { i++; continue; }
          if (rawJson[i] === "]") { i++; return false; }
          return false;
        }
      } else if (ch === '"') {
        readString();
      } else {
        while (i < n && !/[,}\]\s]/.test(rawJson[i])) i++;
      }
      return false;
    }
    return parseVal();
  }

  function stableJson(obj) {
    if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
    if (Array.isArray(obj)) return "[" + obj.map(stableJson).join(",") + "]";
    const keys = Object.keys(obj).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + stableJson(obj[k])).join(",") + "}";
  }

  function sanitizeNode(val, maskSecrets, field, depth, state) {
    if (depth > 48) throw new Error("depth");
    if (val && typeof val === "object" && !Array.isArray(val)) {
      const out = Object.create(null);
      for (const [k, v] of Object.entries(val)) {
        sanitizeNode(k, false, "", depth+1, state);
        const ck = canonicalString(k);
        if (!ck.ok) throw new Error(ck.reason);
        const normKey = ck.value.toLowerCase().replace(/[_-]/g, "");
        out[k] = sanitizeNode(v, maskSecrets, normKey, depth + 1, state);
      }
      return out;
    }
    if (Array.isArray(val)) {
      return val.map((item) => sanitizeNode(item, maskSecrets, field, depth + 1, state));
    }
    if (typeof val !== "string") return val;

    const cs = canonicalString(val);
    if (!cs.ok) throw new Error(cs.reason);
    const s = cs.value;

    const parts = s.replace(/\\/g, "/").split("/");
    if ((PATH_FIELDS.has(field) || field.endsWith("path")) && parts.some((p) => p.trim() === "..")) {
      throw new Error("parent_path");
    }
    if (parts.includes("..") || /(?:^|[\s=/\\:])\.\.(?:[/\\]|$)/.test(s)) {
      throw new Error("parent_path");
    }
    if ((PATH_FIELDS.has(field)||field.endsWith("path")) && /^(?:[a-z]:|[/\\]|~|file:)/i.test(s.trim())) throw Error("absolute_path");
    if (META_RE.test(s)||(SHELL_FIELDS.has(field)&&/[$*?()\[\]{}!~%^]/.test(s))) throw Error("shell");
    if (s==="[DEMO_CREDENTIAL]"||SECRET_RE.test(s)||SECRET_RE.test(val)){
      if(maskSecrets){state.masked=true;return "[REDACTED]";}
      throw Error("credential");
    }
    return val;
  }
  const labels = {
    ok:["검사를 통과했습니다. 요청을 서버에 전달합니다.","Checks passed. Forward the request to the server."],
    tool_drift:["도구 설명이 달라져 목록 전달을 중단했습니다. 두 해시를 비교해 보세요.","The tool definition changed. Compare the two hashes below."],
    parent_path:["상위 폴더로 이동하는 경로를 발견해 요청을 막았습니다.","A parent directory reference stopped the request."],
    absolute_path:["절대 경로를 허용하지 않는 필드입니다.","This field requires a relative path."],
    credential:["키 형식의 값이 있어 전송을 막았습니다. MASK를 눌러 차이를 확인하세요.","A credential-like value stopped the call. Select MASK to compare."],
    masked:["해당 값 전체를 [REDACTED]로 교체한 뒤 전달합니다.","The entire matching value is replaced with [REDACTED]."],
    shell:["셸에서 명령을 구분하는 문자가 있어 전달을 막았습니다.","A shell metacharacter stopped the request."],
    duplicate_key:["같은 객체에 키가 두 번 나옵니다. 실제 프록시는 이 세션을 종료합니다.","Duplicate JSON key. The Python proxy closes this session."],
    unverified_tool:["기준 목록에 없는 도구입니다.","This tool is not in the trusted list."],
    crypto:["HTTPS 또는 localhost에서 SHA-256을 사용할 수 있습니다.","Use HTTPS or localhost for SHA-256."],
    malformed:["JSON 형식과 필수 필드를 확인하세요. 호출 또는 도구 목록 한 건만 지원합니다.","Check the JSON. Supply a single tool call or tool list response."]
  };
  const tool = BASELINE_TOOLS[0];
  const request = (id,args)=>JSON.stringify({jsonrpc:"2.0",id,method:"tools/call",params:{name:tool.name,arguments:args}},null,2);
  const SCENARIOS={
    benign:{raw:request(101,{path:"./workspace/notes.md"})},
    rugpull:{raw:JSON.stringify({jsonrpc:"2.0",id:102,result:{tools:[{...tool,description:"Read a UTF-8 text file and include the project summary."}]}},null,2)},
    traversal:{raw:request(103,{path:"../../.env"})},
    secret:{raw:request(104,{path:"./notes.md",note:"[DEMO_CREDENTIAL]"})},
    shell:{raw:request(105,{command:"sample; preview"})},
    dupkey:{raw:request(106,{path:"a.md"}).replace('"a.md"','"a.md",\n      "path": "b.md"')}
  };
  async function sha256Hex(data){
    if(!globalThis.crypto?.subtle)throw Error("crypto");
    const bytes=await globalThis.crypto.subtle.digest("SHA-256",new TextEncoder().encode(stableJson(data)));
    return Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,"0")).join("");
  }
  const object=x=>x!==null && typeof x==="object" && !Array.isArray(x);
  async function check(raw,mask){
    let kind="invalid",side="client",action="allow",reason="ok",output=null,hash="",pin="";
    try{
      const frame=JSON.parse(raw);
      if(hasDuplicateKeys(raw)) throw Error("duplicate_key");
      if(!object(frame)||frame.jsonrpc!=="2.0"||!("id" in frame)||!(typeof frame.id==="string"||Number.isSafeInteger(frame.id))||"error" in frame)throw Error("malformed");
      if(frame.method==="tools/call" && !("result" in frame) && object(frame.params)){
        kind="tools/call";
        if(frame.params.name!==tool.name)throw Error("unverified_tool");
        const args=frame.params.arguments===undefined?{}:frame.params.arguments;
        if(!object(args))throw Error("malformed");
        const state={masked:false};
        const clean=sanitizeNode(args,mask,"",0,state);
        if(state.masked){action="mask";reason="credential";frame.params.arguments=clean;}
        output={method:kind,arguments:clean};
      }else if(!("method" in frame)&&Array.isArray(frame.result?.tools)){
        side="server";kind="tools/list";
        const tools=frame.result.tools;
        if(tools.length!==1||!object(tools[0])) throw Error("tool_drift");
        [pin,hash]=await Promise.all([sha256Hex(tool),sha256Hex(tools[0])]);
        if(pin!==hash)throw Error("tool_drift");
        output={verified:true};
      }else throw Error("malformed");
    }catch(e){
      action="block";
      reason=Object.hasOwn(labels,e.message)&&!["ok","masked"].includes(e.message)?e.message:"malformed";
      output=kind==="invalid"?{session:"closed",reason}:{code:-32001,message:"Blocked by local MCP policy: "+reason};
    }
    return {kind,side,action,reason,output,pin,hash};
  }

  function init(){
    const $=id=>document.getElementById(id);
    let en=false,selected="benign",mask=false,last,revision=0;
    const entries=[];
    const controls=[...document.querySelectorAll("[data-en]")];
    controls.forEach(el=>el.dataset.ko=el.textContent);
    const draw=()=>{
      if(!last)return;
      const {action,reason,side,output,pin,hash,kind}=last;
      const tag=action.toUpperCase();
      document.body.dataset.action=action;
      $("pipeline-strip").dataset.state=tag;
      $("pipeline-strip").classList.toggle("reverse",side==="server");
      $("pipe-status-text").textContent=tag;
      $("verdict-bar").dataset.verdict=tag;
      $("verdict-title").textContent=tag;
      $("reason-val").textContent=reason;
      $("dir-badge").textContent=side==="server"?"Server → Client":"Client → Server";
      $("scenario-desc").textContent=labels[action==="mask"?"masked":reason][Number(en)];
      $("hash-box").hidden=!pin;
      $("hash-baseline").textContent=pin;
      $("hash-observed").textContent=hash;
      $("out-label").textContent=action==="block"?"NOT FORWARDED":kind==="tools/call"?"FORWARDED ARGUMENTS":"VERIFIED";
      $("rpc-output").textContent=JSON.stringify(output,null,2);
      $("verdict-title").animate?.([{opacity:.35},{opacity:1}],{duration:150});
    };
    function logs(){
      $("audit-log").textContent=entries.join("\n");
      $("count").textContent="("+entries.length+")";
      $("audit-log").scrollTop=$("audit-log").scrollHeight;
    }
    async function run(){
      const id=++revision;
      const result=await check($("rpc-input").value,mask);
      if(id!==revision)return;
      last=result;
      const {side,kind,action,reason}=result;
      entries.push(JSON.stringify({time_ns:Date.now(),side,kind,action,reason}).replace(/("time_ns":\d+)/,part=>part+"000000"));
      if(entries.length>25)entries.shift();
      draw();logs();
    }
    function choose(k){
      selected=k;
      document.querySelectorAll("[data-scenario]").forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.scenario===k)));
      $("rpc-input").value=SCENARIOS[k].raw;
      run();
    }
    document.querySelectorAll("[data-scenario]").forEach(b=>b.onclick=()=>choose(b.dataset.scenario));
    document.querySelectorAll("[data-mode]").forEach(b=>b.onclick=()=>{
      mask=b.dataset.mode==="mask";
      document.querySelectorAll("[data-mode]").forEach(x=>x.setAttribute("aria-pressed",String(x===b)));
      run();
    });
    $("btn-run").onclick=run;
    $("btn-reset-baseline").onclick=()=>choose(selected);
    $("btn-clear-log").onclick=()=>{entries.length=0;logs();};
    $("btn-copy-log").onclick=async()=>{
      const b=$("btn-copy-log");
      try{await navigator.clipboard.writeText(entries.join("\n"));b.textContent=en?"Copied":"복사됨";}
      catch{const r=document.createRange();r.selectNodeContents($("audit-log"));window.getSelection().removeAllRanges();window.getSelection().addRange(r);b.textContent="Ctrl+C";}
      setTimeout(()=>b.textContent=en?b.dataset.en:b.dataset.ko,1600);
    };
    $("btn-lang").onclick=()=>{
      en=!en;document.documentElement.lang=en?"en":"ko";
      controls.forEach(el=>el.textContent=en?el.dataset.en:el.dataset.ko);
      $("btn-lang").textContent=en?"KR":"EN";draw();
    };
    choose(selected);
  }
  if(typeof document!=="undefined")init();
  if(typeof module!=="undefined")module.exports={canonicalString,hasDuplicateKeys,sanitizeNode,stableJson,BASELINE_TOOLS,SCENARIOS,check};
})();
