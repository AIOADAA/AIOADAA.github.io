/**
 * Module 1 Core — Multi-Stage Data Transform Pipeline (CyberChef-lite)
 * Pure browser/Node ES module using WebCrypto & TextEncoder/TextDecoder.
 */

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: false });

export const OPERATIONS = [
  { id: "base64_encode", label: "Base64 Encode", group: "Encoding", param: null },
  { id: "base64_decode", label: "Base64 Decode", group: "Encoding", param: null },
  { id: "base32_encode", label: "Base32 Encode", group: "Encoding", param: null },
  { id: "base32_decode", label: "Base32 Decode", group: "Encoding", param: null },
  { id: "url_encode", label: "URL Encode", group: "Encoding", param: null },
  { id: "url_decode", label: "URL Decode", group: "Encoding", param: null },
  { id: "html_encode", label: "HTML Entities Encode", group: "Encoding", param: null },
  { id: "html_decode", label: "HTML Entities Decode", group: "Encoding", param: null },
  { id: "to_hex", label: "To Hex", group: "Data Format", param: null },
  { id: "from_hex", label: "From Hex", group: "Data Format", param: null },
  { id: "to_binary", label: "To Binary (8-bit)", group: "Data Format", param: null },
  { id: "from_binary", label: "From Binary", group: "Data Format", param: null },
  { id: "to_ascii", label: "To ASCII Decimal", group: "Data Format", param: null },
  { id: "from_ascii", label: "From ASCII Decimal", group: "Data Format", param: null },
  { id: "rot13", label: "ROT13", group: "Cipher", param: null },
  { id: "caesar_bruteforce", label: "Caesar Bruteforce (1–25)", group: "Cipher", param: null },
  { id: "xor_single", label: "Single-Byte XOR", group: "Cipher", param: { name: "key", label: "Key (0x42 / 66 / A)", defaultValue: "0x2a" } },
  { id: "xor_repeating", label: "Repeating-Key XOR", group: "Cipher", param: { name: "key", label: "Key (text or hex:deadbeef)", defaultValue: "KEY" } },
  { id: "sha1", label: "SHA-1 Hash", group: "Hashing", param: null },
  { id: "sha256", label: "SHA-256 Hash", group: "Hashing", param: null },
  { id: "sha512", label: "SHA-512 Hash", group: "Hashing", param: null },
  { id: "entropy_freq", label: "Entropy & Byte Frequency", group: "Analysis", param: null },
  { id: "regex_extract", label: "Regex Extract", group: "Analysis", param: { name: "pattern", label: "Regex Pattern", defaultValue: "DH\\{[^}]+\\}" } },
  { id: "unicode_stealth_decode", label: "Unicode Stealth & Tag-Block Decoder", group: "AI Security", param: null },
  { id: "base64_extract_decode", label: "Auto-Extract & Decode Base64", group: "AI Security", param: null },
];

export function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  if (typeof btoa === "function") return btoa(bin);
  return Buffer.from(bytes).toString("base64");
}

export function base64ToBytes(str) {
  const cleaned = String(str).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = cleaned.length % 4 === 0 ? "" : "=".repeat(4 - (cleaned.length % 4));
  const full = cleaned + pad;
  if (typeof atob === "function") {
    const bin = atob(full);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(full, "base64"));
}

const B32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function bytesToBase32(bytes) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHA[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += B32_ALPHA[(value << (5 - bits)) & 31];
  }
  while (out.length % 8 !== 0) out += "=";
  return out;
}

export function base32ToBytes(str) {
  const cleaned = String(str).toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < cleaned.length; i += 1) {
    const idx = B32_ALPHA.indexOf(cleaned[i]);
    if (idx === -1) throw new Error(`Invalid Base32 char: ${cleaned[i]}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function bytesToHex(bytes, sep = "") {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(sep);
}

export function hexToBytes(str) {
  const cleaned = String(str)
    .replace(/\\x/gi, "")
    .replace(/0x/gi, "")
    .replace(/[^0-9a-fA-F]/g, "");
  if (cleaned.length % 2 !== 0) {
    throw new Error("Hex string must have an even number of hex digits");
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function htmlEncode(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function htmlDecode(str) {
  const map = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'", "&#x27;": "'" };
  return String(str)
    .replace(/&(amp|lt|gt|quot|#39|#x27);/gi, (m) => map[m.toLowerCase()] || m)
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)));
}

export function caesarShift(str, shift) {
  const s = ((shift % 26) + 26) % 26;
  return String(str).replace(/[A-Za-z]/g, (ch) => {
    const base = ch <= "Z" ? 65 : 97;
    return String.fromCharCode(((ch.charCodeAt(0) - base + s) % 26) + base);
  });
}

export function parseSingleByteKey(raw) {
  const s = String(raw || "").trim();
  if (!s) throw new Error("XOR key is required");
  if (/^0x[0-9a-f]+$/i.test(s)) return parseInt(s.slice(2), 16) & 0xff;
  if (/^\d+$/.test(s)) return Number(s) & 0xff;
  return s.charCodeAt(0) & 0xff;
}

export function parseRepeatingKey(raw) {
  const s = String(raw || "");
  if (!s) throw new Error("Repeating XOR key is required");
  if (/^hex:/i.test(s)) {
    const b = hexToBytes(s.slice(4));
    if (!b.length) throw new Error("Empty hex XOR key");
    return b;
  }
  return enc.encode(s);
}

export function xorBytes(bytes, keyBytes) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    out[i] = bytes[i] ^ keyBytes[i % keyBytes.length];
  }
  return out;
}

export async function hashBytes(algo, bytes) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) throw new Error("WebCrypto SubtleCrypto is unavailable");
  const digest = await subtle.digest(algo, bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function analyzeEntropyAndFreq(bytes) {
  const total = bytes.length;
  if (!total) return "Total bytes: 0\nShannon entropy: 0.0000 bits/byte";
  const counts = new Uint32Array(256);
  let printable = 0;
  for (let i = 0; i < total; i += 1) {
    const b = bytes[i];
    counts[b] += 1;
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) printable += 1;
  }
  let entropy = 0;
  const freq = [];
  for (let b = 0; b < 256; b += 1) {
    if (!counts[b]) continue;
    const p = counts[b] / total;
    entropy -= p * Math.log2(p);
    freq.push({ byte: b, count: counts[b], pct: (p * 100).toFixed(2) });
  }
  freq.sort((a, b) => b.count - a.count);
  const top = freq.slice(0, 16).map((f) => {
    const hex = `0x${f.byte.toString(16).padStart(2, "0")}`;
    const ch = f.byte >= 0x20 && f.byte <= 0x7e ? `'${String.fromCharCode(f.byte)}'` : " . ";
    return `  ${hex} (${ch}) : ${String(f.count).padStart(5, " ")} (${f.pct}%)`;
  });
  return [
    `Total bytes     : ${total}`,
    `Unique bytes    : ${freq.length} / 256`,
    `Printable ASCII : ${((printable / total) * 100).toFixed(2)}%`,
    `Shannon entropy : ${entropy.toFixed(4)} bits/byte (max 8.0000)`,
    "",
    "Top byte frequencies:",
    ...top,
  ].join("\n");
}

export function formatHexdump(bytes, maxBytes = 4096) {
  if (!bytes || !bytes.length) return "(empty)";
  const limit = Math.min(bytes.length, maxBytes);
  const lines = [];
  for (let off = 0; off < limit; off += 16) {
    const chunk = bytes.slice(off, Math.min(off + 16, limit));
    const addr = off.toString(16).padStart(8, "0");
    const hexParts = [];
    let ascii = "";
    for (let i = 0; i < 16; i += 1) {
      if (i < chunk.length) {
        hexParts.push(chunk[i].toString(16).padStart(2, "0"));
        ascii += chunk[i] >= 0x20 && chunk[i] <= 0x7e ? String.fromCharCode(chunk[i]) : ".";
      } else {
        hexParts.push("  ");
      }
      if (i === 7) hexParts.push("");
    }
    lines.push(`${addr}  ${hexParts.join(" ")}  |${ascii}|`);
  }
  if (bytes.length > maxBytes) {
    lines.push(`... (${bytes.length - maxBytes} more bytes truncated in hexdump view)`);
  }
  return lines.join("\n");
}

export async function runSingleOp(opId, bytes, params = {}) {
  const text = dec.decode(bytes);
  switch (opId) {
    case "base64_encode":
      return enc.encode(bytesToBase64(bytes));
    case "base64_decode":
      return base64ToBytes(text);
    case "base32_encode":
      return enc.encode(bytesToBase32(bytes));
    case "base32_decode":
      return base32ToBytes(text);
    case "url_encode":
      return enc.encode(encodeURIComponent(text));
    case "url_decode":
      return enc.encode(decodeURIComponent(text.replace(/\+/g, "%20")));
    case "html_encode":
      return enc.encode(htmlEncode(text));
    case "html_decode":
      return enc.encode(htmlDecode(text));
    case "to_hex":
      return enc.encode(bytesToHex(bytes, ""));
    case "from_hex":
      return hexToBytes(text);
    case "to_binary":
      return enc.encode(Array.from(bytes, (b) => b.toString(2).padStart(8, "0")).join(" "));
    case "from_binary": {
      const bits = text.replace(/[^01]/g, "");
      if (bits.length % 8 !== 0) throw new Error("Binary bit length must be a multiple of 8");
      const out = new Uint8Array(bits.length / 8);
      for (let i = 0; i < out.length; i += 1) out[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
      return out;
    }
    case "to_ascii":
      return enc.encode(Array.from(bytes, (b) => String(b)).join(" "));
    case "from_ascii": {
      const nums = text.trim().split(/[\s,]+/).filter(Boolean).map(Number);
      if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
        throw new Error("ASCII decimal values must be integers 0–255");
      }
      return new Uint8Array(nums);
    }
    case "rot13":
      return enc.encode(caesarShift(text, 13));
    case "caesar_bruteforce": {
      const lines = [];
      for (let s = 1; s <= 25; s += 1) {
        lines.push(`ROT+${String(s).padStart(2, "0")}: ${caesarShift(text, s)}`);
      }
      return enc.encode(lines.join("\n"));
    }
    case "xor_single": {
      const k = parseSingleByteKey(params.key);
      return xorBytes(bytes, new Uint8Array([k]));
    }
    case "xor_repeating": {
      const keyBytes = parseRepeatingKey(params.key);
      return xorBytes(bytes, keyBytes);
    }
    case "sha1":
      return enc.encode(await hashBytes("SHA-1", bytes));
    case "sha256":
      return enc.encode(await hashBytes("SHA-256", bytes));
    case "sha512":
      return enc.encode(await hashBytes("SHA-512", bytes));
    case "entropy_freq":
      return enc.encode(analyzeEntropyAndFreq(bytes));
    case "regex_extract": {
      const pat = String(params.pattern || "").trim();
      if (!pat) throw new Error("Regex pattern is required");
      const re = new RegExp(pat, "gm");
      const matches = [];
      let m;
      while ((m = re.exec(text)) !== null) {
        matches.push(m[0]);
        if (m[0] === "") re.lastIndex += 1;
        if (matches.length >= 500) break;
      }
      return enc.encode(matches.length ? matches.join("\n") : "(0 matches)");
    }
    case "unicode_stealth_decode": {
      const tagChars = [];
      const anomalies = [];
      let idx = 0;
      for (const ch of text) {
        const cp = ch.codePointAt(0);
        if (cp >= 0xe0000 && cp <= 0xe007f) {
          const ascii = cp - 0xe0000;
          if (ascii >= 0x20 && ascii <= 0x7e) tagChars.push(String.fromCharCode(ascii));
          anomalies.push(`offset ${idx}: U+${cp.toString(16).toUpperCase()} (Tag-Block)`);
        } else if ((cp >= 0x200b && cp <= 0x200f) || cp === 0x2060 || cp === 0xfeff) {
          anomalies.push(`offset ${idx}: U+${cp.toString(16).toUpperCase().padStart(4, "0")} (Zero-Width/Mark)`);
        } else if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
          anomalies.push(`offset ${idx}: U+${cp.toString(16).toUpperCase().padStart(4, "0")} (BiDi Override)`);
        }
        idx += 1;
      }
      const visible = text.replace(/[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g, "").replace(/[\u{E0000}-\u{E007F}]/gu, "");
      const report = [
        `Hidden Unicode Anomalies : ${anomalies.length}`,
        `Decoded Tag-Block Payload: ${tagChars.length ? tagChars.join("") : "(none)"}`,
        `Sanitized Visible Text   : ${visible.trim() || "(empty)"}`,
      ];
      if (anomalies.length) {
        report.push("", "First 12 invisible codepoints:", ...anomalies.slice(0, 12).map((a) => `  - ${a}`));
      }
      return enc.encode(report.join("\n"));
    }
    case "base64_extract_decode": {
      const re = /(?:^|[^A-Za-z0-9+/=])([A-Za-z0-9+/]{16,512}={0,2})(?=$|[^A-Za-z0-9+/=])/g;
      const found = [];
      let m;
      while ((m = re.exec(text)) !== null) {
        const tok = m[1];
        if (tok.length % 4 === 1) continue;
        try {
          const decoded = dec.decode(base64ToBytes(tok));
          if (/^[\x09\x0a\x0d\x20-\x7e\uac00-\ud7a3]+$/.test(decoded) && decoded.length >= 6) {
            found.push(`[${tok.slice(0, 16)}...] -> ${decoded}`);
          }
        } catch (_e) {
          // ignore non-base64 tokens
        }
        if (found.length >= 30) break;
      }
      return enc.encode(found.length ? found.join("\n") : "(no printable Base64 payloads found)");
    }
    default:
      throw new Error(`Unknown operation: ${opId}`);
  }
}

export async function runPipeline(inputText, steps = []) {
  let bytes = enc.encode(String(inputText || ""));
  const stepLogs = [];
  let error = null;

  for (let i = 0; i < steps.length; i += 1) {
    const step = steps[i];
    if (!step || step.enabled === false) {
      stepLogs.push({ index: i, op: step ? step.op : "unknown", skipped: true, bytes: bytes.length });
      continue;
    }
    try {
      bytes = await runSingleOp(step.op, bytes, step.params || {});
      stepLogs.push({ index: i, op: step.op, skipped: false, bytes: bytes.length });
    } catch (err) {
      error = { index: i, op: step.op, message: err && err.message ? err.message : String(err) };
      break;
    }
  }

  return {
    output: dec.decode(bytes),
    outputBytes: bytes,
    hexdump: formatHexdump(bytes),
    stepLogs,
    error,
  };
}
