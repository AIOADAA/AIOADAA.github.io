/**
 * Module 2B Core — Pwn / Reversing Calculator
 * BigInt base conversion, 32/64-bit endian packing, PIE/Libc offset calc,
 * and De Bruijn cyclic pattern generator & offset finder.
 */

const MASK32 = 0xffffffffn;
const MASK64 = 0xffffffffffffffffn;

export function parseBigIntInput(raw) {
  const s = String(raw || "").trim().replace(/_/g, "");
  if (!s) throw new Error("숫자 또는 주소를 입력하세요.");
  const neg = s.startsWith("-");
  const body = neg ? s.slice(1).trim() : s;
  let val;
  if (/^0x[0-9a-f]+$/i.test(body)) {
    val = BigInt(body);
  } else if (/^0b[01]+$/i.test(body)) {
    val = BigInt(body);
  } else if (/^\d+$/.test(body)) {
    val = BigInt(body);
  } else {
    throw new Error(`지원하지 않는 숫자 형식입니다: ${raw}`);
  }
  return neg ? -val : val;
}

export function convertBases(raw) {
  const value = parseBigIntInput(raw);
  const u32 = BigInt.asUintN(32, value);
  const u64 = BigInt.asUintN(64, value);
  const sign = value < 0n ? "-" : "";
  const abs = value < 0n ? -value : value;
  return {
    value,
    dec: value.toString(10),
    hex: `${sign}0x${abs.toString(16)}`,
    bin: `${sign}0b${abs.toString(2)}`,
    u32Hex: `0x${u32.toString(16).padStart(8, "0")}`,
    u64Hex: `0x${u64.toString(16).padStart(16, "0")}`,
  };
}

export function packInteger(rawOrBigInt, bits = 64, endian = "little") {
  const val = typeof rawOrBigInt === "bigint" ? rawOrBigInt : parseBigIntInput(rawOrBigInt);
  const byteLen = bits === 32 ? 4 : 8;
  const masked = bits === 32 ? val & MASK32 : val & MASK64;
  const bytes = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i += 1) {
    const shift = BigInt((endian === "little" ? i : byteLen - 1 - i) * 8);
    bytes[i] = Number((masked >> shift) & 0xffn);
  }
  const cEscape = Array.from(bytes, (b) => `\\x${b.toString(16).padStart(2, "0")}`).join("");
  const rawHex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const hexLit = `0x${masked.toString(16)}`;
  const fnName = bits === 32 ? "p32" : "p64";
  const endianArg = endian === "big" ? ", endian='big'" : "";
  return {
    bytes,
    rawHex,
    cEscape,
    pyBytes: `b"${cEscape}"`,
    pyPwntools: `${fnName}(${hexLit}${endianArg})`,
  };
}

export function calcAddressOffset(baseRaw, secondRaw, mode = "add") {
  const a = parseBigIntInput(baseRaw);
  const b = parseBigIntInput(secondRaw);
  const result = mode === "sub" ? a - b : a + b;
  const sign = result < 0n ? "-" : "";
  const abs = result < 0n ? -result : result;
  const resultHex = `${sign}0x${abs.toString(16)}`;
  return {
    baseHex: `0x${(a < 0n ? -a : a).toString(16)}`,
    secondHex: `0x${(b < 0n ? -b : b).toString(16)}`,
    result,
    resultHex,
    resultDec: result.toString(10),
    pageAligned: (result & 0xfffn) === 0n,
    pyExpr: mode === "sub" ? `0x${(a & MASK64).toString(16)} - 0x${(b & MASK64).toString(16)}` : `base + 0x${(b & MASK64).toString(16)}`,
  };
}

/* --------------------------------------------------------------------------
   De Bruijn Cyclic Pattern (k=26 lowercase alphabet, n=4 default)
   -------------------------------------------------------------------------- */
const DEFAULT_ALPHABET = "abcdefghijklmnopqrstuvwxyz";

export function generateDeBruijn(length, n = 4, alphabet = DEFAULT_ALPHABET) {
  const targetLen = Math.max(0, Math.min(200000, Math.floor(Number(length) || 0)));
  if (targetLen === 0) return "";
  const k = alphabet.length;
  const a = new Int32Array(k * n);
  const seq = [];

  function db(t, p) {
    if (seq.length >= targetLen) return;
    if (t > n) {
      if (n % p === 0) {
        for (let i = 1; i <= p && seq.length < targetLen; i += 1) {
          seq.push(alphabet[a[i]]);
        }
      }
    } else {
      a[t] = a[t - p];
      db(t + 1, p);
      for (let j = a[t - p] + 1; j < k && seq.length < targetLen; j += 1) {
        a[t] = j;
        db(t + 1, t);
      }
    }
  }

  db(1, 1);
  return seq.join("").slice(0, targetLen);
}

export function findDeBruijnOffset(queryRaw, maxLen = 20000, n = 4) {
  const q = String(queryRaw || "").trim();
  if (!q) return { found: false, error: "검색할 패턴 문자열 또는 0x 레지스터 값을 입력하세요." };

  const pattern = generateDeBruijn(maxLen, n);
  const candidates = [];

  if (/^0x[0-9a-f]+$/i.test(q)) {
    const hexBody = q.slice(2);
    const padded = hexBody.length % 2 === 0 ? hexBody : "0" + hexBody;
    const rawBytes = [];
    for (let i = 0; i < padded.length; i += 2) {
      rawBytes.push(parseInt(padded.slice(i, i + 2), 16));
    }
    const beStr = rawBytes.map((b) => String.fromCharCode(b)).join("");
    const leStr = rawBytes.slice().reverse().map((b) => String.fromCharCode(b)).join("");
    candidates.push({ needle: leStr, endian: "little-endian" });
    candidates.push({ needle: beStr, endian: "big-endian" });
  } else {
    candidates.push({ needle: q, endian: "ascii" });
  }

  for (const cand of candidates) {
    if (!cand.needle) continue;
    const idx = pattern.indexOf(cand.needle);
    if (idx !== -1) {
      return {
        found: true,
        offset: idx,
        needle: cand.needle,
        endian: cand.endian,
        searchedLen: pattern.length,
      };
    }
  }

  return {
    found: false,
    searchedLen: pattern.length,
    error: `길이 ${pattern.length} 패턴 내에서 '${q}' 오프셋을 찾지 못했습니다.`,
  };
}
