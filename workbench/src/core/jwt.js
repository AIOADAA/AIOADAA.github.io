/**
 * Module 2A Core — JWT Decoder & Security Inspector
 * Decodes JWT Header/Payload locally, formats exp/iat in KST, and flags weak configs.
 */

import { base64ToBytes } from "./pipeline.js";

const dec = new TextDecoder("utf-8", { fatal: false });

export function formatKst(unixSeconds) {
  if (typeof unixSeconds !== "number" || !Number.isFinite(unixSeconds)) return "—";
  const d = new Date(unixSeconds * 1000 + 9 * 3600 * 1000);
  const yyyy = d.getUTCFullYear();
  const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(d.getUTCDate()).padStart(2, "0");
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mi = String(d.getUTCMinutes()).padStart(2, "0");
  const ss = String(d.getUTCSeconds()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${mi}:${ss} KST`;
}

export function decodeJwt(token, nowMs = Date.now()) {
  const raw = String(token || "").trim();
  if (!raw) {
    return { valid: false, error: "JWT 토큰을 입력하세요." };
  }
  const parts = raw.split(".");
  if (parts.length !== 3) {
    return { valid: false, error: `JWT는 점(.)으로 구분된 3파트여야 합니다 (현재 ${parts.length}파트).` };
  }

  let header;
  let payload;
  try {
    header = JSON.parse(dec.decode(base64ToBytes(parts[0])));
  } catch (e) {
    return { valid: false, error: `Header JSON 디코딩 실패: ${e.message}` };
  }
  try {
    payload = JSON.parse(dec.decode(base64ToBytes(parts[1])));
  } catch (e) {
    return { valid: false, error: `Payload JSON 디코딩 실패: ${e.message}` };
  }

  const signature = parts[2];
  const warnings = [];
  const alg = String(header.alg || "");
  const algLower = alg.toLowerCase();

  if (!alg || algLower === "none") {
    warnings.push({
      severity: "CRITICAL",
      code: "ALG_NONE",
      message: "alg가 'none'이거나 비어 있습니다. 서명 검증 우회 공격에 취약합니다.",
    });
  }

  if (!signature) {
    warnings.push({
      severity: "CRITICAL",
      code: "EMPTY_SIGNATURE",
      message: "서명(Signature) 파트가 비어 있습니다. 무서명 토큰 수락 여부를 점검하세요.",
    });
  }

  if (/^hs(256|384|512)$/i.test(alg)) {
    warnings.push({
      severity: "INFO",
      code: "SYMMETRIC_HMAC",
      message: `대칭키 알고리즘(${alg}) 사용 중 — 약한 시크릿 사전 공격 및 RS256→HS256 알고리즘 혼동 여부를 확인하세요.`,
    });
  }

  for (const dangerous of ["jku", "x5u", "jwk"]) {
    if (header[dangerous] !== undefined) {
      warnings.push({
        severity: "HIGH",
        code: `HEADER_${dangerous.toUpperCase()}`,
        message: `헤더에 '${dangerous}' 파라미터가 포함되어 있습니다. SSRF 또는 공격자 공개키 주입 가능성을 점검하세요.`,
      });
    }
  }

  if (typeof header.kid === "string" && (/\.\.|\/|\\|['";|]/.test(header.kid))) {
    warnings.push({
      severity: "HIGH",
      code: "SUSPICIOUS_KID",
      message: "헤더 'kid' 값에 경로 탐색(../) 또는 SQL/셸 특수문자가 포함되어 있습니다.",
    });
  }

  const nowSec = Math.floor(nowMs / 1000);
  const timestamps = {
    iat: typeof payload.iat === "number" ? formatKst(payload.iat) : "—",
    nbf: typeof payload.nbf === "number" ? formatKst(payload.nbf) : "—",
    exp: typeof payload.exp === "number" ? formatKst(payload.exp) : "—",
    expired: typeof payload.exp === "number" ? payload.exp < nowSec : null,
  };

  if (typeof payload.exp !== "number") {
    warnings.push({
      severity: "MEDIUM",
      code: "MISSING_EXP",
      message: "만료 시간(exp) 클레임이 없습니다. 탈취 시 영구 유효할 수 있습니다.",
    });
  } else if (payload.exp < nowSec) {
    warnings.push({
      severity: "MEDIUM",
      code: "TOKEN_EXPIRED",
      message: `토큰이 만료되었습니다 (${timestamps.exp}). 서버가 exp 검증을 누락하는지 확인하세요.`,
    });
  }

  return {
    valid: true,
    header,
    payload,
    signature,
    timestamps,
    warnings,
  };
}
