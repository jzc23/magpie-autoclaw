// AutoClaw protocol constants, region config, request header profiles, and JWT helpers.
// Ported from VVVVVVVILK/AutoClawProxyAPI (internal/protocol/constants.go).

import { createHash, randomBytes } from "node:crypto"

export const REGION_CN = "cn"
export const REGION_GLOBAL = "global"

export const CHANNEL_CN = "autoclawcn"
export const CHANNEL_GLOBAL = "autoclawglobal"
export const SOURCE_ID = "autoclaw"

export const DEFAULT_BASE_URL_CN = "https://autoglm-acceleration-api.zhipuai.cn"
export const DEFAULT_BASE_URL_GLOBAL = "https://autoglm-api.autoglm.ai"

export const PATH_CHAT = "/autoclaw-proxy/proxy/autoclaw/v1/chat/completions"
export const PATH_MODELS_CONFIG = "/autoclaw-proxy/proxy/autoclaw-model-config"
export const PATH_REFRESH_TOKEN = "/userapi/v1/refresh"
export const PATH_WALLETS = "/agent-assetmgr/api/v2/wallets?biz_app_id=autoclaw"
export const PATH_DAILY_CHECKIN = "/autoclaw-proxy/proxy/autoclaw-task-complete"
export const PATH_USER_INFO = "/userapi/v1/user-info"
export const PATH_SMS_SEND_CODE = "/userapi/v1/agent-send-code"
export const PATH_SMS_LOGIN = "/userapi/v1/agent-login/" // trailing slash required
export const PATH_OAUTH_CAPTCHA_CONF = "/userapi/overseasv1/oauth-captcha-config"
export const PATH_OAUTH_URL_ZAI = "/userapi/overseasv1/zai-oauth-url"
export const PATH_OAUTH_URL_GOOGLE = "/userapi/overseasv1/google-oauth-url"
export const PATH_OAUTH_LOGIN_ZAI = "/userapi/overseasv1/zai-oauth-login"
export const PATH_OAUTH_LOGIN_GOOGLE = "/userapi/overseasv1/google-oauth-login"

export const AUTH_APP_ID = "100003"
export const AUTH_SIGN_SECRET = "38d2391985e2369a5fb8227d8e6cd5e5"
export const CLIENT_VERSION = "1.18.5"
export const CLIENT_UA = `AutoClaw/${CLIENT_VERSION}`

export const BIZ_CODE_NOT_LOGGED_IN = 410000
export const BIZ_CODE_AUTH_EXPIRED = 400000
export const BIZ_CODE_MODEL_QUOTA_EXHAUSTED = 810000

export const DEFAULT_TOKEN_TTL_SEC = 28 * 24 * 3600

export function normalizeRegion(raw) {
  const s = String(raw ?? "").trim().toLowerCase()
  if (s === "global" || s === "intl" || s === "international" || s === CHANNEL_GLOBAL || s === "autoclaw-global") {
    return REGION_GLOBAL
  }
  return REGION_CN
}

export function isGlobalRegion(region) {
  return normalizeRegion(region) === REGION_GLOBAL
}

export function channelOf(region) {
  return isGlobalRegion(region) ? CHANNEL_GLOBAL : CHANNEL_CN
}

export function displayNameOf(region) {
  return isGlobalRegion(region) ? "国际版 (Global)" : "国内版 (CN)"
}

export function resolveBaseURL(region, override = "") {
  const trimmed = String(override ?? "").trim().replace(/\/+$/, "")
  if (trimmed) return trimmed
  if (isGlobalRegion(region)) {
    const env = String(process.env.AUTOCLAW_GLOBAL_BASE_URL ?? "").trim().replace(/\/+$/, "")
    return env || DEFAULT_BASE_URL_GLOBAL
  }
  const env = String(process.env.AUTOCLAW_CN_BASE_URL ?? "").trim().replace(/\/+$/, "")
  return env || DEFAULT_BASE_URL_CN
}

export function calcAuthSign(ts) {
  return createHash("md5").update(`${AUTH_APP_ID}&${ts}&${AUTH_SIGN_SECRET}`).digest("hex")
}

export function randomHex(hexLen) {
  if (hexLen <= 0) return ""
  const byteLen = Math.ceil(hexLen / 2)
  return randomBytes(byteLen).toString("hex").slice(0, hexLen)
}

export function formatBearer(token) {
  const t = String(token ?? "").trim()
  if (!t) return ""
  if (t.toLowerCase().startsWith("bearer ")) return t
  return `Bearer ${t}`
}

function desktopTM() {
  return process.platform === "win32" ? "win" : "linux"
}

/**
 * Header profile 1: Chat completions headers.
 * Carries dual Bearer headers, X-Request-Model, mac fingerprint, and paired 16-char trace IDs.
 */
export function buildChatHeaders(token, model) {
  const traceID = randomHex(16)
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json, text/plain, */*",
    "User-Agent": CLIENT_UA,
    "X-Tm": "mac",
    "X-Version": CLIENT_VERSION,
    "X-Product": SOURCE_ID,
    "X-Channel": "official",
    "X-Lang": "zh-CN",
    "X-Client-Type": "pc",
    "X-Trace-Id": traceID,
    x_trace_id: traceID,
  }
  const bearer = formatBearer(token)
  if (bearer) {
    headers.Authorization = bearer
    headers["X-Authorization"] = bearer
  }
  const m = String(model ?? "").trim()
  if (m) headers["X-Request-Model"] = m
  return headers
}

/**
 * Header profile 2: UserAPI headers.
 * Used for token refresh, wallet balance, daily check-in, login active report, model catalog, and CN SMS login.
 */
export function buildUserHeaders(token = "") {
  const ts = String(Math.floor(Date.now() / 1000))
  const headers = {
    "Content-Type": "application/json",
    Accept: "*/*",
    "User-Agent": CLIENT_UA,
    "X-Version": CLIENT_VERSION,
    "X-Tm": desktopTM(),
    "X-Product": SOURCE_ID,
    "X-Client-Type": "pc",
    "X-Harness-Type": "zcode",
    "X-Channel": "official",
    "X-Lang": "zh-CN",
    "X-Auth-Appid": AUTH_APP_ID,
    "X-Auth-TimeStamp": ts,
    "X-Auth-Sign": calcAuthSign(ts),
    "X-Trace-Id": randomHex(16),
  }
  const bearer = formatBearer(token)
  if (bearer) headers.Authorization = bearer
  return headers
}

/**
 * Header profile 3: Global OAuth headers.
 * Fixed X-Tm: linux with signature and official UA to avoid WAF 405 blocks.
 */
export function buildOAuthHeaders(token = "") {
  const ts = String(Math.floor(Date.now() / 1000))
  const headers = {
    "Content-Type": "application/json",
    Accept: "*/*",
    "User-Agent": CLIENT_UA,
    "X-Version": CLIENT_VERSION,
    "X-Tm": "linux",
    "X-Product": SOURCE_ID,
    "X-Client-Type": "pc",
    "X-Harness-Type": "zcode",
    "X-Channel": "official",
    "X-Lang": "zh-CN",
    "X-Auth-Appid": AUTH_APP_ID,
    "X-Auth-TimeStamp": ts,
    "X-Auth-Sign": calcAuthSign(ts),
    "X-Trace-Id": randomHex(16),
  }
  const bearer = formatBearer(token)
  if (bearer) headers.Authorization = bearer
  return headers
}

export function stringFromAny(v) {
  if (typeof v === "string") return v.trim()
  if (typeof v === "number" && Number.isFinite(v) && v > 0) return String(Math.trunc(v))
  return ""
}

export function floatFromAny(v) {
  if (typeof v === "number" && Number.isFinite(v)) return v
  if (typeof v === "string") {
    const n = Number.parseFloat(v.trim())
    return Number.isFinite(n) ? n : 0
  }
  return 0
}

export function parseJWTClaims(token) {
  const parts = String(token ?? "").trim().split(".")
  if (parts.length < 2) return null
  try {
    const raw = Buffer.from(parts[1], "base64url").toString("utf8")
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null
  } catch {
    return null
  }
}

export function jwtExpirySeconds(token) {
  const claims = parseJWTClaims(token)
  if (!claims) return 0
  const exp = Number(claims.exp)
  return Number.isFinite(exp) && exp > 0 ? Math.trunc(exp) : 0
}

export function jwtIssuedAtSeconds(token) {
  const claims = parseJWTClaims(token)
  if (!claims) return 0
  const iat = Number(claims.iat)
  return Number.isFinite(iat) && iat > 0 ? Math.trunc(iat) : 0
}

export function jwtTTLSeconds(token) {
  const exp = jwtExpirySeconds(token)
  const iat = jwtIssuedAtSeconds(token)
  if (exp > iat && iat > 0) return exp - iat
  return 0
}

export function jwtUserID(token) {
  const claims = parseJWTClaims(token)
  if (!claims) return ""
  for (const k of ["user_id", "userId", "uid", "sub"]) {
    const s = stringFromAny(claims[k])
    if (s) return s
  }
  return ""
}

/**
 * Computes how far ahead of expiry (in ms) a token should be proactively refreshed.
 * Matches AutoClawProxyAPI v1.0.1 dynamic renewal window:
 * - Short-lived (<= 48h, e.g. Global 24h tokens): 4 hours lead (clamped to 1/4 of TTL)
 * - Long-lived (e.g. CN 28-day tokens): 3 days lead
 */
export function refreshLeadMsForToken(token) {
  const ttlSec = jwtTTLSeconds(token)
  if (ttlSec > 0 && ttlSec <= 48 * 3600) {
    return Math.min(4 * 3600 * 1000, Math.max(5 * 60 * 1000, Math.floor((ttlSec * 1000) / 4)))
  }
  return 3 * 24 * 3600 * 1000
}
