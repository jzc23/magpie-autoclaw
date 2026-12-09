// AutoClaw credential parsing, import (single JSON, v1.2.5 backup bundle, array, NDJSON),
// and conversion to/from Magpie OAuth auth records.
// Ported from VVVVVVVILK/AutoClawProxyAPI (internal/accounts/credential.go & transfer.go).

import {
  CHANNEL_GLOBAL,
  REGION_CN,
  REGION_GLOBAL,
  floatFromAny,
  jwtExpirySeconds,
  jwtUserID,
  normalizeRegion,
  stringFromAny,
} from "./constants.mjs"

export function redactPhone(phone) {
  const s = String(phone ?? "").trim()
  if (s.length < 7) return s
  return `${s.slice(0, 3)}****${s.slice(-4)}`
}

export function maskToken(token) {
  const t = String(token ?? "").trim()
  if (t.length <= 10) return "***"
  return `${t.slice(0, 6)}...${t.slice(-4)}`
}

export function displayLabelOf(cred) {
  const alias = String(cred.alias ?? "").trim()
  if (alias) return alias
  const userName = String(cred.userName ?? "").trim()
  if (userName) return userName
  const phone = redactPhone(cred.phone)
  if (phone) return phone
  const uid = String(cred.userID ?? cred.userId ?? "").trim()
  if (uid) return uid
  return maskToken(cred.accessToken ?? cred.access ?? "")
}

function parseUnixSeconds(obj, ...keys) {
  for (const k of keys) {
    const raw = obj?.[k]
    if (raw == null || raw === "") continue
    if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
      let n = Math.trunc(raw)
      if (n > 1e12) n = Math.trunc(n / 1000)
      if (n > 0) return n
    }
    if (typeof raw === "string") {
      const s = raw.trim()
      if (!s) continue
      const parsedDate = Date.parse(s)
      if (Number.isFinite(parsedDate) && s.includes("-")) {
        return Math.trunc(parsedDate / 1000)
      }
      const f = floatFromAny(s)
      if (f > 0) {
        let n = Math.trunc(f)
        if (n > 1e12) n = Math.trunc(n / 1000)
        return n
      }
    }
  }
  return 0
}

function detectRegionFromObject(obj, fileName = "", defaultRegion = "") {
  for (const k of ["region", "realm"]) {
    if (typeof obj?.[k] === "string" && obj[k].trim()) {
      return normalizeRegion(obj[k])
    }
  }
  if (typeof obj?.vendor === "string" && obj.vendor.trim()) {
    const low = obj.vendor.trim().toLowerCase()
    if (low.includes("global") || low.includes("intl")) return REGION_GLOBAL
    if (low.includes("cn")) return REGION_CN
  }
  const fn = String(fileName ?? "").toLowerCase()
  if (fn.includes(CHANNEL_GLOBAL) || fn.includes("global") || fn.includes("intl")) {
    return REGION_GLOBAL
  }
  if (fn.includes("autoclawcn") || fn.includes("-cn")) {
    return REGION_CN
  }
  return defaultRegion ? normalizeRegion(defaultRegion) : REGION_CN
}

function parseSingleObject(obj, { fileName = "", defaultRegion = "" } = {}) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null
  // Unwrap AutoClawProxyAPI v1.2.5 backup item shape ({ file_name, raw, credential, ... })
  const innerName = typeof obj.file_name === "string" ? obj.file_name : typeof obj.filename === "string" ? obj.filename : fileName
  const src =
    obj.credential && typeof obj.credential === "object"
      ? obj.credential
      : obj.data && typeof obj.data === "object" && (obj.data.accessToken || obj.data.access_token)
        ? obj.data
        : obj

  const getStr = (...keys) => {
    for (const k of keys) {
      const s = stringFromAny(src[k]) || stringFromAny(obj[k])
      if (s) return s
    }
    return ""
  }

  const accessToken = getStr("accessToken", "access_token", "access", "token")
  const refreshToken = getStr("refreshToken", "refresh_token", "refresh")
  if (!accessToken && !refreshToken) return null

  let expiresAtSec = parseUnixSeconds(src, "expiresAt", "expires_at", "expires")
  if (!expiresAtSec && accessToken) {
    expiresAtSec = jwtExpirySeconds(accessToken)
  }
  const userID = getStr("userId", "user_id", "uid") || (accessToken ? jwtUserID(accessToken) : "")
  const userName = getStr("userName", "user_name", "name", "label")
  const alias = getStr("alias")
  const phone = getStr("phone")
  const deviceID = getStr("deviceId", "device_id") || userID
  const region = detectRegionFromObject(src, innerName, defaultRegion)

  return {
    region,
    accessToken,
    refreshToken,
    expiresAtSec,
    expiresAtMs: expiresAtSec > 0 ? expiresAtSec * 1000 : 0,
    userID,
    userName,
    alias,
    phone,
    deviceID,
  }
}

/**
 * Parses imported AutoClaw credentials from text:
 * - Single credential JSON object
 * - AutoClawProxyAPI v1.2.5 backup bundle ({ version, accounts: [...] })
 * - JSON array of credentials
 * - NDJSON (one JSON object per line)
 */
export function parseImportedCredentials(text, { defaultRegion = "" } = {}) {
  const trimmed = String(text ?? "").trim()
  if (!trimmed) return []

  const results = []
  const visit = (node) => {
    if (!node || typeof node !== "object") return
    if (Array.isArray(node)) {
      for (const item of node) visit(item)
      return
    }
    if (Array.isArray(node.accounts)) {
      for (const item of node.accounts) visit(item)
      return
    }
    const parsed = parseSingleObject(node, { defaultRegion })
    if (parsed) results.push(parsed)
  }

  let parsedJSON
  try {
    parsedJSON = JSON.parse(trimmed)
  } catch {
    parsedJSON = undefined
  }
  if (parsedJSON !== undefined) {
    visit(parsedJSON)
    return results
  }

  // Try NDJSON (one JSON per line)
  for (const line of trimmed.split(/\r?\n/)) {
    const l = line.trim()
    if (!l || l.startsWith("#")) continue
    try {
      visit(JSON.parse(l))
    } catch {
      // ignore non-JSON line
    }
  }
  return results
}

/**
 * Converts a LoginAccountData / parsed credential into Magpie's OAuth auth record.
 */
export function toMagpieAuthSuccess(acc) {
  const label = displayLabelOf(acc)
  return {
    type: "success",
    access: acc.accessToken,
    refresh: acc.refreshToken || "",
    expires: acc.expiresAtMs || (acc.expiresAtSec ? acc.expiresAtSec * 1000 : 0),
    accountId: label,
    name: label,
    userId: acc.userID || "",
    userName: acc.userName || "",
    alias: acc.alias || "",
    phone: acc.phone || "",
    deviceId: acc.deviceID || acc.userID || "",
    region: acc.region,
  }
}

export function toMagpieStoredAuth(acc) {
  const { type: _t, ...rest } = toMagpieAuthSuccess(acc)
  return { type: "oauth", ...rest }
}

/**
 * Extracts normalized account state from Magpie's stored auth object.
 */
export function accountStateOf(auth, fallbackRegion = REGION_CN) {
  if (!auth || typeof auth !== "object") return null
  if (auth.type !== "oauth" && auth.type !== "api") return null
  const access = String(auth.access ?? auth.key ?? "").trim()
  const refresh = String(auth.refresh ?? "").trim()
  if (!access && !refresh) return null
  let expiresMs = Number(auth.expires) || 0
  if (expiresMs > 0 && expiresMs < 1e12) expiresMs *= 1000
  if (!expiresMs && access) {
    const expSec = jwtExpirySeconds(access)
    if (expSec > 0) expiresMs = expSec * 1000
  }
  const userId = String(auth.userId ?? auth.user_id ?? auth.metadata?.userId ?? "").trim() || (access ? jwtUserID(access) : "")
  const deviceId = String(auth.deviceId ?? auth.device_id ?? auth.metadata?.deviceId ?? "").trim() || userId
  const phone = String(auth.phone ?? auth.metadata?.phone ?? "").trim()
  const accountId = String(auth.accountId ?? auth.name ?? "").trim()
  const region = auth.region ? normalizeRegion(auth.region) : fallbackRegion
  return {
    access,
    refresh,
    expires: expiresMs,
    accountId,
    userId,
    deviceId,
    phone,
    region,
    raw: auth,
  }
}

/**
 * Determines whether two Magpie auth records belong to the same AutoClaw account.
 */
export function isSameAccount(a, b) {
  if (!a || !b) return false
  const ua = String(a.userId ?? "").trim() || (a.access ? jwtUserID(a.access) : "")
  const ub = String(b.userId ?? "").trim() || (b.access ? jwtUserID(b.access) : "")
  if (ua && ub) return ua === ub
  const pa = String(a.phone ?? "").trim()
  const pb = String(b.phone ?? "").trim()
  if (pa && pb) return pa === pb
  const ra = String(a.refresh ?? "").trim()
  const rb = String(b.refresh ?? "").trim()
  if (ra && rb) return ra === rb
  return false
}

export function sanitizeSlotSuffix(raw) {
  const cleaned = String(raw ?? "")
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, "")
    .slice(0, 24)
  return cleaned
}
