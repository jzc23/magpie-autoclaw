// Upstream error classification and JSON business envelope detection.
// Ported from VVVVVVVILK/AutoClawProxyAPI (internal/protocol/errors.go).

import { BIZ_CODE_AUTH_EXPIRED, BIZ_CODE_MODEL_QUOTA_EXHAUSTED, BIZ_CODE_NOT_LOGGED_IN } from "./constants.mjs"

export const ERROR_KIND_SESSION_DEAD = "session_dead"
export const ERROR_KIND_HARD_CREDIT = "hard_credit"
export const ERROR_KIND_SOFT_RATE = "soft_rate"
export const ERROR_KIND_RISK_CONTROL = "risk_control"
export const ERROR_KIND_TRANSIENT = "transient"
export const ERROR_KIND_CLIENT = "client"

export class UpstreamError extends Error {
  constructor({ httpStatus = 0, bizCode = 0, kind = ERROR_KIND_TRANSIENT, message = "", retryAfterSec = 0, modelScoped = false, cause = null } = {}) {
    const prefix = bizCode
      ? `上游错误 [${kind}] (HTTP ${httpStatus}, code=${bizCode})`
      : httpStatus > 0
        ? `上游错误 [${kind}] (HTTP ${httpStatus})`
        : `上游错误 [${kind}]`
    super(`${prefix}: ${message || kind}`)
    this.name = "UpstreamError"
    this.httpStatus = httpStatus
    this.bizCode = bizCode
    this.kind = kind
    this.detail = message
    this.retryAfterSec = retryAfterSec
    this.modelScoped = modelScoped
    if (cause) this.cause = cause
    if (kind === ERROR_KIND_SESSION_DEAD) {
      this.signIn = "expired"
    }
  }
}

export function isDeadBizCode(code) {
  return code === BIZ_CODE_NOT_LOGGED_IN || code === BIZ_CODE_AUTH_EXPIRED
}

export function isQuotaBizCode(code) {
  return code === BIZ_CODE_MODEL_QUOTA_EXHAUSTED
}

const ERROR_CLASSIFIER_TABLE = [
  // Rate limit must precede hard_credit so "rate limit reached" isn't misclassified as credit exhaustion.
  {
    kind: ERROR_KIND_SOFT_RATE,
    httpStatus: 429,
    modelScoped: false,
    phrases: [
      "rate limit",
      "too many requests",
      "throttl",
      "qps exceed",
      "请求过于频繁",
      "限流",
      "触发流控",
      "请求太快",
    ],
  },
  {
    kind: ERROR_KIND_HARD_CREDIT,
    httpStatus: 402,
    modelScoped: true,
    phrases: [
      "free quota",
      "quota used up",
      "quota has been used up",
      "subscribe to a membership",
      "upgrade to a membership",
      "免费额度",
      "额度已用完",
      "额度已用尽",
      "订阅会员",
    ],
  },
  {
    kind: ERROR_KIND_HARD_CREDIT,
    httpStatus: 402,
    modelScoped: false,
    phrases: [
      "insufficient credit",
      "no credit",
      "credit exhausted",
      "out of credit",
      "quota exceeded",
      "quota exhaust",
      "payment required",
      "not enough credit",
      "insufficient balance",
      "balance not enough",
      "limit reached",
      "usage limit",
      "余额不足",
      "额度不足",
      "积分不足",
      "积分用完",
      "额度用尽",
      "没有积分",
      "配额不足",
    ],
  },
  {
    kind: ERROR_KIND_SESSION_DEAD,
    httpStatus: 401,
    modelScoped: false,
    phrases: [
      "not logged in",
      "unauthorized",
      "invalid token",
      "token expired",
      "login required",
      "session expired",
      "offline user session",
      "auth.inject failed",
      "未登录",
      "登录已过期",
      "请先登录",
      "token 失效",
      "登录失效",
    ],
  },
]

export function containsSessionDeadPhrase(text) {
  const lower = String(text ?? "").toLowerCase()
  const rule = ERROR_CLASSIFIER_TABLE.find((r) => r.kind === ERROR_KIND_SESSION_DEAD)
  return Boolean(rule?.phrases.some((p) => lower.includes(p)))
}

export function detectEnvelopeError(bodyText) {
  const text = String(bodyText ?? "").trim()
  if (!text || text[0] !== "{") return null
  let parsed
  try {
    parsed = JSON.parse(text)
  } catch {
    return null
  }
  if (!parsed || typeof parsed !== "object" || parsed.code == null) return null
  const code = Number(parsed.code)
  if (!Number.isFinite(code) || code === 0) return null
  const msg = String(parsed.msg ?? parsed.message ?? "").trim()
  return { code: Math.trunc(code), msg }
}

export function parseRetryAfter(headerVal) {
  const v = String(headerVal ?? "").trim()
  if (!v) return 0
  if (/^\d+$/.test(v)) {
    const secs = Number.parseInt(v, 10)
    return secs > 0 ? secs : 0
  }
  const ms = Date.parse(v)
  if (Number.isFinite(ms)) {
    const diff = Math.ceil((ms - Date.now()) / 1000)
    return diff > 0 ? diff : 0
  }
  return 0
}

function truncateText(s, maxChars = 320) {
  const arr = [...String(s ?? "")]
  return arr.length <= maxChars ? String(s ?? "") : `${arr.slice(0, maxChars).join("")}...`
}

export function classifyError(httpStatus, bizCode, body, retryAfterSec = 0) {
  const rawBody = String(body ?? "")
  let code = Number(bizCode) || 0
  let msg = truncateText(rawBody.trim(), 320)
  if (!msg && httpStatus > 0) msg = `HTTP ${httpStatus}`

  if (code === 0) {
    const env = detectEnvelopeError(rawBody)
    if (env) {
      code = env.code
      if (env.msg) msg = truncateText(env.msg, 320)
    }
  }

  if (isDeadBizCode(code)) {
    return new UpstreamError({ httpStatus: 401, bizCode: code, kind: ERROR_KIND_SESSION_DEAD, message: msg, retryAfterSec })
  }
  if (httpStatus === 429) {
    return new UpstreamError({ httpStatus: 429, bizCode: code, kind: ERROR_KIND_SOFT_RATE, message: msg, retryAfterSec })
  }
  if (isQuotaBizCode(code)) {
    return new UpstreamError({
      httpStatus: 402,
      bizCode: code,
      kind: ERROR_KIND_HARD_CREDIT,
      message: msg,
      retryAfterSec,
      modelScoped: true,
    })
  }

  const lower = rawBody.toLowerCase()
  for (const rule of ERROR_CLASSIFIER_TABLE) {
    if (rule.phrases.some((p) => lower.includes(p))) {
      return new UpstreamError({
        httpStatus: rule.httpStatus,
        bizCode: code,
        kind: rule.kind,
        message: msg,
        retryAfterSec,
        modelScoped: rule.modelScoped,
      })
    }
  }

  if (httpStatus === 401) {
    return new UpstreamError({ httpStatus: 401, bizCode: code, kind: ERROR_KIND_SESSION_DEAD, message: msg, retryAfterSec })
  }
  if (httpStatus === 403) {
    return new UpstreamError({ httpStatus: 403, bizCode: code, kind: ERROR_KIND_RISK_CONTROL, message: msg, retryAfterSec })
  }
  if (httpStatus === 402) {
    return new UpstreamError({ httpStatus: 402, bizCode: code, kind: ERROR_KIND_HARD_CREDIT, message: msg, retryAfterSec })
  }
  if (httpStatus >= 500 || httpStatus === 408 || httpStatus === 0) {
    return new UpstreamError({ httpStatus: httpStatus || 502, bizCode: code, kind: ERROR_KIND_TRANSIENT, message: msg, retryAfterSec })
  }
  return new UpstreamError({ httpStatus, bizCode: code, kind: ERROR_KIND_CLIENT, message: msg, retryAfterSec })
}

export function upstreamErrorToResponse(err) {
  const status = err instanceof UpstreamError ? err.httpStatus || 502 : 502
  const type =
    err instanceof UpstreamError
      ? err.kind === ERROR_KIND_SESSION_DEAD
        ? "authentication_error"
        : err.kind === ERROR_KIND_SOFT_RATE
          ? "rate_limit_error"
          : err.kind === ERROR_KIND_HARD_CREDIT
            ? "insufficient_quota"
            : err.kind === ERROR_KIND_CLIENT
              ? "invalid_request_error"
              : "upstream_error"
      : "upstream_error"
  const headers = { "Content-Type": "application/json; charset=utf-8" }
  if (err instanceof UpstreamError && err.retryAfterSec > 0) {
    headers["Retry-After"] = String(err.retryAfterSec)
  }
  return new Response(
    JSON.stringify({
      error: {
        message: err?.detail || err?.message || String(err),
        type,
        ...(err?.bizCode ? { code: String(err.bizCode) } : {}),
      },
    }),
    { status, headers },
  )
}
