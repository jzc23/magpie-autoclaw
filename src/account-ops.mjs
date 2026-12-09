// AutoClaw account operations: token refresh, wallet balance, daily check-in, and login active reporting.
// Ported from VVVVVVVILK/AutoClawProxyAPI (internal/protocol/account_ops.go).

import {
  DEFAULT_TOKEN_TTL_SEC,
  PATH_DAILY_CHECKIN,
  PATH_REFRESH_TOKEN,
  PATH_USER_INFO,
  PATH_WALLETS,
  SOURCE_ID,
  buildUserHeaders,
  floatFromAny,
  jwtExpirySeconds,
} from "./constants.mjs"
import {
  ERROR_KIND_SESSION_DEAD,
  ERROR_KIND_TRANSIENT,
  UpstreamError,
  classifyError,
  containsSessionDeadPhrase,
  isDeadBizCode,
  parseRetryAfter,
} from "./errors.mjs"

export async function refreshToken({
  baseURL,
  accessToken = "",
  refreshToken: rt,
  deviceID = "",
  fetchImpl = globalThis.fetch,
  signal,
} = {}) {
  const trimmedRT = String(rt ?? "").trim()
  if (!trimmedRT) {
    throw new UpstreamError({
      httpStatus: 401,
      kind: ERROR_KIND_SESSION_DEAD,
      message: "凭证缺少 refreshToken，无法自动续期",
    })
  }
  const timeout = AbortSignal.timeout(30_000)
  const sig = signal ? AbortSignal.any([signal, timeout]) : timeout
  let resp
  try {
    resp = await fetchImpl(`${baseURL.replace(/\/+$/, "")}${PATH_REFRESH_TOKEN}`, {
      method: "POST",
      headers: buildUserHeaders(accessToken),
      body: JSON.stringify({
        source_id: SOURCE_ID,
        device_id: String(deviceID ?? "").trim(),
        refresh_token: trimmedRT,
      }),
      signal: sig,
    })
  } catch (err) {
    throw new UpstreamError({
      kind: ERROR_KIND_TRANSIENT,
      message: `调用 Token 刷新接口失败: ${err?.message ?? err}`,
    })
  }

  const retryAfterSec = parseRetryAfter(resp.headers.get("retry-after"))
  const raw = (await resp.text()).slice(0, 64 * 1024)
  let env
  try {
    env = JSON.parse(raw)
  } catch {
    throw classifyError(resp.status, 0, raw, retryAfterSec)
  }
  const bizCode = env?.code != null ? Number(env.code) : 0
  if (!resp.ok) {
    throw classifyError(resp.status, bizCode, raw, retryAfterSec)
  }
  if (bizCode !== 0) {
    throw classifyError(resp.status, bizCode, String(env?.msg ?? ""), retryAfterSec)
  }
  const newAccess = String(env?.data?.access_token ?? "").trim()
  if (!newAccess) {
    throw new UpstreamError({
      httpStatus: resp.status,
      kind: ERROR_KIND_SESSION_DEAD,
      message: "Token 刷新成功但上游未返回 access_token",
    })
  }
  let expiresAtSec = jwtExpirySeconds(newAccess)
  if (!expiresAtSec) {
    const expiresIn = Number(env?.data?.expires_in) || 0
    expiresAtSec = Math.floor(Date.now() / 1000) + (expiresIn > 0 ? Math.trunc(expiresIn) : DEFAULT_TOKEN_TTL_SEC)
  }
  return {
    accessToken: newAccess,
    refreshToken: String(env?.data?.refresh_token ?? "").trim() || trimmedRT,
    expiresAtSec,
    expiresAtMs: expiresAtSec * 1000,
  }
}

export async function fetchWalletBalance({ baseURL, token, fetchImpl = globalThis.fetch, signal } = {}) {
  const timeout = AbortSignal.timeout(20_000)
  const sig = signal ? AbortSignal.any([signal, timeout]) : timeout
  let resp
  try {
    resp = await fetchImpl(`${baseURL.replace(/\/+$/, "")}${PATH_WALLETS}`, {
      method: "GET",
      headers: buildUserHeaders(token),
      signal: sig,
    })
  } catch (err) {
    throw new UpstreamError({
      kind: ERROR_KIND_TRANSIENT,
      message: `查询钱包积分失败: ${err?.message ?? err}`,
    })
  }

  const retryAfterSec = parseRetryAfter(resp.headers.get("retry-after"))
  const raw = (await resp.text()).slice(0, 2 * 1024 * 1024)
  if (!resp.ok) {
    throw classifyError(resp.status, 0, raw, retryAfterSec)
  }
  let env
  try {
    env = JSON.parse(raw)
  } catch {
    throw classifyError(resp.status, 0, raw, retryAfterSec)
  }
  if (env?.code != null && Number(env.code) !== 0) {
    throw classifyError(resp.status, Number(env.code), String(env?.msg ?? ""), retryAfterSec)
  }
  return floatFromAny(env?.data?.total_balance)
}

export async function dailyCheckin({ baseURL, token, fetchImpl = globalThis.fetch, signal } = {}) {
  const timeout = AbortSignal.timeout(20_000)
  const sig = signal ? AbortSignal.any([signal, timeout]) : timeout
  let resp
  try {
    resp = await fetchImpl(`${baseURL.replace(/\/+$/, "")}${PATH_DAILY_CHECKIN}`, {
      method: "POST",
      headers: buildUserHeaders(token),
      body: JSON.stringify({ task_id: "daily_signin" }),
      signal: sig,
    })
  } catch (err) {
    throw new UpstreamError({
      kind: ERROR_KIND_TRANSIENT,
      message: `签到请求失败: ${err?.message ?? err}`,
    })
  }

  const retryAfterSec = parseRetryAfter(resp.headers.get("retry-after"))
  const raw = (await resp.text()).slice(0, 64 * 1024)
  let env
  try {
    env = JSON.parse(raw)
  } catch {
    throw classifyError(resp.status, 0, raw, retryAfterSec)
  }
  const data = env?.data && typeof env.data === "object" ? env.data : {}
  const points = Math.trunc(floatFromAny(data.reward_points))

  if (env?.code != null && Number(env.code) !== 0) {
    const code = Number(env.code)
    const msg = String(env?.msg ?? "").trim()
    if (isDeadBizCode(code)) {
      throw classifyError(401, code, msg, retryAfterSec)
    }
    if (resp.status >= 400) {
      throw classifyError(resp.status, code, msg, retryAfterSec)
    }
    if (containsSessionDeadPhrase(msg)) {
      throw classifyError(401, code, msg, retryAfterSec)
    }
    return {
      claimed: false,
      alreadyCompleted: Boolean(data.already_completed),
      points: 0,
      message: msg || "签到未完成",
    }
  }

  const alreadyCompleted = Boolean(data.already_completed)
  const claimed = points > 0 || (Boolean(data.success) && !alreadyCompleted)
  if (resp.status >= 400 && !claimed && !alreadyCompleted) {
    throw classifyError(resp.status, 0, raw, retryAfterSec)
  }
  let message = String(env?.msg ?? "").trim()
  if (alreadyCompleted) {
    message = "今日已签到（幂等无重复奖励）"
  } else if (claimed) {
    message = points > 0 ? `签到成功，获得 +${points} 积分` : "签到成功"
  } else if (!message) {
    message = "签到未完成（上游未发放积分）"
  }
  return {
    claimed,
    alreadyCompleted,
    points,
    message,
  }
}

export async function reportLoginActive({ baseURL, token, deviceID = "", fetchImpl = globalThis.fetch, signal } = {}) {
  const dev = String(deviceID ?? "").trim()
  if (!dev) return
  const timeout = AbortSignal.timeout(20_000)
  const sig = signal ? AbortSignal.any([signal, timeout]) : timeout
  let resp
  try {
    resp = await fetchImpl(`${baseURL.replace(/\/+$/, "")}${PATH_USER_INFO}`, {
      method: "POST",
      headers: buildUserHeaders(token),
      body: JSON.stringify({ source_id: SOURCE_ID, device_id: dev }),
      signal: sig,
    })
  } catch (err) {
    throw new UpstreamError({
      kind: ERROR_KIND_TRANSIENT,
      message: `上报登录活跃失败: ${err?.message ?? err}`,
    })
  }
  if (!resp.ok) {
    const raw = (await resp.text()).slice(0, 16 * 1024)
    throw classifyError(resp.status, 0, raw, 0)
  }
}

export function formatMagpieWalletUsage({ balance, regionLabel } = {}) {
  const num = Number.isFinite(balance) && balance >= 0 ? Math.round(balance * 100) / 100 : 0
  return {
    plan: regionLabel,
    signIn: "kept",
    windows: [
      {
        name: "积分",
        balance: num,
        unit: "积分",
      },
    ],
  }
}
