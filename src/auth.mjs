// AutoClaw Global OAuth (Zai / Google + Aliyun Captcha) and CN SMS authentication flows.
// Ported from VVVVVVVILK/AutoClawProxyAPI (internal/protocol/auth.go).

import {
  BIZ_CODE_AUTH_EXPIRED,
  BIZ_CODE_NOT_LOGGED_IN,
  DEFAULT_TOKEN_TTL_SEC,
  PATH_OAUTH_CAPTCHA_CONF,
  PATH_OAUTH_LOGIN_GOOGLE,
  PATH_OAUTH_LOGIN_ZAI,
  PATH_OAUTH_URL_GOOGLE,
  PATH_OAUTH_URL_ZAI,
  PATH_SMS_LOGIN,
  PATH_SMS_SEND_CODE,
  REGION_CN,
  REGION_GLOBAL,
  SOURCE_ID,
  buildOAuthHeaders,
  buildUserHeaders,
  jwtExpirySeconds,
  jwtUserID,
  randomHex,
  stringFromAny,
} from "./constants.mjs"
import { ERROR_KIND_TRANSIENT, UpstreamError, classifyError, parseRetryAfter } from "./errors.mjs"

export const OAUTH_PORT_ZAI = 53699
export const OAUTH_PORT_GOOGLE = 46952
export const LOOPBACK_CALLBACK_PATH_PREFIX = "/auth/callback-"

export const OAUTH_PROVIDER_ZAI = "zai"
export const OAUTH_PROVIDER_GOOGLE = "google"

export function normalizeOAuthProvider(raw) {
  const s = String(raw ?? "").trim().toLowerCase()
  if (s === "zai") return OAUTH_PROVIDER_ZAI
  if (s === "" || s === "google") return OAUTH_PROVIDER_GOOGLE
  throw new Error(`不支持的国际版登录渠道: ${raw}`)
}

export function defaultNavigateURI(provider) {
  const p = normalizeOAuthProvider(provider)
  const port = p === OAUTH_PROVIDER_ZAI ? OAUTH_PORT_ZAI : OAUTH_PORT_GOOGLE
  return `http://localhost:${port}${LOOPBACK_CALLBACK_PATH_PREFIX}${p}`
}

export function callbackPortFor(provider) {
  return normalizeOAuthProvider(provider) === OAUTH_PROVIDER_ZAI ? OAUTH_PORT_ZAI : OAUTH_PORT_GOOGLE
}

export function normalizeCNPhone(raw) {
  let s = String(raw ?? "").replace(/[\s-]+/g, "")
  if (s.startsWith("+86")) s = s.slice(3)
  if (s.startsWith("86") && s.length === 13) s = s.slice(2)
  if (!/^1[2-9]\d{9}$/.test(s)) {
    throw new Error("请填写有效的 11 位中国大陆手机号")
  }
  return s
}

export function parseSMSCode(raw) {
  const s = String(raw ?? "").trim()
  if (!/^\d{6}$/.test(s)) {
    throw new Error("请填写 6 位纯数字短信验证码")
  }
  return Number.parseInt(s, 10)
}

function formatUpstreamBizDetail(code, upstreamMsg) {
  const msg = String(upstreamMsg ?? "").trim()
  return msg ? `（code=${code}，${msg}）` : `（code=${code}）`
}

export function explainOAuthCallbackBizError(code, upstreamMsg) {
  const detail = formatUpstreamBizDetail(code, upstreamMsg)
  switch (code) {
    case 400002:
      return `换票阶段请求签名校验失败（请检查本机系统时间是否准确）${detail}`
    case 630014:
      return `换票阶段触发上游风控/审核未通过，请确认浏览器授权与网关出口 IP 一致或更换代理节点后重试${detail}`
    case 631001:
      return `回调授权码无效或已过期，请重新发起授权${detail}`
    case BIZ_CODE_NOT_LOGGED_IN:
    case BIZ_CODE_AUTH_EXPIRED:
      return `登录状态已失效，请重新发起授权${detail}`
    default:
      return `OAuth 换票登录失败${detail}`
  }
}

export function explainLoginBizError(isOAuth, code, upstreamMsg) {
  const detail = formatUpstreamBizDetail(code, upstreamMsg)
  switch (code) {
    case 400002:
      return `请求签名校验失败（请检查本机系统时间是否准确）${detail}`
    case 631002:
      return isOAuth
        ? `风控滑块验证未通过或已过期，请重新完成人机验证${detail}`
        : `上游要求过风控验证，建议改用「导入凭证 JSON」方式添加${detail}`
    case 630014:
      return isOAuth
        ? `人机验证未通过，请重新滑动验证${detail}`
        : `触发上游风控校验，请稍后重试或改用凭证 JSON 导入${detail}`
    case 631001:
      if (isOAuth) return `回调授权码无效或已过期，请重新发起授权${detail}`
      break
    case 400001:
      if (!isOAuth) return `请求参数有误，请检查手机号与 6 位数字验证码${detail}`
      break
    case 630202:
      if (!isOAuth) return `短信验证码不正确，请核对后重试${detail}`
      break
    case 630101:
      if (!isOAuth) return `短信验证码发送过于频繁，请稍后再试${detail}`
      break
    case BIZ_CODE_NOT_LOGGED_IN:
    case BIZ_CODE_AUTH_EXPIRED:
      return `登录状态已失效，请重新登录${detail}`
  }
  const msg = String(upstreamMsg ?? "").trim()
  if (msg) return `登录失败：${msg}（code=${code}）`
  return `登录失败（上游业务码 ${code}）`
}

async function postAnonymousJSON({ baseURL, path, body, headerBuilder, fetchImpl = globalThis.fetch, signal }) {
  const timeout = AbortSignal.timeout(20_000)
  const sig = signal ? AbortSignal.any([signal, timeout]) : timeout
  const endpoint = `${baseURL.replace(/\/+$/, "")}${path}`
  let resp
  try {
    resp = await fetchImpl(endpoint, {
      method: "POST",
      headers: headerBuilder(""),
      body: JSON.stringify(body),
      signal: sig,
    })
  } catch (err) {
    throw new UpstreamError({
      kind: ERROR_KIND_TRANSIENT,
      message: `请求上游登录接口失败: ${err?.message ?? err}`,
    })
  }
  const retryAfterSec = parseRetryAfter(resp.headers.get("retry-after"))
  const raw = (await resp.text()).slice(0, 64 * 1024)
  if (!resp.ok) {
    throw classifyError(resp.status, 0, raw, retryAfterSec)
  }
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch {
    return { code: 0, msg: "", data: null }
  }
  return {
    code: parsed?.code != null ? Number(parsed.code) : 0,
    msg: String(parsed?.msg ?? ""),
    data: parsed?.data ?? null,
  }
}

function decodeLoginAccount(data, region, deviceID) {
  if (!data || typeof data !== "object") {
    throw new Error("解析登录结果失败：响应数据为空")
  }
  const accessToken = String(data.access_token ?? "").trim()
  if (!accessToken) {
    throw new Error("登录成功但上游未返回 access_token")
  }
  let expiresAtSec = jwtExpirySeconds(accessToken)
  if (!expiresAtSec) {
    expiresAtSec = Math.floor(Date.now() / 1000) + DEFAULT_TOKEN_TTL_SEC
  }
  const userID = stringFromAny(data.user_id) || stringFromAny(data.userId) || jwtUserID(accessToken)
  return {
    region,
    accessToken,
    refreshToken: String(data.refresh_token ?? "").trim(),
    expiresAtSec,
    expiresAtMs: expiresAtSec * 1000,
    userID,
    userName: String(data.user_name ?? data.userName ?? "").trim(),
    phone: "",
    deviceID: String(deviceID ?? "").trim() || userID,
  }
}

export async function sendSMSCode({ baseURL, phone, fetchImpl = globalThis.fetch, signal } = {}) {
  const normalized = normalizeCNPhone(phone)
  const deviceID = randomHex(32)
  const env = await postAnonymousJSON({
    baseURL,
    path: PATH_SMS_SEND_CODE,
    body: {
      phone: normalized,
      source_id: SOURCE_ID,
      device_id: deviceID,
    },
    headerBuilder: buildUserHeaders,
    fetchImpl,
    signal,
  })
  if (env.code !== 0) {
    throw new Error(explainLoginBizError(false, env.code, env.msg))
  }
  if (!env.data?.result) {
    throw new Error("验证码发送失败，请稍后重试")
  }
  return { phone: normalized, deviceID }
}

export async function verifySMSLogin({ baseURL, phone, code, deviceID, fetchImpl = globalThis.fetch, signal } = {}) {
  const normalized = normalizeCNPhone(phone)
  const codeNum = parseSMSCode(code)
  const dev = String(deviceID ?? "").trim() || randomHex(32)
  const env = await postAnonymousJSON({
    baseURL,
    path: PATH_SMS_LOGIN,
    body: {
      phone: normalized,
      code: codeNum,
      platform: "web",
      source_id: SOURCE_ID,
      device_id: dev,
    },
    headerBuilder: buildUserHeaders,
    fetchImpl,
    signal,
  })
  if (env.code !== 0) {
    throw new Error(explainLoginBizError(false, env.code, env.msg))
  }
  const acc = decodeLoginAccount(env.data, REGION_CN, dev)
  acc.phone = normalized
  return acc
}

export async function fetchOAuthCaptchaConfig({ baseURL, fetchImpl = globalThis.fetch, signal } = {}) {
  const env = await postAnonymousJSON({
    baseURL,
    path: PATH_OAUTH_CAPTCHA_CONF,
    body: {},
    headerBuilder: buildOAuthHeaders,
    fetchImpl,
    signal,
  })
  if (env.code !== 0) {
    throw new Error(explainLoginBizError(true, env.code, env.msg))
  }
  const d = env.data && typeof env.data === "object" ? env.data : {}
  return {
    enabled: Boolean(d.enabled),
    region: String(d.region ?? "").trim(),
    prefix: String(d.prefix ?? "").trim(),
    scene_id: String(d.scene_id ?? "").trim(),
  }
}

export async function requestOAuthURL({
  baseURL,
  provider,
  navigateURI,
  captchaParam,
  deviceID,
  fetchImpl = globalThis.fetch,
  signal,
} = {}) {
  const p = normalizeOAuthProvider(provider)
  const captcha = String(captchaParam ?? "").trim()
  if (!captcha) {
    throw new Error("请先完成阿里云滑块人机验证，再获取授权链接")
  }
  const nav = String(navigateURI ?? "").trim() || defaultNavigateURI(p)
  const dev = String(deviceID ?? "").trim() || randomHex(32)
  const path = p === OAUTH_PROVIDER_ZAI ? PATH_OAUTH_URL_ZAI : PATH_OAUTH_URL_GOOGLE
  const env = await postAnonymousJSON({
    baseURL,
    path,
    body: {
      source_id: SOURCE_ID,
      device_id: dev,
      navigate_uri: nav,
      ali_captcha_verify_param: captcha,
    },
    headerBuilder: buildOAuthHeaders,
    fetchImpl,
    signal,
  })
  if (env.code !== 0) {
    throw new Error(explainLoginBizError(true, env.code, env.msg))
  }
  const oauthURL = String(env.data?.oauth_url ?? "").trim()
  if (!oauthURL) {
    throw new Error("上游未返回有效授权链接，请重试")
  }
  return { oauthURL, provider: p, navigateURI: nav, deviceID: dev }
}

export async function exchangeOAuthCode({
  baseURL,
  provider,
  code,
  state = "",
  navigateURI,
  deviceID,
  fetchImpl = globalThis.fetch,
  signal,
} = {}) {
  const p = normalizeOAuthProvider(provider)
  const nav = String(navigateURI ?? "").trim() || defaultNavigateURI(p)
  const dev = String(deviceID ?? "").trim() || randomHex(32)
  const path = p === OAUTH_PROVIDER_ZAI ? PATH_OAUTH_LOGIN_ZAI : PATH_OAUTH_LOGIN_GOOGLE
  const env = await postAnonymousJSON({
    baseURL,
    path,
    body: {
      source_id: SOURCE_ID,
      device_id: dev,
      code: String(code ?? "").trim(),
      state: String(state ?? "").trim(),
      navigate_uri: nav,
    },
    headerBuilder: buildOAuthHeaders,
    fetchImpl,
    signal,
  })
  if (env.code !== 0) {
    throw new Error(explainOAuthCallbackBizError(env.code, env.msg))
  }
  return decodeLoginAccount(env.data, REGION_GLOBAL, dev)
}

/**
 * Parses a pasted localhost callback URL (or raw query string) for AutoClaw Global OAuth.
 * Supports:
 * - http://localhost:53699/auth/callback-zai?code=...&state=...
 * - http://localhost:46952/auth/callback-google?code=...&state=...
 * - 127.0.0.1 / [::1] variants
 */
export function parseOAuthCallbackURL(raw, expectedProvider = "") {
  let s = String(raw ?? "").trim()
  if (!s) return null
  const nl = s.search(/[\r\n]/)
  if (nl >= 0) s = s.slice(0, nl).trim()

  let parsed
  try {
    parsed = new URL(s)
  } catch {
    // Allow pasting query string only if expectedProvider is known
    if (expectedProvider && s.includes("code=")) {
      const qStr = s.includes("?") ? s.slice(s.indexOf("?") + 1) : s
      const params = new URLSearchParams(qStr)
      const code = String(params.get("code") ?? "").trim()
      const state = String(params.get("state") ?? "").trim()
      if (code) {
        return { provider: normalizeOAuthProvider(expectedProvider), code, state }
      }
    }
    return null
  }

  const host = parsed.hostname.toLowerCase()
  if (host !== "localhost" && host !== "127.0.0.1" && host !== "::1" && host !== "[::1]") {
    return null
  }
  if (!parsed.pathname.startsWith(LOOPBACK_CALLBACK_PATH_PREFIX)) {
    return null
  }
  const suffix = parsed.pathname.slice(LOOPBACK_CALLBACK_PATH_PREFIX.length)
  let provider = ""
  if (suffix === OAUTH_PROVIDER_ZAI) provider = OAUTH_PROVIDER_ZAI
  else if (suffix === OAUTH_PROVIDER_GOOGLE) provider = OAUTH_PROVIDER_GOOGLE
  else return null

  const code = String(parsed.searchParams.get("code") ?? "").trim()
  const state = String(parsed.searchParams.get("state") ?? "").trim()
  if (!code) return null
  return { provider, code, state }
}
