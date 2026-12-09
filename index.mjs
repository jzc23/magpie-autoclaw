// AutoClawProxyAPI packaged as a Magpie & OpenCode dual-region provider plugin.
// Supports AutoClaw Global (Zai / Google Web OAuth with Aliyun Captcha & loopback/paste callback)
// and AutoClaw CN (SMS verification login), live model catalog sync, wallet credit balance,
// daily check-in with login active reporting, anti-406 prompt normalization, non-stream SSE aggregation,
// and AutoClawProxyAPI single/batch credential import.

import {
  REGION_CN,
  REGION_GLOBAL,
  displayNameOf,
  randomHex,
  refreshLeadMsForToken,
  resolveBaseURL,
} from "./src/constants.mjs"
import { UpstreamError } from "./src/errors.mjs"
import { fetchModelsConfig, toMagpieModelsMap } from "./src/models.mjs"
import { handleChatRequest } from "./src/chat.mjs"
import {
  dailyCheckin,
  fetchWalletBalance,
  formatMagpieWalletUsage,
  refreshToken,
  reportLoginActive,
} from "./src/account-ops.mjs"
import {
  OAUTH_PROVIDER_GOOGLE,
  OAUTH_PROVIDER_ZAI,
  defaultNavigateURI,
  exchangeOAuthCode,
  normalizeOAuthProvider,
  parseOAuthCallbackURL,
  requestOAuthURL,
  sendSMSCode,
  verifySMSLogin,
} from "./src/auth.mjs"
import {
  accountStateOf,
  isSameAccount,
  parseImportedCredentials,
  redactPhone,
  toMagpieAuthSuccess,
  toMagpieStoredAuth,
} from "./src/credential.mjs"
import {
  AutoClawWebAuthServer,
  DEFAULT_OAUTH_WEB_PORT,
  saveDirectViaClient,
} from "./src/oauth-web.mjs"

export const PROVIDER_GLOBAL = "autoclaw-global"
export const PROVIDER_CN = "autoclaw-cn"
export const BASE_GLOBAL = "https://autoclaw-global.invalid/v1"
export const BASE_CN = "https://autoclaw-cn.invalid/v1"

const NPM = "@ai-sdk/openai-compatible"
const WEBSITE_GLOBAL = "https://autoglm.ai"
const WEBSITE_CN = "https://autoglm.zhipuai.cn"

const ICON_DATA_URI =
  "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCI+PGRlZnM+PGxpbmVhckdyYWRpZW50IGlkPSJhYyIgeDE9IjAlIiB5MT0iMCUiIHgyPSIxMDAlIiB5Mj0iMTAwJSI+PHN0b3Agb2Zmc2V0PSIwJSIgc3RvcC1jb2xvcj0iIzI1NjNFQiIvPjxzdG9wIG9mZnNldD0iMTAwJSIgc3RvcC1jb2xvcj0iIzdDM0FFRCIvPjwvbGluZWFyR3JhZGllbnQ+PC9kZWZzPjxyZWN0IHdpZHRoPSI2NCIgaGVpZ2h0PSI2NCIgcng9IjE2IiBmaWxsPSJ1cmwoI2FjKSIvPjxwYXRoIGQ9Ik0xNiA0NEMyMCAzMSAyOCAyMSA0NCAxNEM0MSAyNSAzOSAzNCA0NyA0MiIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZmZmIiBzdHJva2Utd2lkdGg9IjUiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCIvPjxwYXRoIGQ9Ik0yNSA0OEMyOCAzOSAzNCAzMiA0NSAyNiIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZmZmIiBzdHJva2Utd2lkdGg9IjQuNSIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIiBvcGFjaXR5PSIuODUiLz48Y2lyY2xlIGN4PSI0NiIgY3k9IjQ2IiByPSI1LjUiIGZpbGw9IiMzOEY2QzUiLz48L3N2Zz4="

const OPT_DISABLE_STREAM_FALLBACK = "disable-stream-fallback"
const OPT_DISABLE_SYSTEM_NORMALIZE = "disable-system-normalize"

const MODELS_TTL_MS = 5 * 60 * 1000
const SIGN_IN_TIMEOUT_MS = 10 * 60 * 1000

let sharedWebServer = null

function resolveWebPort(options = {}) {
  const optPort = Number(options?.oauthPort)
  if (Number.isInteger(optPort) && optPort > 0 && optPort <= 65535) return optPort
  const envPort = Number(process.env.AUTOCLAW_OAUTH_PORT)
  if (Number.isInteger(envPort) && envPort > 0 && envPort <= 65535) return envPort
  return DEFAULT_OAUTH_WEB_PORT
}

function resolveWebHost(options = {}) {
  const optHost = String(options?.oauthHost ?? "").trim()
  if (optHost) return optHost
  const envHost = String(process.env.AUTOCLAW_OAUTH_HOST ?? "").trim()
  return envHost || "127.0.0.1"
}

function resolvePublicURL(options = {}) {
  const optURL = String(options?.publicUrl ?? "").trim().replace(/\/+$/, "")
  if (optURL) return optURL
  return String(process.env.AUTOCLAW_OAUTH_PUBLIC_URL ?? "").trim().replace(/\/+$/, "")
}

function getOrCreateSharedWebServer({ client, options = {}, fetchImpl = globalThis.fetch } = {}) {
  if (!sharedWebServer) {
    sharedWebServer = new AutoClawWebAuthServer({
      port: resolveWebPort(options),
      host: resolveWebHost(options),
      publicURL: resolvePublicURL(options),
      getGlobalBaseURL: () => resolveBaseURL(REGION_GLOBAL, options?.globalBaseUrl),
      getCNBaseURL: () => resolveBaseURL(REGION_CN, options?.cnBaseUrl),
      fetchImpl,
      saveAccountDirect: async (region, acc) => {
        const providerID = region === REGION_GLOBAL ? PROVIDER_GLOBAL : PROVIDER_CN
        return saveDirectViaClient(client, providerID, acc)
      },
    })
  } else if (client) {
    sharedWebServer.saveAccountDirect = async (region, acc) => {
      const providerID = region === REGION_GLOBAL ? PROVIDER_GLOBAL : PROVIDER_CN
      return saveDirectViaClient(client, providerID, acc)
    }
  }
  return sharedWebServer
}

export function createRegionPlugin({
  region,
  client,
  magpie,
  pluginOptions = {},
  baseURL: baseURLOverride = "",
  fetchImpl = globalThis.fetch,
  webAuthServer,
  autoStartWebServer = true,
  signInTimeoutMs = SIGN_IN_TIMEOUT_MS,
} = {}) {
  const isGlobal = region === REGION_GLOBAL
  const providerID = isGlobal ? PROVIDER_GLOBAL : PROVIDER_CN
  const providerName = isGlobal ? "AutoClaw Global (国际版)" : "AutoClaw CN (国内版)"
  const virtualBase = isGlobal ? BASE_GLOBAL : BASE_CN
  const website = isGlobal ? WEBSITE_GLOBAL : WEBSITE_CN
  const getBaseURL = () =>
    resolveBaseURL(region, baseURLOverride || (isGlobal ? pluginOptions?.globalBaseUrl : pluginOptions?.cnBaseUrl))

  const webServer =
    webAuthServer ??
    getOrCreateSharedWebServer({
      client,
      options: pluginOptions,
      fetchImpl,
    })

  // Start the embedded OAuth Web Service in the background so Magpie Web's `magpie.page.service`
  // can reach it immediately whenever the user opens the "AutoClaw 登录" sidebar tab.
  if (autoStartWebServer && webServer) {
    void webServer.ensureStarted().catch(() => {})
  }

  const tokenCache = new Map() // accountKey -> { accessToken, refreshToken, expiresAtMs }
  const refreshInFlight = new Map() // accountKey -> Promise<string>
  const modelsCache = new Map() // accountKey -> { metas, map, at }

  const keyFor = (s) => s.userId || s.refresh || s.phone || s.access

  const optionOn = (key) => {
    try {
      return magpie?.option?.(providerID, key) === true
    } catch {
      return false
    }
  }

  async function refreshAccountState(s, signal) {
    const k = keyFor(s)
    if (refreshInFlight.has(k)) {
      return refreshInFlight.get(k)
    }
    const cached = tokenCache.get(k)
    const curAccess = cached?.accessToken || s.access
    const curRefresh = cached?.refreshToken || s.refresh

    const task = (async () => {
      try {
        const fresh = await refreshToken({
          baseURL: getBaseURL(),
          accessToken: curAccess,
          refreshToken: curRefresh,
          deviceID: s.deviceId,
          fetchImpl,
          signal,
        })
        const updated = {
          accessToken: fresh.accessToken,
          refreshToken: fresh.refreshToken || curRefresh,
          expiresAtMs: fresh.expiresAtMs,
        }
        tokenCache.set(k, updated)
        const nextStored = {
          ...s.raw,
          type: "oauth",
          access: updated.accessToken,
          refresh: updated.refreshToken,
          expires: updated.expiresAtMs,
          userId: s.userId || undefined,
          deviceId: s.deviceId || undefined,
          phone: s.phone || undefined,
          region,
          accountId: s.accountId || undefined,
        }
        client?.auth
          ?.set?.({
            path: { id: providerID },
            body: nextStored,
          })
          ?.catch?.(() => {})
        return updated
      } finally {
        refreshInFlight.delete(k)
      }
    })()

    refreshInFlight.set(k, task)
    return task
  }

  async function ensureAccessToken(s, signal) {
    const k = keyFor(s)
    const cached = tokenCache.get(k)
    const curAccess = cached?.accessToken || s.access
    const curExpires = cached?.expiresAtMs ?? s.expires
    const curRefresh = cached?.refreshToken || s.refresh
    const leadMs = curAccess ? refreshLeadMsForToken(curAccess) : 5 * 60 * 1000

    if (curAccess && (curExpires === 0 || curExpires - Date.now() > leadMs)) {
      return curAccess
    }
    if (!curRefresh) {
      if (curAccess && (curExpires === 0 || curExpires > Date.now())) {
        return curAccess
      }
      throw Object.assign(new Error("AutoClaw 访问令牌已过期且缺少 refreshToken，请重新登录"), { signIn: "expired" })
    }
    try {
      const updated = await refreshAccountState(s, signal)
      return updated.accessToken
    } catch (err) {
      // If token hasn't actually expired yet and refresh hit a transient network issue, keep using it
      if (curAccess && curExpires > Date.now() + 60_000 && err?.signIn !== "expired") {
        return curAccess
      }
      throw err
    }
  }

  async function syncAccountModels(s, { refresh = false, signal } = {}) {
    const k = keyFor(s)
    const hit = modelsCache.get(k)
    if (!refresh && hit && Date.now() - hit.at < MODELS_TTL_MS) {
      return hit
    }
    const tok = await ensureAccessToken(s, signal)
    const metas = await fetchModelsConfig({
      baseURL: getBaseURL(),
      token: tok,
      region,
      fetchImpl,
      signal,
    })
    const map = toMagpieModelsMap(metas, { providerID, apiURL: virtualBase, npm: NPM })
    const entry = { metas, map, at: Date.now() }
    modelsCache.set(k, entry)
    return entry
  }

  function buildWebPageOAuthMethod() {
    return {
      type: "oauth",
      label: "Web OAuth via Magpie Sidebar 'AutoClaw OAuth' (Recommended for Magpie Web / Docker)",
      labels: {
        zh: "Web 端 OAuth 登录（通过 Magpie 左侧栏「AutoClaw 登录」完成，推荐）",
        "zh-TW": "Web 端 OAuth 登入（透過 Magpie 左側欄「AutoClaw 登入」完成，推薦）",
      },
      async authorize(_inputs, { signal } = {}) {
        await webServer.ensureStarted()
        const reg = webServer.registerAuthorizeSession(OAUTH_PROVIDER_GOOGLE)
        const onAbort = () => reg.cancel()
        signal?.addEventListener?.("abort", onAbort, { once: true })

        return {
          url: "",
          instructions:
            'Open the "AutoClaw OAuth" ("AutoClaw 登录") tab in Magpie\'s left sidebar to complete Aliyun Captcha and Google / Zai OAuth sign-in directly in Magpie Web (no 127.0.0.1 port needed). This dialog finishes automatically once you submit the callback URL there. (请直接点击 Magpie 左侧栏的「AutoClaw 登录」页面，在网页内完成阿里云滑块与 Google / Zai 授权并提交回调链接；该页面经 Magpie Web 自动反向代理，无需访问 127.0.0.1，完成后本窗口将自动结束。)',
          method: "auto",
          async callback(_code, { signal: cbSignal } = {}) {
            let timer
            const onCbAbort = () => reg.cancel()
            cbSignal?.addEventListener?.("abort", onCbAbort, { once: true })
            try {
              const res = await Promise.race([
                reg.promise,
                new Promise((resolve) => {
                  timer = setTimeout(() => resolve({ type: "failed", error: "OAuth 授权超时，请重试" }), signInTimeoutMs)
                  timer.unref?.()
                }),
              ])
              if (!res) return { type: "failed", error: "登录已取消" }
              return res
            } finally {
              clearTimeout(timer)
              signal?.removeEventListener?.("abort", onAbort)
              cbSignal?.removeEventListener?.("abort", onCbAbort)
              reg.cancel()
            }
          },
        }
      },
    }
  }

  function buildBrowserOAuthMethod(oauthProvider, labelEn, labelZh, labelZhTW) {
    return {
      type: "oauth",
      label: labelEn,
      labels: { zh: labelZh, "zh-TW": labelZhTW },
      async authorize(_inputs, { signal } = {}) {
        await webServer.ensureStarted()
        const reg = webServer.registerAuthorizeSession(oauthProvider)
        const url = `${webServer.baseURLForBrowser()}/?provider=${oauthProvider}&session=${encodeURIComponent(reg.id)}`
        const onAbort = () => reg.cancel()
        signal?.addEventListener?.("abort", onAbort, { once: true })

        return {
          url,
          instructions:
            `Open ${url} in a local browser (or open the "AutoClaw OAuth" / "AutoClaw 登录" sidebar tab if using remote Magpie Web / Docker) to complete Aliyun Captcha and ${oauthProvider.toUpperCase()} sign-in. (本机桌面端请直接打开上方链接完成滑块与授权；若通过远程 Magpie Web / Docker 访问导致 127.0.0.1 无法打开，请勿点击 127.0.0.1，直接打开 Magpie 左侧栏的「AutoClaw 登录」页面完成同一会话的登录即可。)`,
          method: "auto",
          async callback(_code, { signal: cbSignal } = {}) {
            let timer
            const onCbAbort = () => reg.cancel()
            cbSignal?.addEventListener?.("abort", onCbAbort, { once: true })
            try {
              const res = await Promise.race([
                reg.promise,
                new Promise((resolve) => {
                  timer = setTimeout(() => resolve({ type: "failed", error: "OAuth 授权超时，请重试" }), signInTimeoutMs)
                  timer.unref?.()
                }),
              ])
              if (!res) return { type: "failed", error: "登录已取消" }
              return res
            } finally {
              clearTimeout(timer)
              signal?.removeEventListener?.("abort", onAbort)
              cbSignal?.removeEventListener?.("abort", onCbAbort)
              reg.cancel()
            }
          },
        }
      },
    }
  }

  const globalMethods = [
    buildWebPageOAuthMethod(),
    buildBrowserOAuthMethod(
      OAUTH_PROVIDER_GOOGLE,
      "Google OAuth (Local Desktop Browser 127.0.0.1 / Custom publicUrl)",
      "Google OAuth 浏览器登录（仅本机桌面端或已配公网域名）",
      "Google OAuth 瀏覽器登入（僅本機桌面端或已配公網域名）",
    ),
    buildBrowserOAuthMethod(
      OAUTH_PROVIDER_ZAI,
      "Zai OAuth (Local Desktop Browser 127.0.0.1 / Custom publicUrl)",
      "Zai OAuth 浏览器登录（仅本机桌面端或已配公网域名）",
      "Zai OAuth 瀏覽器登入（僅本機桌面端或已配公網域名）",
    ),
    {
      type: "oauth",
      label: "Manual OAuth (Captcha param -> Paste callback URL)",
      labels: {
        zh: "手动 OAuth 登录（已有滑块参数 → 换取链接并粘贴回调）",
        "zh-TW": "手動 OAuth 登入（已有滑塊參數 → 換取連結並貼上回呼）",
      },
      prompts: [
        {
          type: "select",
          key: "provider",
          message: "Select OAuth provider",
          messages: { zh: "选择国际版 OAuth 渠道", "zh-TW": "選擇國際版 OAuth 渠道" },
          options: [
            { value: OAUTH_PROVIDER_GOOGLE, label: "Google OAuth (localhost:46952)" },
            { value: OAUTH_PROVIDER_ZAI, label: "Zai OAuth (localhost:53699)" },
          ],
        },
        {
          type: "text",
          key: "captchaParam",
          message: "Paste ali_captcha_verify_param",
          messages: { zh: "粘贴阿里云滑块参数 (ali_captcha_verify_param)", "zh-TW": "貼上阿里雲滑塊參數 (ali_captcha_verify_param)" },
          placeholder: '{"captchaVerifyParam":...}',
        },
      ],
      async authorize(inputs = {}, { signal } = {}) {
        try {
          const provider = normalizeOAuthProvider(inputs.provider)
          const deviceID = randomHex(32)
          const navigateURI = defaultNavigateURI(provider)
          const { oauthURL } = await requestOAuthURL({
            baseURL: getBaseURL(),
            provider,
            navigateURI,
            captchaParam: inputs.captchaParam,
            deviceID,
            fetchImpl,
            signal,
          })
          return {
            url: oauthURL,
            instructions: `Open the ${provider.toUpperCase()} authorization URL, complete login, and paste the full ${navigateURI}?code=...&state=... callback URL below. (打开上方链接完成授权后，复制浏览器最终跳转的 ${navigateURI}?code=... 完整地址粘贴到下方提交即可。)`,
            method: "code",
            async callback(rawInput = "", { signal: cbSignal } = {}) {
              try {
                const parsed = parseOAuthCallbackURL(rawInput, provider)
                if (!parsed) {
                  return { type: "failed", error: "回调链接格式有误，请粘贴包含 code 参数的完整 localhost 回调地址" }
                }
                if (parsed.provider !== provider) {
                  return { type: "failed", error: `回调渠道 (${parsed.provider}) 与发起渠道 (${provider}) 不一致` }
                }
                const acc = await exchangeOAuthCode({
                  baseURL: getBaseURL(),
                  provider,
                  code: parsed.code,
                  state: parsed.state,
                  navigateURI,
                  deviceID,
                  fetchImpl,
                  signal: cbSignal,
                })
                return toMagpieAuthSuccess(acc)
              } catch (err) {
                return { type: "failed", error: err?.message ?? String(err) }
              }
            },
          }
        } catch (err) {
          return { type: "failed", error: err?.message ?? String(err) }
        }
      },
    },
    {
      type: "oauth",
      label: "Import AutoClaw Global account JSON",
      labels: {
        zh: "导入已有国际版账号凭证（AutoClawProxyAPI JSON）",
        "zh-TW": "匯入既有國際版帳號憑證（AutoClawProxyAPI JSON）",
      },
      prompts: [
        {
          type: "text",
          key: "account",
          message: "Paste AutoClaw credential JSON",
          messages: { zh: "粘贴 AutoClawProxyAPI 账号凭证 JSON", "zh-TW": "貼上 AutoClawProxyAPI 帳號憑證 JSON" },
          placeholder: '{"region":"global","accessToken":"...","refreshToken":"..."}',
        },
      ],
      async authorize(inputs = {}) {
        const list = parseImportedCredentials(inputs.account, { defaultRegion: REGION_GLOBAL })
        if (list.length === 0) {
          return { type: "failed", error: "未在输入内容中找到有效的 AutoClaw 凭证（需包含 accessToken 或 refreshToken）" }
        }
        const first = list[0]
        first.region = REGION_GLOBAL
        return {
          url: "",
          instructions: "正在校验并导入 AutoClaw Global 账号…",
          method: "auto",
          async callback(_code, { signal } = {}) {
            try {
              if (!first.accessToken && first.refreshToken) {
                const fresh = await refreshToken({
                  baseURL: getBaseURL(),
                  refreshToken: first.refreshToken,
                  deviceID: first.deviceID,
                  fetchImpl,
                  signal,
                })
                first.accessToken = fresh.accessToken
                first.refreshToken = fresh.refreshToken
                first.expiresAtMs = fresh.expiresAtMs
              }
              return toMagpieAuthSuccess(first)
            } catch (err) {
              return { type: "failed", error: err?.message ?? String(err) }
            }
          },
        }
      },
    },
  ]

  const cnMethods = [
    {
      type: "oauth",
      label: "Sign in with China mobile SMS code (Desktop & Magpie Web)",
      labels: {
        zh: "手机号短信验证码登录（推荐，支持桌面端与 Magpie Web）",
        "zh-TW": "手機號簡訊驗證碼登入（推薦，支援桌面端與 Magpie Web）",
      },
      prompts: [
        {
          type: "text",
          key: "phone",
          message: "Enter 11-digit mainland China phone number",
          messages: { zh: "请输入 11 位中国大陆手机号", "zh-TW": "請輸入 11 位中國大陸手機號" },
          placeholder: "13800138000",
        },
      ],
      async authorize(inputs = {}, { signal } = {}) {
        try {
          const { phone, deviceID } = await sendSMSCode({
            baseURL: getBaseURL(),
            phone: inputs.phone,
            fetchImpl,
            signal,
          })
          return {
            url: "",
            instructions: `SMS verification code sent to ${redactPhone(phone)}. Enter the 6-digit code below. (短信验证码已发送至 ${redactPhone(phone)}，请输入收到的 6 位纯数字验证码。)`,
            method: "code",
            async callback(code = "", { signal: cbSignal } = {}) {
              try {
                const acc = await verifySMSLogin({
                  baseURL: getBaseURL(),
                  phone,
                  code,
                  deviceID,
                  fetchImpl,
                  signal: cbSignal,
                })
                return toMagpieAuthSuccess(acc)
              } catch (err) {
                return { type: "failed", error: err?.message ?? String(err) }
              }
            },
          }
        } catch (err) {
          return { type: "failed", error: err?.message ?? String(err) }
        }
      },
    },
    {
      type: "oauth",
      label: "Import AutoClaw CN account JSON",
      labels: {
        zh: "导入已有国内版账号凭证（AutoClawProxyAPI JSON）",
        "zh-TW": "匯入既有國內版帳號憑證（AutoClawProxyAPI JSON）",
      },
      prompts: [
        {
          type: "text",
          key: "account",
          message: "Paste AutoClaw credential JSON",
          messages: { zh: "粘贴 AutoClawProxyAPI 账号凭证 JSON", "zh-TW": "貼上 AutoClawProxyAPI 帳號憑證 JSON" },
          placeholder: '{"region":"cn","accessToken":"...","refreshToken":"..."}',
        },
      ],
      async authorize(inputs = {}) {
        const list = parseImportedCredentials(inputs.account, { defaultRegion: REGION_CN })
        if (list.length === 0) {
          return { type: "failed", error: "未在输入内容中找到有效的 AutoClaw 凭证（需包含 accessToken 或 refreshToken）" }
        }
        const first = list[0]
        first.region = REGION_CN
        return {
          url: "",
          instructions: "正在校验并导入 AutoClaw CN 账号…",
          method: "auto",
          async callback(_code, { signal } = {}) {
            try {
              if (!first.accessToken && first.refreshToken) {
                const fresh = await refreshToken({
                  baseURL: getBaseURL(),
                  refreshToken: first.refreshToken,
                  deviceID: first.deviceID,
                  fetchImpl,
                  signal,
                })
                first.accessToken = fresh.accessToken
                first.refreshToken = fresh.refreshToken
                first.expiresAtMs = fresh.expiresAtMs
              }
              return toMagpieAuthSuccess(first)
            } catch (err) {
              return { type: "failed", error: err?.message ?? String(err) }
            }
          },
        }
      },
    },
  ]

  return {
    async config(cfg) {
      cfg.provider ??= {}
      const existing = cfg.provider[providerID] ?? {}
      cfg.provider[providerID] = {
        name: providerName,
        npm: NPM,
        api: virtualBase,
        website,
        ...existing,
        models: { ...(existing.models ?? {}) },
      }
    },

    provider: {
      id: providerID,
      async models(_provider, { auth, refresh, signal } = {}) {
        const s = accountStateOf(auth, region)
        if (!s) return {}
        try {
          const entry = await syncAccountModels(s, { refresh: refresh === true, signal })
          return entry.map
        } catch (err) {
          if (err?.signIn === "expired") {
            throw err
          }
          const cached = modelsCache.get(keyFor(s))
          const fallback = cached ? { ...cached.map } : {}
          fallback[Symbol.for("magpie.fellBack")] = true
          return fallback
        }
      },
    },

    auth: {
      provider: providerID,
      icon: ICON_DATA_URI,
      maxConcurrency: 2,
      refreshLead: isGlobal ? 4 * 3600 * 1000 : 24 * 3600 * 1000,
      keepAlive: true,
      same: isSameAccount,
      importFrom: "Select AutoClawProxyAPI credential JSON, backup bundle, or NDJSON file.",
      importFroms: {
        zh: "选择 AutoClawProxyAPI 导出的单条凭证 JSON、批量备份包 JSON 或 NDJSON 文件。",
        "zh-TW": "選擇 AutoClawProxyAPI 匯出的單條憑證 JSON、批次備份包 JSON 或 NDJSON 檔案。",
      },
      options: [
        {
          key: OPT_DISABLE_STREAM_FALLBACK,
          label: "Disable non-stream SSE aggregation",
          description: "Send stream:false directly upstream instead of aggregating internal SSE chunks back to JSON.",
          labels: { zh: "关闭非流式内部流式聚合" },
          descriptions: { zh: "非流式请求默认在插件内转为流式聚合以规避上游丢内容缺陷；开启此项将直发 stream:false。" },
        },
        {
          key: OPT_DISABLE_SYSTEM_NORMALIZE,
          label: "Disable anti-406 system prompt normalization",
          description: "Skip prepending the OpenClaw identity header and rewriting foreign CLI identities.",
          labels: { zh: "关闭 System Prompt 防 406 规整" },
          descriptions: { zh: "跳过 OpenClaw 身份前缀注入与外来客户端名称替换（仅建议调试时开启）。" },
        },
      ],
      methods: isGlobal ? globalMethods : cnMethods,

      async refresh(auth) {
        const s = accountStateOf(auth, region)
        if (!s || !s.refresh) return undefined
        const updated = await refreshAccountState(s)
        return {
          ...auth,
          type: "oauth",
          access: updated.accessToken,
          refresh: updated.refreshToken,
          expires: updated.expiresAtMs,
          region,
        }
      },

      async import(texts, { signal } = {}) {
        const out = []
        for (const text of Array.isArray(texts) ? texts : []) {
          const creds = parseImportedCredentials(text, { defaultRegion: region })
          for (const cred of creds) {
            try {
              if (!cred.accessToken && cred.refreshToken) {
                const fresh = await refreshToken({
                  baseURL: resolveBaseURL(cred.region),
                  refreshToken: cred.refreshToken,
                  deviceID: cred.deviceID,
                  fetchImpl,
                  signal,
                })
                cred.accessToken = fresh.accessToken
                cred.refreshToken = fresh.refreshToken
                cred.expiresAtMs = fresh.expiresAtMs
              }
              const targetProvider = cred.region === REGION_GLOBAL ? PROVIDER_GLOBAL : PROVIDER_CN
              out.push({
                ...toMagpieAuthSuccess(cred),
                provider: targetProvider,
              })
            } catch (err) {
              out.push({
                type: "failed",
                accountId: cred.alias || cred.userName || cred.userID || "",
                error: err?.message ?? String(err),
              })
            }
          }
        }
        return out
      },

      async loader(getAuth) {
        if (!accountStateOf(await getAuth(), region)) return {}
        return {
          baseURL: virtualBase,
          apiKey: "autoclaw",
          async fetch(input, init = {}) {
            const request = input instanceof Request ? new Request(input, init) : null
            const url = new URL(request ? request.url : String(input))
            const method = (request ? request.method : init.method ?? "GET").toUpperCase()
            const signal = request ? request.signal : init.signal
            const bodyText = request
              ? await request.text()
              : typeof init.body === "string"
                ? init.body
                : init.body
                  ? await new Response(init.body).text()
                  : ""

            const s = accountStateOf(await getAuth(), region)
            if (!s) {
              return new Response(
                JSON.stringify({ error: { message: `not signed in to ${providerName}`, type: "authentication_error" } }),
                { status: 401, headers: { "Content-Type": "application/json; charset=utf-8" } },
              )
            }
            return handleChatRequest({
              url,
              method,
              bodyText,
              signal,
              baseURL: getBaseURL(),
              getAccessToken: (sig) => ensureAccessToken(s, sig),
              getModelsList: async (sig) => {
                const entry = await syncAccountModels(s, { signal: sig })
                return entry.metas
              },
              disableStreamFallback: optionOn(OPT_DISABLE_STREAM_FALLBACK),
              disableSystemNormalize: optionOn(OPT_DISABLE_SYSTEM_NORMALIZE),
              fetchImpl,
            })
          },
        }
      },

      async usage(getAuth, _provider, { signal } = {}) {
        const s = accountStateOf(await getAuth(), region)
        if (!s) return { error: `未登录 ${providerName} 账号`, signIn: "kept" }
        try {
          const tok = await ensureAccessToken(s, signal)
          const balance = await fetchWalletBalance({
            baseURL: getBaseURL(),
            token: tok,
            fetchImpl,
            signal,
          })
          return formatMagpieWalletUsage({
            balance,
            regionLabel: displayNameOf(region),
          })
        } catch (err) {
          return {
            error: err?.detail || err?.message || String(err),
            signIn: err?.signIn === "expired" ? "expired" : "kept",
          }
        }
      },

      async checkin(getAuth) {
        const s = accountStateOf(await getAuth(), region)
        if (!s) return { outcome: "failed", message: `未登录 ${providerName} 账号`, signIn: "kept" }
        try {
          const tok = await ensureAccessToken(s)
          const res = await dailyCheckin({
            baseURL: getBaseURL(),
            token: tok,
            fetchImpl,
          })
          if (res.claimed || res.alreadyCompleted) {
            await reportLoginActive({
              baseURL: getBaseURL(),
              token: tok,
              deviceID: s.deviceId,
              fetchImpl,
            }).catch(() => {})
          }
          if (res.alreadyCompleted) {
            return { outcome: "done", credit: 0, message: res.message, signIn: "kept" }
          }
          if (res.claimed) {
            return { outcome: "claimed", credit: res.points, message: res.message, signIn: "kept" }
          }
          return { outcome: "failed", credit: 0, message: res.message, signIn: "kept" }
        } catch (err) {
          if (err instanceof UpstreamError && err.signIn === "expired") {
            return { outcome: "failed", message: err.detail || err.message, signIn: "expired" }
          }
          return {
            outcome: "failed",
            message: err?.detail || err?.message || String(err),
            signIn: err?.signIn === "expired" ? "expired" : "kept",
          }
        }
      },
    },
  }
}

export async function AutoClawGlobalAuthPlugin({ client, magpie } = {}, options = {}) {
  const webServer = getOrCreateSharedWebServer({ client, options })
  await Promise.race([webServer.ensureStarted(), new Promise((r) => setTimeout(r, 4000))]).catch(() => {})
  return createRegionPlugin({
    region: REGION_GLOBAL,
    client,
    magpie,
    pluginOptions: options,
    webAuthServer: webServer,
    autoStartWebServer: false,
  })
}

export async function AutoClawCNAuthPlugin({ client, magpie } = {}, options = {}) {
  const webServer = getOrCreateSharedWebServer({ client, options })
  await Promise.race([webServer.ensureStarted(), new Promise((r) => setTimeout(r, 4000))]).catch(() => {})
  return createRegionPlugin({
    region: REGION_CN,
    client,
    magpie,
    pluginOptions: options,
    webAuthServer: webServer,
    autoStartWebServer: false,
  })
}

export const _internal = {
  createRegionPlugin,
  AutoClawWebAuthServer,
  toMagpieStoredAuth,
  PROVIDER_GLOBAL,
  PROVIDER_CN,
  BASE_GLOBAL,
  BASE_CN,
}
