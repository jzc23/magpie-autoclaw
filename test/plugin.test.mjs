import { afterAll, describe, expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import {
  BASE_CN,
  BASE_GLOBAL,
  PROVIDER_CN,
  PROVIDER_GLOBAL,
  createRegionPlugin,
} from "../index.mjs"
import { AutoClawWebAuthServer } from "../src/oauth-web.mjs"
import { REGION_CN, REGION_GLOBAL } from "../src/constants.mjs"
import * as opencode1 from "../opencode.mjs"
import opencode2 from "../opencode2.mjs"

function makeJWT(claims) {
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url")
  const p = Buffer.from(JSON.stringify(claims)).toString("base64url")
  return `${h}.${p}.sig`
}

function createMockUpstream(behavior = {}) {
  const calls = []
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url))
    const bodyText = typeof init.body === "string" ? init.body : ""
    let bodyJSON = null
    try {
      bodyJSON = bodyText ? JSON.parse(bodyText) : null
    } catch {}
    calls.push({ method: init.method || "GET", pathname: u.pathname, headers: init.headers || {}, body: bodyJSON })

    if (u.pathname === "/userapi/overseasv1/oauth-captcha-config") {
      return Response.json({
        code: 0,
        data: { enabled: true, region: "ga", prefix: "mockprefix", scene_id: "scene_123" },
      })
    }
    if (u.pathname === "/userapi/overseasv1/google-oauth-url") {
      return Response.json({
        code: 0,
        data: {
          oauth_url: `https://accounts.google.com/o/oauth2/v2/auth?redirect_uri=${encodeURIComponent(bodyJSON.navigate_uri)}&state=st_google`,
        },
      })
    }
    if (u.pathname === "/userapi/overseasv1/zai-oauth-url") {
      return Response.json({
        code: 0,
        data: {
          oauth_url: `https://chat.z.ai/oauth?redirect_uri=${encodeURIComponent(bodyJSON.navigate_uri)}&state=st_zai`,
        },
      })
    }
    if (u.pathname === "/userapi/overseasv1/google-oauth-login" || u.pathname === "/userapi/overseasv1/zai-oauth-login") {
      const now = Math.floor(Date.now() / 1000)
      const isZai = u.pathname.includes("zai")
      return Response.json({
        code: 0,
        data: {
          access_token: makeJWT({ iat: now, exp: now + 24 * 3600, user_id: isZai ? "u_zai_1" : "u_google_1" }),
          refresh_token: isZai ? "rt_zai_1" : "rt_google_1",
          user_id: isZai ? "u_zai_1" : "u_google_1",
          user_name: isZai ? "ZaiTester" : "GoogleTester",
        },
      })
    }
    if (u.pathname === "/userapi/v1/agent-send-code") {
      return Response.json({ code: 0, data: { result: true } })
    }
    if (u.pathname === "/userapi/v1/agent-login/") {
      const now = Math.floor(Date.now() / 1000)
      return Response.json({
        code: 0,
        data: {
          access_token: makeJWT({ iat: now, exp: now + 28 * 24 * 3600, user_id: "u_cn_1" }),
          refresh_token: "rt_cn_1",
          user_id: "u_cn_1",
          user_name: "CNUser",
        },
      })
    }
    if (u.pathname === "/userapi/v1/refresh") {
      if (bodyJSON?.refresh_token === "rt_dead") {
        return Response.json({ code: 410000, msg: "token expired" }, { status: 200 })
      }
      const now = Math.floor(Date.now() / 1000)
      return Response.json({
        code: 0,
        data: {
          access_token: makeJWT({ iat: now, exp: now + 24 * 3600, user_id: "u_refreshed" }),
          refresh_token: "rt_new_2",
          expires_in: 86400,
        },
      })
    }
    if (u.pathname === "/autoclaw-proxy/proxy/autoclaw-model-config") {
      if (behavior.modelsError) {
        return new Response("upstream down", { status: 503 })
      }
      return Response.json({
        code: 0,
        data: {
          models: [
            {
              id: "glm-5-turbo",
              name: "GLM-5 Turbo",
              contextWindow: 200000,
              maxTokens: 16384,
              reasoning: true,
              input: ["text", "image"],
            },
          ],
        },
      })
    }
    if (u.pathname === "/agent-assetmgr/api/v2/wallets") {
      return Response.json({ code: 0, data: { total_balance: 3456.5 } })
    }
    if (u.pathname === "/autoclaw-proxy/proxy/autoclaw-task-complete") {
      if (behavior.checkinMode === "done") {
        return Response.json({ code: 0, data: { success: false, already_completed: true, reward_points: 0 } })
      }
      if (behavior.checkinMode === "dead") {
        return Response.json({ code: 410000, msg: "未登录" })
      }
      return Response.json({ code: 0, data: { success: true, already_completed: false, reward_points: 100 } })
    }
    if (u.pathname === "/userapi/v1/user-info") {
      return Response.json({ code: 0, data: { ok: true } })
    }
    if (u.pathname === "/autoclaw-proxy/proxy/autoclaw/v1/chat/completions") {
      if (behavior.chatMode === "quota_exhausted") {
        return Response.json({ code: 810000, msg: "免费额度已用完" }, { status: 200 })
      }
      if (behavior.chatMode === "session_dead") {
        return Response.json({ code: 410000, msg: "not logged in" }, { status: 200 })
      }
      if (behavior.chatMode === "empty_stream_then_direct") {
        if (bodyJSON?.stream === true) {
          return new Response("data: [DONE]\n\n", {
            status: 200,
            headers: { "Content-Type": "text/event-stream; charset=utf-8" },
          })
        }
        return Response.json({
          id: "chatcmpl_direct",
          object: "chat.completion",
          created: 1700000000,
          model: bodyJSON?.model || "glm-5-turbo",
          choices: [{ index: 0, message: { role: "assistant", content: "Direct fallback reply" }, finish_reason: "stop" }],
        })
      }
      const sse = [
        `data: {"id":"chatcmpl_sse","created":1700000000,"model":"${bodyJSON?.model || "glm-5-turbo"}","choices":[{"index":0,"delta":{"content":"Hello "}}]}`,
        `data: {"id":"chatcmpl_sse","choices":[{"index":0,"delta":{"content":"AutoClaw!"},"finish_reason":"stop"}]}`,
        `data: {"id":"chatcmpl_sse","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}`,
        "data: [DONE]",
        "",
      ].join("\n")
      return new Response(sse, {
        status: 200,
        headers: { "Content-Type": "text/event-stream; charset=utf-8" },
      })
    }
    return new Response("not found", { status: 404 })
  }
  return { fetchImpl, calls }
}

const cleanupServers = []
afterAll(() => {
  for (const s of cleanupServers) s.close()
})

describe("magpie-autoclaw dual-region plugin end-to-end", () => {
  test("satisfies OpenCode 1.x, OpenCode 2.x, and Magpie page service manifest contracts", async () => {
    const pkg = JSON.parse(readFileSync(join(import.meta.dir, "..", "package.json"), "utf8"))
    expect(pkg.main).toBe("./opencode.mjs")
    expect(pkg.exports["."]).toBe("./opencode2.mjs")
    expect(pkg.magpie.page.file).toBe("page/index.html")
    expect(pkg.magpie.page.service.port).toBe(18492)
    expect(pkg.keywords).not.toContain("magpie-page")

    const exportedFns = Object.entries(opencode1)
    expect(exportedFns.length).toBe(2)
    for (const [, v] of exportedFns) expect(typeof v).toBe("function")

    expect(opencode2.id).toBe("magpie-autoclaw")
    expect(typeof opencode2.setup).toBe("function")
  })

  test("Web OAuth login completes active Magpie authorize() flow (Google & Zai)", async () => {
    const { fetchImpl, calls } = createMockUpstream()
    const savedDirect = []
    const webServer = new AutoClawWebAuthServer({
      port: 0,
      getGlobalBaseURL: () => "https://global.invalid",
      getCNBaseURL: () => "https://cn.invalid",
      fetchImpl,
      saveAccountDirect: async (region, acc) => savedDirect.push({ region, acc }),
    })
    cleanupServers.push(webServer)

    const globalPlugin = createRegionPlugin({
      region: REGION_GLOBAL,
      baseURL: "https://global.invalid",
      fetchImpl,
      webAuthServer: webServer,
      autoStartWebServer: false,
    })

    // Start Magpie Web Sidebar OAuth method (method 0 — no 127.0.0.1 URL!)
    const sidebarStep = await globalPlugin.auth.methods[0].authorize()
    expect(sidebarStep.method).toBe("auto")
    expect(sidebarStep.url).toBe("")
    const sidebarPromise = sidebarStep.callback()

    const base = `http://127.0.0.1:${webServer.port}`
    // 1. Load login page HTML (like Magpie Web's proxied service)
    const htmlResp = await fetch(`${base}/`)
    expect(htmlResp.status).toBe(200)
    const html = await htmlResp.text()
    expect(html).toContain("AutoClaw Web 登录控制台")
    expect(html).toContain("AliyunCaptcha")

    // 2. Fetch captcha config (simulating sandboxed Magpie Web iframe Origin: null + OPTIONS preflight)
    const preflightResp = await fetch(`${base}/api/oauth/captcha`, {
      method: "OPTIONS",
      headers: { Origin: "null", "Access-Control-Request-Method": "GET" },
    })
    expect(preflightResp.status).toBe(204)
    expect(preflightResp.headers.get("access-control-allow-origin")).toBe("*")

    const capResp = await fetch(`${base}/api/oauth/captcha`, { headers: { Origin: "null" } })
    expect(capResp.headers.get("access-control-allow-origin")).toBe("*")
    const capData = await capResp.json()
    expect(capData.captcha.scene_id).toBe("scene_123")

    // 3. Submit captcha param -> get Google OAuth URL
    const startResp = await fetch(`${base}/api/oauth/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provider: "google", ali_captcha_verify_param: "mock_captcha_param" }),
    })
    const startData = await startResp.json()
    expect(startResp.status).toBe(200)
    expect(startData.auth_url).toContain("accounts.google.com")
    expect(startData.callback_hint).toBe("http://localhost:46952/auth/callback-google")

    // 4. Submit pasted callback URL (simulating remote Magpie Web user)
    const cbResp = await fetch(`${base}/api/oauth/callback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: startData.session_id,
        callback_url: "http://localhost:46952/auth/callback-google?code=google_code_99&state=st_google",
        alias: "我的国际号",
      }),
    })
    expect(cbResp.status).toBe(200)

    // Verify Magpie's authorize().callback() resolved cleanly!
    const finalAuth = await sidebarPromise
    expect(finalAuth.type).toBe("success")
    expect(finalAuth.accountId).toBe("我的国际号")
    expect(finalAuth.refresh).toBe("rt_google_1")
    expect(finalAuth.userId).toBe("u_google_1")
    expect(finalAuth.region).toBe(REGION_GLOBAL)

    // Verify same device_id was reused between oauth-url and oauth-login
    const urlReq = calls.find((c) => c.pathname === "/userapi/overseasv1/google-oauth-url")
    const loginReq = calls.find((c) => c.pathname === "/userapi/overseasv1/google-oauth-login")
    expect(urlReq.body.device_id).toBeTruthy()
    expect(loginReq.body.device_id).toBe(urlReq.body.device_id)
    expect(loginReq.headers["X-Tm"]).toBe("linux")

    // 5. Direct Web UI sign-in (without pending authorize()) saves via saveAccountDirect!
    const zaiStart = await (
      await fetch(`${base}/api/oauth/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: "zai", ali_captcha_verify_param: "mock_zai_captcha" }),
      })
    ).json()
    const zaiCb = await fetch(`${base}/api/oauth/callback`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        session_id: zaiStart.session_id,
        callback_url: "http://localhost:53699/auth/callback-zai?code=zai_code_77&state=st_zai",
      }),
    })
    expect(zaiCb.status).toBe(200)
    expect(savedDirect.length).toBe(1)
    expect(savedDirect[0].region).toBe(REGION_GLOBAL)
    expect(savedDirect[0].acc.userID).toBe("u_zai_1")

    // 6. Automatic loopback callback capture + /api/oauth/status polling (method 1 = Google Local Browser)
    const autoStep = await globalPlugin.auth.methods[1].authorize()
    expect(autoStep.url).toContain("provider=google")
    const autoCbPromise = autoStep.callback()
    const autoStart = await (
      await fetch(`${base}/api/oauth/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: "google", ali_captcha_verify_param: "auto_loopback_cap" }),
      })
    ).json()
    if (autoStart.loopback_active) {
      const lbResp = await fetch("http://127.0.0.1:46952/auth/callback-google?code=auto_code_1&state=st_google")
      expect(lbResp.status).toBe(200)
      expect(await lbResp.text()).toContain("AutoClaw 登录成功")
      const statusData = await (await fetch(`${base}/api/oauth/status?session_id=${autoStart.session_id}`)).json()
      expect(statusData.status).toBe("done")
      const autoAuth = await autoCbPromise
      expect(autoAuth.type).toBe("success")
      expect(autoAuth.userId).toBe("u_google_1")
    } else {
      // Fallback if 46952 is busy on host machine
      const fbResp = await fetch(`${base}/api/oauth/callback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          session_id: autoStart.session_id,
          callback_url: "http://localhost:46952/auth/callback-google?code=auto_code_1&state=st_google",
        }),
      })
      expect(fbResp.status).toBe(200)
      const autoAuth = await autoCbPromise
      expect(autoAuth.type).toBe("success")
    }

    // 7. Web UI SMS login & batch JSON import endpoints
    const smsSend = await (
      await fetch(`${base}/api/sms/send`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ phone: "13900139000" }),
      })
    ).json()
    expect(smsSend.device_id).toBeTruthy()
    const smsVerify = await fetch(`${base}/api/sms/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone: "13900139000", code: "654321", device_id: smsSend.device_id, alias: "网页短信号" }),
    })
    expect(smsVerify.status).toBe(200)
    expect(savedDirect.at(-1).region).toBe(REGION_CN)
    expect(savedDirect.at(-1).acc.alias).toBe("网页短信号")

    const impResp = await fetch(`${base}/api/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        region: "global",
        raw: '{"accessToken":"tok_imp","refreshToken":"rt_imp","userId":"u_imp"}',
      }),
    })
    expect(impResp.status).toBe(200)
    expect(savedDirect.at(-1).acc.userID).toBe("u_imp")
  })

  test("Manual OAuth (method: code) and CN SMS login work without any local server", async () => {
    const { fetchImpl, calls } = createMockUpstream()
    const globalPlugin = createRegionPlugin({
      region: REGION_GLOBAL,
      baseURL: "https://global.invalid",
      fetchImpl,
      autoStartWebServer: false,
    })
    const manual = globalPlugin.auth.methods[3]
    const step = await manual.authorize({ provider: "zai", captchaParam: "manual_cap" })
    expect(step.method).toBe("code")
    expect(step.url).toContain("chat.z.ai")
    const res = await step.callback("http://localhost:53699/auth/callback-zai?code=c1&state=s1")
    expect(res.type).toBe("success")
    expect(res.userId).toBe("u_zai_1")

    const cnPlugin = createRegionPlugin({
      region: REGION_CN,
      baseURL: "https://cn.invalid",
      fetchImpl,
      autoStartWebServer: false,
    })
    const smsMethod = cnPlugin.auth.methods[0]
    const smsStep = await smsMethod.authorize({ phone: "13800138000" })
    expect(smsStep.method).toBe("code")
    const smsRes = await smsStep.callback("123456")
    expect(smsRes.type).toBe("success")
    expect(smsRes.phone).toBe("13800138000")
    expect(smsRes.region).toBe(REGION_CN)

    const loginCall = calls.find((c) => c.pathname === "/userapi/v1/agent-login/")
    expect(loginCall.body.code).toBe(123456)
    expect(loginCall.body.platform).toBe("web")
  })

  test("live models, wallet usage, daily check-in, token refresh, chat streaming & non-stream SSE aggregation", async () => {
    const behavior = {}
    const { fetchImpl, calls } = createMockUpstream(behavior)
    const setCalls = []
    const client = {
      auth: {
        set: async (arg) => {
          setCalls.push(arg)
          return { data: true }
        },
      },
    }

    const plugin = createRegionPlugin({
      region: REGION_GLOBAL,
      baseURL: "https://global.invalid",
      client,
      fetchImpl,
      autoStartWebServer: false,
    })

    const now = Math.floor(Date.now() / 1000)
    const validAuth = {
      type: "oauth",
      access: makeJWT({ iat: now, exp: now + 24 * 3600, user_id: "u1" }),
      refresh: "rt_ok",
      expires: (now + 24 * 3600) * 1000,
      userId: "u1",
      deviceId: "dev_1",
      region: REGION_GLOBAL,
    }

    // 1. Live model discovery
    const models = await plugin.provider.models({}, { auth: validAuth, refresh: true })
    expect(Object.keys(models)).toEqual(["glm-5-turbo"])
    expect(models["glm-5-turbo"].capabilities.input.image).toBe(true)
    expect(models["glm-5-turbo"].capabilities.reasoning).toBe(true)

    // Transient error falls back to cached list with magpie.fellBack symbol
    behavior.modelsError = true
    const fellBack = await plugin.provider.models({}, { auth: validAuth, refresh: true })
    expect(Object.keys(fellBack)).toEqual(["glm-5-turbo"])
    expect(fellBack[Symbol.for("magpie.fellBack")]).toBe(true)
    behavior.modelsError = false

    // 2. Wallet usage
    const usage = await plugin.auth.usage(async () => validAuth)
    expect(usage.signIn).toBe("kept")
    expect(usage.windows[0]).toEqual({ name: "积分", balance: 3456.5, unit: "积分" })

    // 3. Daily check-in + reportLoginActive
    const ci1 = await plugin.auth.checkin(async () => validAuth)
    expect(ci1.outcome).toBe("claimed")
    expect(ci1.credit).toBe(100)
    expect(calls.some((c) => c.pathname === "/userapi/v1/user-info")).toBe(true)

    behavior.checkinMode = "done"
    const ci2 = await plugin.auth.checkin(async () => validAuth)
    expect(ci2.outcome).toBe("done")

    behavior.checkinMode = "dead"
    const ci3 = await plugin.auth.checkin(async () => validAuth)
    expect(ci3.outcome).toBe("failed")
    expect(ci3.signIn).toBe("expired")

    // 4. Chat completions: non-stream aggregates internal SSE + injects OpenClaw system identity
    const loaded = await plugin.auth.loader(async () => validAuth)
    const rNonStream = await loaded.fetch(`${BASE_GLOBAL}/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "glm-5-turbo",
        stream: false,
        messages: [{ role: "user", content: "say hi" }],
      }),
    })
    expect(rNonStream.status).toBe(200)
    const jNonStream = await rNonStream.json()
    expect(jNonStream.choices[0].message.content).toBe("Hello AutoClaw!")
    expect(jNonStream.usage.total_tokens).toBe(16)
    const lastChat = calls.filter((c) => c.pathname === "/autoclaw-proxy/proxy/autoclaw/v1/chat/completions").at(-1)
    expect(lastChat.body.stream).toBe(true)
    expect(lastChat.body.messages[0].role).toBe("system")
    expect(lastChat.body.messages[0].content).toContain("OpenClaw")

    // Empty stream falls back cleanly to direct stream:false
    behavior.chatMode = "empty_stream_then_direct"
    const rFallback = await loaded.fetch(`${BASE_GLOBAL}/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "glm-5-turbo",
        stream: false,
        messages: [{ role: "user", content: "fallback test" }],
      }),
    })
    expect(rFallback.status).toBe(200)
    const jFallback = await rFallback.json()
    expect(jFallback.choices[0].message.content).toBe("Direct fallback reply")

    // Business code 810000 returns HTTP 402
    behavior.chatMode = "quota_exhausted"
    const r402 = await loaded.fetch(`${BASE_GLOBAL}/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: "glm-5-turbo", stream: true, messages: [{ role: "user", content: "hi" }] }),
    })
    expect(r402.status).toBe(402)

    // Business code 410000 throws signIn: "expired"
    behavior.chatMode = "session_dead"
    let deadErr = null
    try {
      await loaded.fetch(`${BASE_GLOBAL}/chat/completions`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: "glm-5-turbo", stream: true, messages: [{ role: "user", content: "hi" }] }),
      })
    } catch (e) {
      deadErr = e
    }
    expect(deadErr?.signIn).toBe("expired")

    // 5. Proactive refresh when token is inside lead window writes back via client.auth.set
    behavior.chatMode = ""
    const expiringAuth = {
      type: "oauth",
      access: makeJWT({ iat: now - 22 * 3600, exp: now + 2 * 3600, user_id: "u_exp" }),
      refresh: "rt_exp",
      expires: (now + 2 * 3600) * 1000,
      userId: "u_exp",
      deviceId: "dev_exp",
      region: REGION_GLOBAL,
    }
    const loaderExp = await plugin.auth.loader(async () => expiringAuth)
    const rRefreshed = await loaderExp.fetch(`${BASE_GLOBAL}/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: "glm-5-turbo", stream: false, messages: [{ role: "user", content: "hi" }] }),
    })
    expect(rRefreshed.status).toBe(200)
    expect(setCalls.length).toBeGreaterThanOrEqual(1)
    expect(setCalls[0].body.refresh).toBe("rt_new_2")

    // 6. auth.import routes mixed backup bundle to both providers
    const imported = await plugin.auth.import([
      JSON.stringify({
        version: 1,
        accounts: [
          { region: "global", accessToken: "tok_g", refreshToken: "rt_g", userId: "ug" },
          { region: "cn", accessToken: "tok_c", refreshToken: "rt_c", userId: "uc" },
        ],
      }),
    ])
    expect(imported.length).toBe(2)
    expect(imported[0].provider).toBe(PROVIDER_GLOBAL)
    expect(imported[1].provider).toBe(PROVIDER_CN)
  })
})
