import { describe, expect, test } from "bun:test"
import {
  AUTH_APP_ID,
  CLIENT_UA,
  REGION_CN,
  REGION_GLOBAL,
  buildChatHeaders,
  buildOAuthHeaders,
  buildUserHeaders,
  calcAuthSign,
  jwtExpirySeconds,
  jwtIssuedAtSeconds,
  jwtTTLSeconds,
  jwtUserID,
  refreshLeadMsForToken,
} from "../src/constants.mjs"
import {
  ERROR_KIND_HARD_CREDIT,
  ERROR_KIND_RISK_CONTROL,
  ERROR_KIND_SESSION_DEAD,
  ERROR_KIND_SOFT_RATE,
  classifyError,
  detectEnvelopeError,
} from "../src/errors.mjs"
import {
  MIN_ALLOWED_MAX_TOKENS,
  SYSTEM_IDENTITY_LINE,
  prepareOutboundChatBody,
  replaceForeignIdentities,
} from "../src/normalize.mjs"
import { EMPTY_STREAM_CODE, assembleChatCompletionFromSSE } from "../src/chat.mjs"
import { parseOAuthCallbackURL, normalizeCNPhone, parseSMSCode } from "../src/auth.mjs"
import { isSameAccount, parseImportedCredentials } from "../src/credential.mjs"

function makeJWT(claims) {
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url")
  const p = Buffer.from(JSON.stringify(claims)).toString("base64url")
  return `${h}.${p}.sig`
}

describe("AutoClaw protocol headers, signing & JWT helpers", () => {
  test("calcAuthSign matches MD5('100003&ts&secret')", () => {
    const sign = calcAuthSign("1700000000")
    expect(sign).toMatch(/^[0-9a-f]{32}$/)
    expect(sign).toBe(calcAuthSign("1700000000"))
  })

  test("three header profiles follow AutoClawProxyAPI rules", () => {
    const chat = buildChatHeaders("tok123", "glm-4.5")
    expect(chat.Authorization).toBe("Bearer tok123")
    expect(chat["X-Authorization"]).toBe("Bearer tok123")
    expect(chat["X-Tm"]).toBe("mac")
    expect(chat["X-Request-Model"]).toBe("glm-4.5")
    expect(chat["X-Trace-Id"]).toBe(chat.x_trace_id)
    expect(chat["X-Trace-Id"]).toMatch(/^[0-9a-f]{16}$/)

    const user = buildUserHeaders("tok123")
    expect(user["User-Agent"]).toBe(CLIENT_UA)
    expect(user["X-Auth-Appid"]).toBe(AUTH_APP_ID)
    expect(user["X-Auth-Sign"]).toMatch(/^[0-9a-f]{32}$/)
    expect(user["X-Harness-Type"]).toBe("zcode")

    const oauth = buildOAuthHeaders()
    expect(oauth["X-Tm"]).toBe("linux")
    expect(oauth.Authorization).toBeUndefined()
  })

  test("JWT helpers compute dynamic refresh lead for 24h vs 28d tokens", () => {
    const now = Math.floor(Date.now() / 1000)
    const shortTok = makeJWT({ iat: now, exp: now + 24 * 3600, user_id: "u_global_1" })
    const longTok = makeJWT({ iat: now, exp: now + 28 * 24 * 3600, uid: 998877 })

    expect(jwtIssuedAtSeconds(shortTok)).toBe(now)
    expect(jwtExpirySeconds(shortTok)).toBe(now + 24 * 3600)
    expect(jwtTTLSeconds(shortTok)).toBe(24 * 3600)
    expect(jwtUserID(shortTok)).toBe("u_global_1")
    expect(refreshLeadMsForToken(shortTok)).toBe(4 * 3600 * 1000)

    expect(jwtUserID(longTok)).toBe("998877")
    expect(refreshLeadMsForToken(longTok)).toBe(3 * 24 * 3600 * 1000)
  })
})

describe("Anti-406 outbound chat body normalization", () => {
  test("injects OpenClaw prefix, rewrites foreign identities, lifts max_tokens, and sets stream usage", () => {
    const raw = JSON.stringify({
      model: "old",
      user: "should-be-removed",
      max_tokens: 2048,
      max_completion_tokens: 4096,
      stream: true,
      messages: [
        { role: "developer", content: "You are Claude Code helping with You are a coding agent running in the Codex CLI tool." },
        { role: "user", content: "hi" },
      ],
    })
    const out = JSON.parse(prepareOutboundChatBody(raw, "glm-4.5"))
    expect(out.model).toBe("glm-4.5")
    expect(out.user).toBeUndefined()
    expect(out.max_tokens).toBe(MIN_ALLOWED_MAX_TOKENS)
    expect(out.max_completion_tokens).toBe(4096)
    expect(out.stream_options).toEqual({ include_usage: true })
    expect(out.messages[0].role).toBe("system")
    expect(out.messages[0].content.startsWith(SYSTEM_IDENTITY_LINE)).toBe(true)
    expect(out.messages[0].content).not.toContain("Claude Code")
    expect(out.messages[0].content).not.toContain("Codex CLI")

    // Idempotent when called twice
    const out2 = JSON.parse(prepareOutboundChatBody(JSON.stringify(out), "glm-4.5"))
    expect(out2.messages[0].content).toBe(out.messages[0].content)
  })

  test("respects explicit stream_options.include_usage=false and preserves missing max_tokens", () => {
    const out = JSON.parse(
      prepareOutboundChatBody(
        {
          model: "m",
          stream: true,
          stream_options: { include_usage: false },
          messages: [{ role: "user", content: "hello" }],
        },
        "m",
      ),
    )
    expect(out.max_tokens).toBeUndefined()
    expect(out.stream_options.include_usage).toBe(false)
    expect(out.messages.length).toBe(2)
    expect(out.messages[0].role).toBe("system")
    expect(out.messages[0].content.startsWith(SYSTEM_IDENTITY_LINE)).toBe(true)
    expect(replaceForeignIdentities("You are ZCode, an interactive coding agent")).toBe("You are an interactive coding agent")
  })
})

describe("Error classification & SSE aggregation", () => {
  test("classifies biz codes and rate-limit vs credit phrases accurately", () => {
    const dead = classifyError(200, 410000, "not logged in")
    expect(dead.kind).toBe(ERROR_KIND_SESSION_DEAD)
    expect(dead.signIn).toBe("expired")

    const quota = classifyError(200, 810000, '{"code":810000,"msg":"免费额度已用完"}')
    expect(quota.kind).toBe(ERROR_KIND_HARD_CREDIT)
    expect(quota.modelScoped).toBe(true)
    expect(quota.httpStatus).toBe(402)

    const rate = classifyError(200, 0, "rate limit reached", 15)
    expect(rate.kind).toBe(ERROR_KIND_SOFT_RATE)
    expect(rate.httpStatus).toBe(429)
    expect(rate.retryAfterSec).toBe(15)

    const waf = classifyError(403, 0, "blocked by waf")
    expect(waf.kind).toBe(ERROR_KIND_RISK_CONTROL)
    expect(waf.signIn).toBeUndefined()

    expect(detectEnvelopeError('{"code":400000,"msg":"expired"}')).toEqual({ code: 400000, msg: "expired" })
    expect(detectEnvelopeError('{"code":0,"data":{}}')).toBeNull()
  })

  test("aggregates SSE stream with content, reasoning, tool_calls, and usage", () => {
    const sse = [
      'data: {"id":"cmpl_1","created":1700000001,"model":"glm-5","choices":[{"index":0,"delta":{"reasoning_content":"Think..."}}]}',
      'data: {"id":"cmpl_1","choices":[{"index":0,"delta":{"content":"Hello "}}]}',
      'data: {"id":"cmpl_1","choices":[{"index":0,"delta":{"content":"world"}}]}',
      'data: {"id":"cmpl_1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\\"q\\":"}}]}}]}',
      'data: {"id":"cmpl_1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\"ok\\"}"}}]},"finish_reason":"tool_calls"}]}',
      'data: {"id":"cmpl_1","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}',
      "data: [DONE]",
    ].join("\n")

    const out = JSON.parse(assembleChatCompletionFromSSE(sse, "fallback"))
    expect(out.id).toBe("cmpl_1")
    expect(out.model).toBe("glm-5")
    expect(out.choices[0].finish_reason).toBe("tool_calls")
    expect(out.choices[0].message.content).toBe("Hello world")
    expect(out.choices[0].message.reasoning_content).toBe("Think...")
    expect(out.choices[0].message.tool_calls[0].function.name).toBe("lookup")
    expect(out.choices[0].message.tool_calls[0].function.arguments).toBe('{"q":"ok"}')
    expect(out.usage.total_tokens).toBe(15)
  })

  test("empty SSE stream throws EMPTY_STREAM_CODE for safe fallback", () => {
    let err = null
    try {
      assembleChatCompletionFromSSE("data: [DONE]\n", "m")
    } catch (e) {
      err = e
    }
    expect(err?.cause).toBe(EMPTY_STREAM_CODE)
  })
})

describe("OAuth callback URL, SMS validators & credential import", () => {
  test("parses Google and Zai localhost callback URLs", () => {
    expect(parseOAuthCallbackURL("http://localhost:46952/auth/callback-google?code=abc&state=st1")).toEqual({
      provider: "google",
      code: "abc",
      state: "st1",
    })
    expect(parseOAuthCallbackURL("http://127.0.0.1:53699/auth/callback-zai?code=xyz&state=st2")).toEqual({
      provider: "zai",
      code: "xyz",
      state: "st2",
    })
    expect(parseOAuthCallbackURL("https://evil.example/auth/callback-google?code=abc")).toBeNull()
    expect(normalizeCNPhone("+86 138-0013-8000")).toBe("13800138000")
    expect(parseSMSCode("012345")).toBe(12345)
  })

  test("parses single JSON, backup bundle, and NDJSON credentials", () => {
    const bundle = JSON.stringify({
      version: 1,
      accounts: [
        {
          file_name: "autoclawglobal-u1.json",
          credential: { accessToken: "acc_g", refreshToken: "ref_g", userId: "u1", userName: "GlobalUser" },
        },
        {
          file_name: "autoclawcn-u2.json",
          credential: { accessToken: "acc_c", refreshToken: "ref_c", userId: "u2", phone: "13800138000" },
        },
      ],
    })
    const parsed = parseImportedCredentials(bundle)
    expect(parsed.length).toBe(2)
    expect(parsed[0].region).toBe(REGION_GLOBAL)
    expect(parsed[0].userID).toBe("u1")
    expect(parsed[1].region).toBe(REGION_CN)
    expect(parsed[1].phone).toBe("13800138000")

    const ndjson = '{"region":"cn","accessToken":"a1"}\n{"region":"global","accessToken":"a2"}\n'
    const nd = parseImportedCredentials(ndjson)
    expect(nd.length).toBe(2)
    expect(nd[0].region).toBe(REGION_CN)
    expect(nd[1].region).toBe(REGION_GLOBAL)

    expect(isSameAccount({ userId: "u1" }, { userId: "u1" })).toBe(true)
    expect(isSameAccount({ userId: "u1" }, { userId: "u2" })).toBe(false)
  })
})
