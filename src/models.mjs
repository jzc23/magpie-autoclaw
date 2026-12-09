// Real-time AutoClaw model catalog discovery and Magpie/OpenCode model conversion.
// Ported from VVVVVVVILK/AutoClawProxyAPI (internal/protocol/models.go).

import { PATH_MODELS_CONFIG, buildUserHeaders, displayNameOf } from "./constants.mjs"
import { ERROR_KIND_TRANSIENT, UpstreamError, classifyError, parseRetryAfter } from "./errors.mjs"

function parseCreditLevel(raw) {
  if (raw == null) return ""
  if (typeof raw === "string") return raw.trim()
  if (typeof raw === "number" && Number.isFinite(raw)) return `档位 ${raw}`
  return ""
}

export function parseModelsConfigJSON(rawText, httpStatus, region) {
  let parsed
  try {
    parsed = JSON.parse(rawText)
  } catch (err) {
    throw new Error(`解析模型配置 JSON 失败: ${err?.message ?? err}`)
  }
  if (parsed?.code != null && Number(parsed.code) !== 0) {
    throw classifyError(httpStatus, Number(parsed.code), String(parsed.msg ?? ""), 0)
  }
  const entries = Array.isArray(parsed?.models) && parsed.models.length > 0
    ? parsed.models
    : Array.isArray(parsed?.data?.models)
      ? parsed.data.models
      : []
  if (entries.length === 0) {
    throw new Error(`上游 ${displayNameOf(region)} 模型目录返回 0 个模型`)
  }
  const out = []
  for (const e of entries) {
    if (!e || typeof e !== "object") continue
    const id = String(e.id ?? "").trim()
    if (!id) continue
    const name = String(e.name ?? "").trim() || id
    const contextWindow = Number(e.contextWindow) > 0 ? Math.trunc(Number(e.contextWindow)) : 128000
    const maxOutputTokens = Number(e.maxTokens) > 0 ? Math.trunc(Number(e.maxTokens)) : 16384
    const supportsImages = Array.isArray(e.input) && e.input.some((x) => String(x ?? "").trim().toLowerCase() === "image")
    out.push({
      id,
      name,
      region,
      description: String(e.tooltip ?? "").trim(),
      contextWindow,
      maxOutputTokens,
      isReasoning: Boolean(e.reasoning),
      supportsImages,
      supportsTools: true,
      creditLevel: parseCreditLevel(e.creditConsumptionLevel),
    })
  }
  if (out.length === 0) {
    throw new Error(`上游 ${displayNameOf(region)} 模型目录有效条目为空`)
  }
  return out
}

export async function fetchModelsConfig({ baseURL, token, region, fetchImpl = globalThis.fetch, signal } = {}) {
  const tok = String(token ?? "").trim()
  if (!tok) {
    throw new Error(`缺少访问令牌，无法同步 ${displayNameOf(region)} 模型目录`)
  }
  const base = String(baseURL ?? "").trim().replace(/\/+$/, "")
  if (!base) {
    throw new Error(`未配置 ${displayNameOf(region)} 上游基地址`)
  }
  const timeout = AbortSignal.timeout(30_000)
  const sig = signal ? AbortSignal.any([signal, timeout]) : timeout
  const headers = buildUserHeaders(tok)
  headers.Accept = "application/json"

  let resp
  try {
    resp = await fetchImpl(`${base}${PATH_MODELS_CONFIG}`, {
      method: "GET",
      headers,
      signal: sig,
    })
  } catch (err) {
    throw new UpstreamError({
      kind: ERROR_KIND_TRANSIENT,
      message: `请求 ${displayNameOf(region)} 模型目录失败: ${err?.message ?? err}`,
    })
  }
  const retryAfterSec = parseRetryAfter(resp.headers.get("retry-after"))
  const rawText = (await resp.text()).slice(0, 4 * 1024 * 1024)
  if (!resp.ok) {
    throw classifyError(resp.status, 0, rawText, retryAfterSec)
  }
  return parseModelsConfigJSON(rawText, resp.status, region)
}

/**
 * Converts AutoClaw ModelMeta entries into OpenCode/Magpie provider.models map format.
 */
export function toMagpieModelsMap(metas, { providerID, apiURL, npm = "@ai-sdk/openai-compatible" } = {}) {
  const out = {}
  for (const m of metas ?? []) {
    const inputMods = m.supportsImages ? ["text", "image"] : ["text"]
    out[m.id] = {
      id: m.id,
      providerID,
      name: m.name || m.id,
      status: "active",
      api: {
        id: m.id,
        url: apiURL,
        npm,
      },
      limit: {
        context: m.contextWindow || 128000,
        output: m.maxOutputTokens || 16384,
      },
      cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
      reasoning: Boolean(m.isReasoning),
      tool_call: true,
      attachment: Boolean(m.supportsImages),
      modalities: {
        input: inputMods,
        output: ["text"],
      },
      capabilities: {
        temperature: true,
        reasoning: Boolean(m.isReasoning),
        attachment: Boolean(m.supportsImages),
        toolcall: true,
        input: {
          text: true,
          image: Boolean(m.supportsImages),
          audio: false,
          video: false,
          pdf: false,
        },
        output: {
          text: true,
          image: false,
          audio: false,
          video: false,
          pdf: false,
        },
        interleaved: false,
      },
    }
  }
  return out
}
