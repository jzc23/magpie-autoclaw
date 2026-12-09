// Chat completions handler, SSE-to-JSON aggregation for non-streaming requests, and envelope error handling.
// Ported from VVVVVVVILK/AutoClawProxyAPI (internal/protocol/chat.go & chat_aggregate.go).

import { PATH_CHAT, buildChatHeaders, randomHex } from "./constants.mjs"
import { ERROR_KIND_TRANSIENT, UpstreamError, classifyError, detectEnvelopeError, parseRetryAfter, upstreamErrorToResponse } from "./errors.mjs"
import { prepareOutboundChatBody } from "./normalize.mjs"

export const EMPTY_STREAM_CODE = "AUTOCLAW_EMPTY_STREAM"

/**
 * Aggregates upstream SSE lines into a single OpenAI chat.completion JSON string.
 * Falls back cleanly if upstream returned non-SSE JSON despite stream: true.
 */
export function assembleChatCompletionFromSSE(rawText, fallbackModel = "") {
  const text = String(rawText ?? "")
  const lines = text.split(/\r?\n/)

  let content = ""
  let reasoning = ""
  let finishReason = ""
  let usageObj = null
  let firstID = ""
  let firstCreated = 0
  let firstModel = ""
  let sawDataPayload = false
  let validChunks = 0
  const toolAcc = new Map()

  for (const line of lines) {
    const trimmed = line.trim()
    if (!trimmed.startsWith("data:")) continue
    const payloadStr = trimmed.slice(5).trim()
    if (!payloadStr) continue
    sawDataPayload = true
    if (payloadStr === "[DONE]") break

    let chunk
    try {
      chunk = JSON.parse(payloadStr)
    } catch {
      continue
    }
    if (!chunk || typeof chunk !== "object") continue
    validChunks++

    if (!firstID && typeof chunk.id === "string" && chunk.id) firstID = chunk.id
    if (!firstCreated && typeof chunk.created === "number" && chunk.created > 0) firstCreated = Math.trunc(chunk.created)
    if (!firstModel && typeof chunk.model === "string" && chunk.model) firstModel = chunk.model
    if (chunk.usage && typeof chunk.usage === "object") usageObj = chunk.usage

    const choice = Array.isArray(chunk.choices) ? chunk.choices[0] : null
    if (!choice || typeof choice !== "object") continue
    if (typeof choice.finish_reason === "string" && choice.finish_reason) {
      finishReason = choice.finish_reason
    }
    const delta = choice.delta
    if (!delta || typeof delta !== "object") continue
    if (typeof delta.content === "string" && delta.content) {
      content += delta.content
    }
    if (typeof delta.reasoning_content === "string" && delta.reasoning_content) {
      reasoning += delta.reasoning_content
    } else if (typeof delta.reasoning === "string" && delta.reasoning) {
      reasoning += delta.reasoning
    }
    if (Array.isArray(delta.tool_calls)) {
      for (const tc of delta.tool_calls) {
        if (!tc || typeof tc !== "object") continue
        const idx = typeof tc.index === "number" && Number.isInteger(tc.index) ? tc.index : 0
        let acc = toolAcc.get(idx)
        if (!acc) {
          acc = { id: "", name: "", args: "" }
          toolAcc.set(idx, acc)
        }
        if (typeof tc.id === "string" && tc.id) acc.id = tc.id
        if (typeof tc.function?.name === "string" && tc.function.name) acc.name = tc.function.name
        if (typeof tc.function?.arguments === "string" && tc.function.arguments) acc.args += tc.function.arguments
      }
    }
  }

  if (!sawDataPayload) {
    if (!text.trim()) {
      throw new UpstreamError({
        httpStatus: 502,
        kind: ERROR_KIND_TRANSIENT,
        message: "上游流式响应为空，未收到任何有效数据帧",
        cause: EMPTY_STREAM_CODE,
      })
    }
    const env = detectEnvelopeError(text)
    if (env) {
      throw classifyError(200, env.code, env.msg, 0)
    }
    return text
  }

  if (validChunks === 0) {
    throw new UpstreamError({
      httpStatus: 502,
      kind: ERROR_KIND_TRANSIENT,
      message: "上游流式响应为空，未收到任何有效数据帧",
      cause: EMPTY_STREAM_CODE,
    })
  }

  if (!finishReason) {
    throw new UpstreamError({
      httpStatus: 502,
      kind: ERROR_KIND_TRANSIENT,
      message: "上游流式响应提前中断（未收到 finish_reason），已放弃本次聚合",
    })
  }

  const toolCalls = [...toolAcc.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([, acc]) => ({
      id: acc.id.trim() || `call_${randomHex(12)}`,
      type: "function",
      function: {
        name: acc.name,
        arguments: acc.args.trim() ? acc.args : "{}",
      },
    }))

  const message = { role: "assistant", content }
  if (reasoning) message.reasoning_content = reasoning
  if (toolCalls.length > 0) {
    if (!content) message.content = null
    message.tool_calls = toolCalls
  }

  return JSON.stringify({
    id: firstID || `chatcmpl-${randomHex(12)}`,
    object: "chat.completion",
    created: firstCreated || Math.floor(Date.now() / 1000),
    model: firstModel || fallbackModel,
    choices: [
      {
        index: 0,
        message,
        finish_reason: finishReason,
      },
    ],
    usage: usageObj ?? { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0 },
  })
}

async function sendUpstreamChat({ baseURL, token, model, preparedBody, fetchImpl, signal }) {
  const endpoint = `${baseURL.replace(/\/+$/, "")}${PATH_CHAT}`
  let resp
  try {
    resp = await fetchImpl(endpoint, {
      method: "POST",
      headers: buildChatHeaders(token, model),
      body: preparedBody,
      signal,
    })
  } catch (err) {
    if (err?.name === "AbortError") throw err
    throw new UpstreamError({
      httpStatus: 502,
      kind: ERROR_KIND_TRANSIENT,
      message: `请求上游对话接口失败: ${err?.message ?? err}`,
    })
  }
  const retryAfterSec = parseRetryAfter(resp.headers.get("retry-after"))
  if (!resp.ok) {
    const raw = (await resp.text()).slice(0, 1024 * 1024)
    throw classifyError(resp.status, 0, raw, retryAfterSec)
  }
  return { resp, retryAfterSec }
}

/**
 * Handles an OpenAI-compatible /v1/chat/completions or /v1/models request from Magpie/OpenCode.
 */
export async function handleChatRequest({
  url,
  method,
  bodyText,
  signal,
  baseURL,
  getAccessToken,
  getModelsList,
  disableStreamFallback = false,
  disableSystemNormalize = false,
  fetchImpl = globalThis.fetch,
} = {}) {
  const pathname = url.pathname.replace(/\/+$/, "")

  if (method === "GET" && pathname.endsWith("/models")) {
    const list = (await getModelsList?.(signal)) ?? []
    return new Response(
      JSON.stringify({
        object: "list",
        data: list.map((m) => ({
          id: m.id,
          object: "model",
          created: 0,
          owned_by: "autoclaw",
        })),
      }),
      { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } },
    )
  }

  if (method !== "POST" || !pathname.endsWith("/chat/completions")) {
    return new Response(
      JSON.stringify({ error: { message: `Unsupported endpoint: ${method} ${url.pathname}`, type: "invalid_request_error" } }),
      { status: 404, headers: { "Content-Type": "application/json; charset=utf-8" } },
    )
  }

  let parsedReq
  try {
    parsedReq = JSON.parse(bodyText || "{}")
  } catch {
    return new Response(
      JSON.stringify({ error: { message: "Invalid JSON request body", type: "invalid_request_error" } }),
      { status: 400, headers: { "Content-Type": "application/json; charset=utf-8" } },
    )
  }

  const model = String(parsedReq?.model ?? "").trim()
  const isStream = parsedReq?.stream === true

  const token = await getAccessToken(signal)

  try {
    if (isStream) {
      const preparedBody = prepareOutboundChatBody(parsedReq, model, { disableSystemNormalize })
      const { resp, retryAfterSec } = await sendUpstreamChat({
        baseURL,
        token,
        model,
        preparedBody,
        fetchImpl,
        signal,
      })
      const ct = String(resp.headers.get("content-type") ?? "")
      if (ct && !ct.toLowerCase().includes("event-stream")) {
        const raw = await resp.text()
        const env = detectEnvelopeError(raw)
        if (env) {
          throw classifyError(resp.status, env.code, env.msg, retryAfterSec)
        }
        return new Response(raw, {
          status: resp.status,
          headers: { "Content-Type": ct },
        })
      }
      return new Response(resp.body, {
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache",
        },
      })
    }

    // Non-streaming request: AutoClaw upstream stream:false pipeline drops user messages,
    // so by default send stream:true upstream and aggregate SSE back to JSON, with safe fallback.
    if (!disableStreamFallback) {
      const streamReq = { ...parsedReq, stream: true }
      const preparedStreamBody = prepareOutboundChatBody(streamReq, model, { disableSystemNormalize })
      try {
        const { resp, retryAfterSec } = await sendUpstreamChat({
          baseURL,
          token,
          model,
          preparedBody: preparedStreamBody,
          fetchImpl,
          signal,
        })
        const raw = await resp.text()
        const ct = String(resp.headers.get("content-type") ?? "")
        if (ct && !ct.toLowerCase().includes("event-stream")) {
          const env = detectEnvelopeError(raw)
          if (env) throw classifyError(resp.status, env.code, env.msg, retryAfterSec)
        }
        const aggregated = assembleChatCompletionFromSSE(raw, model)
        return new Response(aggregated, {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        })
      } catch (err) {
        if (err?.cause !== EMPTY_STREAM_CODE) {
          throw err
        }
        // Empty stream fallback to direct non-streaming request
      }
    }

    const preparedDirectBody = prepareOutboundChatBody(parsedReq, model, { disableSystemNormalize })
    const { resp, retryAfterSec } = await sendUpstreamChat({
      baseURL,
      token,
      model,
      preparedBody: preparedDirectBody,
      fetchImpl,
      signal,
    })
    const raw = await resp.text()
    const env = detectEnvelopeError(raw)
    if (env) {
      throw classifyError(resp.status, env.code, env.msg, retryAfterSec)
    }
    return new Response(raw, {
      status: 200,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    })
  } catch (err) {
    if (err?.signIn === "expired") throw err
    if (err instanceof UpstreamError) return upstreamErrorToResponse(err)
    throw err
  }
}
