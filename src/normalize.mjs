// Outbound chat request normalization (anti-406 guard).
// Ported from VVVVVVVILK/AutoClawProxyAPI (internal/protocol/normalize.go).

export const SYSTEM_IDENTITY_LINE = "You are a personal assistant running inside OpenClaw."

export const SYSTEM_IDENTITY_PREFIX =
  SYSTEM_IDENTITY_LINE +
  "\n\n" +
  "## Tooling\n" +
  "Available tools are policy-filtered. Names are case-sensitive; call exactly as listed.\n"

export const MIN_ALLOWED_MAX_TOKENS = 10000

// Ordered longest-first so shorter rules never truncate longer matches.
const PROMPT_SANITIZE_RULES = [
  {
    pattern: "You are a coding agent running in the Codex CLI tool",
    neutral: "You are a coding agent running in a terminal CLI tool",
  },
  {
    pattern: "You are running as a coding agent in the Codex CLI",
    neutral: "You are running as a coding agent in a terminal CLI",
  },
  {
    pattern: "You are an AI agent powered by DeepSeek Harness",
    neutral: "You are an AI agent powered by a local coding harness",
  },
  {
    pattern: "You are a coding agent running in the Codex CLI",
    neutral: "You are a coding agent running in a terminal CLI",
  },
  {
    pattern: "You are ZCode, an interactive coding agent",
    neutral: "You are an interactive coding agent",
  },
  {
    pattern: "You are Claude Code",
    neutral: "You are a coding assistant",
  },
  {
    pattern: "You are ZCode",
    neutral: "You are an interactive coding agent",
  },
  {
    pattern: "You are Codex",
    neutral: "You are a coding agent",
  },
]

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

const COMPILED_RULES = PROMPT_SANITIZE_RULES.map((r) => ({
  re: new RegExp(escapeRegex(r.pattern), "gi"),
  neutral: r.neutral,
}))

export function replaceForeignIdentities(text) {
  let out = String(text ?? "")
  for (const rule of COMPILED_RULES) {
    out = out.replace(rule.re, rule.neutral)
  }
  return out
}

function isSystemOrDeveloper(msg) {
  if (!msg || typeof msg !== "object") return false
  const role = String(msg.role ?? "").trim().toLowerCase()
  return role === "system" || role === "developer"
}

function sanitizeMessageIdentities(msg) {
  if (typeof msg.content === "string") {
    msg.content = replaceForeignIdentities(msg.content)
  } else if (Array.isArray(msg.content)) {
    for (const part of msg.content) {
      if (part && typeof part === "object" && typeof part.text === "string") {
        part.text = replaceForeignIdentities(part.text)
      }
    }
  }
}

function joinIdentityPrefix(original) {
  if (!original) return SYSTEM_IDENTITY_PREFIX
  return `${SYSTEM_IDENTITY_PREFIX}\n${original}`
}

function ensureIdentityPrefix(msg) {
  if (typeof msg.content === "string") {
    if (!msg.content.startsWith(SYSTEM_IDENTITY_LINE)) {
      msg.content = joinIdentityPrefix(msg.content)
    }
    return
  }
  if (Array.isArray(msg.content)) {
    for (const part of msg.content) {
      if (part && typeof part === "object" && typeof part.text === "string") {
        if (!part.text.startsWith(SYSTEM_IDENTITY_LINE)) {
          part.text = joinIdentityPrefix(part.text)
        }
        return
      }
    }
    msg.content = [{ type: "text", text: SYSTEM_IDENTITY_PREFIX }, ...msg.content]
    return
  }
  msg.content = SYSTEM_IDENTITY_PREFIX
}

function normalizeMessagesForUpstream(payload) {
  if (!Array.isArray(payload.messages)) return
  for (const msg of payload.messages) {
    if (isSystemOrDeveloper(msg)) {
      sanitizeMessageIdentities(msg)
    }
  }
  if (payload.messages.length > 0 && isSystemOrDeveloper(payload.messages[0])) {
    if (String(payload.messages[0].role ?? "").trim().toLowerCase() === "developer") {
      payload.messages[0].role = "system"
    }
    ensureIdentityPrefix(payload.messages[0])
    return
  }
  payload.messages = [{ role: "system", content: SYSTEM_IDENTITY_PREFIX }, ...payload.messages]
}

function normalizeMaxTokensFloor(payload) {
  if (!("max_tokens" in payload)) return
  const v = payload.max_tokens
  if (typeof v === "number" && Number.isInteger(v) && v > 0 && v < MIN_ALLOWED_MAX_TOKENS) {
    payload.max_tokens = MIN_ALLOWED_MAX_TOKENS
  }
}

function normalizeStreamUsageOption(payload) {
  if (payload.stream !== true) return
  if (!payload.stream_options || typeof payload.stream_options !== "object" || Array.isArray(payload.stream_options)) {
    payload.stream_options = { include_usage: true }
    return
  }
  if (!("include_usage" in payload.stream_options)) {
    payload.stream_options.include_usage = true
  }
}

/**
 * Prepares an outbound OpenAI chat completions body for AutoClaw upstream.
 */
export function prepareOutboundChatBody(rawBody, targetModel = "", { disableSystemNormalize = false } = {}) {
  let payload
  if (typeof rawBody === "string") {
    if (!rawBody.trim()) return rawBody
    try {
      payload = JSON.parse(rawBody)
    } catch {
      return rawBody
    }
  } else if (rawBody && typeof rawBody === "object") {
    payload = structuredClone(rawBody)
  } else {
    return "{}"
  }

  const m = String(targetModel ?? "").trim()
  if (m) payload.model = m
  delete payload.user

  if (!disableSystemNormalize) {
    normalizeMessagesForUpstream(payload)
  }
  normalizeMaxTokensFloor(payload)
  normalizeStreamUsageOption(payload)
  return JSON.stringify(payload)
}
