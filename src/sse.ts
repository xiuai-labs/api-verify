import type { ApiProtocol, CircuitBreakInfo, SseJitterMetrics, TokenUsageSummary } from './types.ts'

export type AnthropicContentBlock =
  | { readonly type: 'text'; readonly text: string }
  | { readonly type: 'thinking'; readonly thinking: string; readonly signature?: string }
  | { readonly type: 'redacted_thinking'; readonly data: string }
  | {
      readonly type: 'tool_use'
      readonly id: string
      readonly name: string
      readonly input: Record<string, unknown>
    }

export type UpstreamRefusal = {
  readonly category: string | null
  readonly explanation: string | null
}

export function describeUpstreamRefusal(refusal: UpstreamRefusal): string {
  return `Upstream safety classifier refused the request (stop_reason=refusal, category=${refusal.category ?? 'unknown'}); this is the model provider's policy decision, not a gateway fault.`
}

export type GeminiPart = {
  readonly text?: string
  readonly thought?: boolean
  readonly thoughtSignature?: string
  readonly [key: string]: unknown
}

export type ParsedCompletion = {
  readonly text: string
  readonly reasoningText: string
  readonly model: string | null
  readonly responseId: string | null
  readonly requestId: string | null
  readonly finishReason: string | null
  readonly refusal: UpstreamRefusal | null
  readonly usage: TokenUsageSummary
  readonly jitter: SseJitterMetrics
  readonly sseEventTypes: readonly string[]
  readonly anthropicBlocks: readonly AnthropicContentBlock[]
  readonly signatureDeltaCount: number
  readonly thinkingSignatureChars: number
  readonly redactedThinkingCount: number
  readonly geminiParts: readonly GeminiPart[]
  readonly geminiThoughtSignatures: readonly string[]
  readonly rawError?: string
}

export class CircuitBreakError extends Error {
  readonly info: CircuitBreakInfo
  constructor(info: CircuitBreakInfo) {
    super(info.message)
    this.name = 'CircuitBreakError'
    this.info = info
  }
}

export function redactSecret(text: string, apiKey: string): string {
  if (!apiKey || apiKey.length < 4) return text
  return text.replaceAll(apiKey, '[REDACTED]')
}

export function inspectHttpFailure(
  status: number,
  headers: Headers,
  bodyText: string,
  protocol: ApiProtocol,
  apiKey: string,
): CircuitBreakInfo | null {
  const banScope = headers.get('x-xiu-ban-scope') ?? headers.get('X-Xiu-Ban-Scope') ?? undefined
  const cleanBody = redactSecret(bodyText.trim().slice(0, 400), apiKey)
  if (banScope) {
    return {
      kind: 'ban_scope_block',
      httpStatus: status,
      banScope,
      message: `Gateway policy circuit breaker triggered (HTTP ${status}, scope: ${banScope}). Verification stopped immediately without retrying.`,
    }
  }
  if (status === 400 && /only allows Claude Code clients/iu.test(cleanBody)) {
    return {
      kind: 'non_cc_toggle_required',
      httpStatus: 400,
      message:
        'HTTP 400: this API key or group restricts access to specific client types (such as Claude Code CLI). Check your provider key permissions or switch client mode (stopped immediately without retrying).',
    }
  }
  if (
    status === 400 &&
    /distillation|template\s*block|anti-distillation|reasoning_extraction/iu.test(cleanBody)
  ) {
    return {
      kind: 'template_block',
      httpStatus: status,
      message:
        'Upstream policy or template filter triggered (HTTP 400). Verification stopped immediately without retrying.',
    }
  }
  if (status === 403 && protocol === 'anthropic') {
    const looksLikeClientRestriction = /claude\s*code|non[- ]?cc/iu.test(cleanBody)
    if (looksLikeClientRestriction) {
      return {
        kind: 'non_cc_toggle_required',
        httpStatus: 403,
        message:
          'HTTP 403: this API key rejected direct client requests due to client-type restrictions. Check your provider key settings or use an allowed client (stopped immediately without retrying).',
      }
    }
  }
  return null
}

function percentile(sorted: readonly number[], p: number): number | null {
  if (sorted.length === 0) return null
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor((sorted.length - 1) * p)))
  return Math.round((sorted[idx] ?? 0) * 10) / 10
}

export function computeJitterMetrics(
  streamed: boolean,
  startTimeMs: number,
  chunkTimestamps: readonly number[],
  endTimeMs: number,
): SseJitterMetrics {
  const totalMs = Math.max(0, Math.round(endTimeMs - startTimeMs))
  const chunkCount = chunkTimestamps.length
  const first = chunkTimestamps[0]
  const ttftMs = first !== undefined ? Math.max(0, Math.round(first - startTimeMs)) : null
  if (!streamed || chunkCount < 2) {
    return {
      streamed,
      chunkCount,
      ttftMs,
      totalMs,
      intervalP50Ms: null,
      intervalP95Ms: null,
      burstRatio: chunkCount <= 1 ? 1 : 0,
      suspectedBuffered: streamed && chunkCount <= 1 && totalMs > 300,
    }
  }
  const intervals: number[] = []
  let subTwoMsCount = 0
  for (let i = 1; i < chunkTimestamps.length; i += 1) {
    const gap = Math.max(0, (chunkTimestamps[i] ?? 0) - (chunkTimestamps[i - 1] ?? 0))
    intervals.push(gap)
    if (gap <= 2) subTwoMsCount += 1
  }
  const sorted = [...intervals].sort((a, b) => a - b)
  const p50 = percentile(sorted, 0.5)
  const p95 = percentile(sorted, 0.95)
  const burstRatio = Math.round((subTwoMsCount / intervals.length) * 1000) / 1000
  const streamDuration = (chunkTimestamps[chunkTimestamps.length - 1] ?? startTimeMs) - (first ?? 0)
  const suspectedBuffered =
    chunkCount >= 6 &&
    totalMs >= 500 &&
    ((burstRatio >= 0.9 && streamDuration < 35) ||
      (ttftMs !== null && ttftMs > 400 && streamDuration < 20))
  return {
    streamed,
    chunkCount,
    ttftMs,
    totalMs,
    intervalP50Ms: p50,
    intervalP95Ms: p95,
    burstRatio,
    suspectedBuffered,
  }
}

function readInt(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function asString(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

type MutableAnthropicBlock =
  | { type: 'text'; text: string }
  | { type: 'thinking'; thinking: string; signature: string }
  | { type: 'redacted_thinking'; data: string }
  | { type: 'tool_use'; id: string; name: string; inputJson: string }

function finalizeAnthropicBlocks(
  blocks: ReadonlyMap<number, MutableAnthropicBlock>,
): readonly AnthropicContentBlock[] {
  const ordered = [...blocks.entries()].sort((a, b) => a[0] - b[0])
  const out: AnthropicContentBlock[] = []
  for (const [, block] of ordered) {
    if (block.type === 'text') {
      out.push({ type: 'text', text: block.text })
    } else if (block.type === 'thinking') {
      out.push({
        type: 'thinking',
        thinking: block.thinking,
        ...(block.signature ? { signature: block.signature } : {}),
      })
    } else if (block.type === 'redacted_thinking') {
      out.push({ type: 'redacted_thinking', data: block.data })
    } else {
      let parsed: Record<string, unknown> = {}
      try {
        parsed = asRecord(JSON.parse(block.inputJson || '{}'))
      } catch {
        parsed = {}
      }
      out.push({ type: 'tool_use', id: block.id, name: block.name, input: parsed })
    }
  }
  return out
}

type StreamState = {
  text: string
  reasoningText: string
  model: string | null
  responseId: string | null
  finishReason: string | null
  refusal: UpstreamRefusal | null
  inputTokens: number | null
  outputTokens: number | null
  cacheCreationInputTokens: number | null
  cacheReadInputTokens: number | null
  reasoningTokens: number | null
  sseEventTypes: string[]
  anthropicBlocks: Map<number, MutableAnthropicBlock>
  signatureDeltaCount: number
  redactedThinkingCount: number
  geminiParts: GeminiPart[]
  geminiThoughtSignatures: string[]
}

function createInitialState(): StreamState {
  return {
    text: '',
    reasoningText: '',
    model: null,
    responseId: null,
    finishReason: null,
    refusal: null,
    inputTokens: null,
    outputTokens: null,
    cacheCreationInputTokens: null,
    cacheReadInputTokens: null,
    reasoningTokens: null,
    sseEventTypes: [],
    anthropicBlocks: new Map(),
    signatureDeltaCount: 0,
    redactedThinkingCount: 0,
    geminiParts: [],
    geminiThoughtSignatures: [],
  }
}

function captureRefusal(state: StreamState, stopDetails: unknown): void {
  if (state.finishReason !== 'refusal') return
  const details = asRecord(stopDetails)
  state.refusal = {
    category: asString(details.category) || null,
    explanation: asString(details.explanation) || null,
  }
}

function mergeAnthropicUsage(state: StreamState, usageObj: Record<string, unknown>): void {
  const input = readInt(usageObj.input_tokens)
  const output = readInt(usageObj.output_tokens)
  const cacheCreate = readInt(usageObj.cache_creation_input_tokens)
  const cacheRead = readInt(usageObj.cache_read_input_tokens)
  if (input !== null) state.inputTokens = input
  if (output !== null) state.outputTokens = output
  if (cacheCreate !== null) state.cacheCreationInputTokens = cacheCreate
  if (cacheRead !== null) state.cacheReadInputTokens = cacheRead
}

function consumeAnthropicEvent(state: StreamState, payload: Record<string, unknown>): boolean {
  const eventType = asString(payload.type)
  if (eventType) state.sseEventTypes.push(eventType)
  if (eventType === 'error' || payload.error) {
    const errObj = asRecord(payload.error)
    throw new Error(asString(errObj.message) || 'Anthropic SSE error event')
  }
  if (eventType === 'message_start') {
    const message = asRecord(payload.message)
    if (asString(message.model)) state.model = asString(message.model)
    if (asString(message.id)) state.responseId = asString(message.id)
    mergeAnthropicUsage(state, asRecord(message.usage))
    return false
  }
  if (eventType === 'content_block_start') {
    const index = readInt(payload.index) ?? state.anthropicBlocks.size
    const block = asRecord(payload.content_block)
    const blockType = asString(block.type)
    if (blockType === 'text') {
      const initialText = asString(block.text)
      state.anthropicBlocks.set(index, { type: 'text', text: initialText })
      if (initialText) {
        state.text += initialText
        return true
      }
    } else if (blockType === 'thinking') {
      const initialThinking = asString(block.thinking)
      const initialSig = asString(block.signature)
      state.anthropicBlocks.set(index, {
        type: 'thinking',
        thinking: initialThinking,
        signature: initialSig,
      })
      if (initialThinking) state.reasoningText += initialThinking
      if (initialSig) state.signatureDeltaCount += 1
    } else if (blockType === 'redacted_thinking') {
      const data = asString(block.data)
      state.anthropicBlocks.set(index, { type: 'redacted_thinking', data })
      state.redactedThinkingCount += 1
    } else if (blockType === 'tool_use') {
      state.anthropicBlocks.set(index, {
        type: 'tool_use',
        id: asString(block.id),
        name: asString(block.name),
        inputJson: '',
      })
    }
    return false
  }
  if (eventType === 'content_block_delta') {
    const index = readInt(payload.index) ?? 0
    const delta = asRecord(payload.delta)
    const deltaType = asString(delta.type)
    const existing = state.anthropicBlocks.get(index)
    if (deltaType === 'text_delta') {
      const chunk = asString(delta.text)
      if (existing && existing.type === 'text') existing.text += chunk
      else state.anthropicBlocks.set(index, { type: 'text', text: chunk })
      state.text += chunk
      return chunk.length > 0
    }
    if (deltaType === 'thinking_delta') {
      const chunk = asString(delta.thinking)
      if (existing && existing.type === 'thinking') existing.thinking += chunk
      else state.anthropicBlocks.set(index, { type: 'thinking', thinking: chunk, signature: '' })
      state.reasoningText += chunk
      return chunk.length > 0
    }
    if (deltaType === 'signature_delta') {
      const sig = asString(delta.signature)
      if (existing && existing.type === 'thinking') existing.signature += sig
      else state.anthropicBlocks.set(index, { type: 'thinking', thinking: '', signature: sig })
      if (sig) state.signatureDeltaCount += 1
      return false
    }
    if (deltaType === 'input_json_delta') {
      const partial = asString(delta.partial_json)
      if (existing && existing.type === 'tool_use') existing.inputJson += partial
      return false
    }
    return false
  }
  if (eventType === 'message_delta') {
    const delta = asRecord(payload.delta)
    if (asString(delta.stop_reason)) state.finishReason = asString(delta.stop_reason)
    captureRefusal(state, delta.stop_details)
    mergeAnthropicUsage(state, asRecord(payload.usage))
    return false
  }
  if (Array.isArray(payload.content)) {
    if (asString(payload.model)) state.model = asString(payload.model)
    if (asString(payload.id)) state.responseId = asString(payload.id)
    if (asString(payload.stop_reason)) state.finishReason = asString(payload.stop_reason)
    captureRefusal(state, payload.stop_details)
    mergeAnthropicUsage(state, asRecord(payload.usage))
    payload.content.forEach((entry, idx) => {
      const block = asRecord(entry)
      const blockType = asString(block.type)
      if (blockType === 'text') {
        const chunk = asString(block.text)
        state.anthropicBlocks.set(idx, { type: 'text', text: chunk })
        state.text += chunk
      } else if (blockType === 'thinking') {
        const thinking = asString(block.thinking)
        const signature = asString(block.signature)
        state.anthropicBlocks.set(idx, { type: 'thinking', thinking, signature })
        state.reasoningText += thinking
        if (signature) state.signatureDeltaCount += 1
      } else if (blockType === 'redacted_thinking') {
        state.anthropicBlocks.set(idx, { type: 'redacted_thinking', data: asString(block.data) })
        state.redactedThinkingCount += 1
      }
    })
    return state.text.length > 0
  }
  return false
}

function consumeOpenAiChatEvent(state: StreamState, payload: Record<string, unknown>): boolean {
  if (payload.error) {
    throw new Error(asString(asRecord(payload.error).message) || 'OpenAI Chat SSE error')
  }
  if (asString(payload.model)) state.model = asString(payload.model)
  if (asString(payload.id)) state.responseId = asString(payload.id)
  const usage = asRecord(payload.usage)
  const promptTokens = readInt(usage.prompt_tokens)
  const completionTokens = readInt(usage.completion_tokens)
  if (promptTokens !== null) state.inputTokens = promptTokens
  if (completionTokens !== null) state.outputTokens = completionTokens
  const promptDetails = asRecord(usage.prompt_tokens_details)
  const cached = readInt(promptDetails.cached_tokens)
  if (cached !== null) state.cacheReadInputTokens = cached
  const compDetails = asRecord(usage.completion_tokens_details)
  const reasoning = readInt(compDetails.reasoning_tokens)
  if (reasoning !== null) state.reasoningTokens = reasoning

  const choices = Array.isArray(payload.choices) ? payload.choices : []
  const first = asRecord(choices[0])
  if (asString(first.finish_reason)) state.finishReason = asString(first.finish_reason)
  const delta = asRecord(first.delta)
  const message = asRecord(first.message)
  const content = asString(delta.content) || asString(message.content)
  const reasonChunk =
    asString(delta.reasoning_content) ||
    asString(delta.reasoning) ||
    asString(message.reasoning_content) ||
    asString(message.reasoning)
  if (reasonChunk) state.reasoningText += reasonChunk
  if (content) {
    state.text += content
    return true
  }
  return reasonChunk.length > 0
}

function extractResponsesOutputText(responseObj: Record<string, unknown>): string {
  const output = Array.isArray(responseObj.output) ? responseObj.output : []
  let combined = ''
  for (const rawItem of output) {
    const item = asRecord(rawItem)
    if (item.type !== 'message') continue
    const contentList = Array.isArray(item.content) ? item.content : []
    for (const rawPiece of contentList) {
      const piece = asRecord(rawPiece)
      if (piece.type === 'output_text' && typeof piece.text === 'string') {
        combined += piece.text
      }
    }
  }
  return combined
}

function consumeOpenAiResponsesEvent(
  state: StreamState,
  payload: Record<string, unknown>,
): boolean {
  const eventType = asString(payload.type)
  if (eventType) state.sseEventTypes.push(eventType)
  if (eventType === 'error' || eventType === 'response.failed' || payload.error) {
    const responseObj = asRecord(payload.response)
    const errObj = asRecord(payload.error ?? responseObj.error)
    throw new Error(asString(errObj.message) || 'OpenAI Responses stream error')
  }
  const responseObj = asRecord(payload.response)
  if (asString(responseObj.model)) state.model = asString(responseObj.model)
  else if (asString(payload.model)) state.model = asString(payload.model)
  if (asString(responseObj.id)) state.responseId = asString(responseObj.id)
  else if (asString(payload.id)) state.responseId = asString(payload.id)

  const usage = asRecord(payload.usage ?? responseObj.usage)
  const input = readInt(usage.input_tokens)
  const output = readInt(usage.output_tokens)
  if (input !== null) state.inputTokens = input
  if (output !== null) state.outputTokens = output
  const inputDetails = asRecord(usage.input_tokens_details)
  const cached = readInt(inputDetails.cached_tokens)
  if (cached !== null) state.cacheReadInputTokens = cached
  const outputDetails = asRecord(usage.output_tokens_details)
  const reasoning = readInt(outputDetails.reasoning_tokens)
  if (reasoning !== null) state.reasoningTokens = reasoning

  if (eventType === 'response.output_text.delta') {
    const chunk = asString(payload.delta)
    if (chunk) {
      state.text += chunk
      return true
    }
    return false
  }
  if (
    eventType === 'response.reasoning_summary_text.delta' ||
    eventType === 'response.reasoning_text.delta'
  ) {
    const chunk = asString(payload.delta)
    if (chunk) {
      state.reasoningText += chunk
      return true
    }
    return false
  }
  if (eventType === 'response.output_item.done' && !state.text) {
    const fallback = extractResponsesOutputText({ output: [payload.item] })
    if (fallback) {
      state.text = fallback
      return true
    }
    return false
  }
  if (eventType === 'response.completed' || eventType === 'response.incomplete') {
    state.finishReason = asString(responseObj.status) || eventType.slice(9)
    const full = extractResponsesOutputText(responseObj)
    if (full) {
      state.text = full
    }
    return false
  }
  if (!eventType && Array.isArray(payload.output)) {
    state.finishReason = asString(payload.status) || 'completed'
    for (const rawItem of payload.output) {
      const itemObj = asRecord(rawItem)
      if (itemObj.type === 'reasoning' && Array.isArray(itemObj.summary)) {
        for (const s of itemObj.summary) {
          const sText = asString(asRecord(s).text)
          if (sText) state.reasoningText += sText
        }
      }
    }
    state.text = extractResponsesOutputText(payload)
    return state.text.length > 0
  }
  return false
}

function consumeGeminiEvent(state: StreamState, payload: Record<string, unknown>): boolean {
  if (payload.error) {
    throw new Error(asString(asRecord(payload.error).message) || 'Gemini API error')
  }
  if (asString(payload.modelVersion)) state.model = asString(payload.modelVersion)
  if (asString(payload.responseId)) state.responseId = asString(payload.responseId)
  const usage = asRecord(payload.usageMetadata)
  const prompt = readInt(usage.promptTokenCount)
  const candidatesTokens = readInt(usage.candidatesTokenCount)
  const cached = readInt(usage.cachedContentTokenCount)
  const thoughts = readInt(usage.thoughtsTokenCount)
  if (prompt !== null) state.inputTokens = prompt
  if (candidatesTokens !== null) state.outputTokens = candidatesTokens
  if (cached !== null) state.cacheReadInputTokens = cached
  if (thoughts !== null) state.reasoningTokens = thoughts

  const candidates = Array.isArray(payload.candidates) ? payload.candidates : []
  const first = asRecord(candidates[0])
  if (asString(first.finishReason)) state.finishReason = asString(first.finishReason)
  const content = asRecord(first.content)
  const parts = Array.isArray(content.parts) ? content.parts : []
  let produced = false
  for (const rawPart of parts) {
    const part = asRecord(rawPart) as GeminiPart
    state.geminiParts.push(part)
    if (typeof part.thoughtSignature === 'string' && part.thoughtSignature.length > 0) {
      state.geminiThoughtSignatures.push(part.thoughtSignature)
    }
    if (typeof part.text === 'string' && part.text.length > 0) {
      if (part.thought === true) {
        state.reasoningText += part.text
      } else {
        state.text += part.text
      }
      produced = true
    }
  }
  return produced
}

function consumePayload(
  protocol: ApiProtocol,
  state: StreamState,
  payload: Record<string, unknown>,
): boolean {
  if (protocol === 'anthropic') return consumeAnthropicEvent(state, payload)
  if (protocol === 'openai-responses') return consumeOpenAiResponsesEvent(state, payload)
  if (protocol === 'gemini') return consumeGeminiEvent(state, payload)
  return consumeOpenAiChatEvent(state, payload)
}

function computeTotalInputTokens(protocol: ApiProtocol, state: StreamState): number | null {
  if (state.inputTokens === null) return null
  if (protocol === 'anthropic') {
    return (
      state.inputTokens + (state.cacheCreationInputTokens ?? 0) + (state.cacheReadInputTokens ?? 0)
    )
  }
  return state.inputTokens
}

export async function readProtocolResponse(
  response: Response,
  protocol: ApiProtocol,
  apiKey: string,
  startTimeMs: number,
  onDelta?: (text: string) => void,
): Promise<ParsedCompletion> {
  if (!response.ok) {
    const bodyText = await response.text()
    const breaker = inspectHttpFailure(
      response.status,
      response.headers,
      bodyText,
      protocol,
      apiKey,
    )
    if (breaker) throw new CircuitBreakError(breaker)
    const detail = redactSecret(bodyText.trim().slice(0, 320), apiKey)
    throw new Error(`HTTP ${response.status}${detail ? `: ${detail}` : ''}`)
  }

  const contentType = (response.headers.get('content-type') ?? '').toLowerCase()
  const isSse = contentType.includes('text/event-stream')
  const state = createInitialState()
  const chunkTimestamps: number[] = []

  if (!isSse) {
    const rawText = await response.text()
    const trimmed = rawText.trim()
    let parsed: Record<string, unknown>
    try {
      parsed = asRecord(JSON.parse(trimmed))
    } catch {
      throw new Error('Upstream returned non-JSON content for a non-streaming response')
    }
    const produced = consumePayload(protocol, state, parsed)
    if (produced) chunkTimestamps.push(performance.now())
  } else {
    if (!response.body) throw new Error('Streaming response has no body')
    const reader = response.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''

    const processFrame = (frame: string) => {
      const dataLines = frame
        .split(/\r?\n/u)
        .filter((line) => line.startsWith('data:'))
        .map((line) => line.slice(5).replace(/^ /u, ''))
      const joined = dataLines.join('\n').trim()
      if (!joined || joined === '[DONE]') return
      let parsed: Record<string, unknown>
      try {
        parsed = asRecord(JSON.parse(joined))
      } catch {
        return
      }
      const produced = consumePayload(protocol, state, parsed)
      if (produced) {
        chunkTimestamps.push(performance.now())
        onDelta?.(state.text)
      }
    }

    try {
      while (true) {
        const { done, value } = await reader.read()
        buffer += done ? decoder.decode() : decoder.decode(value, { stream: true })
        let match = /\r?\n\r?\n/u.exec(buffer)
        while (match) {
          processFrame(buffer.slice(0, match.index))
          buffer = buffer.slice(match.index + match[0].length)
          match = /\r?\n\r?\n/u.exec(buffer)
        }
        if (done) {
          if (buffer.trim()) processFrame(buffer)
          break
        }
      }
    } finally {
      await reader.cancel().catch(() => {})
      reader.releaseLock()
    }
  }

  const endTimeMs = performance.now()
  const jitter = computeJitterMetrics(isSse, startTimeMs, chunkTimestamps, endTimeMs)
  const usage: TokenUsageSummary = {
    inputTokens: state.inputTokens,
    outputTokens: state.outputTokens,
    cacheCreationInputTokens: state.cacheCreationInputTokens,
    cacheReadInputTokens: state.cacheReadInputTokens,
    totalInputTokens: computeTotalInputTokens(protocol, state),
    reasoningTokens: state.reasoningTokens,
  }
  const blocks = finalizeAnthropicBlocks(state.anthropicBlocks)
  let thinkingSignatureChars = 0
  for (const block of blocks) {
    if (block.type === 'thinking' && block.signature) {
      thinkingSignatureChars += block.signature.length
    }
  }
  const headerRequestId =
    response.headers.get('request-id') ??
    response.headers.get('x-request-id') ??
    response.headers.get('anthropic-request-id') ??
    response.headers.get('x-oneapi-request-id') ??
    null
  const rawRequestId = headerRequestId ?? state.responseId
  const requestId = rawRequestId ? redactSecret(rawRequestId.trim(), apiKey).slice(0, 96) : null

  return {
    text: state.text,
    reasoningText: state.reasoningText,
    model: state.model,
    responseId: state.responseId,
    requestId,
    finishReason: state.finishReason,
    refusal: state.refusal,
    usage,
    jitter,
    sseEventTypes: state.sseEventTypes,
    anthropicBlocks: blocks,
    signatureDeltaCount: state.signatureDeltaCount,
    thinkingSignatureChars,
    redactedThinkingCount: state.redactedThinkingCount,
    geminiParts: state.geminiParts,
    geminiThoughtSignatures: state.geminiThoughtSignatures,
  }
}
