import type {
  ApiProtocol,
  ModelSupportResult,
  SupportedModelFamily,
  VerifyTargetConfig,
  VerifyTransport,
  VerifyTransportRequest,
} from './types.ts'

export const DEFAULT_TIMEOUT_MS = 180_000
export const ANTHROPIC_VERSION = '2023-06-01'

const CLAUDE_STRICT_NO_SAMPLING_PATTERN =
  /claude-(?:opus|sonnet|haiku)-(?:5(?:[.-]5)?|4[.-]8)|claude-(?:fable|mythos)-5(?:[.-]2)?/iu

const CLAUDE_LEGACY_THINKING_FORBIDDEN_PATTERN =
  /claude-(?:opus|sonnet|haiku)-(?:5(?:[.-]5)?|4[.-][678])|claude-(?:fable|mythos)-5/iu

const FLAGSHIP_MODEL_PATTERNS: readonly RegExp[] = [
  /claude-opus-(?:4[.-][6789]|5(?:[.-]\d+)?)/iu,
  /claude-sonnet-(?:4[.-]6|5(?:[.-]5)?)/iu,
  /claude-(?:fable|mythos)-5(?:[.-]\d+)?/iu,
  /gpt-6(?:[.-][123])?-(?:astra|sol|terra)/iu,
  /gemini-4-(?:neon|carbon|hydrogen)/iu,
  /gemini-(?:4-)?helium/iu,
]

const NON_FLAGSHIP_EXCLUDE_PATTERNS: readonly RegExp[] = [
  /haiku/iu,
  /flash(?:-lite)?/iu,
  /\bmini\b/iu,
  /\blite\b/iu,
  /\bnano\b/iu,
  /uncensored/iu,
  /image|imagen|banana|dall-e|flux|video|veo|sora/iu,
]

export function isFlagshipModel(modelId: string): boolean {
  const normalized = normalizeModelId(modelId)
  if (!normalized) return false
  if (NON_FLAGSHIP_EXCLUDE_PATTERNS.some((pattern) => pattern.test(normalized))) return false
  return FLAGSHIP_MODEL_PATTERNS.some((pattern) => pattern.test(normalized))
}

export function normalizeModelId(modelId: string): string {
  return modelId.trim().toLowerCase().replace(/^.*\//u, '').replace(/:.*$/u, '')
}

export function inferProtocolForModel(modelId: string): ApiProtocol {
  const normalized = normalizeModelId(modelId)
  if (!normalized) return 'openai-chat'
  if (normalized.includes('claude')) return 'anthropic'
  if (normalized.includes('gemini')) return 'gemini'
  if (
    normalized.startsWith('gpt-') ||
    /^o[134](?:-|$)/u.test(normalized) ||
    normalized.includes('codex')
  ) {
    return 'openai-responses'
  }
  return 'openai-chat'
}

export function isStrictClaudeSamplingModel(modelId: string): boolean {
  return CLAUDE_STRICT_NO_SAMPLING_PATTERN.test(normalizeModelId(modelId))
}

export function supportsAdaptiveClaudeThinking(modelId: string): boolean {
  return CLAUDE_LEGACY_THINKING_FORBIDDEN_PATTERN.test(normalizeModelId(modelId))
}

export function isLocalhostUrl(url: URL): boolean {
  const host = url.hostname.toLowerCase()
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1'
}

export function normalizeBaseUrl(rawBaseUrl: string): URL {
  const trimmed = rawBaseUrl.trim()
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new Error('Invalid Base URL format')
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocalhostUrl(parsed))) {
    throw new Error('Base URL must use https:// (or http://localhost for local debugging)')
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new Error('Base URL must not contain credentials or hash fragments')
  }
  return parsed
}

export function resolveCompletionUrl(
  baseUrl: string,
  protocol: ApiProtocol,
  model: string,
  stream: boolean,
): string {
  const parsed = normalizeBaseUrl(baseUrl)
  const cleanHref = parsed.href.replace(/\/+$/u, '')
  if (protocol === 'gemini') {
    const cleanPath = parsed.pathname.replace(/\/+$/u, '')
    const method = stream ? 'streamGenerateContent' : 'generateContent'
    const encodedModel = encodeURIComponent(model.trim())
    const suffix = `/models/${encodedModel}:${method}`
    let path: string
    if (/\/v1beta$/u.test(cleanPath) || /\/v1$/u.test(cleanPath)) {
      path = `${cleanPath}${suffix}`
    } else if (/\/models\/[^/]+:(?:generateContent|streamGenerateContent)$/u.test(cleanPath)) {
      path = cleanPath
    } else {
      path = `${cleanPath}/v1beta${suffix}`
    }
    const target = new URL(parsed.origin + path)
    if (stream) target.search = '?alt=sse'
    return target.href
  }
  if (protocol === 'anthropic') {
    if (cleanHref.endsWith('/messages')) return cleanHref
    if (cleanHref.endsWith('/v1')) return `${cleanHref}/messages`
    return `${cleanHref}/v1/messages`
  }
  if (protocol === 'openai-responses') {
    if (cleanHref.endsWith('/responses')) return cleanHref
    if (cleanHref.endsWith('/v1')) return `${cleanHref}/responses`
    return `${cleanHref}/v1/responses`
  }
  if (cleanHref.endsWith('/chat/completions')) return cleanHref
  if (cleanHref.endsWith('/v1')) return `${cleanHref}/chat/completions`
  return `${cleanHref}/v1/chat/completions`
}

export function resolveModelsUrl(baseUrl: string, protocol: ApiProtocol): string {
  const parsed = normalizeBaseUrl(baseUrl)
  const cleanPath = parsed.pathname.replace(/\/+$/u, '')
  if (protocol === 'gemini') {
    if (cleanPath.endsWith('/models')) return `${parsed.origin}${cleanPath}`
    if (/\/v1beta$/u.test(cleanPath) || /\/v1$/u.test(cleanPath)) {
      return `${parsed.origin}${cleanPath}/models`
    }
    return `${parsed.origin}${cleanPath}/v1beta/models`
  }
  if (cleanPath.endsWith('/models')) return `${parsed.origin}${cleanPath}`
  const stripped = cleanPath
    .replace(/\/(?:messages|responses|chat\/completions)$/u, '')
    .replace(/\/+$/u, '')
  if (stripped.endsWith('/v1')) return `${parsed.origin}${stripped}/models`
  return `${parsed.origin}${stripped}/v1/models`
}

export function buildProtocolHeaders(
  protocol: ApiProtocol,
  apiKey: string,
  stream: boolean,
  isModelsList = false,
): Record<string, string> {
  const headers: Record<string, string> = isModelsList
    ? { Accept: 'application/json' }
    : {
        'Content-Type': 'application/json',
        Accept: stream ? 'text/event-stream' : 'application/json',
      }
  if (protocol === 'anthropic') {
    headers['x-api-key'] = apiKey
    headers['anthropic-version'] = ANTHROPIC_VERSION
  } else if (protocol === 'gemini') {
    headers['x-goog-api-key'] = apiKey
  } else {
    headers.Authorization = `Bearer ${apiKey}`
  }
  return headers
}

export function isXiuAiEndpoint(baseUrl: string): boolean {
  try {
    const host = new URL(baseUrl).hostname.toLowerCase()
    return host === 'router-api.xiu.ai' || host.endsWith('.xiu.ai')
  } catch {
    return false
  }
}

export type AnthropicEffort = 'low' | 'medium' | 'high'

export function buildSafeAnthropicThinking(
  model: string,
  effort: AnthropicEffort = 'high',
): Record<string, unknown> {
  if (supportsAdaptiveClaudeThinking(model)) {
    return {
      thinking: { type: 'adaptive' },
      output_config: { effort },
    }
  }
  return {
    thinking: { type: 'adaptive' },
  }
}

export const XIUAI_DEFAULT_ATTESTATION_TARGETS: readonly {
  readonly protocol: ApiProtocol
  readonly model: string
}[] = [
  { protocol: 'anthropic', model: 'claude-opus-5-5' },
  { protocol: 'anthropic', model: 'claude-opus-5' },
  { protocol: 'anthropic', model: 'claude-opus-4-8' },
  { protocol: 'anthropic', model: 'claude-opus-4-7' },
  { protocol: 'anthropic', model: 'claude-opus-4-6' },
  { protocol: 'anthropic', model: 'claude-sonnet-5-5' },
  { protocol: 'anthropic', model: 'claude-sonnet-5' },
  { protocol: 'anthropic', model: 'claude-sonnet-4-6' },
  { protocol: 'anthropic', model: 'claude-fable-5-2' },
  { protocol: 'anthropic', model: 'claude-fable-5-1' },
  { protocol: 'anthropic', model: 'claude-fable-5' },
  { protocol: 'anthropic', model: 'claude-haiku-5-5' },
  { protocol: 'openai-responses', model: 'gpt-6.3-astra' },
  { protocol: 'openai-responses', model: 'gpt-6.2-astra' },
  { protocol: 'openai-responses', model: 'gpt-6.2-sol' },
  { protocol: 'openai-responses', model: 'gpt-6.1-sol' },
  { protocol: 'openai-responses', model: 'gpt-6.1-terra' },
  { protocol: 'openai-responses', model: 'gpt-6-astra' },
  { protocol: 'openai-responses', model: 'gpt-6-sol' },
  { protocol: 'openai-responses', model: 'gpt-6-luna' },
  { protocol: 'openai-responses', model: 'gpt-5.6-sol' },
  { protocol: 'openai-responses', model: 'gpt-5.6-terra' },
  { protocol: 'openai-responses', model: 'gpt-5.6-luna' },
  { protocol: 'gemini', model: 'gemini-4-neon' },
  { protocol: 'gemini', model: 'gemini-4-carbon' },
  { protocol: 'gemini', model: 'gemini-4-hydrogen' },
  { protocol: 'gemini', model: 'gemini-helium' },
  { protocol: 'gemini', model: 'gemini-3.5-flash-lite' },
  { protocol: 'gemini', model: 'gemini-3.1-flash-lite' },
]

const NON_TEXT_CATALOG_PATTERN =
  /image|imagen|banana|dall-e|flux|video|veo|sora|tts|whisper|audio|transcribe|embedding|moderation|realtime|codex-auto-review|speech|rerank|music|lyria|midjourney|kling|seedance/iu

export function classifySupportedTextModel(modelId: string): ModelSupportResult {
  const raw = modelId.trim()
  if (!raw) return { supported: false, reason: 'empty' }
  if (NON_TEXT_CATALOG_PATTERN.test(raw)) {
    return { supported: false, reason: 'non_text' }
  }
  const normalized = normalizeModelId(raw)
  if (!normalized) return { supported: false, reason: 'empty' }
  if (NON_TEXT_CATALOG_PATTERN.test(normalized)) {
    return { supported: false, reason: 'non_text' }
  }
  if (normalized.startsWith('claude-') || normalized === 'claude') {
    return { supported: true, family: 'claude', protocol: 'anthropic' }
  }
  if (
    normalized.startsWith('gpt-') ||
    /^o[134](?:-|$)/u.test(normalized) ||
    normalized.startsWith('chatgpt-')
  ) {
    return { supported: true, family: 'openai', protocol: 'openai-responses' }
  }
  if (normalized.startsWith('gemini-') || normalized === 'gemini') {
    return { supported: true, family: 'gemini', protocol: 'gemini' }
  }
  return { supported: false, reason: 'unsupported_family' }
}

export function isCrossFamilyModelMismatch(
  requestedModel: string,
  returnedModel: string | null | undefined,
): boolean {
  if (!returnedModel?.trim()) return false
  const reqClass = classifySupportedTextModel(requestedModel)
  if (!reqClass.supported) return false
  const retClass = classifySupportedTextModel(returnedModel)
  if (retClass.supported) {
    return retClass.family !== reqClass.family
  }
  const lower = normalizeModelId(returnedModel)
  return /^(?:deepseek|qwen|llama|kimi|moonshot|glm|minimax|mistral|mixtral|grok|yi|doubao|ernie|baichuan)/u.test(
    lower,
  )
}

export function isProtocolEndpointUnsupportedError(errorOrMessage: unknown): boolean {
  const message =
    errorOrMessage instanceof Error
      ? errorOrMessage.message
      : typeof errorOrMessage === 'string'
        ? errorOrMessage
        : ''
  if (!message) return false
  return /\bHTTP (?:404|405|501)\b/u.test(message)
}

export function selectThreeFamilyTextTargets(
  rawModelIds: readonly string[],
): readonly { readonly protocol: ApiProtocol; readonly model: string }[] {
  const rank = new Map(XIUAI_DEFAULT_ATTESTATION_TARGETS.map((t, idx) => [t.model, idx]))
  const seen = new Set<string>()
  const picked: { protocol: ApiProtocol; model: string }[] = []

  for (const raw of rawModelIds) {
    const id = raw.trim()
    if (!id || seen.has(id)) continue
    const lower = id.toLowerCase()
    if (NON_TEXT_CATALOG_PATTERN.test(lower)) continue
    let protocol: ApiProtocol | null = null
    if (lower.startsWith('claude-')) protocol = 'anthropic'
    else if (lower.startsWith('gpt-')) protocol = 'openai-responses'
    else if (lower.startsWith('gemini-')) protocol = 'gemini'
    if (!protocol) continue
    seen.add(id)
    picked.push({ protocol, model: id })
  }

  const groupOrder: Record<ApiProtocol, number> = {
    anthropic: 0,
    'openai-responses': 1,
    gemini: 2,
    'openai-chat': 3,
  }

  return picked.sort((a, b) => {
    const ga = groupOrder[a.protocol]
    const gb = groupOrder[b.protocol]
    if (ga !== gb) return ga - gb
    const ra = rank.get(a.model)
    const rb = rank.get(b.model)
    if (ra !== undefined && rb !== undefined) return ra - rb
    if (ra !== undefined) return -1
    if (rb !== undefined) return 1
    return a.model.localeCompare(b.model)
  })
}

export type SupportedRemoteModelItem = {
  readonly entry: RemoteModelEntry
  readonly family: SupportedModelFamily
  readonly protocol: ApiProtocol
}

export type PartitionedRemoteModels = {
  readonly supported: readonly SupportedRemoteModelItem[]
  readonly byFamily: {
    readonly claude: readonly SupportedRemoteModelItem[]
    readonly openai: readonly SupportedRemoteModelItem[]
    readonly gemini: readonly SupportedRemoteModelItem[]
  }
  readonly unsupported: readonly RemoteModelEntry[]
}

export function partitionRemoteModelsBySupport(
  entries: readonly RemoteModelEntry[],
): PartitionedRemoteModels {
  const rank = new Map(XIUAI_DEFAULT_ATTESTATION_TARGETS.map((t, idx) => [t.model, idx]))
  const claude: SupportedRemoteModelItem[] = []
  const openai: SupportedRemoteModelItem[] = []
  const gemini: SupportedRemoteModelItem[] = []
  const unsupported: RemoteModelEntry[] = []

  for (const entry of entries) {
    const classified = classifySupportedTextModel(entry.id)
    if (!classified.supported) {
      unsupported.push(entry)
      continue
    }
    const item: SupportedRemoteModelItem = {
      entry,
      family: classified.family,
      protocol: classified.protocol,
    }
    if (classified.family === 'claude') claude.push(item)
    else if (classified.family === 'openai') openai.push(item)
    else gemini.push(item)
  }

  const sortByRank = (a: SupportedRemoteModelItem, b: SupportedRemoteModelItem): number => {
    const ra = rank.get(normalizeModelId(a.entry.id))
    const rb = rank.get(normalizeModelId(b.entry.id))
    if (ra !== undefined && rb !== undefined) return ra - rb
    if (ra !== undefined) return -1
    if (rb !== undefined) return 1
    return a.entry.id.localeCompare(b.entry.id)
  }

  claude.sort(sortByRank)
  openai.sort(sortByRank)
  gemini.sort(sortByRank)

  return {
    supported: [...claude, ...openai, ...gemini],
    byFamily: { claude, openai, gemini },
    unsupported,
  }
}

export function sanitizeAnthropicBody(
  body: Record<string, unknown>,
  model: string,
  options: { readonly allowLegacyThinkingFallback?: boolean } = {},
): Record<string, unknown> {
  const cleaned: Record<string, unknown> = { ...body }
  if (isStrictClaudeSamplingModel(model)) {
    delete cleaned.temperature
    delete cleaned.top_k
    delete cleaned.top_p
  }
  const thinking = cleaned.thinking
  if (
    !options.allowLegacyThinkingFallback &&
    thinking &&
    typeof thinking === 'object' &&
    !Array.isArray(thinking) &&
    (thinking as Record<string, unknown>).type === 'enabled'
  ) {
    cleaned.thinking = { type: 'adaptive' }
  }
  return cleaned
}

export const DEFAULT_RETRY_DELAYS_MS = [2000, 5000, 10000] as const
export const DEFAULT_BAD_GATEWAY_RETRY_DELAYS_MS = [2000, 5000] as const
export const MAX_RETRY_AFTER_MS = 30_000
export const GEMINI_GENTLE_THROTTLE_MS = 350

export function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve()
  if (signal?.aborted) return Promise.reject(signal.reason ?? new Error('Aborted'))
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal?.reason ?? new Error('Aborted'))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

export function parseRetryAfterMs(headerValue: string | null): number | null {
  if (!headerValue) return null
  const trimmed = headerValue.trim()
  if (!trimmed) return null
  if (/^\d+(?:\.\d+)?$/u.test(trimmed)) {
    const seconds = Number(trimmed)
    if (Number.isFinite(seconds) && seconds >= 0) {
      return Math.min(MAX_RETRY_AFTER_MS, Math.round(seconds * 1000))
    }
  }
  const timestamp = Date.parse(trimmed)
  if (Number.isFinite(timestamp)) {
    const delta = timestamp - Date.now()
    if (delta > 0) return Math.min(MAX_RETRY_AFTER_MS, Math.round(delta))
  }
  return null
}

export async function sendWithRetry(
  transport: VerifyTransport,
  request: VerifyTransportRequest,
  options: { readonly retryDelaysMs?: readonly number[] } = {},
): Promise<Response> {
  const delays = options.retryDelaysMs ?? DEFAULT_RETRY_DELAYS_MS
  const badGatewayDelays = options.retryDelaysMs
    ? options.retryDelaysMs.slice(0, 2)
    : DEFAULT_BAD_GATEWAY_RETRY_DELAYS_MS
  let attempt = 0
  while (true) {
    const response = await transport(request)
    const isBadGateway = response.status === 502
    const isCapacityStatus = response.status === 429 || response.status === 503
    const hasBanScope = Boolean(
      response.headers.get('x-xiu-ban-scope') ?? response.headers.get('X-Xiu-Ban-Scope'),
    )
    const activeDelays = isBadGateway ? badGatewayDelays : delays
    if ((!isCapacityStatus && !isBadGateway) || hasBanScope || attempt >= activeDelays.length) {
      return response
    }
    const retryAfter = parseRetryAfterMs(response.headers.get('retry-after'))
    const waitMs = retryAfter ?? activeDelays[attempt] ?? 2000
    await response.body?.cancel().catch(() => {})
    await sleepWithSignal(waitMs, request.signal)
    attempt += 1
  }
}

export function createDirectTransport(fetchImpl: typeof fetch = fetch): VerifyTransport {
  return async (req) => {
    const init: RequestInit = {
      method: req.method,
      headers: req.headers,
      signal: req.signal,
      redirect: 'error',
    }
    if (req.method === 'POST' && req.body !== undefined) {
      init.body = JSON.stringify(req.body)
    }
    return fetchImpl(req.url, init)
  }
}

function mapProtocolToProxyFormat(protocol: ApiProtocol): string {
  if (protocol === 'openai-chat') return 'openai'
  if (protocol === 'openai-responses') return 'responses'
  return protocol
}

export function createProxyTransport(
  proxyUrl: string,
  fetchImpl: typeof fetch = fetch,
): VerifyTransport {
  return async (req) => {
    const payload: Record<string, unknown> = {
      url: req.url,
      format: mapProtocolToProxyFormat(req.protocol),
      method: req.method,
    }
    if (req.method === 'POST' && req.body !== undefined) {
      payload.body = req.body
    }
    return fetchImpl(proxyUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${req.apiKey}`,
      },
      body: JSON.stringify(payload),
      signal: req.signal,
      redirect: 'error',
    })
  }
}

export function createAutoTransport(
  proxyUrl: string | undefined,
  mode: 'direct' | 'proxy' | 'auto',
  fetchImpl: typeof fetch = fetch,
): VerifyTransport {
  const direct = createDirectTransport(fetchImpl)
  if (mode === 'direct' || !proxyUrl) return direct
  const proxy = createProxyTransport(proxyUrl, fetchImpl)
  if (mode === 'proxy') return proxy
  return async (req) => {
    try {
      return await direct(req)
    } catch (error) {
      if (req.signal.aborted) throw error
      if (error instanceof TypeError) {
        return proxy(req)
      }
      throw error
    }
  }
}

export type RemoteModelEntry = {
  readonly id: string
  readonly displayName?: string
  readonly ownedBy?: string
}

export async function fetchAvailableModels(
  config: Pick<
    VerifyTargetConfig,
    'baseUrl' | 'apiKey' | 'protocol' | 'transportMode' | 'proxyUrl' | 'timeoutMs'
  >,
  transport?: VerifyTransport,
  signal?: AbortSignal,
): Promise<readonly RemoteModelEntry[]> {
  const activeTransport =
    transport ?? createAutoTransport(config.proxyUrl, config.transportMode ?? 'auto')
  const url = resolveModelsUrl(config.baseUrl, config.protocol)
  const timeout = AbortSignal.timeout(config.timeoutMs ?? 20_000)
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout
  const headers = buildProtocolHeaders(config.protocol, config.apiKey, false, true)
  const response = await activeTransport({
    url,
    method: 'GET',
    protocol: config.protocol,
    apiKey: config.apiKey,
    headers,
    signal: combined,
    kind: 'models',
  })
  if (!response.ok) {
    const text = (await response.text()).slice(0, 300)
    throw new Error(`GET /models failed (HTTP ${response.status}): ${text}`)
  }
  const data = (await response.json()) as Record<string, unknown>
  const entries: RemoteModelEntry[] = []
  if (Array.isArray(data.data)) {
    for (const item of data.data) {
      if (item && typeof item === 'object' && typeof (item as { id?: unknown }).id === 'string') {
        const record = item as { id: string; display_name?: string; owned_by?: string }
        entries.push({
          id: record.id,
          displayName: record.display_name,
          ownedBy: record.owned_by,
        })
      }
    }
  } else if (Array.isArray(data.models)) {
    for (const item of data.models) {
      if (
        item &&
        typeof item === 'object' &&
        typeof (item as { name?: unknown }).name === 'string'
      ) {
        const record = item as { name: string; displayName?: string }
        entries.push({
          id: record.name.replace(/^models\//u, ''),
          displayName: record.displayName,
        })
      }
    }
  }
  const deduped = new Map<string, RemoteModelEntry>()
  for (const entry of entries) {
    if (!deduped.has(entry.id)) deduped.set(entry.id, entry)
  }
  return [...deduped.values()].sort((a, b) => a.id.localeCompare(b.id))
}
