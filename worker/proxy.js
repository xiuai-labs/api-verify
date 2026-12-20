const UPSTREAM_TIMEOUT_MS = 250_000
const DEFAULT_ALLOWED_ORIGINS = 'https://xiu.ai,https://www.xiu.ai'
const MAX_BODY_BYTES = 128 * 1024
const MAX_ATTESTATION_BYTES = 2 * 1024 * 1024
const ATTESTATION_KV_KEY = 'attestation:latest:v1'
const ATTESTATION_SCHEMAS = new Set(['xiuai-public-attestation-v1', 'xiuai-api-attestation-v1'])
const PREFLIGHT_MAX_AGE = '7200'
const RATE_WINDOW_MS = 60_000
const DEFAULT_RATE_LIMIT_PER_MIN = 90

const ENDPOINT_SUFFIXES = {
  openai: '/chat/completions',
  responses: '/responses',
  anthropic: '/messages',
}

const FORMATS = ['openai', 'responses', 'anthropic', 'gemini']
const MODELS_CURSOR_PARAMS = new Set([
  'after_id',
  'starting_after',
  'page_token',
  'pageToken',
  'cursor',
])

const BLOCKED_HOST_SUFFIXES = [
  'localhost',
  'local',
  'internal',
  'lan',
  'localdomain',
  'home.arpa',
  'corp',
  'intranet',
  'nip.io',
  'sslip.io',
  'xip.io',
]

const BLOCKED_EXACT_HOSTS = new Set([
  'localhost',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  '169.254.169.254',
  'fd00:ec2::254',
])

const ipBuckets = new Map()

function rejection(status, message) {
  return Object.assign(new Error(message), { status })
}

function isRejection(error) {
  return error instanceof Error && typeof error.status === 'number'
}

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isIpLiteralOrNumericHost(hostname) {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/gu, '')
  if (lower.includes(':')) return true
  if (/^\d+$/u.test(lower)) return true
  if (/^0x[0-9a-f]+$/iu.test(lower)) return true
  const parts = lower.split('.')
  if (parts.length === 4 && parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|\d+)$/iu.test(p))) {
    return true
  }
  return false
}

export function isBlockedSsrfHost(hostname) {
  const lower = hostname.trim().toLowerCase().replace(/\.+$/u, '')
  if (!lower) return true
  if (BLOCKED_EXACT_HOSTS.has(lower)) return true
  if (isIpLiteralOrNumericHost(lower)) return true
  if (BLOCKED_HOST_SUFFIXES.some((suffix) => lower === suffix || lower.endsWith(`.${suffix}`))) {
    return true
  }
  if (
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,63}$/u.test(
      lower,
    )
  ) {
    return true
  }
  return false
}

export function validateUpstreamUrl(value, format, kind = 'completion') {
  let url
  try {
    if (typeof value !== 'string') throw new Error('not a string')
    url = new URL(value)
  } catch {
    throw rejection(400, 'The upstream URL is invalid.')
  }
  if (url.protocol !== 'https:' || url.port || url.username || url.password || url.hash) {
    throw rejection(400, 'Only HTTPS port 443 URLs without credentials or fragments are allowed.')
  }
  if (isBlockedSsrfHost(url.hostname)) {
    throw rejection(403, 'Target hostname is blocked by SSRF policy. Use a public domain name.')
  }
  if (kind === 'models') {
    if (url.search || !url.pathname.endsWith('/models')) {
      throw rejection(400, 'Model listing requires a /models endpoint without query parameters.')
    }
    return url
  }
  if (format === 'gemini') {
    const match =
      /\/models\/[a-zA-Z0-9][a-zA-Z0-9_.-]*:(generateContent|streamGenerateContent)$/u.exec(
        url.pathname,
      )
    const method = match?.[1]
    const stream = method === 'streamGenerateContent'
    if (!method || (url.search && (!stream || url.search !== '?alt=sse'))) {
      throw rejection(
        400,
        'Gemini endpoints must end in :generateContent or :streamGenerateContent?alt=sse.',
      )
    }
    if (stream) url.search = '?alt=sse'
    return url
  }
  const suffix = ENDPOINT_SUFFIXES[format]
  if (!suffix || url.search || !url.pathname.endsWith(suffix)) {
    throw rejection(400, 'Upstream path does not match the selected protocol whitelist.')
  }
  return url
}

function corsOrigin(request, allowed) {
  const origin = request.headers.get('origin')
  if (!origin || origin === new URL(request.url).origin) return 'same'
  return allowed.includes('*') || allowed.includes(origin) ? origin : null
}

function corsHeaders(origin) {
  if (origin === 'same') return {}
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Expose-Headers': 'Retry-After, X-Xiu-Ban-Scope',
    Vary: 'Origin',
  }
}

function failure(status, message, origin, code) {
  return Response.json(
    { error: code ? { message, code } : { message } },
    {
      status,
      headers: {
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        ...(status === 405 ? { Allow: 'GET, POST, PUT, OPTIONS' } : {}),
        ...corsHeaders(origin),
      },
    },
  )
}

function constantTimeEquals(a, b) {
  const enc = new TextEncoder()
  const bytesA = enc.encode(a)
  const bytesB = enc.encode(b)
  const maxLen = Math.max(bytesA.length, bytesB.length)
  let diff = bytesA.length ^ bytesB.length
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (bytesA[i] ?? 0) ^ (bytesB[i] ?? 0)
  }
  return diff === 0 && bytesA.length > 0
}

async function sha256HexString(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')
}

async function readLimitedText(request, maxBytes) {
  if (Number(request.headers.get('content-length')) > maxBytes) {
    throw rejection(413, `The request exceeds the ${Math.round(maxBytes / 1024)} KiB limit.`)
  }
  const reader = request.body?.getReader()
  if (!reader) throw rejection(400, 'The request body is missing.')
  const decoder = new TextDecoder()
  let size = 0
  let text = ''
  try {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > maxBytes) {
        await reader.cancel()
        throw rejection(413, `The request exceeds the ${Math.round(maxBytes / 1024)} KiB limit.`)
      }
      text += decoder.decode(value, { stream: true })
    }
    text += decoder.decode()
  } finally {
    reader.releaseLock()
  }
  return text
}

async function validateAttestationPayload(payload) {
  if (!isObject(payload)) return 'Snapshot payload must be a JSON object.'
  if (typeof payload.schema !== 'string' || !ATTESTATION_SCHEMAS.has(payload.schema)) {
    return 'Unsupported attestation schema.'
  }
  if (payload.status !== 'live') return 'Only live attestation snapshots may be published.'
  if (!Array.isArray(payload.records) || payload.records.length === 0) {
    return 'Attestation snapshot must include at least one record.'
  }
  if (
    typeof payload.snapshotSha256 !== 'string' ||
    !/^[0-9a-f]{64}$/u.test(payload.snapshotSha256)
  ) {
    return 'Missing or malformed snapshotSha256.'
  }
  if (!isObject(payload.dubiasBaseline) || typeof payload.endpoint !== 'string') {
    return 'Missing dubiasBaseline or endpoint metadata.'
  }
  const unsigned = {
    schema: payload.schema,
    status: payload.status,
    generatedAt: payload.generatedAt,
    cadenceHours: payload.cadenceHours,
    endpoint: payload.endpoint,
    dubiasBaseline: payload.dubiasBaseline,
    records: payload.records,
  }
  const computed = await sha256HexString(JSON.stringify(unsigned))
  if (computed !== payload.snapshotSha256) {
    return 'snapshotSha256 does not match the serialized snapshot payload.'
  }
  return null
}

async function handleAttestationRoute(request, options) {
  const kv = options.attestationKv
  const publicHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, PUT, OPTIONS',
    'Access-Control-Allow-Headers': 'authorization, content-type',
    'X-Content-Type-Options': 'nosniff',
  }

  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        ...publicHeaders,
        'Access-Control-Max-Age': PREFLIGHT_MAX_AGE,
      },
    })
  }

  if (request.method === 'GET') {
    if (!kv || typeof kv.get !== 'function') {
      return Response.json(
        { error: { message: 'Attestation store is not configured.' } },
        { status: 404, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
      )
    }
    const stored = await kv.get(ATTESTATION_KV_KEY, 'text')
    if (!stored) {
      return Response.json(
        { error: { message: 'No published attestation snapshot found.' } },
        { status: 404, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
      )
    }
    return new Response(stored, {
      status: 200,
      headers: {
        ...publicHeaders,
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'public, max-age=300, stale-while-revalidate=3600',
      },
    })
  }

  if (request.method === 'PUT') {
    if (!kv || typeof kv.put !== 'function') {
      return Response.json(
        { error: { message: 'Attestation store is not configured.' } },
        { status: 503, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
      )
    }
    const writeToken = options.attestationWriteToken ?? ''
    const auth = request.headers.get('authorization') ?? ''
    const supplied = auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
    if (!writeToken || !constantTimeEquals(supplied, writeToken)) {
      return Response.json(
        { error: { message: 'Unauthorized attestation write.' } },
        { status: 401, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
      )
    }
    try {
      const raw = await readLimitedText(request, MAX_ATTESTATION_BYTES)
      let parsed
      try {
        parsed = JSON.parse(raw)
      } catch {
        return Response.json(
          { error: { message: 'Attestation body is not valid JSON.' } },
          { status: 400, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
        )
      }
      const validationError = await validateAttestationPayload(parsed)
      if (validationError) {
        return Response.json(
          { error: { message: validationError } },
          { status: 400, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
        )
      }
      const normalized = `${JSON.stringify(parsed, null, 2)}\n`
      await kv.put(ATTESTATION_KV_KEY, normalized)
      return Response.json(
        {
          ok: true,
          records: parsed.records.length,
          snapshotSha256: parsed.snapshotSha256,
          generatedAt: parsed.generatedAt,
        },
        { status: 200, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
      )
    } catch (error) {
      if (isRejection(error)) {
        return Response.json(
          { error: { message: error.message } },
          { status: error.status, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
        )
      }
      return Response.json(
        { error: { message: 'Failed to store attestation snapshot.' } },
        { status: 500, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
      )
    }
  }

  return Response.json(
    { error: { message: 'Method not allowed on attestation endpoint.' } },
    {
      status: 405,
      headers: { ...publicHeaders, Allow: 'GET, PUT, OPTIONS', 'Cache-Control': 'no-store' },
    },
  )
}

function clientIp(request) {
  return (
    request.headers.get('cf-connecting-ip') ||
    request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ||
    'local'
  )
}

async function checkRateLimit(request, options) {
  const ip = clientIp(request)
  if (options.rateLimiter && typeof options.rateLimiter.limit === 'function') {
    const decision = await options.rateLimiter.limit({ key: ip })
    return Boolean(decision?.success)
  }
  const maxPerMin = options.maxRequestsPerMinute ?? DEFAULT_RATE_LIMIT_PER_MIN
  const now = Date.now()
  const record = ipBuckets.get(ip)
  if (!record || now - record.windowStart >= RATE_WINDOW_MS) {
    ipBuckets.set(ip, { windowStart: now, count: 1 })
    if (ipBuckets.size > 4096) {
      for (const [k, v] of ipBuckets) {
        if (now - v.windowStart >= RATE_WINDOW_MS) ipBuckets.delete(k)
      }
    }
    return true
  }
  if (record.count >= maxPerMin) return false
  record.count += 1
  return true
}

async function readPayload(request) {
  if (
    request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json'
  ) {
    throw rejection(415, 'The proxy requires an application/json request.')
  }
  const text = await readLimitedText(request, MAX_BODY_BYTES)
  let payload
  try {
    payload = JSON.parse(text)
  } catch {
    throw rejection(400, 'The request body is not valid JSON.')
  }
  if (!isObject(payload)) throw rejection(400, 'The request body must be a JSON object.')
  return payload
}

function modelsCursor(value) {
  return typeof value === 'string' && /^[\w.:/+\-=%]{1,256}$/u.test(value) ? value : ''
}

function modelsCursorParam(value) {
  return typeof value === 'string' && MODELS_CURSOR_PARAMS.has(value) ? value : 'after_id'
}

export async function proxyRequest(request, options = {}) {
  const pathname = new URL(request.url).pathname
  if (pathname === '/attestation.json' || pathname === '/api/attestation.json') {
    return handleAttestationRoute(request, options)
  }

  const origin = corsOrigin(request, options.allowedOrigins ?? [])
  if (request.method === 'OPTIONS') {
    if (origin === null) return new Response(null, { status: 403, headers: { Vary: 'Origin' } })
    return new Response(null, {
      status: 204,
      headers: {
        ...corsHeaders(origin),
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'authorization, content-type',
        'Access-Control-Max-Age': PREFLIGHT_MAX_AGE,
      },
    })
  }
  if (origin === null) return failure(403, 'Origin is not allowed to use this proxy.', 'same')
  if (request.method === 'GET') {
    return Response.json(
      {
        service: 'xiuai-api-verify-proxy',
        stateless: true,
        formats: FORMATS,
        list_models: true,
        attestation_endpoint: '/attestation.json',
        max_body_bytes: MAX_BODY_BYTES,
      },
      { headers: { 'Cache-Control': 'no-store', ...corsHeaders(origin) } },
    )
  }
  if (request.method !== 'POST') return failure(405, 'Use POST for relayed API calls.', origin)

  const site = request.headers.get('sec-fetch-site')
  if (origin === 'same' && site && site !== 'same-origin' && site !== 'none') {
    return failure(403, 'Cross-site proxy requests are not allowed.', origin)
  }

  const allowedRate = await checkRateLimit(request, options)
  if (!allowedRate) {
    return failure(429, 'Rate limit exceeded for this IP. Retry shortly.', origin, 'rate_limited')
  }

  const authorization = request.headers.get('authorization') ?? ''
  if (!/^Bearer \S+$/iu.test(authorization) || authorization.length > 8192) {
    return failure(401, 'Supply a valid Bearer API key header.', origin)
  }

  const fetchImpl = options.fetchImpl ?? fetch
  const signal = AbortSignal.any([request.signal, AbortSignal.timeout(UPSTREAM_TIMEOUT_MS)])
  try {
    const payload = await readPayload(request)
    const { format, body } = payload
    if (typeof format !== 'string' || !FORMATS.includes(format)) {
      throw rejection(400, 'Unsupported protocol format.')
    }
    const listModels = payload.method === 'GET'
    let url
    let headers
    if (listModels) {
      url = validateUpstreamUrl(payload.url, format, 'models')
      const afterId = modelsCursor(payload.after_id)
      if (afterId) url.searchParams.set(modelsCursorParam(payload.after_param), afterId)
      headers = new Headers({ Accept: 'application/json' })
      if (format === 'anthropic') {
        headers.set('x-api-key', authorization.slice(7))
        headers.set('anthropic-version', '2023-06-01')
      } else if (format === 'gemini') {
        headers.set('x-goog-api-key', authorization.slice(7))
      } else {
        headers.set('Authorization', authorization)
      }
    } else {
      if (!isObject(body)) throw rejection(400, 'The relayed API body must be a JSON object.')
      if (format === 'gemini') {
        if (!Array.isArray(body.contents) || body.contents.length === 0) {
          throw rejection(400, 'Gemini request body must include contents.')
        }
      } else if (
        typeof body.model !== 'string' ||
        !body.model.trim() ||
        (body.stream !== undefined && typeof body.stream !== 'boolean')
      ) {
        throw rejection(400, 'Request body must contain a model ID and valid stream flag.')
      }
      url = validateUpstreamUrl(payload.url, format, 'completion')
      const stream =
        format === 'gemini' ? url.pathname.endsWith(':streamGenerateContent') : Boolean(body.stream)
      headers = new Headers({
        'Content-Type': 'application/json',
        Accept: stream ? 'text/event-stream' : 'application/json',
      })
      if (format === 'anthropic') {
        headers.set('x-api-key', authorization.slice(7))
        headers.set('anthropic-version', '2023-06-01')
      } else if (format === 'gemini') {
        headers.set('x-goog-api-key', authorization.slice(7))
      } else {
        headers.set('Authorization', authorization)
      }
    }

    const upstream = await fetchImpl(
      url.href,
      listModels
        ? { method: 'GET', headers, signal, redirect: 'manual' }
        : { method: 'POST', headers, body: JSON.stringify(body), signal, redirect: 'manual' },
    )
    if (upstream.status >= 300 && upstream.status < 400) {
      await upstream.body?.cancel()
      return failure(502, 'Upstream returned a redirect; redirects are forbidden.', origin)
    }

    const contentType = upstream.headers.get('content-type') ?? ''
    const mediaType = contentType.split(';')[0]?.trim().toLowerCase() ?? ''
    if (
      mediaType !== 'text/event-stream' &&
      mediaType !== 'application/json' &&
      !/^application\/[\w.-]+\+json$/u.test(mediaType)
    ) {
      await upstream.body?.cancel()
      if (upstream.ok) {
        return failure(
          502,
          `Upstream returned non-API content (HTTP ${upstream.status}). Check your Base URL.`,
          origin,
          'upstream_not_api',
        )
      }
      return failure(
        upstream.status,
        `Upstream returned unsupported content (HTTP ${upstream.status}).`,
        origin,
      )
    }

    const responseHeaders = new Headers({
      'Content-Type': contentType,
      'Cache-Control': 'no-store, no-transform',
      'X-Content-Type-Options': 'nosniff',
      'X-Accel-Buffering': 'no',
      ...corsHeaders(origin),
    })
    const retryAfter = upstream.headers.get('retry-after')
    if (retryAfter) responseHeaders.set('Retry-After', retryAfter)
    const banScope = upstream.headers.get('x-xiu-ban-scope')
    if (banScope) responseHeaders.set('X-Xiu-Ban-Scope', banScope)
    return new Response(upstream.body, { status: upstream.status, headers: responseHeaders })
  } catch (error) {
    if (isRejection(error)) return failure(error.status, error.message, origin)
    if (request.signal.aborted) return failure(499, 'Request cancelled.', origin)
    if (signal.aborted) return failure(504, 'Upstream request timed out.', origin)
    return failure(502, 'Proxy could not reach upstream service.', origin)
  }
}

export function parseOrigins(value) {
  return (value ?? DEFAULT_ALLOWED_ORIGINS)
    .split(',')
    .map((origin) => origin.trim())
    .flatMap((origin) => {
      if (origin === '*') return [origin]
      try {
        return [new URL(origin).origin]
      } catch {
        return []
      }
    })
}

export function resetRateLimitBuckets() {
  ipBuckets.clear()
}

export default {
  fetch(request, env) {
    return proxyRequest(request, {
      allowedOrigins: parseOrigins(env?.ALLOWED_ORIGINS),
      rateLimiter: env?.PROXY_RATE_LIMITER,
      attestationKv: env?.ATTESTATION_KV,
      attestationWriteToken: env?.ATTESTATION_WRITE_TOKEN,
    })
  },
}
