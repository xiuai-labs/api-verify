const UPSTREAM_TIMEOUT_MS = 250_000
const DEFAULT_ALLOWED_ORIGINS = 'https://xiu.ai,https://www.xiu.ai'
const MAX_BODY_BYTES = 128 * 1024
const MAX_ATTESTATION_BYTES = 2 * 1024 * 1024
const ATTESTATION_KV_KEY = 'attestation:latest:v1'
const ATTESTATION_SCHEMAS = new Set(['xiuai-public-attestation-v1', 'xiuai-api-attestation-v1'])
export const SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS = 5
export const SNAPSHOT_SHRINK_MIN_RATIO = 0.5
export const SNAPSHOT_SHRINK_OVERRIDE_HEADER = 'X-Allow-Snapshot-Shrink'
export const SNAPSHOT_EXPECTED_SHA256_HEADER = 'X-Expected-Snapshot-Sha256'
const ATTESTATION_PROTOCOLS = new Set(['anthropic', 'openai-responses', 'openai-chat', 'gemini'])
const ATTESTATION_CHECK_STATUSES = new Set(['pass', 'warn', 'fail', 'skip', 'aborted'])
const ATTESTATION_TRACK_KEYS = new Set(['claude-code', 'standard-api'])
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

function isValidAttestationCheckItem(item) {
  return (
    isObject(item) &&
    typeof item.id === 'string' &&
    item.id.trim().length > 0 &&
    typeof item.layer === 'string' &&
    item.layer.trim().length > 0 &&
    typeof item.title === 'string' &&
    typeof item.status === 'string' &&
    ATTESTATION_CHECK_STATUSES.has(item.status) &&
    typeof item.summary === 'string'
  )
}

function isValidFingerprintCandidate(item) {
  return (
    isObject(item) &&
    typeof item.model === 'string' &&
    item.model.trim().length > 0 &&
    typeof item.score === 'number' &&
    Number.isFinite(item.score) &&
    (item.probability === null ||
      (typeof item.probability === 'number' && Number.isFinite(item.probability)))
  )
}

function isValidSanityTaskSummary(item) {
  return (
    isObject(item) &&
    typeof item.id === 'string' &&
    item.id.trim().length > 0 &&
    typeof item.title === 'string' &&
    typeof item.status === 'string' &&
    ATTESTATION_CHECK_STATUSES.has(item.status) &&
    typeof item.summary === 'string'
  )
}

function isValidAttestationTrackRecord(record) {
  return (
    isObject(record) &&
    typeof record.model === 'string' &&
    record.model.trim().length > 0 &&
    typeof record.protocol === 'string' &&
    ATTESTATION_PROTOCOLS.has(record.protocol.trim()) &&
    typeof record.checkedAt === 'string' &&
    record.checkedAt.trim().length > 0 &&
    Number.isFinite(Date.parse(record.checkedAt)) &&
    typeof record.overallStatus === 'string' &&
    ATTESTATION_CHECK_STATUSES.has(record.overallStatus) &&
    typeof record.reportSha256 === 'string' &&
    /^[0-9a-f]{64}$/iu.test(record.reportSha256) &&
    Array.isArray(record.l1Checks) &&
    record.l1Checks.every(isValidAttestationCheckItem) &&
    Array.isArray(record.l2Checks) &&
    record.l2Checks.every(isValidAttestationCheckItem) &&
    Array.isArray(record.l3Checks) &&
    record.l3Checks.every(isValidAttestationCheckItem) &&
    Array.isArray(record.l3TopCandidates) &&
    record.l3TopCandidates.every(isValidFingerprintCandidate) &&
    Array.isArray(record.l4Tasks) &&
    record.l4Tasks.every(isValidSanityTaskSummary)
  )
}

function isValidAttestationRecord(record) {
  if (!isValidAttestationTrackRecord(record)) return false
  if (record.tracks !== undefined) {
    if (!isObject(record.tracks)) return false
    const entries = Object.entries(record.tracks)
    if (entries.length === 0) return false
    const expectedProtocol = record.protocol.trim()
    const expectedModel = record.model.trim()
    for (const [trackKey, trackRecord] of entries) {
      if (!ATTESTATION_TRACK_KEYS.has(trackKey)) return false
      if (!isValidAttestationTrackRecord(trackRecord)) return false
      if (
        trackRecord.protocol.trim() !== expectedProtocol ||
        trackRecord.model.trim() !== expectedModel
      ) {
        return false
      }
    }
  }
  return true
}

function countUniqueAttestationRecords(records) {
  const keys = new Set()
  for (const record of records) {
    if (
      !isObject(record) ||
      typeof record.protocol !== 'string' ||
      typeof record.model !== 'string'
    ) {
      continue
    }
    const protocol = record.protocol.trim()
    const model = record.model.trim()
    if (!protocol || !model) continue
    keys.add(`${protocol}:${model}`)
  }
  return keys.size
}

async function computeUnsignedSnapshotSha256(payload) {
  const unsigned = {
    schema: payload.schema,
    status: payload.status,
    generatedAt: payload.generatedAt,
    cadenceHours: payload.cadenceHours,
    endpoint: payload.endpoint,
    dubiasBaseline: payload.dubiasBaseline,
    records: payload.records,
  }
  return sha256HexString(JSON.stringify(unsigned))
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
  const seenKeys = new Set()
  for (const record of payload.records) {
    if (!isValidAttestationRecord(record)) {
      return 'Attestation snapshot contains an invalid record entry.'
    }
    const key = `${record.protocol.trim()}:${record.model.trim()}`
    if (seenKeys.has(key)) {
      return `Attestation snapshot contains duplicate record key "${key}".`
    }
    seenKeys.add(key)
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
  const computed = await computeUnsignedSnapshotSha256(payload)
  if (computed !== payload.snapshotSha256) {
    return 'snapshotSha256 does not match the serialized snapshot payload.'
  }
  return null
}

async function parseAndVerifyStoredSnapshot(existingRaw) {
  if (!existingRaw) return { state: 'empty' }
  let existing
  try {
    existing = JSON.parse(existingRaw)
  } catch {
    return { state: 'corrupted', reason: 'invalid JSON' }
  }
  const isValidStoredEnvelope =
    isObject(existing) &&
    typeof existing.schema === 'string' &&
    ATTESTATION_SCHEMAS.has(existing.schema) &&
    (existing.status === 'live' || existing.status === 'pending_first_run') &&
    Array.isArray(existing.records)
  if (!isValidStoredEnvelope) {
    return { state: 'corrupted', reason: 'invalid structure' }
  }
  if (existing.status === 'pending_first_run') {
    return { state: 'pending', snapshot: existing }
  }
  const uniqueCount = countUniqueAttestationRecords(existing.records)
  if (existing.records.length === 0 || uniqueCount === 0) {
    return { state: 'corrupted', reason: 'no valid records' }
  }
  const storedSha256 =
    typeof existing.snapshotSha256 === 'string' ? existing.snapshotSha256.trim().toLowerCase() : ''
  if (!/^[0-9a-f]{64}$/u.test(storedSha256)) {
    return { state: 'corrupted', reason: 'malformed snapshotSha256' }
  }
  const computedSha256 = await computeUnsignedSnapshotSha256(existing)
  if (computedSha256 !== storedSha256) {
    return {
      state: 'corrupted',
      reason: `snapshotSha256 mismatch (stored=${storedSha256}, computed=${computedSha256})`,
    }
  }
  return {
    state: 'live',
    snapshot: existing,
    snapshotSha256: storedSha256,
    uniqueCount,
  }
}

function evaluateOptimisticLock(storedState, request) {
  const expectedSha256 = (request.headers.get(SNAPSHOT_EXPECTED_SHA256_HEADER) ?? '')
    .trim()
    .toLowerCase()
  if (!expectedSha256) return null
  if (storedState.state !== 'live') {
    const stateDesc =
      storedState.state === 'corrupted'
        ? `corrupted (${storedState.reason})`
        : storedState.state === 'empty'
          ? 'missing'
          : storedState.state
    return {
      expectedSha256,
      existingSha256: null,
      message: `Optimistic lock conflict: existing KV snapshot is ${stateDesc} and cannot satisfy ${SNAPSHOT_EXPECTED_SHA256_HEADER} ${expectedSha256}.`,
    }
  }
  if (storedState.snapshotSha256 !== expectedSha256) {
    return {
      expectedSha256,
      existingSha256: storedState.snapshotSha256,
      message: `Optimistic lock conflict: expected existing snapshotSha256 ${expectedSha256}, but live KV snapshot is ${storedState.snapshotSha256}. Refetch the latest snapshot and re-merge before retrying.`,
    }
  }
  return null
}

function evaluateServerShrinkGuard(storedState, incomingRecords, request) {
  if (storedState.state === 'empty' || storedState.state === 'pending') return null
  const allowShrink = (request.headers.get(SNAPSHOT_SHRINK_OVERRIDE_HEADER) ?? '').trim() === '1'
  const incomingCount = countUniqueAttestationRecords(incomingRecords)
  if (storedState.state === 'corrupted') {
    if (allowShrink) return null
    return {
      code: 'existing_snapshot_corrupted',
      existingCount: null,
      incomingCount,
      minRequiredCount: null,
      message: `Existing attestation snapshot in KV is corrupted (${storedState.reason}). Refusing to overwrite without explicit ${SNAPSHOT_SHRINK_OVERRIDE_HEADER}: 1 recovery header.`,
    }
  }
  const existingCount = storedState.uniqueCount
  if (existingCount < SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS) return null
  const minRequiredCount = Math.ceil(existingCount * SNAPSHOT_SHRINK_MIN_RATIO)
  if (incomingCount >= minRequiredCount) return null
  if (allowShrink) return null
  return {
    code: 'snapshot_shrink_blocked',
    existingCount,
    incomingCount,
    minRequiredCount,
    message: `Snapshot shrink guard blocked overwrite: incoming snapshot has ${incomingCount} unique record(s), below minimum ${minRequiredCount} required to replace existing ${existingCount}-record live snapshot. Use --merge-existing for targeted updates or send ${SNAPSHOT_SHRINK_OVERRIDE_HEADER}: 1 to force overwrite.`,
  }
}

async function handleAttestationRoute(request, options) {
  const kv = options.attestationKv
  const publicHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, PUT, OPTIONS',
    'Access-Control-Allow-Headers':
      'authorization, cache-control, content-type, x-allow-snapshot-shrink, x-expected-snapshot-sha256',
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
    const requestUrl = new URL(request.url)
    const requestCacheControl = (request.headers.get('cache-control') ?? '').toLowerCase()
    const bypassCache =
      requestUrl.searchParams.has('_ts') || requestCacheControl.includes('no-cache')
    return new Response(stored, {
      status: 200,
      headers: {
        ...publicHeaders,
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': bypassCache
          ? 'no-store'
          : 'public, max-age=300, stale-while-revalidate=3600',
      },
    })
  }

  if (request.method === 'PUT') {
    if (!kv || typeof kv.put !== 'function' || typeof kv.get !== 'function') {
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
      const existingRaw = await kv.get(ATTESTATION_KV_KEY, 'text')
      const storedState = await parseAndVerifyStoredSnapshot(existingRaw)
      const lockConflict = evaluateOptimisticLock(storedState, request)
      if (lockConflict) {
        return Response.json(
          {
            error: {
              code: 'snapshot_conflict',
              message: lockConflict.message,
            },
            expectedSha256: lockConflict.expectedSha256,
            existingSha256: lockConflict.existingSha256,
          },
          { status: 409, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
        )
      }
      const shrinkBlocked = evaluateServerShrinkGuard(storedState, parsed.records, request)
      if (shrinkBlocked) {
        return Response.json(
          {
            error: {
              code: shrinkBlocked.code,
              message: shrinkBlocked.message,
            },
            ...(shrinkBlocked.existingCount !== null
              ? { existingCount: shrinkBlocked.existingCount }
              : {}),
            incomingCount: shrinkBlocked.incomingCount,
            ...(shrinkBlocked.minRequiredCount !== null
              ? { minRequiredCount: shrinkBlocked.minRequiredCount }
              : {}),
          },
          { status: 409, headers: { ...publicHeaders, 'Cache-Control': 'no-store' } },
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
