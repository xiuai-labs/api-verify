import {
  buildProtocolHeaders,
  DEFAULT_TIMEOUT_MS,
  GEMINI_GENTLE_THROTTLE_MS,
  normalizeModelId,
  resolveCompletionUrl,
  sanitizeAnthropicBody,
  sendWithRetry,
  sleepWithSignal,
} from './protocols.ts'
import { readProtocolResponse } from './sse.ts'
import type {
  CheckItemResult,
  CheckStatus,
  Layer1Result,
  Layer2Result,
  TokenizerClassScore,
  TokenizerObservation,
  TokenizerProbeStep,
  TokenizerVerdictSummary,
  VerifyTargetConfig,
  VerifyTransport,
} from './types.ts'

export type TokenizerProbeDef = {
  readonly id: string
  readonly category: string
  readonly text: string
}

export type TokenizerClassDef = {
  readonly id: string
  readonly lab: string
  readonly lab_name: string
  readonly series: string
  readonly series_zh: string
  readonly members: readonly string[]
  readonly aliases: readonly string[]
  readonly counts: readonly number[]
  readonly alternatives?: Readonly<Record<string, readonly number[]>>
}

export type TokenizerApiModelDef = {
  readonly pattern: string
  readonly vendor: string
  readonly class: string | null
}

export type TokenizerBank = {
  readonly schema: 'tokenizer-bank-v1'
  readonly generated_at: string
  readonly source: {
    readonly tool: string
    readonly archive_manifest_sha256: string
    readonly tokenizers: number
    readonly candidates: number
  }
  readonly wrapper: { readonly prefix: string; readonly suffix: string }
  readonly probes: readonly TokenizerProbeDef[]
  readonly classes: readonly TokenizerClassDef[]
  readonly api_models: readonly TokenizerApiModelDef[]
}

export const CLAUDE_MIN_MAX_TOKENS = 16
export const CLAUDE_SERIAL_THROTTLE_MS = 350

const TOKENIZER_MODEL = {
  prior: { known: 0.8, relative: 0.1, alien: 0.1 },
  knownRates: [
    [0.02, 0.4],
    [0.06, 0.4],
    [0.15, 0.2],
  ] as const,
  relativeRates: [
    [0.2, 0.3],
    [0.4, 0.4],
    [0.7, 0.3],
  ] as const,
  narrow: 0.02,
  wide: 0.85,
  floor: 1e-6,
  offsetWindow: 3,
  alienSpread: 0.15,
  minimumProbes: 4,
  maximumProbes: 12,
  stopAt: 0.99,
  minimumGain: 1e-4,
  planned: 24,
} as const

type RateGrid = readonly (readonly [number, number])[]
type PreparedBank = {
  readonly index: Map<string, number>
  readonly values: readonly (readonly (readonly number[])[])[]
  readonly alienScale: readonly number[]
}

const preparedCache = new WeakMap<TokenizerBank, PreparedBank>()

function logSumExp(values: readonly number[]): number {
  const top = Math.max(...values)
  if (top === Number.NEGATIVE_INFINITY) return top
  return top + Math.log(values.reduce((sum, value) => sum + Math.exp(value - top), 0))
}

function logGeometric(distance: number, p: number): number {
  return Math.log((1 - p) / (1 + p)) + Math.abs(distance) * Math.log(p)
}

function logResidual(distance: number, rate: number): number {
  return logSumExp([
    Math.log(1 - rate) + logGeometric(distance, TOKENIZER_MODEL.narrow),
    Math.log(rate) + logGeometric(distance, TOKENIZER_MODEL.wide),
    Math.log(TOKENIZER_MODEL.floor),
  ])
}

function nearestResidual(delta: number, allowed: readonly number[]): number {
  return allowed.reduce(
    (best, value) => (Math.abs(delta - value) < Math.abs(best) ? delta - value : best),
    Number.POSITIVE_INFINITY,
  )
}

function prepareBank(bank: TokenizerBank): PreparedBank {
  let cached = preparedCache.get(bank)
  if (!cached) {
    const index = new Map(bank.probes.map((probe, j) => [probe.id, j]))
    const values = bank.classes.map((item) =>
      item.counts.map((value, j) => item.alternatives?.[String(j)] ?? [value]),
    )
    const alienScale = bank.probes.map((_, j) => {
      const sorted = bank.classes.map((item) => item.counts[j] ?? 0).sort((a, b) => a - b)
      const mid = sorted[Math.floor(sorted.length / 2)] ?? 1
      return Math.exp(-1 / Math.max(1.5, TOKENIZER_MODEL.alienSpread * mid))
    })
    cached = { index, values, alienScale }
    preparedCache.set(bank, cached)
  }
  return cached
}

function offsetsAround(baseline: number): number[] {
  const w = TOKENIZER_MODEL.offsetWindow
  return Array.from({ length: 2 * w + 1 }, (_, i) => baseline - w + i)
}

const BASELINE_RATE = TOKENIZER_MODEL.knownRates[0][0]

type Datum = { readonly j: number; readonly tokens: number }

function classEvidence(
  state: PreparedBank,
  rows: readonly Datum[],
  c: number,
  grid: RateGrid,
  baseline: number,
): { readonly log: number; readonly offset: number } {
  const terms: number[] = []
  let best = { log: Number.NEGATIVE_INFINITY, offset: baseline }
  const prior = -Math.log(2 * TOKENIZER_MODEL.offsetWindow + 1)
  const classValues = state.values[c] ?? []
  for (const offset of offsetsAround(baseline)) {
    const residuals = rows.map((row) => {
      const allowed = row.j === -1 ? [0] : (classValues[row.j] ?? [0])
      return nearestResidual(row.tokens - offset, allowed)
    })
    for (const [rate, weight] of grid) {
      const log = residuals.reduce(
        (sum, value, i) => sum + logResidual(value, rows[i]?.j === -1 ? BASELINE_RATE : rate),
        0,
      )
      terms.push(prior + Math.log(weight) + log)
      if (log > best.log) best = { log, offset }
    }
  }
  return { log: logSumExp(terms), offset: best.offset }
}

function alienEvidence(
  state: PreparedBank,
  rows: readonly Datum[],
  size: number,
  baseline: number,
): number {
  const prior = -Math.log(2 * TOKENIZER_MODEL.offsetWindow + 1)
  return logSumExp(
    offsetsAround(baseline).map(
      (offset) =>
        prior +
        rows.reduce((sum, row) => {
          if (row.j === -1) return sum + logResidual(row.tokens - offset, BASELINE_RATE)
          const scale = state.alienScale[row.j] ?? 0.5
          const density =
            state.values.reduce((total, classRow) => {
              const allowed = classRow[row.j] ?? [0]
              return (
                total + Math.exp(logGeometric(nearestResidual(row.tokens - offset, allowed), scale))
              )
            }, 0) / size
          return sum + Math.log(density + TOKENIZER_MODEL.floor)
        }, 0),
    ),
  )
}

export type TokenizerPosterior = {
  readonly classes: readonly TokenizerClassScore[]
  readonly unknown: number
  readonly alien: number
  readonly answered: number
}

export function computeTokenizerPosterior(
  bank: TokenizerBank,
  observations: readonly TokenizerObservation[],
): TokenizerPosterior | null {
  const state = prepareBank(bank)
  const rows: Datum[] = observations.map((obs) => {
    if (obs.probe === null) return { j: -1, tokens: obs.tokens }
    const j = state.index.get(obs.probe)
    if (j === undefined) throw new Error(`Unknown tokenizer probe id: ${obs.probe}`)
    return { j, tokens: obs.tokens }
  })
  const firstBaseline = rows.find((row) => row.j === -1)
  if (!firstBaseline) return null
  const size = bank.classes.length
  const prior = TOKENIZER_MODEL.prior
  const known = bank.classes.map((_, c) =>
    classEvidence(state, rows, c, TOKENIZER_MODEL.knownRates, firstBaseline.tokens),
  )
  const relative = bank.classes.map((_, c) =>
    classEvidence(state, rows, c, TOKENIZER_MODEL.relativeRates, firstBaseline.tokens),
  )
  const knownLogs = known.map((item) => Math.log(prior.known / size) + item.log)
  const relativeLogs = relative.map((item) => Math.log(prior.relative / size) + item.log)
  const alienLog = Math.log(prior.alien) + alienEvidence(state, rows, size, firstBaseline.tokens)
  const evidence = logSumExp([...knownLogs, ...relativeLogs, alienLog])
  const probes = rows.filter((row) => row.j !== -1)

  const classes: TokenizerClassScore[] = bank.classes
    .map((item, c) => {
      const kEntry = known[c]
      const offset = kEntry?.offset ?? firstBaseline.tokens
      const matched = probes.filter(
        (row) => nearestResidual(row.tokens - offset, state.values[c]?.[row.j] ?? [0]) === 0,
      ).length
      return {
        id: item.id,
        lab: item.lab,
        labName: item.lab_name,
        series: item.series,
        exact: Math.exp((knownLogs[c] ?? Number.NEGATIVE_INFINITY) - evidence),
        related: Math.exp((relativeLogs[c] ?? Number.NEGATIVE_INFINITY) - evidence),
        matched,
        compared: probes.length,
        overhead: offset,
      }
    })
    .sort((a, b) => b.exact + b.related - (a.exact + a.related))

  const alien = Math.exp(alienLog - evidence)
  const unknown = alien + classes.reduce((sum, item) => sum + item.related, 0)
  return {
    classes,
    unknown,
    alien,
    answered: probes.length,
  }
}

const PLAN_RATE = { known: 0.06, relative: 0.4 } as const
const PLAN_WINDOW = 24
const densityTables = new Map<number, Float64Array>()

function densityOf(distance: number, rate: number): number {
  let table = densityTables.get(rate)
  if (!table) {
    table = Float64Array.from({ length: 2048 }, (_, d) => Math.exp(logResidual(d, rate)))
    densityTables.set(rate, table)
  }
  return table[Math.min(Math.abs(distance), 2047)] ?? 0
}

type PlanEntry = {
  readonly low: number
  readonly size: number
  readonly roots: Map<string, Float64Array>
}
const planCache = new WeakMap<TokenizerBank, PlanEntry[]>()

function rootsOf(
  bank: TokenizerBank,
  state: PreparedBank,
  atom: { readonly kind: 'known' | 'relative' | 'alien'; readonly c: number },
  j: number,
): Float64Array {
  let tables = planCache.get(bank)
  if (!tables) {
    tables = bank.probes.map((_, p) => {
      const vals = state.values.map((item) => item[p]?.[0] ?? 0)
      const low = Math.min(...vals) - PLAN_WINDOW
      return { low, size: Math.max(...vals) + PLAN_WINDOW - low + 1, roots: new Map() }
    })
    planCache.set(bank, tables)
  }
  const plan = tables[j]
  if (!plan) return new Float64Array()
  const key = `${atom.kind}:${atom.c}`
  let roots = plan.roots.get(key)
  if (!roots) {
    const raw = Float64Array.from({ length: plan.size }, (_, i) => {
      const y = plan.low + i
      if (atom.kind !== 'alien') {
        const expected = state.values[atom.c]?.[j]?.[0] ?? 0
        return densityOf(y - expected, PLAN_RATE[atom.kind])
      }
      const scale = state.alienScale[j] ?? 0.5
      return state.values.reduce(
        (sum, item) => sum + Math.exp(logGeometric(y - (item[j]?.[0] ?? 0), scale)),
        0,
      )
    })
    const norm = raw.reduce((sum, value) => sum + value, 0) || 1
    roots = raw.map((value) => Math.sqrt(value / norm))
    plan.roots.set(key, roots)
  }
  return roots
}

function dotFloat(a: Float64Array, b: Float64Array): number {
  let sum = 0
  const len = Math.min(a.length, b.length)
  for (let i = 0; i < len; i += 1) sum += (a[i] ?? 0) * (b[i] ?? 0)
  return sum
}

export function selectNextEc2Probes(
  bank: TokenizerBank,
  posterior: TokenizerPosterior | null,
  asked: ReadonlySet<string>,
  count: number,
): string[] {
  const state = prepareBank(bank)
  const position = new Map(bank.classes.map((item, c) => [item.id, c]))
  const scores =
    posterior?.classes.slice(0, TOKENIZER_MODEL.planned) ??
    bank.classes.map((item) => ({ id: item.id, exact: 1, related: 0 }))
  const atoms: {
    group: string
    weight: number
    kind: 'known' | 'relative' | 'alien'
    c: number
  }[] = []
  for (const score of scores) {
    const c = position.get(score.id)
    if (c === undefined) continue
    atoms.push({ group: score.id, weight: score.exact, kind: 'known', c })
    if (score.related > 0)
      atoms.push({ group: 'unknown', weight: score.related, kind: 'relative', c })
  }
  if (posterior && posterior.alien > 0) {
    atoms.push({ group: 'unknown', weight: posterior.alien, kind: 'alien', c: -1 })
  }
  const total = atoms.reduce((sum, atom) => sum + atom.weight, 0) || 1
  const pairs: { a: number; b: number; weight: number }[] = []
  for (let a = 0; a < atoms.length; a += 1) {
    for (let b = a + 1; b < atoms.length; b += 1) {
      const left = atoms[a]
      const right = atoms[b]
      if (left && right && left.group !== right.group) {
        pairs.push({ a, b, weight: Math.sqrt(left.weight * right.weight) / total })
      }
    }
  }
  const candidates = bank.probes
    .map((probe, j) => ({ id: probe.id, j }))
    .filter((c) => !asked.has(c.id))
  const coefficients = new Map<string, number[]>()
  for (const { id, j } of candidates) {
    const roots = atoms.map((atom) => rootsOf(bank, state, atom, j))
    coefficients.set(
      id,
      pairs.map(({ a, b }) =>
        dotFloat(roots[a] ?? new Float64Array(), roots[b] ?? new Float64Array()),
      ),
    )
  }
  const remaining = pairs.map(() => 1)
  const chosen: string[] = []
  while (chosen.length < count) {
    let best: { id: string; gain: number } | undefined
    for (const { id } of candidates) {
      if (chosen.includes(id)) continue
      const bc = coefficients.get(id) ?? []
      const gain = pairs.reduce(
        (sum, pair, idx) => sum + pair.weight * (remaining[idx] ?? 1) * (1 - (bc[idx] ?? 0)),
        0,
      )
      if (!best || gain > best.gain) best = { id, gain }
    }
    if (!best || best.gain < TOKENIZER_MODEL.minimumGain) break
    chosen.push(best.id)
    const bc = coefficients.get(best.id) ?? []
    for (let idx = 0; idx < remaining.length; idx += 1) {
      remaining[idx] = (remaining[idx] ?? 1) * (bc[idx] ?? 1)
    }
  }
  return chosen
}

const LOCAL_COMPAT_MODEL_CLASSES: readonly {
  readonly pattern: RegExp
  readonly classes: readonly string[]
  readonly minConsistentProbability: number
}[] = [
  {
    pattern: /^gemini-(?:3(?:\.\d+)?(?:-|$)|4(?:-|$)|helium(?:-|$))/iu,
    classes: ['gemma3'],
    minConsistentProbability: 0.85,
  },
]

export function buildTokenizerVerdict(
  bank: TokenizerBank,
  posterior: TokenizerPosterior,
  claimedModel: string,
): TokenizerVerdictSummary {
  const topExact = posterior.classes.reduce((best, s) => (s.exact > best.exact ? s : best))
  const topRelated = posterior.classes.reduce((best, s) => (s.related > best.related ? s : best))
  const [kind, top, confidence]: ['exact' | 'related' | 'unknown', TokenizerClassScore, number] =
    topExact.exact >= posterior.unknown
      ? ['exact', topExact, topExact.exact]
      : topRelated.related >= posterior.alien
        ? ['related', topRelated, topRelated.related]
        : ['unknown', posterior.classes[0] ?? topExact, posterior.unknown]

  const norm = normalizeModelId(claimedModel)
  const localCompatEntry = norm
    ? LOCAL_COMPAT_MODEL_CLASSES.find((entry) => entry.pattern.test(norm))
    : undefined
  const apiEntry =
    !localCompatEntry && norm
      ? bank.api_models.find((entry) => new RegExp(entry.pattern, 'i').test(norm))
      : undefined

  let expectedClasses: string[] = []
  let firstParty = false
  let mapped = false
  let consistentThreshold = 0.9
  if (localCompatEntry) {
    mapped = true
    firstParty = false
    expectedClasses = [...localCompatEntry.classes]
    consistentThreshold = localCompatEntry.minConsistentProbability
  } else if (apiEntry) {
    mapped = true
    firstParty = true
    expectedClasses = apiEntry.class ? [apiEntry.class] : []
  } else if (norm) {
    const matchedClasses = bank.classes.filter((item) =>
      item.aliases.some((alias) => new RegExp(alias, 'i').test(norm)),
    )
    if (matchedClasses.length > 0) {
      mapped = true
      expectedClasses = matchedClasses.map((c) => c.id)
    }
  }

  if (!mapped) {
    return {
      kind,
      topClassId: top.id,
      topLabName: top.labName,
      topSeries: top.series,
      confidence,
      claimStatus: 'unmapped',
      claimProbability: null,
      expectedClasses: [],
    }
  }

  const probability =
    expectedClasses.length > 0
      ? posterior.classes
          .filter((s) => expectedClasses.includes(s.id))
          .reduce((sum, s) => sum + s.exact + (firstParty ? 0 : s.related), 0)
      : posterior.unknown

  const claimStatus =
    probability >= consistentThreshold
      ? 'consistent'
      : probability <= 0.1
        ? 'inconsistent'
        : 'uncertain'

  return {
    kind,
    topClassId: top.id,
    topLabName: top.labName,
    topSeries: top.series,
    confidence,
    claimStatus,
    claimProbability: probability,
    expectedClasses,
  }
}

export function buildTokenizerProbeRequestBody(
  config: Pick<VerifyTargetConfig, 'protocol' | 'model'>,
  bank: TokenizerBank,
  probeText: string,
): Record<string, unknown> {
  const wrapped = `${bank.wrapper.prefix}${probeText}${bank.wrapper.suffix}`
  if (config.protocol === 'anthropic') {
    return sanitizeAnthropicBody(
      {
        model: config.model,
        max_tokens: CLAUDE_MIN_MAX_TOKENS,
        stream: true,
        messages: [{ role: 'user', content: wrapped }],
      },
      config.model,
    )
  }
  if (config.protocol === 'gemini') {
    return {
      contents: [{ role: 'user', parts: [{ text: wrapped }] }],
    }
  }
  if (config.protocol === 'openai-responses') {
    return {
      model: config.model,
      input: [{ role: 'user', content: wrapped }],
      stream: true,
      store: false,
      max_output_tokens: 32,
    }
  }
  return {
    model: config.model,
    messages: [{ role: 'user', content: wrapped }],
    stream: true,
    stream_options: { include_usage: true },
    max_tokens: 32,
  }
}

export async function runLayer2Tokenizer(
  config: VerifyTargetConfig,
  transport: VerifyTransport,
  options: {
    readonly bank?: TokenizerBank
    readonly enableEc2: boolean
    readonly layer1Result?: Layer1Result | null
    readonly maximumProbes?: number
    readonly claudeThrottleMs?: number
    readonly signal?: AbortSignal
    readonly onStep?: (step: string, completed: number, total: number) => void
  },
): Promise<Layer2Result> {
  const checks: CheckItemResult[] = []
  const diff = options.layer1Result?.differentialDelta ?? null

  if (diff && diff.observedDelta !== null) {
    const ok =
      diff.observedDelta >= diff.expectedMinDelta && diff.observedDelta <= diff.expectedMaxDelta
    checks.push({
      id: 'l2-s1-differential-summary',
      layer: 'layer2',
      title: 'Differential token accounting & zero-injection check',
      status: ok ? 'pass' : 'warn',
      summary: ok
        ? `S1 natural-passage differential accounting passed (+${diff.observedDelta} tokens; no hidden prompt injection detected).`
        : `S1 natural-passage differential accounting observed +${diff.observedDelta} tokens (expected ${diff.expectedMinDelta}-${diff.expectedMaxDelta}).`,
      metrics: {
        shortInputTokens: diff.shortInputTokens,
        longInputTokens: diff.longInputTokens,
        observedDelta: diff.observedDelta,
      },
    })
  }

  const shouldRunEc2 = options.enableEc2 && options.bank !== undefined
  if (!shouldRunEc2) {
    if (checks.length === 0) {
      checks.push({
        id: 'l2-s1-default-skipped',
        layer: 'layer2',
        title: 'Low-risk differential tokenizer mode (EC2 off by default)',
        status: 'skip',
        summary:
          'Layer 2 defaults to Layer 1 natural-passage S1 differential accounting without high-frequency short EC2 probes. Run Layer 1 or opt into EC2 probing when needed.',
      })
    }
    return {
      status: checks.some((c) => c.status === 'warn')
        ? 'warn'
        : checks.every((c) => c.status === 'skip')
          ? 'skip'
          : 'pass',
      mode: 'differential_only',
      checks,
    }
  }

  const bank = options.bank
  const isClaude = config.protocol === 'anthropic'
  const isGemini = config.protocol === 'gemini'
  const maximumProbes = options.maximumProbes ?? TOKENIZER_MODEL.maximumProbes
  const concurrency = isClaude || isGemini ? 1 : 3
  const throttleMs =
    isClaude || isGemini
      ? (options.claudeThrottleMs ??
        (isClaude ? CLAUDE_SERIAL_THROTTLE_MS : GEMINI_GENTLE_THROTTLE_MS))
      : 0
  const probeTexts = new Map(bank.probes.map((p) => [p.id, p.text]))
  const steps: TokenizerProbeStep[] = []
  const observations: TokenizerObservation[] = []
  const asked = new Set<string>()
  const stateRef: { posterior: TokenizerPosterior | null } = { posterior: null }
  let totalPlanned = maximumProbes + 2

  const askOne = async (probeId: string | null): Promise<boolean> => {
    const text = probeId === null ? '' : (probeTexts.get(probeId) ?? '')
    if (probeId !== null) asked.add(probeId)
    const stream = config.protocol !== 'gemini'
    const url = resolveCompletionUrl(config.baseUrl, config.protocol, config.model, stream)
    const body = buildTokenizerProbeRequestBody(config, bank, text)
    const timeout = AbortSignal.timeout(config.timeoutMs ?? DEFAULT_TIMEOUT_MS)
    const combined = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout
    const start = performance.now()
    const response = await sendWithRetry(transport, {
      url,
      method: 'POST',
      protocol: config.protocol,
      apiKey: config.apiKey,
      headers: buildProtocolHeaders(config.protocol, config.apiKey, stream),
      body,
      signal: combined,
      kind: 'completion',
    })
    const parsed = await readProtocolResponse(response, config.protocol, config.apiKey, start)
    const tokens = parsed.usage.totalInputTokens
    if (tokens === null) {
      steps.push({ probeId, state: 'failed', error: 'No input token count in usage' })
      return false
    }
    steps.push({
      probeId,
      state: 'done',
      tokens,
      responseModel: parsed.model ?? undefined,
    })
    observations.push({
      probe: probeId,
      tokens,
      responseModel: parsed.model ?? undefined,
    })
    stateRef.posterior = computeTokenizerPosterior(bank, observations)
    options.onStep?.(
      probeId === null ? 'Tokenizer baseline measurement' : `EC2 probe ${probeId}`,
      steps.length,
      totalPlanned,
    )
    if (throttleMs > 0) await sleepWithSignal(throttleMs, options.signal)
    return true
  }

  const runBatch = async (ids: readonly (string | null)[]): Promise<boolean> => {
    if (concurrency <= 1) {
      for (const id of ids) {
        const ok = await askOne(id)
        if (!ok) return false
      }
      return true
    }
    const results = await Promise.all(ids.map((id) => askOne(id)))
    return results.every(Boolean)
  }

  const firstBatch: (string | null)[] = [
    null,
    ...selectNextEc2Probes(
      bank,
      null,
      asked,
      Math.min(Math.max(1, concurrency - 1), maximumProbes),
    ),
  ]
  let baselineDrift = false
  if (await runBatch(firstBatch)) {
    while (
      stateRef.posterior &&
      stateRef.posterior.answered < maximumProbes &&
      !(
        stateRef.posterior.answered >= TOKENIZER_MODEL.minimumProbes &&
        Math.max(stateRef.posterior.classes[0]?.exact ?? 0, stateRef.posterior.unknown) >=
          TOKENIZER_MODEL.stopAt
      )
    ) {
      const next = selectNextEc2Probes(
        bank,
        stateRef.posterior,
        asked,
        Math.min(concurrency, maximumProbes - stateRef.posterior.answered),
      )
      if (next.length === 0) break
      if (!(await runBatch(next))) break
    }
    totalPlanned = steps.length + 1
    if (await runBatch([null])) {
      const baselines = observations.filter((o) => o.probe === null).map((o) => o.tokens)
      baselineDrift = new Set(baselines).size > 1
    }
  }

  const finalPosterior = stateRef.posterior
  const verdict =
    finalPosterior && finalPosterior.answered > 0
      ? buildTokenizerVerdict(bank, finalPosterior, config.model)
      : null

  let ec2Status: CheckStatus = 'warn'
  if (verdict) {
    if (verdict.claimStatus === 'inconsistent' || baselineDrift) ec2Status = 'fail'
    else if (verdict.claimStatus === 'consistent') ec2Status = 'pass'
    else if (verdict.kind === 'exact' && verdict.confidence >= 0.85) ec2Status = 'pass'
  }

  checks.push({
    id: 'l2-dubias-ec2',
    layer: 'layer2',
    title: 'Dubias 62-class EC2 active tokenizer identification',
    status: ec2Status,
    summary: verdict
      ? `Identified ${verdict.kind} tokenizer class "${verdict.topClassId}" (${verdict.topLabName} · ${verdict.topSeries}) at ${(verdict.confidence * 100).toFixed(1)}% posterior; claim check: ${verdict.claimStatus}${baselineDrift ? ' (baseline drift detected!)' : ''}.`
      : 'Insufficient usage responses to compute a tokenizer posterior.',
    metrics: {
      answeredProbes: finalPosterior?.answered ?? 0,
      baselineDrift,
      topClass: verdict?.topClassId ?? 'none',
      topLabName: verdict?.topLabName ?? null,
      topSeries: verdict?.topSeries ?? null,
      confidence: verdict ? Math.round(verdict.confidence * 1000) / 1000 : null,
      claimStatus: verdict?.claimStatus ?? 'unmapped',
      claudeSafeThrottle: isClaude,
    },
  })

  const overall: CheckStatus = checks.some((c) => c.status === 'fail')
    ? 'fail'
    : checks.some((c) => c.status === 'warn')
      ? 'warn'
      : 'pass'

  return {
    status: overall,
    mode: 'ec2_active',
    checks,
    ec2: {
      answered: finalPosterior?.answered ?? 0,
      baselineDrift,
      unknownProbability: finalPosterior?.unknown ?? 1,
      verdict,
      topClasses: finalPosterior?.classes.slice(0, 6) ?? [],
      steps,
    },
  }
}
