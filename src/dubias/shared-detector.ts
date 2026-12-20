import type { FingerprintCandidate, SequenceShapeReport } from '../types.ts'
import type {
  DubiasBankModelMeta,
  FeatureBank,
  Matrix,
  Preprocessing,
  SharedDetector,
  Vector,
} from './detector-codec.ts'
import {
  countNumbers,
  hellingerFeature,
  orderedBlockFeature,
  parseNumbers,
  requestedNumbers,
} from './fingerprint-core.ts'
import { positionalDecision } from './positional.ts'
import { rerank } from './rerank.ts'

const SEQUENCE_LIMITS = {
  autocorrelation: -0.23,
  smallStepShare: 0.05,
  nearbyPairShare: 0.07,
  rerankNearbyShare: 0.08,
} as const

const dot = (a: Vector, b: Vector): number => a.reduce((sum, x, i) => sum + x * (b[i] ?? 0), 0)
const mean = (a: Vector): number => a.reduce((sum, x) => sum + x, 0) / a.length
const norm = (a: Vector): number[] => {
  const n = Math.max(Math.sqrt(dot(a, a)), 1e-12)
  return a.map((x) => x / n)
}
const zScore = (a: Vector): number[] => {
  const m = mean(a)
  const s = Math.max(Math.sqrt(mean(a.map((x) => (x - m) ** 2))), 1e-12)
  return a.map((x) => (x - m) / s)
}
const columnMean = (a: Matrix): number[] =>
  (a[0] ?? []).map((_, i) => mean(a.map((r) => r[i] ?? 0)))
const median = (a: Vector): number => {
  const v = [...a].sort((x, y) => x - y)
  const i = Math.floor(v.length / 2)
  return v.length % 2 ? (v[i] ?? 0) : ((v[i - 1] ?? 0) + (v[i] ?? 0)) / 2
}

const blocks = (n: Vector): Matrix => [hellingerFeature(countNumbers(n)), orderedBlockFeature(n)]

const transform = (b: Matrix, p: Preprocessing): number[] =>
  b.flatMap((v, j) => {
    const params = p[j]
    if (!params) return []
    const scaled = v.map((x, i) => (x - (params.mean[i] ?? 0)) / (params.scale[i] ?? 1))
    const weight = Math.sqrt(j === 0 ? 0.75 : 0.25)
    return norm(scaled).map((x) => x * weight)
  })

const centered = (v: Vector, p: FeatureBank): number[] =>
  v.map((x, i) => (x - (p.feature_mean[i] ?? 0)) / (p.feature_scale[i] ?? 1))

const subtract = (v: Vector, b: Matrix): number[] => {
  const coefficients = b.map((row) => dot(v, row))
  return v.map(
    (x, i) => x - b.reduce((sum, row, j) => sum + (coefficients[j] ?? 0) * (row[i] ?? 0), 0),
  )
}

const referenceNorms = new WeakMap<Matrix, number[]>()

function nearest(x: Vector, references: Matrix): number {
  let norms = referenceNorms.get(references)
  if (!norms) {
    norms = references.map((r) => dot(r, r))
    referenceNorms.set(references, norms)
  }
  const xx = dot(x, x)
  return mean(
    references
      .map((r, i) => Math.max(0, xx + (norms[i] ?? 0) - 2 * dot(x, r)))
      .sort((a, b) => a - b)
      .slice(0, 7),
  )
}

function baseline(b: Matrix, bank: SharedDetector['ranker']['bank']): number[] {
  const h = bank.hellinger
  const o = bank.ordered_blocks
  const hUnit = norm(subtract(centered(b[0] ?? [], h), h.nuisance_basis))
  const marginal = h.centroids.map((row) => dot(hUnit, row))
  const oCentered = centered(b[1] ?? [], o)
  const raw = norm(oCentered)
  const projected = norm(subtract(oCentered, o.nuisance_basis))
  const templates = o.centroids.map((_, i) =>
    Math.max(...o.environment_centroids.map((rows) => dot(raw, rows[i] ?? []))),
  )
  const nuisance = o.centroids.map((row) => dot(projected, row))
  const tz = zScore(templates)
  const nz = zScore(nuisance)
  const ordered = zScore(tz.map((v, i) => 0.5 * v + 0.5 * (nz[i] ?? 0)))
  const mz = zScore(marginal)
  return mz.map((v, i) => 0.5 * v + 0.5 * (ordered[i] ?? 0))
}

export function supportsSharedDetector(
  builtAt: string,
  models: readonly DubiasBankModelMeta[],
  artifact: SharedDetector,
): boolean {
  return (
    artifact.schema === 'shared-detector-v2' &&
    builtAt === artifact.bank_built_at &&
    models.length === artifact.model_ids.length &&
    models.every(
      (m, i) => m.id === artifact.model_ids[i] && m.response_count === artifact.response_counts[i],
    )
  )
}

export function rankingTemperature(artifact: SharedDetector): number | undefined {
  const head = artifact.calibration
  if (!artifact.rerank) return head?.tau
  return artifact.rerank_version === 2 ? head?.transition_tau : head?.rerank_tau
}

export function calibrateRanking(ranking: Vector, artifact: SharedDetector): number[] | null {
  const head = artifact.calibration
  const binding = head?.binding
  const tau = rankingTemperature(artifact)
  if (
    tau === undefined ||
    !head ||
    !binding ||
    head.schema !== 'shared-confidence-v2' ||
    head.method !== 'ranking-temperature' ||
    !Number.isFinite(tau) ||
    tau < 0.001 ||
    tau > 1000 ||
    binding.base_sha256 !== artifact.base_sha256 ||
    binding.reference_sha256 !== artifact.source_reference_sha256 ||
    binding.model_ids.length !== ranking.length ||
    ranking.length !== artifact.model_ids.length ||
    !ranking.every(Number.isFinite) ||
    !binding.model_ids.every((id, i) => id === artifact.model_ids[i])
  ) {
    return null
  }
  const logits = ranking.map((score) => tau * score)
  const maximum = Math.max(...logits)
  const weights = logits.map((value) => Math.exp(value - maximum))
  const sum = weights.reduce((a, b) => a + b, 0)
  return weights.map((value) => value / sum)
}

export function baseRanking(numbers: Matrix, a: SharedDetector['ranker']): number[] {
  const full = numbers.map(blocks)
  const ax = full.map((b) => transform(b, a.full_params))
  const lda = numbers.map((n) => {
    const x = transform(blocks(n.slice(0, 128)), a.head_params)
    return zScore(a.lda_weights.map((row, i) => dot(row, x) + (a.lda_bias[i] ?? 0)))
  })
  const l = zScore(columnMean(lda))
  const near = zScore(a.references.map((ref) => median(ax.map((x) => -nearest(x, ref)))))
  const base = zScore(columnMean(full.map((b) => baseline(b, a.bank))))
  const frequency = zScore(l.map((x, i) => 0.5 * x + 0.25 * (near[i] ?? 0) + 0.25 * (base[i] ?? 0)))
  const positional = zScore(
    columnMean(numbers.map((n) => zScore(positionalDecision(n, a.positional)))),
  )
  const ranking = frequency.map(
    (x, i) => a.blend.frequency * x + a.blend.positional * (positional[i] ?? 0),
  )
  if (!ranking.every(Number.isFinite)) {
    throw new Error('Ranking calculation produced non-finite values')
  }
  return ranking
}

export function rankSharedNumbers(numbers: Matrix, artifact: SharedDetector): number[] {
  const scores = baseRanking(numbers, artifact.ranker)
  return artifact.rerank
    ? rerank(scores, numbers, artifact.rerank, artifact.rerank_version ?? 1)
    : scores
}

function nearbyPairShare(numbers: Vector): number {
  let close = 0
  let pairs = 0
  for (let lag = 1; lag <= 3; lag += 1) {
    for (let i = lag; i < numbers.length; i += 1) {
      if (Math.abs((numbers[i] ?? 0) - (numbers[i - lag] ?? 0)) <= 20) close += 1
      pairs += 1
    }
  }
  return pairs > 0 ? close / pairs : 1
}

export function inspectSequenceShape(numbers: Matrix, hasRerank: boolean): SequenceShapeReport {
  const shapes = numbers.map((n) => {
    const m = mean(n)
    const variance = mean(n.map((x) => (x - m) ** 2))
    const steps = n.slice(1).map((x, i) => x - (n[i] ?? 0))
    const auto =
      variance > 0
        ? mean(steps.map((_, i) => ((n[i + 1] ?? 0) - m) * ((n[i] ?? 0) - m))) / variance
        : 1
    const smallStep = mean(steps.map((d) => (Math.abs(d) <= 20 ? 1 : 0)))
    return { auto, smallStep }
  })
  const autocorrelation = median(shapes.map((s) => s.auto))
  const smallStepShare = median(shapes.map((s) => s.smallStep))
  const nearby = median(numbers.map(nearbyPairShare))
  const nearbyLimit = hasRerank
    ? SEQUENCE_LIMITS.rerankNearbyShare
    : SEQUENCE_LIMITS.nearbyPairShare
  const modelLike =
    autocorrelation <= SEQUENCE_LIMITS.autocorrelation ||
    smallStepShare <= SEQUENCE_LIMITS.smallStepShare ||
    nearby <= nearbyLimit
  return {
    autocorrelation: Math.round(autocorrelation * 10000) / 10000,
    smallStepShare: Math.round(smallStepShare * 10000) / 10000,
    nearbyPairShare: Math.round(nearby * 10000) / 10000,
    modelLike,
    looksLikePrng: !modelLike,
  }
}

export type SharedScoreOutput = {
  readonly decision: 'scored' | 'not_model' | 'unscorable'
  readonly sequenceShape: SequenceShapeReport | null
  readonly candidates: readonly FingerprintCandidate[]
  readonly usedOutputs: number
}

export function scoreSharedOutputs(
  outputs: readonly { readonly text: string; readonly expectedCount: number }[],
  models: readonly DubiasBankModelMeta[],
  builtAt: string,
  artifact: SharedDetector,
): SharedScoreOutput {
  if (!supportsSharedDetector(builtAt, models, artifact)) {
    throw new Error('Dubias manifest metadata does not match the loaded detector binary')
  }
  const parsed = outputs.map((o) => parseNumbers(o.text))
  const scored = parsed.map((numbers, i) =>
    requestedNumbers(numbers, outputs[i]?.expectedCount ?? 0),
  )
  const acceptedFlags = outputs.map((o, i) => {
    const minimum = Math.max(80, Math.ceil((o.expectedCount || 0) * 0.55))
    return (parsed[i]?.length ?? 0) >= minimum
  })
  const acceptedSequences = scored.filter((_, i) => acceptedFlags[i])
  const usedOutputs = acceptedSequences.length
  const sequenceShape =
    usedOutputs > 0 ? inspectSequenceShape(acceptedSequences, Boolean(artifact.rerank)) : null

  if (usedOutputs < 3) {
    return {
      decision: 'unscorable',
      sequenceShape,
      candidates: [],
      usedOutputs,
    }
  }
  if (!sequenceShape?.modelLike) {
    return {
      decision: 'not_model',
      sequenceShape,
      candidates: [],
      usedOutputs,
    }
  }

  let ranking: number[]
  let probabilities: number[] | null

  if (acceptedSequences.length === 3) {
    ranking = rankSharedNumbers(acceptedSequences, artifact)
    probabilities = calibrateRanking(ranking, artifact)
  } else {
    const groupCount = Math.floor(acceptedSequences.length / 3)
    if (groupCount >= 2) {
      const groupRankings: number[][] = []
      const groupProbs: (number[] | null)[] = []
      for (let g = 0; g < groupCount; g += 1) {
        const slice = acceptedSequences.slice(g * 3, g * 3 + 3)
        const r = rankSharedNumbers(slice, artifact)
        groupRankings.push(r)
        groupProbs.push(calibrateRanking(r, artifact))
      }
      ranking = artifact.model_ids.map((_, i) => mean(groupRankings.map((row) => row[i] ?? 0)))
      if (groupProbs.every((p): p is number[] => p !== null)) {
        const logSums = artifact.model_ids.map((_, i) =>
          groupProbs.reduce((sum, p) => sum + Math.log(Math.max(p[i] ?? 0, 1e-12)), 0),
        )
        const maxLog = Math.max(...logSums)
        const weights = logSums.map((val) => Math.exp(val - maxLog))
        const total = weights.reduce((a, b) => a + b, 0) || 1
        probabilities = weights.map((w) => w / total)
      } else {
        probabilities = calibrateRanking(ranking, artifact)
      }
    } else {
      ranking = baseRanking(acceptedSequences, artifact.ranker)
      probabilities = calibrateRanking(ranking, artifact)
    }
  }

  const order = artifact.model_ids
    .map((_, i) => i)
    .sort((a, b) => {
      if (probabilities) {
        const diff = (probabilities[b] ?? 0) - (probabilities[a] ?? 0)
        if (Math.abs(diff) > 1e-12) return diff
      }
      return (ranking[b] ?? 0) - (ranking[a] ?? 0)
    })

  const candidates: FingerprintCandidate[] = order.map((i) => {
    const meta = models[i]
    return {
      model: artifact.model_ids[i] ?? '',
      displayName: meta?.display_name ?? artifact.model_ids[i] ?? '',
      family: meta?.family ?? 'other',
      familyName: meta?.family_name ?? 'Other',
      score: Math.round((ranking[i] ?? 0) * 10000) / 10000,
      probability: probabilities ? (probabilities[i] ?? null) : null,
    }
  })

  return {
    decision: 'scored',
    sequenceShape,
    candidates,
    usedOutputs,
  }
}
