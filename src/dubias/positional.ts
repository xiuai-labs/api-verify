import { countNumbers, hellingerFeature, orderedBlockFeature } from './fingerprint-core.ts'

export const POSITIONAL_WEIGHTS = [0.6, 0.15, 0.125, 0.125] as const
const CENTRES = Array.from({ length: 24 }, (_, i) => 1 + (i * 354) / 23)
const LAGS = [1, 2, 3, 5, 8, 13, 21, 34] as const

export type PositionalHead = {
  readonly params: readonly {
    readonly mean: readonly number[]
    readonly scale: readonly number[]
  }[]
  readonly weights: readonly (readonly number[])[]
  readonly bias: readonly number[]
}

const mean = (values: readonly number[]): number =>
  values.reduce((sum, x) => sum + x, 0) / values.length

function fraction(length: number, test: (i: number) => boolean): number {
  let hits = 0
  for (let i = 0; i < length; i += 1) {
    if (test(i)) hits += 1
  }
  return hits / length
}

function positionKernel(x: readonly number[]): number[] {
  const n = x.length
  const out = Array<number>(34 * 3).fill(0)
  x.forEach((value, position) => {
    const t = ((position + 0.5) * 2) / n - 1
    const basis = [t, 0.5 * (3 * t * t - 1), 0.5 * (5 * t ** 3 - 3 * t)]
    const features = [
      ...CENTRES.map((centre) => Math.exp(-0.5 * ((value - centre) / 20) ** 2)),
      ...Array.from({ length: 10 }, (_, digit) => (digit === value % 10 ? 1 : 0)),
    ]
    features.forEach((weight, k) => {
      basis.forEach((b, j) => {
        const idx = k * 3 + j
        out[idx] = (out[idx] ?? 0) + (weight * b) / n
      })
    })
  })
  return out
}

function centredTransitions(symbols: readonly number[], bins: number): number[] {
  const joint = Array<number>(bins * bins).fill(0.5)
  const total = symbols.length - 1 + 0.5 * bins * bins
  for (let i = 1; i < symbols.length; i += 1) {
    const prev = symbols[i - 1] ?? 0
    const curr = symbols[i] ?? 0
    const idx = prev * bins + curr
    joint[idx] = (joint[idx] ?? 0.5) + 1
  }
  for (let i = 0; i < joint.length; i += 1) {
    joint[i] = (joint[i] ?? 0) / total
  }
  const rows = Array.from({ length: bins }, (_, a) =>
    joint.slice(a * bins, a * bins + bins).reduce((s, v) => s + v, 0),
  )
  const columns = Array.from({ length: bins }, (_, b) =>
    rows.reduce((s, _, a) => s + (joint[a * bins + b] ?? 0), 0),
  )
  return joint.map(
    (value, i) => value - (rows[Math.floor(i / bins)] ?? 0) * (columns[i % bins] ?? 0),
  )
}

function sequenceFeatures(x: readonly number[]): number[] {
  const n = x.length
  const m = mean(x)
  const sd = Math.max(Math.sqrt(mean(x.map((v) => (v - m) ** 2))), 1)
  const s = x.map((v) => (v - m) / sd)
  const out: number[] = []
  for (const lag of LAGS) {
    const count = n - lag
    const d = Array.from({ length: count }, (_, i) => (x[i + lag] ?? 0) - (x[i] ?? 0))
    out.push(
      mean(d.map((_, i) => (s[i + lag] ?? 0) * (s[i] ?? 0))),
      mean(d.map(Math.abs)) / 355,
      fraction(count, (i) => (d[i] ?? 0) > 0),
      fraction(count, (i) => (d[i] ?? 0) === 0),
      fraction(count, (i) => Math.abs(d[i] ?? 0) <= 5),
      fraction(count, (i) => Math.abs(d[i] ?? 0) <= 20),
    )
  }
  out.push(
    ...centredTransitions(
      x.map((v) => Math.min(7, Math.floor(((v - 1) * 8) / 355))),
      8,
    ),
  )
  out.push(
    ...centredTransitions(
      x.map((v) => v % 10),
      10,
    ),
  )
  const difference = Array.from({ length: n - 1 }, (_, i) => (x[i + 1] ?? 0) - (x[i] ?? 0))
  const zStep = Array.from({ length: n - 1 }, (_, i) => Math.abs((s[i + 1] ?? 0) - (s[i] ?? 0)))
  out.push(
    fraction(n - 2, (i) => Math.sign(difference[i + 1] ?? 0) === Math.sign(difference[i] ?? 0)),
    fraction(n - 2, (i) => (difference[i + 1] ?? 0) === (difference[i] ?? 0)),
    fraction(n - 1, (i) => (x[i] ?? 0) % 10 === (x[i + 1] ?? 0) % 10),
    fraction(n - 1, (i) => (zStep[i] ?? 0) > 1),
    fraction(n - 1, (i) => (zStep[i] ?? 0) > 2),
  )
  const buckets = x.map((v) => Math.min(15, Math.floor(((v - 1) * 16) / 355)))
  for (const width of [4, 8, 16]) {
    let sum = 0
    for (let i = 0; i + width <= n; i += 1) {
      sum += new Set(buckets.slice(i, i + width)).size / width
    }
    out.push(sum / (n - width + 1))
  }
  return out
}

export function positionalFeatures(numbers: readonly number[]): number[][] {
  return [
    hellingerFeature(countNumbers(numbers)),
    orderedBlockFeature(numbers),
    positionKernel(numbers),
    sequenceFeatures(numbers),
  ]
}

export function positionalDecision(numbers: readonly number[], head: PositionalHead): number[] {
  const parts = positionalFeatures(numbers)
  const x = parts.flatMap((block, j) => {
    const p = head.params[j]
    if (!p) return []
    const scaled = block.map((v, i) => (v - (p.mean[i] ?? 0)) / (p.scale[i] ?? 1))
    const length = Math.max(Math.sqrt(scaled.reduce((sum, v) => sum + v * v, 0)), 1e-12)
    const weight = Math.sqrt(POSITIONAL_WEIGHTS[j] ?? 0)
    return scaled.map((v) => (v / length) * weight)
  })
  return head.weights.map((row, k) =>
    row.reduce((sum, w, i) => sum + w * (x[i] ?? 0), head.bias[k] ?? 0),
  )
}
