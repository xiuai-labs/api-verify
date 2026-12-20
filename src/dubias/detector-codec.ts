import type { PositionalHead } from './positional.ts'

export type Vector = readonly number[]
export type Matrix = readonly Vector[]
export type Preprocessing = readonly { readonly mean: Vector; readonly scale: Vector }[]
export type FeatureBank = {
  readonly feature_mean: Vector
  readonly feature_scale: Vector
  readonly nuisance_basis: Matrix
  readonly centroids: Matrix
}

export type SharedDetector = {
  readonly schema: 'shared-detector-v2'
  readonly source_run: string
  readonly base_sha256: string
  readonly source_reference_sha256: string
  readonly bank_built_at: string
  readonly model_ids: readonly string[]
  readonly response_counts: readonly number[]
  readonly rerank?: Matrix
  readonly rerank_version?: 1 | 2
  readonly calibration_sha256?: string | null
  readonly calibration?: null | {
    readonly schema: 'shared-confidence-v2'
    readonly method: 'ranking-temperature'
    readonly tau: number
    readonly rerank_tau?: number
    readonly transition_tau?: number
    readonly binding: {
      readonly base_sha256: string
      readonly reference_sha256: string
      readonly model_ids: readonly string[]
    }
    readonly calibration_run: string
  }
  readonly ranker: {
    readonly head_params: Preprocessing
    readonly full_params: Preprocessing
    readonly lda_weights: Matrix
    readonly lda_bias: Vector
    readonly references: readonly Matrix[]
    readonly bank: {
      readonly hellinger: FeatureBank
      readonly ordered_blocks: FeatureBank & { readonly environment_centroids: readonly Matrix[] }
    }
    readonly blend: { readonly frequency: number; readonly positional: number }
    readonly positional: PositionalHead
  }
}

export type DubiasBankModelMeta = {
  readonly id: string
  readonly display_name: string
  readonly family: string
  readonly family_name: string
  readonly response_count: number
}

export type DubiasManifest = {
  readonly schema: 'xiuai-dubias-manifest-v1'
  readonly upstream: {
    readonly name: string
    readonly repository: string
    readonly license: string
    readonly reference_site: string
  }
  readonly detector: {
    readonly schema: string
    readonly source_run: string
    readonly bank_built_at: string
    readonly base_sha256: string
    readonly source_reference_sha256: string
    readonly detector_sha256: string
    readonly raw_bytes: number
    readonly gzip_bytes: number
    readonly rerank_version: number
    readonly calibration_schema: string | null
    readonly calibration_run: string | null
    readonly model_count: number
  }
  readonly tokenizer: {
    readonly schema: string
    readonly generated_at: string
    readonly classes: number
    readonly probes: number
    readonly bank_sha256: string
    readonly archive_manifest_sha256: string | null
  }
  readonly models: readonly DubiasBankModelMeta[]
}

export function decodeDetector(data: Uint8Array): SharedDetector {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength)
  const headerLength = view.getUint32(0, true)
  const start = Math.ceil((4 + headerLength) / 4) * 4
  const count = (data.length - start) / 4
  const raw = new Uint8Array(count * 4)
  for (let i = 0; i < count; i += 1) {
    for (let b = 0; b < 4; b += 1) {
      raw[i * 4 + b] = data[start + b * count + i] ?? 0
    }
  }
  const little = new DataView(raw.buffer)
  const floats = new Float32Array(count)
  for (let i = 0; i < count; i += 1) {
    floats[i] = little.getFloat32(i * 4, true)
  }
  const headerJson = new TextDecoder().decode(data.subarray(4, 4 + headerLength))
  return JSON.parse(headerJson, (_, value: unknown) => {
    if (
      value &&
      typeof value === 'object' &&
      '$f32' in value &&
      'n' in value &&
      typeof (value as { $f32: unknown }).$f32 === 'number' &&
      typeof (value as { n: unknown }).n === 'number'
    ) {
      const ref = value as { $f32: number; n: number }
      return Array.from(floats.subarray(ref.$f32, ref.$f32 + ref.n))
    }
    return value
  }) as SharedDetector
}

export async function gunzipBytes(compressed: Uint8Array): Promise<Uint8Array> {
  const isGzip = compressed.length >= 2 && compressed[0] === 0x1f && compressed[1] === 0x8b
  if (!isGzip) return compressed
  const stream = new Blob([compressed as BlobPart])
    .stream()
    .pipeThrough(new DecompressionStream('gzip'))
  const buffer = await new Response(stream).arrayBuffer()
  return new Uint8Array(buffer)
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes as BufferSource)
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

export async function decodeCompressedDetector(
  compressed: Uint8Array,
  expectedSha256?: string,
): Promise<{ readonly detector: SharedDetector; readonly sha256: string }> {
  const raw = await gunzipBytes(compressed)
  const actualSha256 = await sha256Hex(raw)
  if (expectedSha256 && actualSha256 !== expectedSha256) {
    throw new Error(
      `Dubias detector SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha256}`,
    )
  }
  return { detector: decodeDetector(raw), sha256: actualSha256 }
}
