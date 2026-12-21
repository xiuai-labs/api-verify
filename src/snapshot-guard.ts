import {
  ATTESTATION_SCHEMA,
  computeAttestationSnapshotSha256,
  isValidAttestationSnapshot,
  sealAttestationSnapshot,
} from './attestation.ts'
import type { DubiasManifest } from './dubias/index.ts'
import { extractBaselineMeta } from './layer3-fingerprint.ts'
import type {
  ApiProtocol,
  AttestationModelRecord,
  DubiasBaselineMeta,
  PublicAttestationSnapshot,
} from './types.ts'

export const SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS = 5
export const SNAPSHOT_SHRINK_MIN_RATIO = 0.5
export const SNAPSHOT_SHRINK_OVERRIDE_HEADER = 'X-Allow-Snapshot-Shrink'
export const SNAPSHOT_EXPECTED_SHA256_HEADER = 'X-Expected-Snapshot-Sha256'
const MAX_MERGE_CONFLICT_ATTEMPTS = 3
const BASELINE_IDENTITY_FIELDS = [
  'detectorSchema',
  'sourceRun',
  'detectorSha256',
  'baseSha256',
  'tokenizerBankSha256',
] as const

class SnapshotConflictError extends Error {
  readonly code = 'snapshot_conflict'
  readonly status = 409

  constructor(message: string) {
    super(message)
    this.name = 'SnapshotConflictError'
  }
}

function normalizeEndpoint(endpoint: string): string {
  return endpoint.trim().replace(/\/+$/u, '')
}

function findBaselineIdentityMismatches(
  existing: DubiasBaselineMeta,
  target: DubiasBaselineMeta,
): readonly string[] {
  const mismatches: string[] = []
  for (const field of BASELINE_IDENTITY_FIELDS) {
    const left = typeof existing[field] === 'string' ? existing[field].trim() : ''
    const right = typeof target[field] === 'string' ? target[field].trim() : ''
    if (!left || !right || left !== right) {
      mismatches.push(`${field}: existing="${left || 'missing'}" vs target="${right || 'missing'}"`)
    }
  }
  return mismatches
}
export const SUPPORTED_ATTESTATION_PROTOCOLS: readonly ApiProtocol[] = [
  'anthropic',
  'openai-responses',
  'openai-chat',
  'gemini',
]

const SUPPORTED_ATTESTATION_PROTOCOL_SET: ReadonlySet<string> = new Set(
  SUPPORTED_ATTESTATION_PROTOCOLS,
)

let lastCacheBustTimestampMs = 0

function nextCacheBustTimestampMs(): number {
  const now = Date.now()
  lastCacheBustTimestampMs = now > lastCacheBustTimestampMs ? now : lastCacheBustTimestampMs + 1
  return lastCacheBustTimestampMs
}

export function buildUncachedSnapshotUrl(publishUrl: string, timestampMs?: number): string {
  const ts = timestampMs ?? nextCacheBustTimestampMs()
  try {
    const url = new URL(publishUrl)
    url.searchParams.set('_ts', String(ts))
    return url.toString()
  } catch {
    const separator = publishUrl.includes('?') ? '&' : '?'
    return `${publishUrl}${separator}_ts=${ts}`
  }
}

export function parseAttestationTargets(
  raw: string,
): readonly { readonly protocol: ApiProtocol; readonly model: string }[] {
  if (/[\r\n]/u.test(raw)) {
    throw new Error('Invalid --targets value: must be a single comma-separated line.')
  }
  const entries = raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
  if (entries.length === 0) {
    throw new Error('No valid protocol:model entries parsed from --targets.')
  }
  const parsed: { readonly protocol: ApiProtocol; readonly model: string }[] = []
  const seen = new Set<string>()
  for (const entry of entries) {
    const colonIndex = entry.indexOf(':')
    if (colonIndex <= 0) {
      throw new Error(
        `Invalid --targets entry "${entry}": expected "<protocol>:<model>" with a valid protocol prefix (${SUPPORTED_ATTESTATION_PROTOCOLS.join(', ')}).`,
      )
    }
    const protocol = entry.slice(0, colonIndex).trim()
    const model = entry.slice(colonIndex + 1).trim()
    if (!SUPPORTED_ATTESTATION_PROTOCOL_SET.has(protocol)) {
      throw new Error(
        `Invalid protocol "${protocol}" in --targets entry "${entry}". Supported protocols: ${SUPPORTED_ATTESTATION_PROTOCOLS.join(', ')}.`,
      )
    }
    if (!model) {
      throw new Error(`Invalid --targets entry "${entry}": model ID cannot be empty.`)
    }
    const key = `${protocol}:${model}`
    if (seen.has(key)) {
      throw new Error(`Duplicate target "${key}" in --targets.`)
    }
    seen.add(key)
    parsed.push({ protocol: protocol as ApiProtocol, model })
  }
  return parsed
}

export type AbortedAttestationModel = {
  readonly model: string
  readonly protocol: ApiProtocol
  readonly tracks: readonly string[]
}

export type PublishQualityGuardResult = {
  readonly allowed: boolean
  readonly abortedCount: number
  readonly abortedModels: readonly AbortedAttestationModel[]
  readonly diagnostic: string
}

export type CronPublishMode = 'dry-run' | 'full-publish' | 'merge-existing' | 'partial-overwrite'

export type CronPublishConfigInput = {
  readonly hasTargets: boolean
  readonly syncCatalog: boolean
  readonly publishUrl: string
  readonly writeToken: string
  readonly noPublish: boolean
  readonly mergeExisting: boolean
  readonly allowPartialOverwrite: boolean
}

export type CronPublishConfigValidation =
  | { readonly ok: true; readonly mode: CronPublishMode }
  | { readonly ok: false; readonly reason: string }

export type SnapshotShrinkGuardResult = {
  readonly allowed: boolean
  readonly existingCount: number
  readonly incomingCount: number
  readonly minRequiredCount: number
  readonly overridden: boolean
  readonly diagnostic: string
}

export type ExistingSnapshotFetchResult =
  | { readonly state: 'not_found'; readonly httpStatus: 404 }
  | { readonly state: 'pending_or_empty'; readonly httpStatus: 200; readonly recordCount: number }
  | {
      readonly state: 'live'
      readonly httpStatus: 200
      readonly snapshot: PublicAttestationSnapshot
    }
  | {
      readonly state: 'error'
      readonly httpStatus: number | null
      readonly reason: string
    }

export type ResumeSnapshotValidationResult =
  | {
      readonly ok: true
      readonly records: ReadonlyMap<string, AttestationModelRecord>
    }
  | {
      readonly ok: false
      readonly reason: string
    }

export async function validateResumeAttestationSnapshot(
  parsed: unknown,
  options: {
    readonly endpoint: string
    readonly manifest?: DubiasManifest
    readonly expectedBaseline?: DubiasBaselineMeta
  },
): Promise<ResumeSnapshotValidationResult> {
  if (
    !isValidAttestationSnapshot(parsed) ||
    parsed.status !== 'live' ||
    parsed.records.length === 0
  ) {
    return {
      ok: false,
      reason: 'Local resume snapshot is not a valid live attestation snapshot.',
    }
  }
  const expectedSha256 = (parsed.snapshotSha256 ?? '').trim().toLowerCase()
  if (!/^[0-9a-f]{64}$/u.test(expectedSha256)) {
    return {
      ok: false,
      reason: 'Local resume snapshot has malformed snapshotSha256.',
    }
  }
  const computedSha256 = await computeAttestationSnapshotSha256(parsed)
  if (computedSha256 !== expectedSha256) {
    return {
      ok: false,
      reason: `Local resume snapshot snapshotSha256 mismatch: expected ${expectedSha256}, computed ${computedSha256}.`,
    }
  }
  const existingEndpoint = normalizeEndpoint(parsed.endpoint)
  const targetEndpoint = normalizeEndpoint(options.endpoint)
  if (!existingEndpoint || !targetEndpoint || existingEndpoint !== targetEndpoint) {
    return {
      ok: false,
      reason: `Local resume snapshot endpoint mismatch: existing="${parsed.endpoint}", target="${options.endpoint}".`,
    }
  }
  const targetBaseline = options.manifest
    ? extractBaselineMeta(options.manifest)
    : options.expectedBaseline
  if (targetBaseline) {
    const baselineMismatches = findBaselineIdentityMismatches(parsed.dubiasBaseline, targetBaseline)
    if (baselineMismatches.length > 0) {
      return {
        ok: false,
        reason: `Local resume snapshot dubiasBaseline mismatch (${baselineMismatches.join('; ')}).`,
      }
    }
  }
  const duplicates = findDuplicateRecordKeys(parsed.records)
  if (duplicates.length > 0) {
    return {
      ok: false,
      reason: `Local resume snapshot contains duplicate record key(s): ${duplicates.join(', ')}.`,
    }
  }
  const records = new Map<string, AttestationModelRecord>()
  for (const record of parsed.records) {
    records.set(recordKey(record), record)
  }
  return { ok: true, records }
}

function recordKey(record: Pick<AttestationModelRecord, 'protocol' | 'model'>): string {
  return `${record.protocol.trim()}:${record.model.trim()}`
}

export function findDuplicateRecordKeys(
  records: readonly Pick<AttestationModelRecord, 'protocol' | 'model'>[],
): readonly string[] {
  const seen = new Set<string>()
  const duplicates = new Set<string>()
  for (const record of records) {
    const key = recordKey(record)
    if (seen.has(key)) duplicates.add(key)
    else seen.add(key)
  }
  return [...duplicates]
}

export function countUniqueRecordKeys(
  records: readonly Pick<AttestationModelRecord, 'protocol' | 'model'>[],
): number {
  const keys = new Set<string>()
  for (const record of records) {
    const protocol = record.protocol.trim()
    const model = record.model.trim()
    if (!protocol || !model) continue
    keys.add(`${protocol}:${model}`)
  }
  return keys.size
}

export function collectAbortedAttestationModels(
  records: readonly AttestationModelRecord[],
): readonly AbortedAttestationModel[] {
  const aborted: AbortedAttestationModel[] = []
  for (const record of records) {
    const tracks: string[] = []
    if (record.overallStatus === 'aborted') {
      tracks.push(`overall:${record.clientTrack ?? 'standard-api'}`)
    }
    if (record.tracks?.['claude-code']?.overallStatus === 'aborted') {
      tracks.push('claude-code')
    }
    if (record.tracks?.['standard-api']?.overallStatus === 'aborted') {
      tracks.push('standard-api')
    }
    if (tracks.length > 0) {
      aborted.push({
        model: record.model,
        protocol: record.protocol,
        tracks: [...new Set(tracks)],
      })
    }
  }
  return aborted
}

export function evaluatePublishQualityGuard(
  records: readonly AttestationModelRecord[],
  options: { readonly allowAbortedPublish?: boolean } = {},
): PublishQualityGuardResult {
  const abortedModels = collectAbortedAttestationModels(records)
  const abortedCount = abortedModels.length
  const allowAbortedPublish = Boolean(options.allowAbortedPublish)
  const allowed = abortedCount === 0 || allowAbortedPublish
  const modelList = abortedModels
    .map((entry) => `${entry.model} (${entry.tracks.join(', ')})`)
    .join('; ')
  const diagnostic =
    abortedCount === 0
      ? 'Publish quality guard passed: 0 aborted model(s).'
      : allowed
        ? `Publish quality guard override (--allow-aborted-publish): proceeding with ${abortedCount} aborted model(s): ${modelList}.`
        : `Publish blocked by quality guard: ${abortedCount} aborted model(s) detected [${modelList}]. Refusing to overwrite live KV snapshot (pass --allow-aborted-publish to override).`
  return {
    allowed,
    abortedCount,
    abortedModels,
    diagnostic,
  }
}

export function validateCronPublishConfig(
  input: CronPublishConfigInput,
): CronPublishConfigValidation {
  if (input.hasTargets && input.syncCatalog) {
    return {
      ok: false,
      reason: 'Conflicting flags: --targets cannot be combined with --sync-catalog.',
    }
  }
  if (input.noPublish && input.mergeExisting) {
    return {
      ok: false,
      reason: 'Conflicting flags: --no-publish cannot be combined with --merge-existing.',
    }
  }
  if (input.noPublish && input.allowPartialOverwrite) {
    return {
      ok: false,
      reason: 'Conflicting flags: --no-publish cannot be combined with --allow-partial-overwrite.',
    }
  }
  if (input.mergeExisting && input.allowPartialOverwrite) {
    return {
      ok: false,
      reason:
        'Conflicting flags: --merge-existing cannot be combined with --allow-partial-overwrite.',
    }
  }
  if (input.mergeExisting && !input.hasTargets) {
    return {
      ok: false,
      reason: '--merge-existing requires explicit --targets.',
    }
  }
  if (input.noPublish) {
    return { ok: true, mode: 'dry-run' }
  }
  if (input.mergeExisting) {
    if (!input.publishUrl) {
      return {
        ok: false,
        reason: '--merge-existing requires --publish-url or ATTESTATION_PUBLISH_URL.',
      }
    }
    if (!input.writeToken) {
      return {
        ok: false,
        reason: '--merge-existing requires ATTESTATION_WRITE_TOKEN.',
      }
    }
    return { ok: true, mode: 'merge-existing' }
  }
  if (input.hasTargets) {
    if (!input.publishUrl) {
      return { ok: true, mode: 'dry-run' }
    }
    if (!input.allowPartialOverwrite) {
      return {
        ok: false,
        reason:
          'Refusing to overwrite live attestation snapshot with partial --targets run. Pass --no-publish for dry-run verification, --merge-existing to safely merge into the live snapshot, or --allow-partial-overwrite to explicitly permit partial overwrite.',
      }
    }
    return { ok: true, mode: 'partial-overwrite' }
  }
  if (!input.publishUrl) {
    return { ok: true, mode: 'dry-run' }
  }
  return { ok: true, mode: 'full-publish' }
}

export function mergeAttestationRecords(
  existingRecords: readonly AttestationModelRecord[],
  incomingRecords: readonly AttestationModelRecord[],
): readonly AttestationModelRecord[] {
  const incomingByKey = new Map<string, AttestationModelRecord>()
  for (const record of incomingRecords) {
    incomingByKey.set(recordKey(record), record)
  }

  const existingKeys = new Set<string>()
  const merged: AttestationModelRecord[] = []
  for (const record of existingRecords) {
    const key = recordKey(record)
    if (existingKeys.has(key)) continue
    existingKeys.add(key)
    const replacement = incomingByKey.get(key)
    merged.push(replacement ?? record)
  }

  const appendedKeys = new Set<string>()
  for (const record of incomingRecords) {
    const key = recordKey(record)
    if (existingKeys.has(key) || appendedKeys.has(key)) continue
    appendedKeys.add(key)
    merged.push(incomingByKey.get(key) ?? record)
  }
  return merged
}

export async function sealMergedAttestationSnapshot(
  existing: PublicAttestationSnapshot,
  incomingRecords: readonly AttestationModelRecord[],
  options: {
    readonly manifest?: DubiasManifest
    readonly expectedBaseline?: DubiasBaselineMeta
    readonly endpoint?: string
    readonly cadenceHours?: number
    readonly generatedAt?: string
  } = {},
): Promise<PublicAttestationSnapshot> {
  if (
    !isValidAttestationSnapshot(existing) ||
    existing.status !== 'live' ||
    existing.records.length === 0
  ) {
    throw new Error('Cannot merge into an invalid, pending, or empty existing snapshot.')
  }
  if (incomingRecords.length === 0) {
    throw new Error('Cannot merge an empty set of incoming records into the live snapshot.')
  }
  const existingEndpoint = normalizeEndpoint(existing.endpoint)
  const requestedEndpoint = options.endpoint ?? existing.endpoint
  const targetEndpoint = normalizeEndpoint(requestedEndpoint)
  if (!existingEndpoint || !targetEndpoint || existingEndpoint !== targetEndpoint) {
    throw new Error(
      `Cannot merge snapshots across different endpoints: existing="${existing.endpoint}", target="${requestedEndpoint}". Run a full --sync-catalog update to rebuild the snapshot for a new endpoint.`,
    )
  }
  const targetBaseline = options.manifest
    ? extractBaselineMeta(options.manifest)
    : options.expectedBaseline
  if (targetBaseline) {
    const baselineMismatches = findBaselineIdentityMismatches(
      existing.dubiasBaseline,
      targetBaseline,
    )
    if (baselineMismatches.length > 0) {
      throw new Error(
        `Cannot merge snapshots across different dubiasBaseline (${baselineMismatches.join('; ')}). Run a full --sync-catalog update to rebuild the snapshot under the new baseline.`,
      )
    }
  }
  const duplicateIncoming = findDuplicateRecordKeys(incomingRecords)
  if (duplicateIncoming.length > 0) {
    throw new Error(
      `Cannot merge duplicate incoming record key(s): ${duplicateIncoming.join(', ')}.`,
    )
  }
  const existingUniqueCount = countUniqueRecordKeys(existing.records)
  const mergedRecords = mergeAttestationRecords(existing.records, incomingRecords)
  if (countUniqueRecordKeys(mergedRecords) < existingUniqueCount) {
    throw new Error(
      `Merged snapshot invariant failed: merged unique record count (${countUniqueRecordKeys(mergedRecords)}) is smaller than existing (${existingUniqueCount}).`,
    )
  }
  const endpoint = targetEndpoint
  const cadenceHours = options.cadenceHours ?? existing.cadenceHours
  const generatedAt = options.generatedAt ?? new Date().toISOString()
  if (options.manifest) {
    return sealAttestationSnapshot(options.manifest, mergedRecords, {
      endpoint,
      cadenceHours,
      generatedAt,
    })
  }
  const unsigned = {
    schema: ATTESTATION_SCHEMA,
    status: 'live' as const,
    generatedAt,
    cadenceHours,
    endpoint,
    dubiasBaseline: existing.dubiasBaseline,
    records: mergedRecords,
  }
  const snapshotSha256 = await computeAttestationSnapshotSha256(unsigned)
  return { ...unsigned, snapshotSha256 }
}

export function evaluateSnapshotShrinkGuard(
  existingCount: number,
  incomingCount: number,
  options: {
    readonly allowSnapshotShrink?: boolean
    readonly minExistingRecords?: number
    readonly minRatio?: number
  } = {},
): SnapshotShrinkGuardResult {
  const minExistingRecords = options.minExistingRecords ?? SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS
  const minRatio = options.minRatio ?? SNAPSHOT_SHRINK_MIN_RATIO
  const minRequiredCount =
    existingCount >= minExistingRecords ? Math.ceil(existingCount * minRatio) : 0
  const allowSnapshotShrink = Boolean(options.allowSnapshotShrink)

  if (existingCount < minExistingRecords || incomingCount >= minRequiredCount) {
    return {
      allowed: true,
      existingCount,
      incomingCount,
      minRequiredCount,
      overridden: false,
      diagnostic: `Snapshot shrink guard passed: incomingCount=${incomingCount}, existingCount=${existingCount}, minRequiredCount=${minRequiredCount}.`,
    }
  }

  if (allowSnapshotShrink) {
    return {
      allowed: true,
      existingCount,
      incomingCount,
      minRequiredCount,
      overridden: true,
      diagnostic: `Snapshot shrink guard override (--allow-snapshot-shrink): proceeding with incomingCount=${incomingCount} < minRequiredCount=${minRequiredCount} (existingCount=${existingCount}).`,
    }
  }

  return {
    allowed: false,
    existingCount,
    incomingCount,
    minRequiredCount,
    overridden: false,
    diagnostic: `Publish blocked by snapshot shrink guard: existingCount=${existingCount}, incomingCount=${incomingCount}, minRequiredCount=${minRequiredCount}. Refusing to overwrite live snapshot with a drastically smaller record set. Run a full --sync-catalog update, use --targets with --merge-existing for targeted updates, or pass --allow-snapshot-shrink to force overwrite.`,
  }
}

export async function fetchExistingAttestationSnapshot(
  publishUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<ExistingSnapshotFetchResult> {
  let response: Response
  try {
    response = await fetchImpl(buildUncachedSnapshotUrl(publishUrl), {
      method: 'GET',
      headers: { Accept: 'application/json', 'Cache-Control': 'no-cache' },
    })
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    return {
      state: 'error',
      httpStatus: null,
      reason: `Network error fetching existing snapshot: ${detail}`,
    }
  }

  if (response.status === 404) {
    return { state: 'not_found', httpStatus: 404 }
  }
  if (!response.ok) {
    return {
      state: 'error',
      httpStatus: response.status,
      reason: `HTTP ${response.status} fetching existing snapshot`,
    }
  }

  let parsed: unknown
  try {
    const rawText = await response.text()
    parsed = JSON.parse(rawText)
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    return {
      state: 'error',
      httpStatus: 200,
      reason: `Invalid JSON in existing snapshot response: ${detail}`,
    }
  }

  if (!isValidAttestationSnapshot(parsed)) {
    return {
      state: 'error',
      httpStatus: 200,
      reason: 'Existing snapshot response failed attestation schema validation',
    }
  }
  if (parsed.status !== 'live' || parsed.records.length === 0) {
    return {
      state: 'pending_or_empty',
      httpStatus: 200,
      recordCount: parsed.records.length,
    }
  }
  const expectedSha256 = (parsed.snapshotSha256 ?? '').trim().toLowerCase()
  if (!/^[0-9a-f]{64}$/u.test(expectedSha256)) {
    return {
      state: 'error',
      httpStatus: 200,
      reason: 'Existing snapshot response has malformed snapshotSha256',
    }
  }
  const computedSha256 = await computeAttestationSnapshotSha256(parsed)
  if (computedSha256 !== expectedSha256) {
    return {
      state: 'error',
      httpStatus: 200,
      reason: `Existing snapshot snapshotSha256 mismatch: expected ${expectedSha256}, computed ${computedSha256}`,
    }
  }
  return {
    state: 'live',
    httpStatus: 200,
    snapshot: parsed,
  }
}

function parsePublishPutError(
  publishUrl: string,
  status: number,
  rawBody: string,
): { readonly code: string; readonly message: string } {
  try {
    const parsed = JSON.parse(rawBody) as {
      readonly error?: { readonly code?: unknown; readonly message?: unknown } | string
      readonly existingCount?: unknown
      readonly incomingCount?: unknown
      readonly minRequiredCount?: unknown
      readonly expectedSha256?: unknown
      readonly existingSha256?: unknown
    } | null
    if (parsed && typeof parsed === 'object') {
      const code =
        typeof parsed.error === 'object' &&
        parsed.error !== null &&
        typeof parsed.error.code === 'string'
          ? parsed.error.code
          : ''
      const message =
        typeof parsed.error === 'string'
          ? parsed.error
          : typeof parsed.error === 'object' &&
              parsed.error !== null &&
              typeof parsed.error.message === 'string'
            ? parsed.error.message
            : ''
      const details: string[] = []
      if (typeof parsed.existingCount === 'number') {
        details.push(`existingCount=${parsed.existingCount}`)
      }
      if (typeof parsed.incomingCount === 'number') {
        details.push(`incomingCount=${parsed.incomingCount}`)
      }
      if (typeof parsed.minRequiredCount === 'number') {
        details.push(`minRequiredCount=${parsed.minRequiredCount}`)
      }
      if (typeof parsed.expectedSha256 === 'string') {
        details.push(`expectedSha256=${parsed.expectedSha256}`)
      }
      if (typeof parsed.existingSha256 === 'string' || parsed.existingSha256 === null) {
        details.push(`existingSha256=${parsed.existingSha256 ?? 'null'}`)
      }
      if (message || details.length > 0) {
        const codePart = code ? ` ${code}` : ''
        const detailsPart = details.length > 0 ? ` [${details.join(', ')}]` : ''
        return {
          code,
          message: `Publish PUT ${publishUrl} failed (HTTP ${status}${codePart}): ${message || 'Request rejected'}${detailsPart}`,
        }
      }
    }
  } catch {}
  return {
    code: '',
    message: `Publish PUT ${publishUrl} failed (HTTP ${status}): ${rawBody.slice(0, 300)}`,
  }
}

export async function publishAttestationSnapshot(
  publishUrl: string,
  writeToken: string,
  snapshot: PublicAttestationSnapshot,
  fetchImpl: typeof fetch = fetch,
  stdout: (msg: string) => void = (msg) => {
    process.stdout.write(msg)
  },
  options: {
    readonly allowSnapshotShrink?: boolean
    readonly expectedExistingSha256?: string
  } = {},
): Promise<void> {
  const payloadText = `${JSON.stringify(snapshot, null, 2)}\n`
  const headers: Record<string, string> = {
    Authorization: `Bearer ${writeToken}`,
    'Content-Type': 'application/json; charset=utf-8',
  }
  if (options.allowSnapshotShrink) {
    headers[SNAPSHOT_SHRINK_OVERRIDE_HEADER] = '1'
  }
  const expectedSha = options.expectedExistingSha256?.trim().toLowerCase()
  if (expectedSha) {
    headers[SNAPSHOT_EXPECTED_SHA256_HEADER] = expectedSha
  }
  const putResp = await fetchImpl(publishUrl, {
    method: 'PUT',
    headers,
    body: payloadText,
  })
  if (!putResp.ok) {
    const rawBody = await putResp.text()
    const parsedErr = parsePublishPutError(publishUrl, putResp.status, rawBody)
    if (putResp.status === 409 && parsedErr.code === 'snapshot_conflict') {
      throw new SnapshotConflictError(parsedErr.message)
    }
    throw new Error(parsedErr.message)
  }

  const getResp = await fetchImpl(buildUncachedSnapshotUrl(publishUrl), {
    method: 'GET',
    headers: { Accept: 'application/json', 'Cache-Control': 'no-cache' },
  })
  if (!getResp.ok) {
    throw new Error(`Publish readback GET ${publishUrl} failed (HTTP ${getResp.status})`)
  }
  const readback = (await getResp.json()) as unknown
  if (!isValidAttestationSnapshot(readback) || readback.status !== 'live') {
    throw new Error(`Publish readback payload from ${publishUrl} failed schema validation`)
  }
  if (readback.snapshotSha256 !== snapshot.snapshotSha256) {
    throw new Error(
      `Publish readback SHA-256 mismatch: expected ${snapshot.snapshotSha256}, got ${readback.snapshotSha256 ?? 'missing'}`,
    )
  }
  const computedReadbackSha = await computeAttestationSnapshotSha256(readback)
  if (computedReadbackSha !== snapshot.snapshotSha256) {
    throw new Error(
      `Publish readback content SHA-256 mismatch: expected ${snapshot.snapshotSha256}, computed ${computedReadbackSha}`,
    )
  }
  stdout(
    `Published and verified live snapshot at ${publishUrl} (SHA-256: ${snapshot.snapshotSha256})\n`,
  )
}

export async function publishWithQualityGuard(params: {
  readonly orderedRecords: readonly AttestationModelRecord[]
  readonly snapshot: PublicAttestationSnapshot
  readonly publishUrl: string
  readonly writeToken: string
  readonly manifest?: DubiasManifest
  readonly isPartialTargets?: boolean
  readonly noPublish?: boolean
  readonly mergeExisting?: boolean
  readonly allowPartialOverwrite?: boolean
  readonly allowAbortedPublish?: boolean
  readonly allowSnapshotShrink?: boolean
  readonly fetchImpl?: typeof fetch
  readonly stdout?: (msg: string) => void
  readonly stderr?: (msg: string) => void
}): Promise<{
  readonly published: boolean
  readonly exitCode: number
  readonly guard: PublishQualityGuardResult
  readonly shrinkGuard?: SnapshotShrinkGuardResult
  readonly publishedSnapshot?: PublicAttestationSnapshot
  readonly mergedFromExistingCount?: number
}> {
  const stdout =
    params.stdout ??
    ((msg: string) => {
      process.stdout.write(msg)
    })
  const stderr =
    params.stderr ??
    ((msg: string) => {
      process.stderr.write(msg)
    })
  const fetchImpl = params.fetchImpl ?? fetch
  const isPartialTargets = Boolean(params.isPartialTargets)
  const noPublish = Boolean(params.noPublish)
  const mergeExisting = Boolean(params.mergeExisting)
  const allowPartialOverwrite = Boolean(params.allowPartialOverwrite)
  const allowSnapshotShrink = Boolean(params.allowSnapshotShrink)

  const guard = evaluatePublishQualityGuard(params.orderedRecords, {
    allowAbortedPublish: params.allowAbortedPublish,
  })

  if (noPublish && mergeExisting) {
    stderr('Publish blocked: --no-publish cannot be combined with --merge-existing.\n')
    return { published: false, exitCode: 1, guard }
  }
  if (noPublish && allowPartialOverwrite) {
    stderr('Publish blocked: --no-publish cannot be combined with --allow-partial-overwrite.\n')
    return { published: false, exitCode: 1, guard }
  }
  if (mergeExisting && allowPartialOverwrite) {
    stderr('Publish blocked: --merge-existing cannot be combined with --allow-partial-overwrite.\n')
    return { published: false, exitCode: 1, guard }
  }
  if (mergeExisting && !isPartialTargets) {
    stderr('Publish blocked: --merge-existing requires targeted --targets execution.\n')
    return { published: false, exitCode: 1, guard }
  }

  if (!guard.allowed) {
    stderr(`${guard.diagnostic}\n`)
    return { published: false, exitCode: 1, guard }
  }
  if (guard.abortedCount > 0) {
    stderr(`${guard.diagnostic}\n`)
  }

  if (noPublish) {
    stdout('Skipping cloud publish (--no-publish dry-run mode).\n')
    return { published: false, exitCode: 0, guard }
  }

  if (!params.publishUrl) {
    if (mergeExisting) {
      stderr('Publish blocked: --merge-existing requires a publish URL.\n')
      return { published: false, exitCode: 1, guard }
    }
    return { published: false, exitCode: 0, guard }
  }

  if (isPartialTargets && !mergeExisting && !allowPartialOverwrite) {
    stderr(
      'Publish blocked: refusing to overwrite live attestation snapshot with partial --targets run. Pass --no-publish for dry-run verification, --merge-existing to safely merge into the live snapshot, or --allow-partial-overwrite to explicitly permit partial overwrite.\n',
    )
    return { published: false, exitCode: 1, guard }
  }

  if (!params.writeToken) {
    stderr('Skipping cloud publish: ATTESTATION_WRITE_TOKEN is not set.\n')
    return { published: false, exitCode: 1, guard }
  }

  const incomingDuplicates = findDuplicateRecordKeys(
    mergeExisting ? params.orderedRecords : params.snapshot.records,
  )
  if (incomingDuplicates.length > 0) {
    stderr(
      `Publish blocked: duplicate protocol:model record(s) detected [${incomingDuplicates.join(', ')}]. Refusing to publish snapshot with duplicate entries.\n`,
    )
    return { published: false, exitCode: 1, guard }
  }

  if (mergeExisting) {
    if (params.orderedRecords.length === 0) {
      stderr('Publish blocked (--merge-existing): no incoming records to merge.\n')
      return { published: false, exitCode: 1, guard }
    }
    for (let attempt = 1; attempt <= MAX_MERGE_CONFLICT_ATTEMPTS; attempt += 1) {
      const existingFetch = await fetchExistingAttestationSnapshot(params.publishUrl, fetchImpl)
      if (existingFetch.state !== 'live') {
        const detail =
          existingFetch.state === 'not_found'
            ? 'HTTP 404 (no live snapshot found)'
            : existingFetch.state === 'pending_or_empty'
              ? `existing snapshot is not live or has ${existingFetch.recordCount} record(s)`
              : existingFetch.reason
        stderr(
          `Publish blocked (--merge-existing fail-closed): failed to load valid live snapshot from ${params.publishUrl}: ${detail}. Refusing to downgrade into a partial overwrite.\n`,
        )
        return { published: false, exitCode: 1, guard }
      }
      const expectedExistingSha256 = existingFetch.snapshot.snapshotSha256
      if (!expectedExistingSha256) {
        stderr(
          `Publish blocked (--merge-existing fail-closed): existing live snapshot from ${params.publishUrl} is missing snapshotSha256.\n`,
        )
        return { published: false, exitCode: 1, guard }
      }
      const targetSnapshot = await sealMergedAttestationSnapshot(
        existingFetch.snapshot,
        params.orderedRecords,
        {
          manifest: params.manifest,
          expectedBaseline: params.snapshot.dubiasBaseline,
          endpoint: params.snapshot.endpoint,
          cadenceHours: params.snapshot.cadenceHours,
        },
      )
      const existingUniqueCount = countUniqueRecordKeys(existingFetch.snapshot.records)
      const mergedUniqueCount = countUniqueRecordKeys(targetSnapshot.records)
      const shrinkGuard = evaluateSnapshotShrinkGuard(existingUniqueCount, mergedUniqueCount, {
        allowSnapshotShrink,
      })
      try {
        await publishAttestationSnapshot(
          params.publishUrl,
          params.writeToken,
          targetSnapshot,
          fetchImpl,
          stdout,
          { allowSnapshotShrink, expectedExistingSha256 },
        )
        stdout(
          `Merged ${params.orderedRecords.length} targeted record(s) into existing ${existingUniqueCount}-record live snapshot -> ${targetSnapshot.records.length} total record(s).\n`,
        )
        return {
          published: true,
          exitCode: 0,
          guard,
          shrinkGuard,
          publishedSnapshot: targetSnapshot,
          mergedFromExistingCount: existingUniqueCount,
        }
      } catch (error) {
        if (error instanceof SnapshotConflictError && attempt < MAX_MERGE_CONFLICT_ATTEMPTS) {
          stderr(
            `Optimistic lock conflict on merge attempt ${attempt}/${MAX_MERGE_CONFLICT_ATTEMPTS}; refetching latest snapshot and re-merging.\n`,
          )
          continue
        }
        throw error
      }
    }
  }

  const existingFetch = await fetchExistingAttestationSnapshot(params.publishUrl, fetchImpl)
  const targetSnapshot = params.snapshot
  let shrinkGuard: SnapshotShrinkGuardResult | undefined

  if (existingFetch.state === 'error') {
    if (!allowSnapshotShrink) {
      stderr(
        `Publish blocked by snapshot shrink guard (fail-closed): unable to verify current live snapshot at ${params.publishUrl} (${existingFetch.reason}). Refusing to blindly overwrite production (pass --allow-snapshot-shrink to override).\n`,
      )
      return { published: false, exitCode: 1, guard }
    }
    stderr(
      `Snapshot shrink guard override (--allow-snapshot-shrink): unable to verify current live snapshot (${existingFetch.reason}); proceeding with ${SNAPSHOT_SHRINK_OVERRIDE_HEADER}: 1.\n`,
    )
  } else if (existingFetch.state === 'live') {
    shrinkGuard = evaluateSnapshotShrinkGuard(
      countUniqueRecordKeys(existingFetch.snapshot.records),
      countUniqueRecordKeys(targetSnapshot.records),
      { allowSnapshotShrink },
    )
    if (!shrinkGuard.allowed) {
      stderr(`${shrinkGuard.diagnostic}\n`)
      return { published: false, exitCode: 1, guard, shrinkGuard }
    }
    if (shrinkGuard.overridden) {
      stderr(`${shrinkGuard.diagnostic}\n`)
    }
  }

  await publishAttestationSnapshot(
    params.publishUrl,
    params.writeToken,
    targetSnapshot,
    fetchImpl,
    stdout,
    { allowSnapshotShrink },
  )
  return {
    published: true,
    exitCode: 0,
    guard,
    ...(shrinkGuard ? { shrinkGuard } : {}),
    publishedSnapshot: targetSnapshot,
  }
}
