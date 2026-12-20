import {
  classifyProviderGroup,
  mergeDualTrackAttestationRecord,
  reportToAttestationRecord,
  stripRecordTracks,
  trackStatusPriority,
} from './attestation.ts'
import type { DubiasManifest } from './dubias/index.ts'
import { extractBaselineMeta } from './layer3-fingerprint.ts'
import { sleepWithSignal } from './protocols.ts'
import type {
  ApiProtocol,
  AttestationModelRecord,
  AttestationTrackRecord,
  CircuitBreakInfo,
  ClientTrack,
  PublicAttestationSnapshot,
} from './types.ts'

export const DEFAULT_INTER_MODEL_DELAY_MS = 4500
export const DEFAULT_INTER_MODEL_JITTER_MS = 3500
export const DEFAULT_CLAUDE_DELAY_MS = 18000
export const DEFAULT_CLAUDE_JITTER_MS = 10000
export const DEFAULT_TRANSIENT_RETRY_COOLDOWN_MS = 45_000

const NON_RETRYABLE_FAILURE_PATTERN =
  /circuit\s*break|circuit_break|x-xiu-ban-scope|ban_scope|template_block|non_cc_toggle|mismatch:|conflicts with requested|silent model substitution|HTTP 4(?:0[0-79]|1\d|2[0-8]|[3-9]\d)\b/iu

const TRANSIENT_FAILURE_PATTERN =
  /HTTP 50[234]\b|timed out|due to timeout|fetch failed|ECONNRESET|socket hang up|consecutive 0-token empty responses|0 output tokens with an empty completion|Local proxy guard|Execution error/iu

export function isTransientRetryableTrackFailure(record: AttestationTrackRecord): boolean {
  if (record.overallStatus !== 'fail') return false
  if (
    record.l1ProtocolStatus === 'aborted' ||
    record.l2TokenizerStatus === 'aborted' ||
    record.l3FingerprintStatus === 'aborted' ||
    record.l4SanityStatus === 'aborted'
  ) {
    return false
  }
  if (record.l2TokenizerStatus === 'fail' || record.l3FingerprintStatus === 'fail') {
    return false
  }
  if (
    record.l1Checks.some((c) => c.status === 'aborted') ||
    record.l2Checks.some((c) => c.status === 'aborted') ||
    record.l3Checks.some((c) => c.status === 'aborted') ||
    record.l4Tasks.some((t) => t.status === 'aborted')
  ) {
    return false
  }
  if (record.l1Checks.some((c) => c.metrics?.crossFamilyMismatch === true)) {
    return false
  }

  const failedL1Checks = record.l1Checks.filter((c) => c.status === 'fail')
  const failedL4Tasks = record.l4Tasks.filter((t) => t.status === 'fail')
  const summaries = [
    ...failedL1Checks.map((c) => c.summary),
    ...failedL4Tasks.map((t) => t.summary),
  ]
  if (summaries.length === 0) return false

  return summaries.every(
    (summary) =>
      !NON_RETRYABLE_FAILURE_PATTERN.test(summary) && TRANSIENT_FAILURE_PATTERN.test(summary),
  )
}

export type LaneDelayConfig = {
  readonly delayMs?: number
  readonly jitterMs?: number
  readonly claudeDelayMs?: number
  readonly claudeJitterMs?: number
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

export type LaneTargetItem = {
  readonly protocol: ApiProtocol
  readonly model: string
}

export function parseNonNegativeInt(raw: unknown, fallback: number): number {
  if (raw === undefined || raw === null || String(raw).trim() === '') return fallback
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed < 0) return fallback
  return Math.floor(parsed)
}

export function computeLaneDelayMs(
  laneName: string,
  config: LaneDelayConfig,
  randomFn: () => number = Math.random,
): number {
  const isClaudeLane = laneName === 'claude'
  const baseDelayMs = Math.max(
    0,
    isClaudeLane
      ? (config.claudeDelayMs ?? DEFAULT_CLAUDE_DELAY_MS)
      : (config.delayMs ?? DEFAULT_INTER_MODEL_DELAY_MS),
  )
  const jitterMs = Math.max(
    0,
    isClaudeLane
      ? (config.claudeJitterMs ?? DEFAULT_CLAUDE_JITTER_MS)
      : (config.jitterMs ?? DEFAULT_INTER_MODEL_JITTER_MS),
  )
  const jitter = jitterMs > 0 ? Math.floor(randomFn() * (jitterMs + 1)) : 0
  return baseDelayMs + jitter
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

export function isClientRestrictionCircuitBreak(
  circuitBreak: Pick<CircuitBreakInfo, 'kind'> | null | undefined,
): boolean {
  return circuitBreak?.kind === 'non_cc_toggle_required'
}

export async function makeClientRestrictedSkippedTrackRecord(
  manifest: DubiasManifest,
  baseUrl: string,
  item: LaneTargetItem,
  clientTrack: ClientTrack,
  durationMs: number,
  reason = '',
): Promise<AttestationTrackRecord> {
  const detail = reason.trim().slice(0, 220)
  return stripRecordTracks(
    await reportToAttestationRecord({
      schema: 'xiuai-api-verify-report-v1',
      createdAt: new Date().toISOString(),
      durationMs: Math.max(0, Math.round(durationMs)),
      clientTrack,
      clientIdentity: null,
      target: {
        baseUrl,
        protocol: item.protocol,
        model: item.model,
        transportMode: 'direct',
      },
      overallStatus: 'skip',
      circuitBreak: null,
      layer1: {
        status: 'skip',
        protocol: item.protocol,
        returnedModel: null,
        requestId: null,
        checks: [
          {
            id: 'l1-client-type-restricted',
            layer: 'layer1',
            dimension: 'protocol_native',
            title: 'Client-type access boundary',
            status: 'skip',
            summary:
              'This model or group restricts standard API access to specific client types (such as Claude Code CLI); Standard API track skipped without affecting other models.',
            metrics: {
              kind: 'non_cc_toggle_required',
              ...(detail ? { reason: detail } : {}),
            },
          },
        ],
        jitter: null,
        differentialDelta: null,
      },
      layer2: null,
      layer3: null,
      layer4: null,
      baseline: extractBaselineMeta(manifest),
    }),
  )
}

export async function makeAbortedTrackRecord(
  manifest: DubiasManifest,
  baseUrl: string,
  item: LaneTargetItem,
  clientTrack: ClientTrack,
  reason: string,
): Promise<AttestationTrackRecord> {
  return stripRecordTracks(
    await reportToAttestationRecord({
      schema: 'xiuai-api-verify-report-v1',
      createdAt: new Date().toISOString(),
      durationMs: 0,
      clientTrack,
      clientIdentity: null,
      target: {
        baseUrl,
        protocol: item.protocol,
        model: item.model,
        transportMode: 'direct',
      },
      overallStatus: 'aborted',
      circuitBreak: {
        kind: 'ban_scope_block',
        httpStatus: 429,
        message: reason.slice(0, 220),
      },
      layer1: {
        status: 'aborted',
        protocol: item.protocol,
        returnedModel: null,
        requestId: null,
        checks: [
          {
            id: 'l1-lane-circuit-break',
            layer: 'layer1',
            title: 'Halted after Claude lane circuit break',
            status: 'aborted',
            summary: reason.slice(0, 220),
          },
        ],
        jitter: null,
        differentialDelta: null,
      },
      layer2: null,
      layer3: null,
      layer4: null,
      baseline: extractBaselineMeta(manifest),
    }),
  )
}

type PendingTransientRetry = {
  readonly key: string
  readonly item: LaneTargetItem
  readonly isClaude: boolean
  readonly track: ClientTrack
  readonly priorRecord: AttestationTrackRecord
}

function shouldReplaceRetriedTrack(
  previous: AttestationTrackRecord,
  next: AttestationTrackRecord,
): boolean {
  if (next.overallStatus === 'aborted') return true
  if (next.overallStatus === 'skip' && previous.overallStatus !== 'skip') return false
  return trackStatusPriority(next.overallStatus) <= trackStatusPriority(previous.overallStatus)
}

function mergeClaudeTrackRecords(
  current: AttestationModelRecord | undefined,
  track: ClientTrack,
  updated: AttestationTrackRecord,
): AttestationModelRecord | null {
  const currentCc =
    current?.tracks?.['claude-code'] ??
    (current?.clientTrack === 'claude-code' ? stripRecordTracks(current) : null)
  const currentApi =
    current?.tracks?.['standard-api'] ??
    (current && current.clientTrack !== 'claude-code' ? stripRecordTracks(current) : null)
  const nextCc = track === 'claude-code' ? updated : currentCc
  const nextApi = track === 'standard-api' ? updated : currentApi
  return mergeDualTrackAttestationRecord(nextCc, nextApi)
}

export async function runProviderLane(params: {
  readonly laneName: string
  readonly items: readonly LaneTargetItem[]
  readonly manifest: DubiasManifest
  readonly baseUrl: string
  readonly claudeTracksMode: 'both' | 'cc' | 'api'
  readonly claudeCliAvailable: boolean
  readonly existingRecords: ReadonlyMap<string, AttestationModelRecord>
  readonly resultsByKey: Map<string, AttestationModelRecord>
  readonly runClaudeCodeTrack: (
    laneName: string,
    item: LaneTargetItem,
  ) => Promise<AttestationTrackRecord>
  readonly runStandardApiTrack: (
    laneName: string,
    item: LaneTargetItem,
  ) => Promise<AttestationTrackRecord>
  readonly waitLaneGap: (laneName: string) => Promise<void>
  readonly transientRetryCooldownMs?: number
  readonly waitCooldown?: (ms: number) => Promise<void>
  readonly log?: (msg: string) => void
}): Promise<void> {
  const log = params.log ?? ((msg: string) => process.stderr.write(msg))
  let executed = 0
  let claudeAbortSource: string | null = null
  let laneAborted = false
  const pendingRetries: PendingTransientRetry[] = []

  for (const item of params.items) {
    const key = `${item.protocol}:${item.model}`
    const prior = params.existingRecords.get(key)
    const isClaude = item.protocol === 'anthropic' && classifyProviderGroup(item.model) === 'claude'

    if (isClaude) {
      const wantCc =
        (params.claudeTracksMode === 'both' || params.claudeTracksMode === 'cc') &&
        params.claudeCliAvailable
      const wantApi =
        params.claudeTracksMode === 'both' || params.claudeTracksMode === 'api' || !wantCc

      const priorCc =
        prior?.tracks?.['claude-code'] ??
        (prior?.clientTrack === 'claude-code' ? stripRecordTracks(prior) : null)
      const priorApi =
        prior?.tracks?.['standard-api'] ??
        (prior && prior.clientTrack !== 'claude-code' ? stripRecordTracks(prior) : null)

      const needCc = wantCc && priorCc?.overallStatus !== 'pass'
      const needApi = wantApi && priorApi?.overallStatus !== 'pass'

      if (!needCc && !needApi && prior) {
        log(`[${params.laneName}] Skipping already-passed ${item.model} (--resume)\n`)
        params.resultsByKey.set(key, prior)
        continue
      }

      let ccTrack = wantCc ? (priorCc?.overallStatus === 'pass' ? priorCc : null) : null
      let apiTrack = wantApi ? (priorApi?.overallStatus === 'pass' ? priorApi : null) : null

      if (claudeAbortSource) {
        const haltReason = `Halted without sending request after Claude lane circuit break on ${claudeAbortSource}.`
        log(`[${params.laneName}] Marking ${item.model} as aborted (${haltReason})\n`)
        if (needCc) {
          ccTrack = await makeAbortedTrackRecord(
            params.manifest,
            params.baseUrl,
            item,
            'claude-code',
            haltReason,
          )
        }
        if (needApi) {
          apiTrack = await makeAbortedTrackRecord(
            params.manifest,
            params.baseUrl,
            item,
            'standard-api',
            haltReason,
          )
        }
        const merged = mergeDualTrackAttestationRecord(ccTrack, apiTrack)
        if (merged) params.resultsByKey.set(key, merged)
        continue
      }

      if (executed > 0) {
        await params.waitLaneGap(params.laneName)
      }
      executed += 1

      if (needCc) {
        log(`[${params.laneName}] Attesting claude-code :: ${item.model} ...\n`)
        ccTrack = await params.runClaudeCodeTrack(params.laneName, item)
        if (ccTrack.overallStatus === 'aborted') {
          claudeAbortSource = `${item.model} (claude-code)`
          log(
            `[${params.laneName}] Circuit breaker aborted on ${claudeAbortSource}; halting remaining Claude requests immediately.\n`,
          )
          if (needApi) {
            apiTrack = await makeAbortedTrackRecord(
              params.manifest,
              params.baseUrl,
              item,
              'standard-api',
              `Halted without sending request after Claude lane circuit break on ${claudeAbortSource}.`,
            )
          }
        } else {
          if (isTransientRetryableTrackFailure(ccTrack)) {
            pendingRetries.push({
              key,
              item,
              isClaude: true,
              track: 'claude-code',
              priorRecord: ccTrack,
            })
          }
          if (needApi) {
            await params.waitLaneGap(params.laneName)
          }
        }
      }

      if (needApi && !claudeAbortSource) {
        log(`[${params.laneName}] Attesting standard-api :: ${item.model} ...\n`)
        apiTrack = await params.runStandardApiTrack(params.laneName, item)
        if (apiTrack.overallStatus === 'aborted') {
          claudeAbortSource = `${item.model} (standard-api)`
          log(
            `[${params.laneName}] Circuit breaker aborted on ${claudeAbortSource}; halting remaining Claude requests immediately.\n`,
          )
        } else if (isTransientRetryableTrackFailure(apiTrack)) {
          pendingRetries.push({
            key,
            item,
            isClaude: true,
            track: 'standard-api',
            priorRecord: apiTrack,
          })
        }
      }

      const merged = mergeDualTrackAttestationRecord(ccTrack, apiTrack)
      if (merged) params.resultsByKey.set(key, merged)
      continue
    }

    if (prior?.overallStatus === 'pass') {
      log(`[${params.laneName}] Skipping already-passed ${item.model} (--resume)\n`)
      params.resultsByKey.set(key, prior)
      continue
    }

    if (executed > 0) {
      await params.waitLaneGap(params.laneName)
    }
    executed += 1
    log(`[${params.laneName}] Attesting ${item.protocol} :: ${item.model} ...\n`)
    const single = await params.runStandardApiTrack(params.laneName, item)
    params.resultsByKey.set(key, single)
    if (single.overallStatus === 'aborted') {
      laneAborted = true
    } else if (isTransientRetryableTrackFailure(single)) {
      pendingRetries.push({
        key,
        item,
        isClaude: false,
        track: 'standard-api',
        priorRecord: single,
      })
    }
  }

  if (pendingRetries.length === 0 || claudeAbortSource || laneAborted) {
    return
  }

  const cooldownMs = Math.max(
    0,
    params.transientRetryCooldownMs ?? DEFAULT_TRANSIENT_RETRY_COOLDOWN_MS,
  )
  const waitCooldown = params.waitCooldown ?? ((ms: number) => sleepWithSignal(ms))
  log(
    `[${params.laneName}] Scheduling 1 tail retry for ${pendingRetries.length} transient track failure(s) after ${cooldownMs}ms cooldown.\n`,
  )
  if (cooldownMs > 0) {
    await waitCooldown(cooldownMs)
  }

  for (let i = 0; i < pendingRetries.length; i += 1) {
    const entry = pendingRetries[i]
    if (!entry) continue
    if (i > 0) {
      await params.waitLaneGap(params.laneName)
    }
    log(
      `[${params.laneName}] Retrying transient failure (${i + 1}/${pendingRetries.length}) ${entry.track} :: ${entry.item.model} ...\n`,
    )
    const retried =
      entry.track === 'claude-code'
        ? await params.runClaudeCodeTrack(params.laneName, entry.item)
        : await params.runStandardApiTrack(params.laneName, entry.item)

    if (shouldReplaceRetriedTrack(entry.priorRecord, retried)) {
      if (entry.isClaude) {
        const merged = mergeClaudeTrackRecords(
          params.resultsByKey.get(entry.key),
          entry.track,
          retried,
        )
        if (merged) params.resultsByKey.set(entry.key, merged)
      } else {
        params.resultsByKey.set(entry.key, retried)
      }
    }

    if (retried.overallStatus === 'aborted') {
      log(
        `[${params.laneName}] Circuit breaker aborted during tail retry on ${entry.item.model} (${entry.track}); halting remaining retries immediately.\n`,
      )
      break
    }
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
): Promise<void> {
  const payloadText = `${JSON.stringify(snapshot, null, 2)}\n`
  const putResp = await fetchImpl(publishUrl, {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${writeToken}`,
      'Content-Type': 'application/json; charset=utf-8',
    },
    body: payloadText,
  })
  if (!putResp.ok) {
    const detail = (await putResp.text()).slice(0, 300)
    throw new Error(`Publish PUT ${publishUrl} failed (HTTP ${putResp.status}): ${detail}`)
  }

  const getResp = await fetchImpl(publishUrl, {
    method: 'GET',
    headers: { Accept: 'application/json', 'Cache-Control': 'no-cache' },
  })
  if (!getResp.ok) {
    throw new Error(`Publish readback GET ${publishUrl} failed (HTTP ${getResp.status})`)
  }
  const readback = (await getResp.json()) as { snapshotSha256?: string } | null
  if (readback?.snapshotSha256 !== snapshot.snapshotSha256) {
    throw new Error(
      `Publish readback SHA-256 mismatch: expected ${snapshot.snapshotSha256}, got ${readback?.snapshotSha256 ?? 'missing'}`,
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
  readonly allowAbortedPublish?: boolean
  readonly fetchImpl?: typeof fetch
  readonly stdout?: (msg: string) => void
  readonly stderr?: (msg: string) => void
}): Promise<{
  readonly published: boolean
  readonly exitCode: number
  readonly guard: PublishQualityGuardResult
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
  const guard = evaluatePublishQualityGuard(params.orderedRecords, {
    allowAbortedPublish: params.allowAbortedPublish,
  })
  if (!guard.allowed) {
    stderr(`${guard.diagnostic}\n`)
    return { published: false, exitCode: 1, guard }
  }
  if (guard.abortedCount > 0) {
    stderr(`${guard.diagnostic}\n`)
  }
  if (params.publishUrl && params.writeToken) {
    await publishAttestationSnapshot(
      params.publishUrl,
      params.writeToken,
      params.snapshot,
      params.fetchImpl ?? fetch,
      stdout,
    )
    return { published: true, exitCode: 0, guard }
  }
  if (params.publishUrl && !params.writeToken) {
    stderr('Skipping cloud publish: ATTESTATION_WRITE_TOKEN is not set.\n')
    return { published: false, exitCode: 1, guard }
  }
  return { published: false, exitCode: 0, guard }
}
