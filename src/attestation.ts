import { type DubiasManifest, sha256Hex } from './dubias/index.ts'
import { deriveLayer1AuthenticityStatus, deriveProtocolObservation } from './layer1-protocol.ts'
import { extractBaselineMeta } from './layer3-fingerprint.ts'
import { isFlagshipModel } from './protocols.ts'
import type {
  ApiProtocol,
  AttestationModelRecord,
  AttestationProviderGroup,
  AttestationTrackRecord,
  CheckItemResult,
  CheckStatus,
  ClientTrack,
  LayerSelection,
  PublicAttestationSnapshot,
  VerifyReport,
} from './types.ts'

export const ATTESTATION_SCHEMA = 'xiuai-public-attestation-v1' as const

const KEY_LIKE_PATTERN =
  /\b(?:sk-[a-zA-Z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|oapi_[a-zA-Z0-9_-]{12,})\b/gu

function scrubText(value: string): string {
  return value.replace(KEY_LIKE_PATTERN, '[REDACTED]')
}

function sanitizeChecks(
  checks: readonly CheckItemResult[] | undefined,
): readonly CheckItemResult[] {
  if (!checks || checks.length === 0) return []
  return checks.map((item) => ({
    id: item.id,
    layer: item.layer,
    ...(item.dimension ? { dimension: item.dimension } : {}),
    title: scrubText(item.title),
    status: item.status,
    summary: scrubText(item.summary),
    ...(item.metrics
      ? {
          metrics: Object.fromEntries(
            Object.entries(item.metrics).map(([key, value]) => [
              key,
              typeof value === 'string' ? scrubText(value) : value,
            ]),
          ),
        }
      : {}),
  }))
}

export function attestationLayersForTarget(
  _protocol: ApiProtocol,
  model: string,
  options: { readonly withEc2?: boolean } = {},
): LayerSelection {
  return {
    layer1: true,
    layer2: true,
    layer2TokenizerEc2: Boolean(options.withEc2),
    layer3: true,
    layer3ImageMode: false,
    layer4: isFlagshipModel(model),
    layer4Needle16k: false,
  }
}

export function buildCliVerifyCommand(
  baseUrl: string,
  protocol: ApiProtocol,
  model: string,
  clientTrack: ClientTrack = 'standard-api',
): string {
  const safeBase = baseUrl.trim() || 'https://router-api.xiu.ai'
  const safeModel = model.trim() || 'claude-sonnet-4-6'
  if (clientTrack === 'claude-code') {
    return `XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify --via-claude-code --base-url ${safeBase} --model ${safeModel}`
  }
  return `XIUAI_API_KEY="YOUR_API_KEY" npx -y github:xiuai-labs/api-verify --base-url ${safeBase} --protocol ${protocol} --model ${safeModel} --json`
}

export function createPendingAttestationSnapshot(
  manifest: DubiasManifest,
  options: { readonly endpoint?: string; readonly cadenceHours?: number } = {},
): PublicAttestationSnapshot {
  return {
    schema: ATTESTATION_SCHEMA,
    status: 'pending_first_run',
    generatedAt: null,
    cadenceHours: options.cadenceHours ?? 24,
    endpoint: options.endpoint ?? 'https://router-api.xiu.ai',
    dubiasBaseline: extractBaselineMeta(manifest),
    snapshotSha256: null,
    records: [],
  }
}

export function classifyProviderGroup(model: string): AttestationProviderGroup {
  const lower = model.toLowerCase()
  if (lower.includes('claude')) return 'claude'
  if (lower.includes('gemini')) return 'gemini'
  if (lower.includes('gpt-') || /^o[134]/u.test(lower)) return 'openai'
  return 'open-source'
}

export function stripRecordTracks(record: AttestationModelRecord): AttestationTrackRecord {
  const { tracks: _ignored, ...single } = record
  return single
}

export function trackStatusPriority(status: CheckStatus): number {
  if (status === 'fail') return 4
  if (status === 'aborted') return 3
  if (status === 'warn') return 2
  if (status === 'pass') return 1
  return 0
}

export function aggregateDualTrackStatus(
  ccStatus: CheckStatus | null | undefined,
  apiStatus: CheckStatus | null | undefined,
): CheckStatus {
  const active = [ccStatus, apiStatus].filter(
    (s): s is CheckStatus => s !== null && s !== undefined && s !== 'skip',
  )
  if (active.length === 0) return 'skip'
  if (active.length === 1) return active[0] ?? 'skip'
  const [first, second] = active
  if (first === 'pass' && second === 'pass') return 'pass'
  const firstAnomaly = first === 'fail' || first === 'aborted'
  const secondAnomaly = second === 'fail' || second === 'aborted'
  if (firstAnomaly && secondAnomaly) {
    return first === 'aborted' && second === 'aborted' ? 'aborted' : 'fail'
  }
  return 'warn'
}

export function pickPrimaryAttestationTrack(
  ccRecord: AttestationTrackRecord | null,
  apiRecord: AttestationTrackRecord | null,
): AttestationTrackRecord | null {
  if (!ccRecord && !apiRecord) return null
  if (ccRecord && !apiRecord) return ccRecord
  if (!ccRecord && apiRecord) return apiRecord
  if (!ccRecord || !apiRecord) return null
  const ccSeverity = trackStatusPriority(ccRecord.overallStatus)
  const apiSeverity = trackStatusPriority(apiRecord.overallStatus)
  if (ccSeverity !== apiSeverity) {
    return ccSeverity > apiSeverity ? ccRecord : apiRecord
  }
  return apiRecord
}

export function preferredTrackForAttestationRecord(record: AttestationModelRecord): ClientTrack {
  const cc = record.tracks?.['claude-code'] ?? null
  const api = record.tracks?.['standard-api'] ?? null
  const picked = pickPrimaryAttestationTrack(cc, api)
  if (picked?.clientTrack) return picked.clientTrack
  if (cc && picked === cc) return 'claude-code'
  if (api && picked === api) return 'standard-api'
  return record.clientTrack ?? 'standard-api'
}

export function hasSubstantiveFingerprintEvidence(track: AttestationTrackRecord | null): boolean {
  if (!track) return false
  return (
    track.l3FingerprintStatus !== 'skip' ||
    track.l3TopCandidates.length > 0 ||
    track.l3Decision === 'rejected_out_of_library' ||
    track.l3Decision === 'rejected_low_confidence' ||
    track.l3Decision === 'insufficient_samples'
  )
}

export function resolveFingerprintAttestationTrack(
  record: AttestationModelRecord,
): AttestationTrackRecord {
  const api = record.tracks?.['standard-api'] ?? null
  const cc = record.tracks?.['claude-code'] ?? null
  if (hasSubstantiveFingerprintEvidence(record)) {
    return stripRecordTracks(record)
  }
  if (hasSubstantiveFingerprintEvidence(api) && api) {
    return api
  }
  if (hasSubstantiveFingerprintEvidence(cc) && cc) {
    return cc
  }
  return stripRecordTracks(record)
}

export function mergeDualTrackAttestationRecord(
  ccRecord: AttestationTrackRecord | null,
  apiRecord: AttestationTrackRecord | null,
): AttestationModelRecord | null {
  const primary = pickPrimaryAttestationTrack(ccRecord, apiRecord)
  if (!primary) return null
  const tracks: {
    'claude-code'?: AttestationTrackRecord
    'standard-api'?: AttestationTrackRecord
  } = {}
  if (ccRecord) tracks['claude-code'] = ccRecord
  if (apiRecord) tracks['standard-api'] = apiRecord

  const overallStatus = aggregateDualTrackStatus(ccRecord?.overallStatus, apiRecord?.overallStatus)
  const companion = primary === ccRecord ? apiRecord : ccRecord
  const fingerprintSource =
    !hasSubstantiveFingerprintEvidence(primary) &&
    companion &&
    hasSubstantiveFingerprintEvidence(companion)
      ? companion
      : primary

  return {
    ...primary,
    overallStatus,
    l3FingerprintStatus: fingerprintSource.l3FingerprintStatus,
    l3Decision: fingerprintSource.l3Decision,
    l3Summary: fingerprintSource.l3Summary,
    l3TopCandidates: fingerprintSource.l3TopCandidates,
    l3SequenceModelLike: fingerprintSource.l3SequenceModelLike,
    l3Checks: fingerprintSource.l3Checks,
    tracks,
  }
}

export function normalizeDualTrackAttestationRecord(
  record: AttestationModelRecord,
): AttestationModelRecord {
  const cc = record.tracks?.['claude-code'] ?? null
  const api = record.tracks?.['standard-api'] ?? null
  if (!cc && !api) return record
  return mergeDualTrackAttestationRecord(cc, api) ?? record
}

export async function reportToAttestationRecord(
  report: VerifyReport,
): Promise<AttestationModelRecord> {
  const digest = await sha256Hex(new TextEncoder().encode(JSON.stringify(report)))
  const sigCheck = report.layer1?.checks.find(
    (c) =>
      c.id === 'l1-claude-thinking-continuity' ||
      c.id === 'l1-claude-code-live' ||
      c.id === 'l1-gemini-response-id' ||
      c.id === 'l1-openai-responses-events' ||
      c.id === 'l1-openai-chat-fidelity',
  )
  const l2Verdict = report.layer2?.ec2?.verdict ?? null
  const l2Summary = l2Verdict
    ? `${l2Verdict.topLabName} · ${l2Verdict.topSeries} (${(l2Verdict.confidence * 100).toFixed(1)}%)`
    : (report.layer2?.checks[0]?.summary ?? null)
  const l4Tasks = report.layer4?.tasks ?? []
  const l4PassedCount = l4Tasks.filter((t) => t.status === 'pass').length
  const safeRequestId = report.layer1?.requestId ? scrubText(report.layer1.requestId) : null
  const clientTrack: ClientTrack = report.clientTrack ?? 'standard-api'
  const clientIdentity = report.clientIdentity ? scrubText(report.clientIdentity) : null
  const sanitizedL1Checks = sanitizeChecks(report.layer1?.checks)
  const l1Checks: readonly CheckItemResult[] =
    report.circuitBreak && !sanitizedL1Checks.some((check) => check.status === 'aborted')
      ? [
          ...sanitizedL1Checks,
          {
            id: 'l1-circuit-break',
            layer: 'layer1',
            dimension: 'authenticity',
            title: 'Gateway policy or client-restriction circuit break',
            status: 'aborted',
            summary: scrubText(report.circuitBreak.message),
            metrics: {
              kind: report.circuitBreak.kind,
              httpStatus: report.circuitBreak.httpStatus,
            },
          },
        ]
      : sanitizedL1Checks

  return {
    model: report.target.model,
    providerGroup: classifyProviderGroup(report.target.model),
    protocol: report.target.protocol,
    clientTrack,
    clientIdentity,
    checkedAt: report.createdAt,
    durationMs: report.durationMs,
    overallStatus: report.overallStatus,
    returnedModel: report.layer1?.returnedModel ?? null,
    requestId: safeRequestId,
    ttftMs: report.layer1?.jitter?.ttftMs ?? null,
    sseChunkCount: report.layer1?.jitter?.chunkCount ?? null,
    sseStreamed: report.layer1?.jitter?.streamed ?? null,
    l1ProtocolStatus: report.layer1?.status ?? (report.circuitBreak ? 'aborted' : 'skip'),
    l1SignatureOrTimestamp: sigCheck ? scrubText(sigCheck.summary) : null,
    l1Checks,
    l2TokenizerStatus: report.layer2?.status ?? 'skip',
    l2TokenizerSummary: l2Summary ? scrubText(l2Summary) : null,
    l2TokenizerTopClass: l2Verdict?.topClassId ?? null,
    l2Checks: sanitizeChecks(report.layer2?.checks),
    l3FingerprintStatus: report.layer3?.status ?? 'skip',
    l3Decision: report.layer3?.openSetGate.decision ?? 'skipped',
    l3Summary: scrubText(report.layer3?.openSetGate.reason ?? 'Skipped'),
    l3TopCandidates: (report.layer3?.topCandidates ?? []).slice(0, 3),
    l3SequenceModelLike: report.layer3?.sequenceShape?.modelLike ?? null,
    l3Checks: sanitizeChecks(report.layer3?.checks),
    l4SanityStatus: report.layer4?.status ?? 'skip',
    l4TierLabel:
      report.layer4?.tierLabel ?? (isFlagshipModel(report.target.model) ? 'skipped' : 'standard'),
    l4PassedCount,
    l4TotalCount: l4Tasks.length,
    l4Tasks: l4Tasks.map((task) => ({
      id: task.id,
      kind: task.kind,
      title: scrubText(task.title),
      status: task.status,
      latencyMs: task.latencyMs,
      reasoningObserved: task.reasoningObserved,
      summary: scrubText(task.summary),
    })),
    cliCommand: buildCliVerifyCommand(
      report.target.baseUrl,
      report.target.protocol,
      report.target.model,
      clientTrack,
    ),
    reportSha256: digest,
  }
}

export function resolveActiveAttestationTrack(
  record: AttestationModelRecord,
  selectedTrack?: ClientTrack,
): AttestationTrackRecord {
  if (selectedTrack && record.tracks?.[selectedTrack]) {
    return record.tracks[selectedTrack]
  }
  const preferred = preferredTrackForAttestationRecord(record)
  if (record.tracks?.[preferred]) {
    return record.tracks[preferred]
  }
  return stripRecordTracks(record)
}

export function attestationRecordToVerifyReport(
  record: AttestationModelRecord,
  snapshot: PublicAttestationSnapshot,
  selectedTrack?: ClientTrack,
): VerifyReport {
  const source = resolveActiveAttestationTrack(record, selectedTrack)
  const resolvedTrack: ClientTrack = source.clientTrack ?? selectedTrack ?? 'standard-api'
  const isCcBuiltinL2 =
    resolvedTrack === 'claude-code' &&
    (source.l2TokenizerStatus === 'skip' ||
      source.l2Checks.some((c) => c.id === 'l2-claude-code-builtin-context'))
  const isCcBuiltinL3 =
    resolvedTrack === 'claude-code' &&
    (source.l3FingerprintStatus === 'skip' ||
      source.l3Checks.some((c) => c.id === 'l3-claude-code-builtin-context'))

  const layer1 =
    source.l1ProtocolStatus !== 'skip' || source.l1Checks.length > 0
      ? {
          status: source.l1ProtocolStatus,
          authenticityStatus:
            source.l1Checks.length > 0
              ? deriveLayer1AuthenticityStatus(source.l1Checks)
              : source.l1ProtocolStatus,
          protocol: source.protocol,
          returnedModel: source.returnedModel,
          requestId: source.requestId,
          checks: source.l1Checks,
          jitter:
            source.ttftMs !== null || source.sseChunkCount !== null
              ? {
                  streamed: source.sseStreamed ?? true,
                  chunkCount: source.sseChunkCount ?? 0,
                  ttftMs: source.ttftMs,
                  totalMs: source.durationMs,
                  intervalP50Ms: null,
                  intervalP95Ms: null,
                  burstRatio: 0,
                  suspectedBuffered: false,
                }
              : null,
          differentialDelta: null,
        }
      : null
  const protocolObservation = deriveProtocolObservation(layer1)

  return {
    schema: 'xiuai-api-verify-report-v1',
    createdAt: source.checkedAt,
    durationMs: source.durationMs,
    clientTrack: resolvedTrack,
    clientIdentity: source.clientIdentity ?? null,
    target: {
      baseUrl: snapshot.endpoint,
      protocol: source.protocol,
      model: source.model,
      transportMode: 'direct',
    },
    overallStatus: source.overallStatus,
    authenticityStatus: source.overallStatus,
    protocolObservation,
    circuitBreak: null,
    layer1: layer1
      ? { ...layer1, ...(protocolObservation ? { observation: protocolObservation } : {}) }
      : null,
    layer2:
      source.l2TokenizerStatus !== 'skip' || source.l2Checks.length > 0 || isCcBuiltinL2
        ? {
            status: source.l2TokenizerStatus,
            mode: isCcBuiltinL2
              ? 'claude_code_builtin'
              : source.l2TokenizerTopClass
                ? 'ec2_active'
                : 'differential_only',
            checks: source.l2Checks,
          }
        : null,
    layer3:
      source.l3FingerprintStatus !== 'skip' ||
      source.l3TopCandidates.length > 0 ||
      source.l3Decision === 'rejected_out_of_library' ||
      source.l3Decision === 'rejected_low_confidence' ||
      source.l3Decision === 'insufficient_samples' ||
      isCcBuiltinL3
        ? {
            status: source.l3FingerprintStatus,
            manualMode: false,
            imageMode: false,
            baseline: snapshot.dubiasBaseline,
            samples: [],
            sequenceShape:
              source.l3SequenceModelLike !== null
                ? {
                    autocorrelation: 0,
                    smallStepShare: 0,
                    nearbyPairShare: 0,
                    modelLike: source.l3SequenceModelLike,
                    looksLikePrng: !source.l3SequenceModelLike,
                  }
                : null,
            anomalousSampleIndexes: [],
            topCandidates: source.l3TopCandidates,
            openSetGate: {
              decision: source.l3Decision,
              acceptedModel:
                source.l3Decision === 'accepted'
                  ? (source.l3TopCandidates[0]?.model ?? null)
                  : null,
              top1Probability: source.l3TopCandidates[0]?.probability ?? null,
              top2Probability: source.l3TopCandidates[1]?.probability ?? null,
              rivalRatio: null,
              claimedInLibrary: source.l3Decision === 'rejected_out_of_library' ? false : null,
              matchedLibraryModel: null,
              confidenceThreshold: 0.75,
              rivalRatioThreshold: 1.65,
              reason: source.l3Summary,
            },
            checks: source.l3Checks,
          }
        : null,
    layer4:
      source.l4SanityStatus !== 'skip' ||
      source.l4Tasks.length > 0 ||
      source.l4TierLabel === 'standard'
        ? {
            status: source.l4SanityStatus,
            flagshipAutoDetected: source.l4TierLabel === 'flagship',
            tierLabel: source.l4TierLabel === 'flagship' ? 'flagship' : 'standard',
            tasks: source.l4Tasks.map((t) => ({
              id: t.id,
              kind: t.kind,
              title: t.title,
              status: t.status,
              expected: {},
              actual: null,
              rawExcerpt: '',
              reasoningObserved: t.reasoningObserved,
              latencyMs: t.latencyMs,
              summary: t.summary,
            })),
            checks: [],
          }
        : null,
    baseline: snapshot.dubiasBaseline,
  }
}

export async function computeAttestationSnapshotSha256(
  snapshot: Omit<PublicAttestationSnapshot, 'snapshotSha256'>,
): Promise<string> {
  const unsigned = {
    schema: snapshot.schema,
    status: snapshot.status,
    generatedAt: snapshot.generatedAt,
    cadenceHours: snapshot.cadenceHours,
    endpoint: snapshot.endpoint,
    dubiasBaseline: snapshot.dubiasBaseline,
    records: snapshot.records,
  }
  return sha256Hex(new TextEncoder().encode(JSON.stringify(unsigned)))
}

export async function sealAttestationSnapshot(
  manifest: DubiasManifest,
  records: readonly AttestationModelRecord[],
  options: {
    readonly endpoint?: string
    readonly cadenceHours?: number
    readonly generatedAt?: string
  } = {},
): Promise<PublicAttestationSnapshot> {
  if (records.length === 0) {
    return createPendingAttestationSnapshot(manifest, options)
  }
  const unsigned = {
    schema: ATTESTATION_SCHEMA,
    status: 'live' as const,
    generatedAt: options.generatedAt ?? new Date().toISOString(),
    cadenceHours: options.cadenceHours ?? 24,
    endpoint: options.endpoint ?? 'https://router-api.xiu.ai',
    dubiasBaseline: extractBaselineMeta(manifest),
    records,
  }
  const snapshotSha256 = await computeAttestationSnapshotSha256(unsigned)
  return { ...unsigned, snapshotSha256 }
}

function isValidTrackRecord(value: unknown): value is AttestationTrackRecord {
  if (!value || typeof value !== 'object') return false
  const candidate = value as Partial<AttestationTrackRecord>
  return (
    typeof candidate.model === 'string' &&
    typeof candidate.protocol === 'string' &&
    typeof candidate.overallStatus === 'string' &&
    typeof candidate.reportSha256 === 'string'
  )
}

export function isValidAttestationSnapshot(value: unknown): value is PublicAttestationSnapshot {
  if (!value || typeof value !== 'object') return false
  const candidate = value as Partial<PublicAttestationSnapshot>
  if (candidate.schema !== ATTESTATION_SCHEMA) return false
  if (candidate.status !== 'live' && candidate.status !== 'pending_first_run') return false
  if (!Array.isArray(candidate.records)) return false
  if (
    candidate.status === 'live' &&
    (candidate.records.length === 0 || !candidate.snapshotSha256)
  ) {
    return false
  }
  for (const record of candidate.records) {
    if (!isValidTrackRecord(record)) return false
    const withTracks = record as AttestationModelRecord
    if (withTracks.tracks !== undefined) {
      if (!withTracks.tracks || typeof withTracks.tracks !== 'object') return false
      const cc = withTracks.tracks['claude-code']
      const api = withTracks.tracks['standard-api']
      if (cc !== undefined && !isValidTrackRecord(cc)) return false
      if (api !== undefined && !isValidTrackRecord(api)) return false
    }
  }
  return Boolean(candidate.dubiasBaseline && typeof candidate.endpoint === 'string')
}
