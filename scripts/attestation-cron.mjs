import { existsSync } from 'node:fs'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DATA_DIR = join(PACKAGE_ROOT, 'data')
const DIST_INDEX = join(PACKAGE_ROOT, 'dist', 'index.js')
const DIST_CLAUDE_CODE = join(PACKAGE_ROOT, 'dist', 'claude-code-runner.js')

const [coreMod, ccMod] =
  existsSync(DIST_INDEX) && existsSync(DIST_CLAUDE_CODE)
    ? await Promise.all([
        import(pathToFileURL(DIST_INDEX).href),
        import(pathToFileURL(DIST_CLAUDE_CODE).href),
      ])
    : await Promise.all([import('../src/index.ts'), import('../src/claude-code-runner.ts')])

const { detectClaudeCliVersion, runClaudeCodeVerificationSuite } = ccMod
const {
  attestationLayersForTarget,
  classifyProviderGroup,
  computeLaneDelayMs,
  createPendingAttestationSnapshot,
  DEFAULT_CLAUDE_DELAY_MS,
  DEFAULT_CLAUDE_JITTER_MS,
  DEFAULT_INTER_MODEL_DELAY_MS,
  DEFAULT_INTER_MODEL_JITTER_MS,
  DEFAULT_TRANSIENT_RETRY_COOLDOWN_MS,
  decodeCompressedDetector,
  extractBaselineMeta,
  isClientRestrictionCircuitBreak,
  makeAbortedTrackRecord,
  makeClientRestrictedSkippedTrackRecord,
  parseAttestationTargets,
  parseNonNegativeInt,
  publishWithQualityGuard,
  renderPromptToBitmapPng,
  reportToAttestationRecord,
  runProviderLane,
  runVerificationSuite,
  sealAttestationSnapshot,
  selectThreeFamilyTextTargets,
  sleepWithSignal,
  stripRecordTracks,
  validateCronPublishConfig,
  validateResumeAttestationSnapshot,
  XIUAI_DEFAULT_ATTESTATION_TARGETS,
} = coreMod

async function loadTargetsFromCatalog(catalogUrl) {
  const response = await fetch(catalogUrl, { headers: { Accept: 'application/json' } })
  if (!response.ok) {
    throw new Error(`Failed to fetch catalog ${catalogUrl}: HTTP ${response.status}`)
  }
  const payload = await response.json()
  const rawIds = []
  const list = Array.isArray(payload?.data)
    ? payload.data
    : Array.isArray(payload?.models)
      ? payload.models
      : []
  for (const item of list) {
    if (typeof item === 'string') rawIds.push(item)
    else if (item && typeof item === 'object') {
      const id = item.model_name ?? item.id ?? item.name
      if (typeof id === 'string') rawIds.push(id)
    }
  }
  const selected = selectThreeFamilyTextTargets(rawIds)
  if (selected.length === 0) {
    throw new Error(`No three-family text models found in catalog response from ${catalogUrl}`)
  }
  return selected
}

async function readResumeRecords(outPath, { endpoint, manifest }) {
  let rawText
  try {
    rawText = await readFile(outPath, 'utf8')
  } catch (error) {
    if (error && typeof error === 'object' && 'code' in error && error.code === 'ENOENT') {
      return new Map()
    }
    const detail = error instanceof Error ? error.message : String(error)
    process.stderr.write(
      `[resume warn] Ignoring local resume snapshot at ${outPath}: failed to read file (${detail}).\n`,
    )
    return new Map()
  }
  let parsed
  try {
    parsed = JSON.parse(rawText)
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error)
    process.stderr.write(
      `[resume warn] Ignoring local resume snapshot at ${outPath}: invalid JSON (${detail}).\n`,
    )
    return new Map()
  }
  const validated = await validateResumeAttestationSnapshot(parsed, { endpoint, manifest })
  if (!validated.ok) {
    process.stderr.write(
      `[resume warn] Ignoring local resume snapshot at ${outPath}: ${validated.reason}\n`,
    )
    return new Map()
  }
  return new Map(validated.records)
}

async function makeFailureTrackRecord(manifest, baseUrl, item, clientTrack, durationMs, errMsg) {
  return stripRecordTracks(
    await reportToAttestationRecord({
      schema: 'xiuai-api-verify-report-v1',
      createdAt: new Date().toISOString(),
      durationMs: Math.round(durationMs),
      clientTrack,
      clientIdentity: null,
      target: {
        baseUrl,
        protocol: item.protocol,
        model: item.model,
        transportMode: 'direct',
      },
      overallStatus: 'fail',
      circuitBreak: null,
      layer1: {
        status: 'fail',
        protocol: item.protocol,
        returnedModel: null,
        requestId: null,
        checks: [
          {
            id: 'l1-runtime-error',
            layer: 'layer1',
            title: 'Protocol request failed',
            status: 'fail',
            summary: errMsg.slice(0, 220),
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

async function main() {
  const { values } = parseArgs({
    options: {
      'base-url': { type: 'string', default: 'https://router-api.xiu.ai' },
      out: { type: 'string', default: 'attestation.json' },
      targets: { type: 'string' },
      'sync-catalog': { type: 'boolean', default: false },
      'catalog-url': { type: 'string', default: 'https://router.xiu.ai/api/pricing' },
      'claude-tracks': { type: 'string', default: 'both' },
      'claude-cli-path': { type: 'string' },
      'publish-url': { type: 'string' },
      'no-publish': { type: 'boolean', default: false },
      'merge-existing': { type: 'boolean', default: false },
      'allow-partial-overwrite': { type: 'boolean', default: false },
      'allow-aborted-publish': { type: 'boolean', default: false },
      'allow-snapshot-shrink': { type: 'boolean', default: false },
      'with-ec2': { type: 'boolean', default: false },
      resume: { type: 'boolean', default: false },
      'init-pending': { type: 'boolean', default: false },
      'cadence-hours': { type: 'string', default: '24' },
      'delay-ms': { type: 'string', default: String(DEFAULT_INTER_MODEL_DELAY_MS) },
      'jitter-ms': { type: 'string', default: String(DEFAULT_INTER_MODEL_JITTER_MS) },
      'claude-delay-ms': { type: 'string', default: String(DEFAULT_CLAUDE_DELAY_MS) },
      'claude-jitter-ms': { type: 'string', default: String(DEFAULT_CLAUDE_JITTER_MS) },
      'retry-cooldown-ms': {
        type: 'string',
        default: String(DEFAULT_TRANSIENT_RETRY_COOLDOWN_MS),
      },
    },
  })

  const claudeTracksMode = (values['claude-tracks'] || 'both').trim().toLowerCase()
  if (!['both', 'cc', 'api'].includes(claudeTracksMode)) {
    console.error(`Invalid --claude-tracks value "${claudeTracksMode}". Use both | cc | api.`)
    process.exit(1)
  }

  const manifest = JSON.parse(await readFile(join(DATA_DIR, 'dubias-manifest.json'), 'utf8'))
  const cadenceHours = parseNonNegativeInt(values['cadence-hours'], 24) || 24
  const delayConfig = {
    delayMs: parseNonNegativeInt(values['delay-ms'], DEFAULT_INTER_MODEL_DELAY_MS),
    jitterMs: parseNonNegativeInt(values['jitter-ms'], DEFAULT_INTER_MODEL_JITTER_MS),
    claudeDelayMs: parseNonNegativeInt(values['claude-delay-ms'], DEFAULT_CLAUDE_DELAY_MS),
    claudeJitterMs: parseNonNegativeInt(values['claude-jitter-ms'], DEFAULT_CLAUDE_JITTER_MS),
  }
  const transientRetryCooldownMs = parseNonNegativeInt(
    values['retry-cooldown-ms'],
    DEFAULT_TRANSIENT_RETRY_COOLDOWN_MS,
  )
  const allowAbortedPublish = Boolean(values['allow-aborted-publish'])
  const allowPartialOverwrite = Boolean(values['allow-partial-overwrite'])
  const allowSnapshotShrink = Boolean(values['allow-snapshot-shrink'])
  const noPublish = Boolean(values['no-publish'])
  const mergeExisting = Boolean(values['merge-existing'])
  const syncCatalog = Boolean(values['sync-catalog'])
  const hasTargets = values.targets !== undefined
  const rawTargets = values.targets ?? ''
  const publishUrl = (values['publish-url'] ?? process.env.ATTESTATION_PUBLISH_URL ?? '').trim()
  const writeToken = (process.env.ATTESTATION_WRITE_TOKEN ?? '').trim()
  const withEc2 = Boolean(values['with-ec2'])
  const waitLaneGap = async (laneName) => {
    const total = computeLaneDelayMs(laneName, delayConfig)
    if (total > 0) await sleepWithSignal(total)
  }
  const outPath = resolve(values.out)
  await mkdir(dirname(outPath), { recursive: true })

  if (values['init-pending']) {
    const pending = createPendingAttestationSnapshot(manifest, {
      endpoint: values['base-url'],
      cadenceHours,
    })
    await writeFile(outPath, `${JSON.stringify(pending, null, 2)}\n`, 'utf8')
    process.stdout.write(`Wrote pending attestation schema (0 fabricated rows) to ${outPath}\n`)
    return
  }

  let parsedTargets = []
  if (hasTargets) {
    try {
      parsedTargets = parseAttestationTargets(rawTargets)
    } catch (error) {
      console.error(error instanceof Error ? error.message : String(error))
      process.exit(1)
    }
  }

  const publishConfig = validateCronPublishConfig({
    hasTargets,
    syncCatalog,
    publishUrl,
    writeToken,
    noPublish,
    mergeExisting,
    allowPartialOverwrite,
  })
  if (!publishConfig.ok) {
    console.error(publishConfig.reason)
    process.exit(1)
  }

  const apiKey = process.env.XIUAI_VERIFY_API_KEY ?? process.env.API_VERIFY_KEY ?? ''
  if (!apiKey) {
    console.error(
      'Refusing to generate fake attestation data without a real API key. Set XIUAI_VERIFY_API_KEY (or pass --init-pending to write an empty pending schema).',
    )
    process.exit(1)
  }

  const claudeCliPath = values['claude-cli-path'] ?? process.env.CLAUDE_CLI ?? 'claude'
  let claudeCliAvailable = false
  if (claudeTracksMode === 'both' || claudeTracksMode === 'cc') {
    const probe = await detectClaudeCliVersion(claudeCliPath)
    claudeCliAvailable = probe.available
    if (claudeCliAvailable) {
      process.stderr.write(`[claude-code] CLI ready: ${probe.version ?? claudeCliPath}\n`)
    } else if (claudeTracksMode === 'cc') {
      console.error(
        `--claude-tracks cc requested, but "${claudeCliPath}" was not found. Install via: npm i -g @anthropic-ai/claude-code`,
      )
      process.exit(1)
    } else {
      process.stderr.write(
        `[claude-code warn] "${claudeCliPath}" not found; falling back to standard-api track for Claude models.\n`,
      )
    }
  }

  const detectorGz = await readFile(join(DATA_DIR, 'shared-detector.bin.gz'))
  const { detector } = await decodeCompressedDetector(
    new Uint8Array(detectorGz),
    manifest.detector.detector_sha256,
  )
  const tokenizerBank = JSON.parse(await readFile(join(DATA_DIR, 'tokenizer-bank.json'), 'utf8'))

  const targetList = hasTargets
    ? parsedTargets
    : syncCatalog
      ? await loadTargetsFromCatalog(values['catalog-url'])
      : [...XIUAI_DEFAULT_ATTESTATION_TARGETS]

  const existingRecords = values.resume
    ? await readResumeRecords(outPath, { endpoint: values['base-url'], manifest })
    : new Map()
  const resultsByKey = new Map()

  const lanes = new Map([
    ['claude', []],
    ['openai', []],
    ['gemini', []],
    ['other', []],
  ])
  for (const item of targetList) {
    const group = classifyProviderGroup(item.model)
    const laneKey = group === 'claude' || group === 'openai' || group === 'gemini' ? group : 'other'
    lanes.get(laneKey)?.push(item)
  }

  const hasClaudeCodeCompanionTrack = (item) =>
    claudeTracksMode === 'both' &&
    claudeCliAvailable &&
    item.protocol === 'anthropic' &&
    classifyProviderGroup(item.model) === 'claude'

  const runStandardApiTrack = async (laneName, item) => {
    const started = performance.now()
    const canSkipClientRestricted = hasClaudeCodeCompanionTrack(item)
    try {
      const report = await runVerificationSuite({
        target: {
          baseUrl: values['base-url'],
          apiKey,
          protocol: item.protocol,
          model: item.model,
          transportMode: 'direct',
        },
        layers: attestationLayersForTarget(item.protocol, item.model, { withEc2 }),
        manifest,
        detector,
        tokenizerBank,
        imageRenderer: renderPromptToBitmapPng,
      })
      if (canSkipClientRestricted && isClientRestrictionCircuitBreak(report.circuitBreak)) {
        process.stderr.write(
          `  [${laneName} api info] ${item.model} restricts standard-api to Claude Code clients; marking standard-api track as skip and continuing.\n`,
        )
        return makeClientRestrictedSkippedTrackRecord(
          manifest,
          values['base-url'],
          item,
          'standard-api',
          performance.now() - started,
          report.circuitBreak?.message ?? '',
        )
      }
      return stripRecordTracks(await reportToAttestationRecord(report))
    } catch (error) {
      const errMsg = error instanceof Error ? error.message : String(error)
      if (error instanceof Error && error.name === 'CircuitBreakError') {
        const circuitBreakInfo = 'info' in error ? error.info : null
        if (canSkipClientRestricted && isClientRestrictionCircuitBreak(circuitBreakInfo)) {
          process.stderr.write(
            `  [${laneName} api info] ${item.model} restricts standard-api to Claude Code clients; marking standard-api track as skip and continuing.\n`,
          )
          return makeClientRestrictedSkippedTrackRecord(
            manifest,
            values['base-url'],
            item,
            'standard-api',
            performance.now() - started,
            circuitBreakInfo?.message ?? errMsg,
          )
        }
        process.stderr.write(`  [${laneName} api warn] ${item.model} failed: ${errMsg}\n`)
        return makeAbortedTrackRecord(manifest, values['base-url'], item, 'standard-api', errMsg)
      }
      process.stderr.write(`  [${laneName} api warn] ${item.model} failed: ${errMsg}\n`)
      return makeFailureTrackRecord(
        manifest,
        values['base-url'],
        item,
        'standard-api',
        performance.now() - started,
        errMsg,
      )
    }
  }

  const runClaudeCodeTrack = async (laneName, item) => {
    const started = performance.now()
    try {
      const defaults = attestationLayersForTarget('anthropic', item.model, { withEc2 })
      const report = await runClaudeCodeVerificationSuite({
        baseUrl: values['base-url'],
        apiKey,
        model: item.model,
        manifest,
        detector,
        claudeCliPath,
        layers: {
          layer1: defaults.layer1,
          layer2: defaults.layer2,
          layer3: false,
          layer4: defaults.layer4,
          layer4Needle16k: defaults.layer4Needle16k,
        },
      })
      return stripRecordTracks(await reportToAttestationRecord(report))
    } catch (error) {
      const errMsg = error instanceof Error ? error.message : String(error)
      process.stderr.write(`  [${laneName} cc warn] ${item.model} failed: ${errMsg}\n`)
      if (error instanceof Error && error.name === 'CircuitBreakError') {
        return makeAbortedTrackRecord(manifest, values['base-url'], item, 'claude-code', errMsg)
      }
      return makeFailureTrackRecord(
        manifest,
        values['base-url'],
        item,
        'claude-code',
        performance.now() - started,
        errMsg,
      )
    }
  }

  await Promise.all(
    [...lanes.entries()]
      .filter(([, items]) => items.length > 0)
      .map(([laneName, items]) =>
        runProviderLane({
          laneName,
          items,
          manifest,
          baseUrl: values['base-url'],
          claudeTracksMode,
          claudeCliAvailable,
          existingRecords,
          resultsByKey,
          runClaudeCodeTrack,
          runStandardApiTrack,
          waitLaneGap,
          transientRetryCooldownMs,
        }),
      ),
  )

  const orderedRecords = []
  for (const item of targetList) {
    const rec = resultsByKey.get(`${item.protocol}:${item.model}`)
    if (rec) orderedRecords.push(rec)
  }

  const snapshot = await sealAttestationSnapshot(manifest, orderedRecords, {
    endpoint: values['base-url'],
    cadenceHours,
  })
  await writeFile(outPath, `${JSON.stringify(snapshot, null, 2)}\n`, 'utf8')
  process.stdout.write(
    `Sealed ${orderedRecords.length} live attestation record(s) across parallel provider lanes to ${outPath} (SHA-256: ${snapshot.snapshotSha256})\n`,
  )

  const publishOutcome = await publishWithQualityGuard({
    orderedRecords,
    snapshot,
    publishUrl: noPublish ? '' : publishUrl,
    writeToken: noPublish ? '' : writeToken,
    manifest,
    isPartialTargets: hasTargets,
    noPublish,
    mergeExisting,
    allowPartialOverwrite,
    allowAbortedPublish,
    allowSnapshotShrink,
  })
  if (publishOutcome.published && publishOutcome.publishedSnapshot && mergeExisting) {
    await writeFile(
      outPath,
      `${JSON.stringify(publishOutcome.publishedSnapshot, null, 2)}\n`,
      'utf8',
    )
    process.stdout.write(
      `Updated ${outPath} with merged ${publishOutcome.publishedSnapshot.records.length}-record live snapshot (SHA-256: ${publishOutcome.publishedSnapshot.snapshotSha256})\n`,
    )
  }
  if (publishOutcome.exitCode !== 0) {
    process.exit(publishOutcome.exitCode)
  }
}

await main()
