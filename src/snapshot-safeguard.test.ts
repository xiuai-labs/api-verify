import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  proxyRequest,
  SNAPSHOT_EXPECTED_SHA256_HEADER as WORKER_EXPECTED_SHA256_HEADER,
  SNAPSHOT_SHRINK_OVERRIDE_HEADER as WORKER_SHRINK_HEADER,
  SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS as WORKER_SHRINK_MIN_EXISTING,
  SNAPSHOT_SHRINK_MIN_RATIO as WORKER_SHRINK_MIN_RATIO,
} from '../worker/proxy.js'
import {
  type ApiProtocol,
  type AttestationModelRecord,
  buildUncachedSnapshotUrl,
  computeAttestationSnapshotSha256,
  countUniqueRecordKeys,
  createPendingAttestationSnapshot,
  type DubiasManifest,
  evaluateSnapshotShrinkGuard,
  fetchExistingAttestationSnapshot,
  findDuplicateRecordKeys,
  isValidAttestationSnapshot,
  mergeAttestationRecords,
  mergeDualTrackAttestationRecord,
  type PublicAttestationSnapshot,
  parseAttestationTargets,
  publishAttestationSnapshot,
  publishWithQualityGuard,
  reportToAttestationRecord,
  SNAPSHOT_EXPECTED_SHA256_HEADER,
  SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS,
  SNAPSHOT_SHRINK_MIN_RATIO,
  SNAPSHOT_SHRINK_OVERRIDE_HEADER,
  SUPPORTED_ATTESTATION_PROTOCOLS,
  sealAttestationSnapshot,
  sealMergedAttestationSnapshot,
  stripRecordTracks,
  validateCronPublishConfig,
  validateResumeAttestationSnapshot,
} from './index.ts'

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DATA_DIR = join(PACKAGE_ROOT, 'data')
const WORKFLOW_PATH = join(PACKAGE_ROOT, 'scripts', 'github-attestation.workflow.yml')
const CRON_SCRIPT_PATH = join(PACKAGE_ROOT, 'scripts', 'attestation-cron.mjs')

const manifest = JSON.parse(
  readFileSync(join(DATA_DIR, 'dubias-manifest.json'), 'utf8'),
) as DubiasManifest

type ParsedWorkflowStep = {
  readonly name: string
  readonly id: string
  readonly condition: string
  readonly env: Readonly<Record<string, string>>
  readonly run: string
}

function parseWorkflowSteps(yamlText: string): readonly ParsedWorkflowStep[] {
  const lines = yamlText.split('\n')
  const stepsIndex = lines.findIndex((line) => /^\s{4}steps:\s*$/u.test(line))
  if (stepsIndex < 0) return []
  const stepStarts: number[] = []
  for (let i = stepsIndex + 1; i < lines.length; i += 1) {
    if (/^\s{6}-\s+/u.test(lines[i] ?? '')) stepStarts.push(i)
  }
  return stepStarts.map((start, idx) => {
    const end = stepStarts[idx + 1] ?? lines.length
    const block = lines.slice(start, end)
    let name = ''
    let id = ''
    let condition = ''
    const env: Record<string, string> = {}
    let run = ''

    for (let i = 0; i < block.length; i += 1) {
      const line = block[i] ?? ''
      const nameMatch = /^(?:\s{6}-\s+|\s{8})name:\s*(.+)$/u.exec(line)
      if (nameMatch?.[1]) {
        name = nameMatch[1].trim()
        continue
      }
      const idMatch = /^\s{8}id:\s*(.+)$/u.exec(line)
      if (idMatch?.[1]) {
        id = idMatch[1].trim()
        continue
      }
      const ifMatch = /^\s{8}if:\s*(.+)$/u.exec(line)
      if (ifMatch?.[1]) {
        condition = ifMatch[1].trim()
        continue
      }
      if (/^\s{8}env:\s*$/u.test(line)) {
        for (let j = i + 1; j < block.length; j += 1) {
          const envLine = block[j] ?? ''
          if (!/^\s{10}\S/u.test(envLine)) break
          const kvMatch = /^\s{10}([A-Z0-9_]+):\s*(.*)$/u.exec(envLine)
          if (kvMatch?.[1]) env[kvMatch[1]] = (kvMatch[2] ?? '').trim()
          i = j
        }
        continue
      }
      if (/^\s{8}run:\s*\|\s*$/u.test(line)) {
        const scriptLines: string[] = []
        for (let j = i + 1; j < block.length; j += 1) {
          const scriptLine = block[j] ?? ''
          if (scriptLine.trim().length > 0 && !/^\s{10}/u.test(scriptLine)) break
          scriptLines.push(scriptLine.slice(10))
          i = j
        }
        run = scriptLines.join('\n')
      }
    }
    return { name, id, condition, env, run }
  })
}

function parsePublishModeOptions(yamlText: string): {
  readonly defaultValue: string
  readonly type: string
  readonly options: readonly string[]
} {
  const lines = yamlText.split('\n')
  const start = lines.findIndex((line) => /^\s{6}publish_mode:\s*$/u.test(line))
  if (start < 0) return { defaultValue: '', type: '', options: [] }
  let defaultValue = ''
  let type = ''
  const options: string[] = []
  let inOptions = false

  for (let i = start + 1; i < lines.length; i += 1) {
    const line = lines[i] ?? ''
    if (/^\s{0,6}\S/u.test(line)) break
    const defMatch = /^\s{8}default:\s*'?([^']+)'?\s*$/u.exec(line)
    if (defMatch?.[1]) {
      defaultValue = defMatch[1].trim()
      inOptions = false
      continue
    }
    const typeMatch = /^\s{8}type:\s*(\S+)\s*$/u.exec(line)
    if (typeMatch?.[1]) {
      type = typeMatch[1].trim()
      inOptions = false
      continue
    }
    if (/^\s{8}options:\s*$/u.test(line)) {
      inOptions = true
      continue
    }
    if (inOptions) {
      const optMatch = /^\s{10}-\s*(\S+)\s*$/u.exec(line)
      if (optMatch?.[1]) options.push(optMatch[1].trim())
      else if (line.trim().length > 0) inOptions = false
    }
  }
  return { defaultValue, type, options }
}

async function runBashStep(
  script: string,
  envVars: Readonly<Record<string, string>>,
): Promise<{
  readonly exitCode: number | null
  readonly stdout: string
  readonly stderr: string
  readonly outputs: Readonly<Record<string, string>>
}> {
  const tempDir = await mkdtemp(join(tmpdir(), 'api-verify-workflow-step-'))
  const outputPath = join(tempDir, 'github-output.txt')
  await writeFile(outputPath, '', 'utf8')
  try {
    const result = await new Promise<{
      readonly exitCode: number | null
      readonly stdout: string
      readonly stderr: string
    }>((resolveRun, rejectRun) => {
      const child = spawn('bash', ['-c', script], {
        env: {
          PATH: process.env.PATH ?? '/usr/bin:/bin',
          GITHUB_OUTPUT: outputPath,
          ...envVars,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      let stdout = ''
      let stderr = ''
      child.stdout.on('data', (chunk: Buffer | string) => {
        stdout += String(chunk)
      })
      child.stderr.on('data', (chunk: Buffer | string) => {
        stderr += String(chunk)
      })
      child.on('error', rejectRun)
      child.on('close', (code) => {
        resolveRun({ exitCode: code, stdout, stderr })
      })
    })
    const outputRaw = await readFile(outputPath, 'utf8')
    const outputs: Record<string, string> = {}
    for (const line of outputRaw.split('\n')) {
      const idx = line.indexOf('=')
      if (idx > 0) outputs[line.slice(0, idx)] = line.slice(idx + 1)
    }
    return { ...result, outputs }
  } finally {
    await rm(tempDir, { recursive: true, force: true }).catch(() => {})
  }
}

async function makeSyntheticRecord(
  model: string,
  protocol: ApiProtocol = 'anthropic',
  checkedAt = '2026-01-15T02:00:00.000Z',
  requestId = `req_${model}`,
): Promise<AttestationModelRecord> {
  const pending = createPendingAttestationSnapshot(manifest)
  return reportToAttestationRecord({
    schema: 'xiuai-api-verify-report-v1',
    createdAt: checkedAt,
    durationMs: 950,
    target: {
      baseUrl: 'https://router-api.xiu.ai',
      protocol,
      model,
      transportMode: 'direct',
    },
    overallStatus: 'pass',
    circuitBreak: null,
    layer1: {
      status: 'pass',
      protocol,
      returnedModel: model,
      requestId,
      checks: [
        {
          id: 'l1-synthetic-pass',
          layer: 'layer1',
          title: 'Synthetic check',
          status: 'pass',
          summary: 'ok',
        },
      ],
      jitter: null,
      differentialDelta: null,
    },
    layer2: null,
    layer3: null,
    layer4: null,
    baseline: pending.dubiasBaseline,
  })
}

async function makeSyntheticSnapshot(
  count: number,
  options: { readonly prefix?: string; readonly checkedAt?: string } = {},
): Promise<PublicAttestationSnapshot> {
  const prefix = options.prefix ?? 'synthetic-model'
  const checkedAt = options.checkedAt ?? '2026-01-15T02:00:00.000Z'
  const protocols: readonly ApiProtocol[] = ['anthropic', 'openai-responses', 'gemini']
  const records: AttestationModelRecord[] = []
  for (let i = 0; i < count; i += 1) {
    const protocol = protocols[i % protocols.length] ?? 'anthropic'
    records.push(await makeSyntheticRecord(`${prefix}-${i + 1}`, protocol, checkedAt))
  }
  return sealAttestationSnapshot(manifest, records, {
    endpoint: 'https://router-api.xiu.ai',
    cadenceHours: 24,
    generatedAt: checkedAt,
  })
}

function makeMemoryKv(initial?: string) {
  const store = new Map<string, string>()
  if (initial !== undefined) store.set('attestation:latest:v1', initial)
  let putCount = 0
  return {
    kv: {
      get: async (key: string) => store.get(key) ?? null,
      put: async (key: string, value: string) => {
        putCount += 1
        store.set(key, value)
      },
    },
    getStored: () => store.get('attestation:latest:v1') ?? null,
    getPutCount: () => putCount,
  }
}

function makeWorkerFetch(
  kv: {
    readonly get: (key: string, type?: 'text') => Promise<string | null>
    readonly put: (key: string, value: string) => Promise<void>
  },
  writeToken: string,
): typeof fetch {
  return async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const req = new Request(url, init)
    return proxyRequest(req, {
      attestationKv: kv,
      attestationWriteToken: writeToken,
    })
  }
}

function runCronCli(
  args: readonly string[],
  envOverrides: Readonly<Record<string, string | undefined>>,
) {
  return new Promise<{
    readonly exitCode: number | null
    readonly stdout: string
    readonly stderr: string
  }>((resolveCli, rejectCli) => {
    const childEnv: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined) childEnv[k] = v
    }
    delete childEnv.ATTESTATION_PUBLISH_URL
    delete childEnv.ATTESTATION_WRITE_TOKEN
    for (const [k, v] of Object.entries(envOverrides)) {
      if (v === undefined) delete childEnv[k]
      else childEnv[k] = v
    }
    const child = spawn(process.execPath, [CRON_SCRIPT_PATH, ...args], {
      cwd: PACKAGE_ROOT,
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk: Buffer | string) => {
      stdout += String(chunk)
    })
    child.stderr.on('data', (chunk: Buffer | string) => {
      stderr += String(chunk)
    })
    child.on('error', rejectCli)
    child.on('close', (code) => {
      resolveCli({ exitCode: code, stdout, stderr })
    })
  })
}

describe('Layer 1: Workflow publish_mode isolation and credential separation', () => {
  const yamlText = readFileSync(WORKFLOW_PATH, 'utf8')
  const steps = parseWorkflowSteps(yamlText)
  const planStep = steps.find((step) => step.id === 'plan')
  const dryRunStep = steps.find((step) => step.condition.includes("== 'dry-run'"))
  const publishStep = steps.find(
    (step) => step.condition.includes("== 'full-publish'") && step.condition.includes("== 'merge'"),
  )

  it('defines safe publish_mode choices and physically omits publish secrets from the dry-run step', () => {
    const publishMode = parsePublishModeOptions(yamlText)
    expect(publishMode.defaultValue).toBe('auto')
    expect(publishMode.type).toBe('choice')
    expect(publishMode.options).toEqual(['auto', 'dry-run', 'merge'])

    expect(yamlText).toContain('schedule:')
    expect(planStep).toBeDefined()
    expect(planStep?.env.ATTESTATION_PUBLISH_URL).toBeUndefined()
    expect(planStep?.env.ATTESTATION_WRITE_TOKEN).toBeUndefined()

    expect(dryRunStep).toBeDefined()
    expect(dryRunStep?.env.ATTESTATION_PUBLISH_URL).toBeUndefined()
    expect(dryRunStep?.env.ATTESTATION_WRITE_TOKEN).toBeUndefined()
    expect(JSON.stringify(dryRunStep?.env)).not.toContain('ATTESTATION_PUBLISH_URL')
    expect(JSON.stringify(dryRunStep?.env)).not.toContain('ATTESTATION_WRITE_TOKEN')
    expect(dryRunStep?.run).toContain('--no-publish')
    expect(dryRunStep?.run).not.toContain('--allow-partial-overwrite')
    expect(dryRunStep?.run).not.toContain('--allow-snapshot-shrink')

    expect(publishStep).toBeDefined()
    expect(publishStep?.env.ATTESTATION_PUBLISH_URL).toContain('secrets.ATTESTATION_PUBLISH_URL')
    expect(publishStep?.env.ATTESTATION_WRITE_TOKEN).toContain('secrets.ATTESTATION_WRITE_TOKEN')
    expect(publishStep?.run).toContain('--merge-existing')
    expect(publishStep?.run).toContain('--sync-catalog')
    expect(publishStep?.run).not.toContain('--allow-partial-overwrite')
    expect(publishStep?.run).not.toContain('--allow-snapshot-shrink')

    const concurrencyMatch = /^concurrency:\n((?: {2}.*\n)+)/mu.exec(yamlText)
    expect(concurrencyMatch).not.toBeNull()
    const concurrencyBlock = concurrencyMatch?.[1] ?? ''
    const concurrencyKeys = concurrencyBlock
      .trim()
      .split('\n')
      .map((line) => line.trim().split(':')[0])
    expect(concurrencyKeys).toEqual(['group', 'cancel-in-progress'])
    expect(concurrencyBlock).toContain('cancel-in-progress: false')

    const groupExprMatch = /group:\s*\$\{\{\s*(.+?)\s*\}\}/u.exec(concurrencyBlock)
    expect(groupExprMatch?.[1]).toBeTruthy()
    const groupExpr = groupExprMatch?.[1] ?? ''

    const evalConcurrencyGroup = (ctx: {
      readonly eventName: string
      readonly runId: string
      readonly publishMode: string
      readonly targets: string
    }): string => {
      const tokens: string[] = []
      let pos = 0
      while (pos < groupExpr.length) {
        const ch = groupExpr[pos] ?? ''
        if (/\s/u.test(ch)) {
          pos += 1
          continue
        }
        const two = groupExpr.slice(pos, pos + 2)
        if (two === '&&' || two === '||' || two === '==' || two === '!=') {
          tokens.push(two)
          pos += 2
          continue
        }
        if (ch === '(' || ch === ')' || ch === ',') {
          tokens.push(ch)
          pos += 1
          continue
        }
        if (ch === "'") {
          const end = groupExpr.indexOf("'", pos + 1)
          if (end < 0) throw new Error('Unterminated string literal in workflow expression')
          tokens.push(groupExpr.slice(pos, end + 1))
          pos = end + 1
          continue
        }
        const identMatch = /^[a-zA-Z0-9_.-]+/u.exec(groupExpr.slice(pos))
        if (!identMatch?.[0]) {
          throw new Error(`Unexpected token at "${groupExpr.slice(pos)}"`)
        }
        tokens.push(identMatch[0])
        pos += identMatch[0].length
      }
      let idx = 0
      const peek = () => tokens[idx]
      const consume = (expected?: string) => {
        const tok = tokens[idx]
        if (expected && tok !== expected) {
          throw new Error(`Expected "${expected}", got "${tok ?? 'EOF'}"`)
        }
        idx += 1
        return tok ?? ''
      }
      const parsePrimary = (): string | boolean => {
        const tok = peek()
        if (tok === '(') {
          consume('(')
          const inner = parseOr()
          consume(')')
          return inner
        }
        if (tok?.startsWith("'")) {
          return consume().slice(1, -1)
        }
        const ident = consume()
        if (ident === 'format') {
          consume('(')
          const template = String(parseOr())
          consume(',')
          const arg0 = String(parseOr())
          consume(')')
          return template.replace('{0}', arg0)
        }
        if (ident === 'github.event_name') return ctx.eventName
        if (ident === 'github.run_id') return ctx.runId
        if (ident === 'github.event.inputs.publish_mode') return ctx.publishMode
        if (ident === 'github.event.inputs.targets') return ctx.targets
        throw new Error(`Unsupported workflow expression identifier: ${ident}`)
      }
      const parseEq = (): string | boolean => {
        let left = parsePrimary()
        while (peek() === '==' || peek() === '!=') {
          const op = consume()
          const right = parsePrimary()
          left = op === '==' ? left === right : left !== right
        }
        return left
      }
      const parseAnd = (): string | boolean => {
        let left = parseEq()
        while (peek() === '&&') {
          consume('&&')
          const right = parseEq()
          left = left ? right : false
        }
        return left
      }
      const parseOr = (): string | boolean => {
        let left = parseAnd()
        while (peek() === '||') {
          consume('||')
          const right = parseAnd()
          left = left ? left : right
        }
        return left
      }
      const result = parseOr()
      expect(idx).toBe(tokens.length)
      return String(result)
    }

    expect(
      evalConcurrencyGroup({ eventName: 'schedule', runId: '42', publishMode: '', targets: '' }),
    ).toBe('xiuai-attestation-publish')
    expect(
      evalConcurrencyGroup({
        eventName: 'workflow_dispatch',
        runId: '42',
        publishMode: 'auto',
        targets: '',
      }),
    ).toBe('xiuai-attestation-publish')
    expect(
      evalConcurrencyGroup({
        eventName: 'workflow_dispatch',
        runId: '42',
        publishMode: 'merge',
        targets: 'anthropic:claude-sonnet-5-5',
      }),
    ).toBe('xiuai-attestation-publish')
    expect(
      evalConcurrencyGroup({
        eventName: 'workflow_dispatch',
        runId: '42',
        publishMode: 'dry-run',
        targets: '',
      }),
    ).toBe('xiuai-attestation-dry-run-42')
    expect(
      evalConcurrencyGroup({
        eventName: 'workflow_dispatch',
        runId: '42',
        publishMode: 'dry-run',
        targets: 'anthropic:claude-sonnet-5-5',
      }),
    ).toBe('xiuai-attestation-dry-run-42')
    expect(
      evalConcurrencyGroup({
        eventName: 'workflow_dispatch',
        runId: '42',
        publishMode: 'auto',
        targets: 'anthropic:claude-sonnet-5-5',
      }),
    ).toBe('xiuai-attestation-dry-run-42')
    expect(
      evalConcurrencyGroup({
        eventName: 'workflow_dispatch',
        runId: '42',
        publishMode: '',
        targets: 'anthropic:claude-sonnet-5-5',
      }),
    ).toBe('xiuai-attestation-dry-run-42')
  })

  it('executes the workflow plan script accurately across schedule, auto, dry-run, merge, and invalid inputs', async () => {
    expect(planStep?.run).toBeTruthy()
    const script = planStep?.run ?? ''

    const scheduled = await runBashStep(script, {
      EVENT_NAME: 'schedule',
      RAW_TARGETS: '',
      RAW_PUBLISH_MODE: 'auto',
    })
    expect(scheduled.exitCode).toBe(0)
    expect(scheduled.outputs.effective_mode).toBe('full-publish')
    expect(scheduled.outputs.targets).toBe('')

    const autoFull = await runBashStep(script, {
      EVENT_NAME: 'workflow_dispatch',
      RAW_TARGETS: '   ',
      RAW_PUBLISH_MODE: 'auto',
    })
    expect(autoFull.exitCode).toBe(0)
    expect(autoFull.outputs.effective_mode).toBe('full-publish')
    expect(autoFull.outputs.targets).toBe('')

    const autoTargeted = await runBashStep(script, {
      EVENT_NAME: 'workflow_dispatch',
      RAW_TARGETS: '  anthropic:claude-sonnet-5-5  ',
      RAW_PUBLISH_MODE: 'auto',
    })
    expect(autoTargeted.exitCode).toBe(0)
    expect(autoTargeted.outputs.effective_mode).toBe('dry-run')
    expect(autoTargeted.outputs.targets).toBe('anthropic:claude-sonnet-5-5')

    const dryRunFull = await runBashStep(script, {
      EVENT_NAME: 'workflow_dispatch',
      RAW_TARGETS: '',
      RAW_PUBLISH_MODE: 'dry-run',
    })
    expect(dryRunFull.exitCode).toBe(0)
    expect(dryRunFull.outputs.effective_mode).toBe('dry-run')

    const dryRunTargeted = await runBashStep(script, {
      EVENT_NAME: 'workflow_dispatch',
      RAW_TARGETS: 'gemini:gemini-4-neon',
      RAW_PUBLISH_MODE: 'dry-run',
    })
    expect(dryRunTargeted.exitCode).toBe(0)
    expect(dryRunTargeted.outputs.effective_mode).toBe('dry-run')
    expect(dryRunTargeted.outputs.targets).toBe('gemini:gemini-4-neon')

    const mergeTargeted = await runBashStep(script, {
      EVENT_NAME: 'workflow_dispatch',
      RAW_TARGETS: 'anthropic:claude-sonnet-5-5',
      RAW_PUBLISH_MODE: 'merge',
    })
    expect(mergeTargeted.exitCode).toBe(0)
    expect(mergeTargeted.outputs.effective_mode).toBe('merge')
    expect(mergeTargeted.outputs.targets).toBe('anthropic:claude-sonnet-5-5')

    const mergeEmptyTargets = await runBashStep(script, {
      EVENT_NAME: 'workflow_dispatch',
      RAW_TARGETS: '   ',
      RAW_PUBLISH_MODE: 'merge',
    })
    expect(mergeEmptyTargets.exitCode).toBe(1)
    expect(mergeEmptyTargets.stderr).toContain('publish_mode=merge requires non-empty targets')

    const invalidMode = await runBashStep(script, {
      EVENT_NAME: 'workflow_dispatch',
      RAW_TARGETS: 'anthropic:claude-sonnet-5-5',
      RAW_PUBLISH_MODE: 'force-overwrite',
    })
    expect(invalidMode.exitCode).toBe(1)
    expect(invalidMode.stderr).toContain('Unsupported publish_mode')

    const multilineTargets = await runBashStep(script, {
      EVENT_NAME: 'workflow_dispatch',
      RAW_TARGETS: 'anthropic:claude-sonnet-5-5\neffective_mode=full-publish',
      RAW_PUBLISH_MODE: 'auto',
    })
    expect(multilineTargets.exitCode).toBe(1)
    expect(multilineTargets.stderr).toContain('single comma-separated line')
  })
})

describe('Layer 2: CLI policy guard, safe incremental merge, and pre-PUT shrink guard', () => {
  it('keeps shrink guard constants synchronized between cron guard and worker proxy', () => {
    expect(SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS).toBe(5)
    expect(SNAPSHOT_SHRINK_MIN_RATIO).toBe(0.5)
    expect(SNAPSHOT_SHRINK_OVERRIDE_HEADER).toBe('X-Allow-Snapshot-Shrink')
    expect(WORKER_SHRINK_MIN_EXISTING).toBe(SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS)
    expect(WORKER_SHRINK_MIN_RATIO).toBe(SNAPSHOT_SHRINK_MIN_RATIO)
    expect(WORKER_SHRINK_HEADER).toBe(SNAPSHOT_SHRINK_OVERRIDE_HEADER)
  })

  it('enforces safe CLI publish config combinations and blocks bare partial overwrites', () => {
    const barePartial = validateCronPublishConfig({
      hasTargets: true,
      syncCatalog: false,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken: 'token-1234',
      noPublish: false,
      mergeExisting: false,
      allowPartialOverwrite: false,
    })
    expect(barePartial.ok).toBe(false)
    if (!barePartial.ok) {
      expect(barePartial.reason).toContain('--no-publish')
      expect(barePartial.reason).toContain('--merge-existing')
    }

    expect(
      validateCronPublishConfig({
        hasTargets: true,
        syncCatalog: false,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken: 'token-1234',
        noPublish: true,
        mergeExisting: false,
        allowPartialOverwrite: false,
      }),
    ).toEqual({ ok: true, mode: 'dry-run' })

    expect(
      validateCronPublishConfig({
        hasTargets: true,
        syncCatalog: false,
        publishUrl: '',
        writeToken: '',
        noPublish: false,
        mergeExisting: false,
        allowPartialOverwrite: false,
      }),
    ).toEqual({ ok: true, mode: 'dry-run' })

    expect(
      validateCronPublishConfig({
        hasTargets: true,
        syncCatalog: false,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken: 'token-1234',
        noPublish: false,
        mergeExisting: true,
        allowPartialOverwrite: false,
      }),
    ).toEqual({ ok: true, mode: 'merge-existing' })

    expect(
      validateCronPublishConfig({
        hasTargets: false,
        syncCatalog: true,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken: 'token-1234',
        noPublish: false,
        mergeExisting: false,
        allowPartialOverwrite: false,
      }),
    ).toEqual({ ok: true, mode: 'full-publish' })

    expect(
      validateCronPublishConfig({
        hasTargets: false,
        syncCatalog: false,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken: 'token-1234',
        noPublish: false,
        mergeExisting: true,
        allowPartialOverwrite: false,
      }).ok,
    ).toBe(false)

    expect(
      validateCronPublishConfig({
        hasTargets: true,
        syncCatalog: false,
        publishUrl: '',
        writeToken: 'token-1234',
        noPublish: false,
        mergeExisting: true,
        allowPartialOverwrite: false,
      }).ok,
    ).toBe(false)

    expect(
      validateCronPublishConfig({
        hasTargets: true,
        syncCatalog: false,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken: '',
        noPublish: false,
        mergeExisting: true,
        allowPartialOverwrite: false,
      }).ok,
    ).toBe(false)

    expect(
      validateCronPublishConfig({
        hasTargets: true,
        syncCatalog: false,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken: 'token-1234',
        noPublish: true,
        mergeExisting: true,
        allowPartialOverwrite: false,
      }).ok,
    ).toBe(false)

    expect(
      validateCronPublishConfig({
        hasTargets: true,
        syncCatalog: true,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken: 'token-1234',
        noPublish: false,
        mergeExisting: false,
        allowPartialOverwrite: false,
      }).ok,
    ).toBe(false)
  })

  it('merges targeted records in place while preserving untouched models, order, and sealing SHA-256', async () => {
    const existing = await makeSyntheticSnapshot(6, {
      prefix: 'model',
      checkedAt: '2026-01-15T02:00:00.000Z',
    })
    const targetKeyRecord = existing.records[2]
    expect(targetKeyRecord).toBeDefined()
    const updatedExisting = await makeSyntheticRecord(
      targetKeyRecord?.model ?? 'model-3',
      targetKeyRecord?.protocol ?? 'gemini',
      '2026-01-16T03:00:00.000Z',
      'req_updated_3',
    )
    const brandNew = await makeSyntheticRecord(
      'model-brand-new',
      'anthropic',
      '2026-01-16T03:05:00.000Z',
      'req_brand_new',
    )

    const mergedRecords = mergeAttestationRecords(existing.records, [updatedExisting, brandNew])
    expect(mergedRecords).toHaveLength(7)
    expect(mergedRecords.map((r) => `${r.protocol}:${r.model}`)).toEqual([
      ...existing.records.map((r) => `${r.protocol}:${r.model}`),
      'anthropic:model-brand-new',
    ])
    expect(mergedRecords[0]?.requestId).toBe(existing.records[0]?.requestId)
    expect(mergedRecords[2]?.requestId).toBe('req_updated_3')
    expect(mergedRecords[6]?.requestId).toBe('req_brand_new')

    const sealed = await sealMergedAttestationSnapshot(existing, [updatedExisting, brandNew], {
      manifest,
      generatedAt: '2026-01-16T03:10:00.000Z',
    })
    expect(isValidAttestationSnapshot(sealed)).toBe(true)
    expect(sealed.records).toHaveLength(7)
    expect(sealed.snapshotSha256).not.toBe(existing.snapshotSha256)

    const pending = createPendingAttestationSnapshot(manifest)
    await expect(sealMergedAttestationSnapshot(pending, [brandNew], { manifest })).rejects.toThrow(
      /invalid, pending, or empty/u,
    )
  })

  it('evaluates shrink guard thresholds accurately including boundary cases', () => {
    const blocked29to1 = evaluateSnapshotShrinkGuard(29, 1)
    expect(blocked29to1.allowed).toBe(false)
    expect(blocked29to1.minRequiredCount).toBe(15)
    expect(blocked29to1.diagnostic).toContain('existingCount=29')
    expect(blocked29to1.diagnostic).toContain('incomingCount=1')
    expect(blocked29to1.diagnostic).toContain('minRequiredCount=15')

    expect(evaluateSnapshotShrinkGuard(29, 14).allowed).toBe(false)
    expect(evaluateSnapshotShrinkGuard(29, 15).allowed).toBe(true)
    expect(evaluateSnapshotShrinkGuard(5, 2).allowed).toBe(false)
    expect(evaluateSnapshotShrinkGuard(5, 3).allowed).toBe(true)
    expect(evaluateSnapshotShrinkGuard(4, 1).allowed).toBe(true)

    const overridden = evaluateSnapshotShrinkGuard(29, 1, { allowSnapshotShrink: true })
    expect(overridden.allowed).toBe(true)
    expect(overridden.overridden).toBe(true)
  })

  it('blocks shrink overwrites, enforces fail-closed GET errors, allows cold start, and sends override header only when allowed', async () => {
    const live29 = await makeSyntheticSnapshot(29)
    const single1 = await makeSyntheticSnapshot(1, { prefix: 'single-model' })
    const publishUrl = 'https://verify-proxy.xiu.ai/attestation.json'
    const writeToken = 'test-write-token-9999'

    let putAttempts = 0
    const shrinkLogs: string[] = []
    const blockedShrink = await publishWithQualityGuard({
      orderedRecords: single1.records,
      snapshot: single1,
      publishUrl,
      writeToken,
      fetchImpl: async (_url, init) => {
        if (init?.method === 'PUT') {
          putAttempts += 1
          return Response.json({ ok: true })
        }
        return Response.json(live29)
      },
      stderr: (msg) => {
        shrinkLogs.push(msg)
      },
    })
    expect(blockedShrink.published).toBe(false)
    expect(blockedShrink.exitCode).toBe(1)
    expect(blockedShrink.shrinkGuard?.allowed).toBe(false)
    expect(putAttempts).toBe(0)
    expect(shrinkLogs.join('')).toContain('existingCount=29')
    expect(shrinkLogs.join('')).toContain('incomingCount=1')
    expect(shrinkLogs.join('')).toContain('minRequiredCount=15')

    for (const badGet of [
      async () => {
        throw new Error('connect ETIMEDOUT')
      },
      async () => new Response('upstream error', { status: 503 }),
      async () => new Response('forbidden', { status: 403 }),
      async () => new Response('{not-json', { status: 200 }),
    ]) {
      let puts = 0
      const errs: string[] = []
      const res = await publishWithQualityGuard({
        orderedRecords: single1.records,
        snapshot: single1,
        publishUrl,
        writeToken,
        fetchImpl: async (_url, init) => {
          if (init?.method === 'PUT') {
            puts += 1
            return Response.json({ ok: true })
          }
          return badGet()
        },
        stderr: (msg) => {
          errs.push(msg)
        },
      })
      expect(res.published).toBe(false)
      expect(res.exitCode).toBe(1)
      expect(puts).toBe(0)
      expect(errs.join('')).toContain('fail-closed')
    }

    const pendingSnap = createPendingAttestationSnapshot(manifest)
    for (const initialResp of [
      () => new Response(JSON.stringify({ error: { message: 'none' } }), { status: 404 }),
      () => Response.json(pendingSnap),
    ]) {
      let stored: string | null = null
      let capturedShrinkHeader: string | null = null
      const res = await publishWithQualityGuard({
        orderedRecords: single1.records,
        snapshot: single1,
        publishUrl,
        writeToken,
        fetchImpl: async (_url, init) => {
          if (init?.method === 'PUT') {
            capturedShrinkHeader = new Headers(init.headers).get(SNAPSHOT_SHRINK_OVERRIDE_HEADER)
            stored = String(init.body ?? '')
            return Response.json({ ok: true })
          }
          if (!stored) return initialResp()
          return new Response(stored, {
            status: 200,
            headers: { 'content-type': 'application/json' },
          })
        },
        stdout: () => {},
        stderr: () => {},
      })
      expect(res.published).toBe(true)
      expect(res.exitCode).toBe(0)
      expect(capturedShrinkHeader).toBeNull()
    }

    let forcedHeader: string | null = null
    let forcedStored = JSON.stringify(live29)
    const forced = await publishWithQualityGuard({
      orderedRecords: single1.records,
      snapshot: single1,
      publishUrl,
      writeToken,
      allowSnapshotShrink: true,
      fetchImpl: async (_url, init) => {
        if (init?.method === 'PUT') {
          forcedHeader = new Headers(init.headers).get(SNAPSHOT_SHRINK_OVERRIDE_HEADER)
          forcedStored = String(init.body ?? '')
          return Response.json({ ok: true })
        }
        return new Response(forcedStored, {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      },
      stdout: () => {},
      stderr: () => {},
    })
    expect(forced.published).toBe(true)
    expect(forced.exitCode).toBe(0)
    expect(forcedHeader).toBe('1')

    await expect(
      publishAttestationSnapshot(publishUrl, writeToken, single1, async () =>
        Response.json(
          {
            error: {
              code: 'snapshot_shrink_blocked',
              message: 'Server refused shrink overwrite',
            },
            existingCount: 29,
            incomingCount: 1,
            minRequiredCount: 15,
          },
          { status: 409 },
        ),
      ),
    ).rejects.toThrow(
      /HTTP 409 snapshot_shrink_blocked.*Server refused shrink overwrite.*existingCount=29, incomingCount=1, minRequiredCount=15/u,
    )
  })

  it('supports --merge-existing end-to-end and stays fail-closed on missing or broken existing snapshots', async () => {
    const live29 = await makeSyntheticSnapshot(29, { prefix: 'catalog-model' })
    const replacement = await makeSyntheticRecord(
      'catalog-model-4',
      live29.records[3]?.protocol ?? 'anthropic',
      '2026-01-16T05:00:00.000Z',
      'req_merged_replacement',
    )
    const addition = await makeSyntheticRecord(
      'catalog-model-30',
      'gemini',
      '2026-01-16T05:01:00.000Z',
      'req_merged_addition',
    )
    const incomingSnap = await sealAttestationSnapshot(manifest, [replacement, addition])
    const publishUrl = 'https://verify-proxy.xiu.ai/attestation.json'
    const writeToken = 'test-merge-token-7777'

    const mem = makeMemoryKv(JSON.stringify(live29))
    const mergedOutcome = await publishWithQualityGuard({
      orderedRecords: [replacement, addition],
      snapshot: incomingSnap,
      publishUrl,
      writeToken,
      manifest,
      isPartialTargets: true,
      mergeExisting: true,
      fetchImpl: makeWorkerFetch(mem.kv, writeToken),
      stdout: () => {},
      stderr: () => {},
    })
    expect(mergedOutcome.published).toBe(true)
    expect(mergedOutcome.exitCode).toBe(0)
    expect(mergedOutcome.mergedFromExistingCount).toBe(29)
    expect(mergedOutcome.publishedSnapshot?.records).toHaveLength(30)
    expect(mem.getPutCount()).toBe(1)

    const persisted = JSON.parse(mem.getStored() ?? '{}') as PublicAttestationSnapshot
    expect(isValidAttestationSnapshot(persisted)).toBe(true)
    expect(persisted.records).toHaveLength(30)
    expect(persisted.records[3]?.requestId).toBe('req_merged_replacement')
    expect(persisted.records[0]?.requestId).toBe(live29.records[0]?.requestId)
    expect(persisted.records[29]?.model).toBe('catalog-model-30')
    expect(persisted.snapshotSha256).toBe(mergedOutcome.publishedSnapshot?.snapshotSha256)

    const failureCases: readonly { readonly name: string; readonly fetchImpl: typeof fetch }[] = [
      {
        name: 'http-404',
        fetchImpl: async () => new Response('missing', { status: 404 }),
      },
      {
        name: 'http-500',
        fetchImpl: async () => new Response('boom', { status: 500 }),
      },
      {
        name: 'network-error',
        fetchImpl: async () => {
          throw new Error('ECONNRESET')
        },
      },
      {
        name: 'corrupt-json',
        fetchImpl: async () => new Response('{broken', { status: 200 }),
      },
      {
        name: 'pending-snapshot',
        fetchImpl: async () => Response.json(createPendingAttestationSnapshot(manifest)),
      },
    ]

    for (const tc of failureCases) {
      let puts = 0
      const errs: string[] = []
      const res = await publishWithQualityGuard({
        orderedRecords: [replacement],
        snapshot: incomingSnap,
        publishUrl,
        writeToken,
        manifest,
        isPartialTargets: true,
        mergeExisting: true,
        fetchImpl: async (url, init) => {
          if (init?.method === 'PUT') {
            puts += 1
            return Response.json({ ok: true })
          }
          return tc.fetchImpl(url, init)
        },
        stderr: (msg) => {
          errs.push(msg)
        },
      })
      expect(res.published, tc.name).toBe(false)
      expect(res.exitCode, tc.name).toBe(1)
      expect(puts, tc.name).toBe(0)
      expect(errs.join(''), tc.name).toContain('--merge-existing fail-closed')
    }
  })

  it('blocks partial --targets runs in attestation-cron CLI while supporting --no-publish and --merge-existing end-to-end', async () => {
    const existingLive = await makeSyntheticSnapshot(6, { prefix: 'existing-model' })
    const targetToReplace = await makeSyntheticRecord(
      'claude-haiku-5-5',
      'anthropic',
      '2026-01-15T02:00:00.000Z',
      'req_old_haiku',
    )
    const writeToken = 'cli-e2e-write-token-8888'
    let mem = makeMemoryKv()
    let upstreamModelRequests = 0

    const server = createServer((req, res) => {
      const reqUrl = req.url ?? '/'
      let bodyText = ''
      req.on('data', (chunk: Buffer | string) => {
        bodyText += String(chunk)
      })
      req.on('end', async () => {
        const reqPath = new URL(reqUrl, 'http://127.0.0.1').pathname
        if (reqPath === '/attestation.json') {
          const workerReq = new Request(`https://verify-proxy.xiu.ai${reqUrl}`, {
            method: req.method ?? 'GET',
            headers: req.headers as Record<string, string>,
            ...(req.method === 'PUT' ? { body: bodyText } : {}),
          })
          const workerResp = await proxyRequest(workerReq, {
            attestationKv: mem.kv,
            attestationWriteToken: writeToken,
          })
          res.writeHead(workerResp.status, Object.fromEntries(workerResp.headers.entries()))
          res.end(await workerResp.text())
          return
        }

        upstreamModelRequests += 1
        const parsed = bodyText ? (JSON.parse(bodyText) as { model?: string }) : {}
        const model = parsed.model ?? 'claude-haiku-5-5'
        const sampleNumbers = Array.from({ length: 320 }, (_, idx) => (idx * 37 + 17) % 100).join(
          ' ',
        )
        res.writeHead(200, {
          'content-type': 'text/event-stream',
          'request-id': `req_fresh_${model}`,
        })
        res.end(
          `${[
            `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_fresh', model, usage: { input_tokens: 45, output_tokens: 0 } } })}`,
            `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: sampleNumbers } })}`,
            `data: ${JSON.stringify({ type: 'content_block_stop', index: 0 })}`,
            `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 160 } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ].join('\n\n')}\n\n`,
        )
      })
    })

    await new Promise<void>((resolveReady, rejectReady) => {
      server.once('error', rejectReady)
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', rejectReady)
        resolveReady()
      })
    })

    const tempDir = await mkdtemp(join(tmpdir(), 'api-verify-cli-safeguard-'))
    const { port } = server.address() as AddressInfo
    const origin = `http://127.0.0.1:${port}`
    const seededLive = await sealAttestationSnapshot(
      manifest,
      [...existingLive.records, targetToReplace],
      { endpoint: origin },
    )
    mem = makeMemoryKv(JSON.stringify(seededLive))

    try {
      const bareOut = join(tempDir, 'bare.json')
      const bareRun = await runCronCli(
        [
          '--base-url',
          origin,
          '--claude-tracks',
          'api',
          '--targets',
          'anthropic:claude-haiku-5-5',
          '--claude-delay-ms',
          '0',
          '--claude-jitter-ms',
          '0',
          '--retry-cooldown-ms',
          '0',
          '--out',
          bareOut,
        ],
        {
          XIUAI_VERIFY_API_KEY: 'test-synthetic-key-0001',
          ATTESTATION_PUBLISH_URL: `${origin}/attestation.json`,
          ATTESTATION_WRITE_TOKEN: writeToken,
        },
      )
      expect(bareRun.exitCode).toBe(1)
      expect(bareRun.stderr).toContain('Refusing to overwrite live attestation snapshot')
      expect(upstreamModelRequests).toBe(0)
      expect(mem.getPutCount()).toBe(0)
      expect(mem.getStored()).toBe(JSON.stringify(seededLive))

      const dryOut = join(tempDir, 'dry.json')
      const dryRun = await runCronCli(
        [
          '--base-url',
          origin,
          '--claude-tracks',
          'api',
          '--targets',
          'anthropic:claude-haiku-5-5',
          '--no-publish',
          '--claude-delay-ms',
          '0',
          '--claude-jitter-ms',
          '0',
          '--retry-cooldown-ms',
          '0',
          '--out',
          dryOut,
        ],
        {
          XIUAI_VERIFY_API_KEY: 'test-synthetic-key-0001',
          ATTESTATION_PUBLISH_URL: `${origin}/attestation.json`,
          ATTESTATION_WRITE_TOKEN: writeToken,
        },
      )
      expect(dryRun.exitCode).toBe(0)
      expect(dryRun.stdout).toContain('Skipping cloud publish (--no-publish dry-run mode)')
      expect(upstreamModelRequests).toBeGreaterThan(0)
      expect(mem.getPutCount()).toBe(0)
      const dryArtifact = JSON.parse(await readFile(dryOut, 'utf8')) as PublicAttestationSnapshot
      expect(isValidAttestationSnapshot(dryArtifact)).toBe(true)
      expect(dryArtifact.records).toHaveLength(1)
      expect(dryArtifact.records[0]?.model).toBe('claude-haiku-5-5')

      const mergeOut = join(tempDir, 'merge.json')
      const mergeRun = await runCronCli(
        [
          '--base-url',
          origin,
          '--claude-tracks',
          'api',
          '--targets',
          'anthropic:claude-haiku-5-5,anthropic:claude-haiku-4-5',
          '--merge-existing',
          '--claude-delay-ms',
          '0',
          '--claude-jitter-ms',
          '0',
          '--retry-cooldown-ms',
          '0',
          '--out',
          mergeOut,
        ],
        {
          XIUAI_VERIFY_API_KEY: 'test-synthetic-key-0001',
          ATTESTATION_PUBLISH_URL: `${origin}/attestation.json`,
          ATTESTATION_WRITE_TOKEN: writeToken,
        },
      )
      expect(mergeRun.exitCode).toBe(0)
      expect(mem.getPutCount()).toBe(1)

      const mergedStored = JSON.parse(mem.getStored() ?? '{}') as PublicAttestationSnapshot
      expect(isValidAttestationSnapshot(mergedStored)).toBe(true)
      expect(mergedStored.records).toHaveLength(8)
      expect(mergedStored.records.slice(0, 6).map((r) => r.model)).toEqual(
        existingLive.records.map((r) => r.model),
      )
      expect(mergedStored.records[6]?.model).toBe('claude-haiku-5-5')
      expect(mergedStored.records[6]?.requestId).not.toBe('req_old_haiku')
      expect(mergedStored.records[7]?.model).toBe('claude-haiku-4-5')

      const mergedArtifact = JSON.parse(
        await readFile(mergeOut, 'utf8'),
      ) as PublicAttestationSnapshot
      expect(mergedArtifact.snapshotSha256).toBe(mergedStored.snapshotSha256)
      expect(mergedArtifact.records).toHaveLength(8)
    } finally {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {})
      await new Promise<void>((resolveClose) => {
        server.close(() => resolveClose())
        server.closeAllConnections?.()
      })
    }
  })

  it('fetches and classifies existing snapshots cleanly', async () => {
    const live = await makeSyntheticSnapshot(3)
    const pending = createPendingAttestationSnapshot(manifest)

    const notFound = await fetchExistingAttestationSnapshot(
      'https://verify-proxy.xiu.ai/attestation.json',
      async () => new Response('not found', { status: 404 }),
    )
    expect(notFound.state).toBe('not_found')

    const pendingRes = await fetchExistingAttestationSnapshot(
      'https://verify-proxy.xiu.ai/attestation.json',
      async () => Response.json(pending),
    )
    expect(pendingRes.state).toBe('pending_or_empty')

    const liveRes = await fetchExistingAttestationSnapshot(
      'https://verify-proxy.xiu.ai/attestation.json',
      async () => Response.json(live),
    )
    expect(liveRes.state).toBe('live')
    if (liveRes.state === 'live') {
      expect(liveRes.snapshot.records).toHaveLength(3)
    }

    const schemaErr = await fetchExistingAttestationSnapshot(
      'https://verify-proxy.xiu.ai/attestation.json',
      async () => Response.json({ status: 'live', records: [] }),
    )
    expect(schemaErr.state).toBe('error')
  })
})

describe('Layer 3: verify-proxy Worker hard shrink guard on PUT /attestation.json', () => {
  const writeToken = 'worker-write-secret-5555'

  it('exposes shrink override, cache-control, and optimistic lock headers in CORS preflight', async () => {
    expect(WORKER_EXPECTED_SHA256_HEADER).toBe(SNAPSHOT_EXPECTED_SHA256_HEADER)
    expect(SNAPSHOT_EXPECTED_SHA256_HEADER).toBe('X-Expected-Snapshot-Sha256')
    const preflight = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', { method: 'OPTIONS' }),
      {},
    )
    expect(preflight.status).toBe(204)
    const allowedHeaders =
      preflight.headers.get('access-control-allow-headers')?.toLowerCase() ?? ''
    expect(allowedHeaders).toContain('x-allow-snapshot-shrink')
    expect(allowedHeaders).toContain('x-expected-snapshot-sha256')
    expect(allowedHeaders).toContain('cache-control')
  })

  it('returns HTTP 409 Conflict with structured counts on shrink attempts and leaves KV intact until override header is sent', async () => {
    const live29 = await makeSyntheticSnapshot(29)
    const live14 = await makeSyntheticSnapshot(14)
    const live15 = await makeSyntheticSnapshot(15)
    const live1 = await makeSyntheticSnapshot(1, { prefix: 'targeted' })

    const mem = makeMemoryKv(JSON.stringify(live29))

    const blocked1 = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
        },
        body: JSON.stringify(live1),
      }),
      { attestationKv: mem.kv, attestationWriteToken: writeToken },
    )
    expect(blocked1.status).toBe(409)
    const blocked1Body = (await blocked1.json()) as {
      readonly error: { readonly code: string; readonly message: string }
      readonly existingCount: number
      readonly incomingCount: number
      readonly minRequiredCount: number
    }
    expect(blocked1Body.error.code).toBe('snapshot_shrink_blocked')
    expect(blocked1Body.existingCount).toBe(29)
    expect(blocked1Body.incomingCount).toBe(1)
    expect(blocked1Body.minRequiredCount).toBe(15)
    expect(mem.getPutCount()).toBe(0)
    expect(mem.getStored()).toBe(JSON.stringify(live29))

    const blocked14 = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
          [SNAPSHOT_SHRINK_OVERRIDE_HEADER]: '0',
        },
        body: JSON.stringify(live14),
      }),
      { attestationKv: mem.kv, attestationWriteToken: writeToken },
    )
    expect(blocked14.status).toBe(409)
    expect(mem.getPutCount()).toBe(0)

    const unauthShrink = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer wrong-token',
        },
        body: JSON.stringify(live1),
      }),
      { attestationKv: mem.kv, attestationWriteToken: writeToken },
    )
    expect(unauthShrink.status).toBe(401)

    const allowed15 = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
        },
        body: JSON.stringify(live15),
      }),
      { attestationKv: mem.kv, attestationWriteToken: writeToken },
    )
    expect(allowed15.status).toBe(200)
    expect(mem.getPutCount()).toBe(1)

    const forced1 = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
          [SNAPSHOT_SHRINK_OVERRIDE_HEADER]: '1',
        },
        body: JSON.stringify(live1),
      }),
      { attestationKv: mem.kv, attestationWriteToken: writeToken },
    )
    expect(forced1.status).toBe(200)
    expect(mem.getPutCount()).toBe(2)
    const afterForce = JSON.parse(mem.getStored() ?? '{}') as PublicAttestationSnapshot
    expect(afterForce.records).toHaveLength(1)
    expect(afterForce.snapshotSha256).toBe(live1.snapshotSha256)
  })

  it('allows cold start and small (<5) existing snapshots, rejects malformed records, and fails closed on KV read errors', async () => {
    const live1 = await makeSyntheticSnapshot(1)
    const live4 = await makeSyntheticSnapshot(4)
    const pending = createPendingAttestationSnapshot(manifest)

    for (const initial of [undefined, JSON.stringify(pending), JSON.stringify(live4)]) {
      const mem = makeMemoryKv(initial)
      const resp = await proxyRequest(
        new Request('https://verify-proxy.xiu.ai/attestation.json', {
          method: 'PUT',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${writeToken}`,
          },
          body: JSON.stringify(live1),
        }),
        { attestationKv: mem.kv, attestationWriteToken: writeToken },
      )
      expect(resp.status).toBe(200)
      expect(mem.getPutCount()).toBe(1)
    }

    const memBad = makeMemoryKv(JSON.stringify(live4))
    const malformedResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
        },
        body: JSON.stringify({
          ...live1,
          records: [{ model: '', protocol: 'anthropic' }],
        }),
      }),
      { attestationKv: memBad.kv, attestationWriteToken: writeToken },
    )
    expect(malformedResp.status).toBe(400)
    expect(memBad.getPutCount()).toBe(0)

    let kvPutCalled = false
    const failingKv = {
      get: async () => {
        throw new Error('KV read outage')
      },
      put: async () => {
        kvPutCalled = true
      },
    }
    const failClosedResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
        },
        body: JSON.stringify(live1),
      }),
      { attestationKv: failingKv, attestationWriteToken: writeToken },
    )
    expect(failClosedResp.status).toBe(500)
    expect(kvPutCalled).toBe(false)
  })

  it('surfaces Worker 409 details cleanly if a concurrent publish races past the client pre-check', async () => {
    const live4 = await makeSyntheticSnapshot(4)
    const live29 = await makeSyntheticSnapshot(29)
    const live1 = await makeSyntheticSnapshot(1, { prefix: 'raced' })
    const mem = makeMemoryKv(JSON.stringify(live4))
    const workerFetch = makeWorkerFetch(mem.kv, writeToken)

    let preCheckDone = false
    const racedFetch: typeof fetch = async (input, init) => {
      if ((init?.method ?? 'GET') === 'GET' && !preCheckDone) {
        preCheckDone = true
        const resp = await workerFetch(input, init)
        await mem.kv.put('attestation:latest:v1', JSON.stringify(live29))
        return resp
      }
      return workerFetch(input, init)
    }

    await expect(
      publishWithQualityGuard({
        orderedRecords: live1.records,
        snapshot: live1,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken,
        fetchImpl: racedFetch,
        stdout: () => {},
        stderr: () => {},
      }),
    ).rejects.toThrow(
      /HTTP 409 snapshot_shrink_blocked.*existingCount=29, incomingCount=1, minRequiredCount=15/u,
    )

    const intact = JSON.parse(mem.getStored() ?? '{}') as PublicAttestationSnapshot
    expect(intact.records).toHaveLength(29)
    expect(intact.snapshotSha256).toBe(live29.snapshotSha256)
  })
})

describe('Snapshot guard hardening: CDN cache-busting, duplicate key guard, and strict --targets parsing', () => {
  const writeToken = 'hardening-write-token-0001'

  it('builds monotonically increasing cache-busted snapshot URLs while preserving existing query parameters', () => {
    const withExistingQuery = buildUncachedSnapshotUrl(
      'https://verify-proxy.xiu.ai/attestation.json?channel=stable&v=1',
      1_700_000_000_123,
    )
    const parsedExisting = new URL(withExistingQuery)
    expect(parsedExisting.pathname).toBe('/attestation.json')
    expect(parsedExisting.searchParams.get('channel')).toBe('stable')
    expect(parsedExisting.searchParams.get('v')).toBe('1')
    expect(parsedExisting.searchParams.get('_ts')).toBe('1700000000123')

    const overwritten = buildUncachedSnapshotUrl(
      'https://verify-proxy.xiu.ai/attestation.json?_ts=1&foo=bar',
      1_700_000_000_999,
    )
    const parsedOverwritten = new URL(overwritten)
    expect(parsedOverwritten.searchParams.get('foo')).toBe('bar')
    expect(parsedOverwritten.searchParams.get('_ts')).toBe('1700000000999')

    const first = Number(
      new URL(
        buildUncachedSnapshotUrl('https://verify-proxy.xiu.ai/attestation.json'),
      ).searchParams.get('_ts'),
    )
    const second = Number(
      new URL(
        buildUncachedSnapshotUrl('https://verify-proxy.xiu.ai/attestation.json'),
      ).searchParams.get('_ts'),
    )
    expect(Number.isFinite(first)).toBe(true)
    expect(second).toBeGreaterThan(first)
  })

  it('appends _ts cache-busting only on preflight and readback GETs while keeping PUT URL clean', async () => {
    const live = await makeSyntheticSnapshot(6, { prefix: 'cache-bust' })
    const requests: {
      readonly method: string
      readonly url: string
      readonly cacheControl: string
    }[] = []
    const mem = makeMemoryKv(JSON.stringify(live))
    const workerFetch = makeWorkerFetch(mem.kv, writeToken)

    const spyFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      const method = init?.method ?? 'GET'
      const headers = new Headers(init?.headers)
      requests.push({
        method,
        url,
        cacheControl: headers.get('cache-control') ?? '',
      })
      return workerFetch(input, init)
    }

    const fetched = await fetchExistingAttestationSnapshot(
      'https://verify-proxy.xiu.ai/attestation.json?env=prod',
      spyFetch,
    )
    expect(fetched.state).toBe('live')

    const updated = await makeSyntheticSnapshot(6, {
      prefix: 'cache-bust',
      checkedAt: '2026-01-16T02:00:00.000Z',
    })
    await publishAttestationSnapshot(
      'https://verify-proxy.xiu.ai/attestation.json?env=prod',
      writeToken,
      updated,
      spyFetch,
      () => {},
    )

    expect(requests).toHaveLength(3)
    const [preflightGet, putReq, readbackGet] = requests
    expect(preflightGet?.method).toBe('GET')
    expect(new URL(preflightGet?.url ?? '').searchParams.get('env')).toBe('prod')
    expect(new URL(preflightGet?.url ?? '').searchParams.get('_ts')).toMatch(/^\d+$/u)
    expect(preflightGet?.cacheControl).toBe('no-cache')

    expect(putReq?.method).toBe('PUT')
    expect(putReq?.url).toBe('https://verify-proxy.xiu.ai/attestation.json?env=prod')
    expect(new URL(putReq?.url ?? '').searchParams.has('_ts')).toBe(false)

    expect(readbackGet?.method).toBe('GET')
    expect(new URL(readbackGet?.url ?? '').searchParams.get('env')).toBe('prod')
    expect(new URL(readbackGet?.url ?? '').searchParams.get('_ts')).toMatch(/^\d+$/u)
    expect(readbackGet?.cacheControl).toBe('no-cache')
    expect(new URL(readbackGet?.url ?? '').searchParams.get('_ts')).not.toBe(
      new URL(preflightGet?.url ?? '').searchParams.get('_ts'),
    )
  })

  it('returns public cache headers for normal Worker GETs and no-store when _ts or Cache-Control: no-cache is present', async () => {
    const live = await makeSyntheticSnapshot(6, { prefix: 'worker-cache' })
    const mem = makeMemoryKv(JSON.stringify(live))

    const publicResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', { method: 'GET' }),
      { attestationKv: mem.kv, attestationWriteToken: writeToken },
    )
    expect(publicResp.status).toBe(200)
    expect(publicResp.headers.get('cache-control')).toBe(
      'public, max-age=300, stale-while-revalidate=3600',
    )

    const queryBypassResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json?_ts=1700000000001', {
        method: 'GET',
      }),
      { attestationKv: mem.kv, attestationWriteToken: writeToken },
    )
    expect(queryBypassResp.status).toBe(200)
    expect(queryBypassResp.headers.get('cache-control')).toBe('no-store')

    const headerBypassResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'GET',
        headers: { 'Cache-Control': 'no-cache' },
      }),
      { attestationKv: mem.kv, attestationWriteToken: writeToken },
    )
    expect(headerBypassResp.status).toBe(200)
    expect(headerBypassResp.headers.get('cache-control')).toBe('no-store')
  })

  it('preserves both updates across back-to-back --merge-existing runs even behind an edge cache', async () => {
    const initial = await makeSyntheticSnapshot(6, { prefix: 'base-model' })
    const mem = makeMemoryKv(JSON.stringify(initial))
    const workerFetch = makeWorkerFetch(mem.kv, writeToken)
    const edgeCache = new Map<
      string,
      { readonly status: number; readonly body: string; readonly headers: [string, string][] }
    >()
    const seenGetUrls: string[] = []
    const seenGetCacheControls: string[] = []

    const cachedEdgeFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      const method = init?.method ?? 'GET'
      if (method === 'GET') {
        seenGetUrls.push(url)
        const cached = edgeCache.get(url)
        if (cached) {
          return new Response(cached.body, { status: cached.status, headers: cached.headers })
        }
        const resp = await workerFetch(input, init)
        const body = await resp.text()
        const cacheControl = resp.headers.get('cache-control') ?? ''
        seenGetCacheControls.push(cacheControl)
        if (resp.status === 200 && !cacheControl.toLowerCase().includes('no-store')) {
          edgeCache.set(url, {
            status: resp.status,
            body,
            headers: [...resp.headers.entries()],
          })
        }
        return new Response(body, { status: resp.status, headers: resp.headers })
      }
      return workerFetch(input, init)
    }

    const warmPublicResp = await cachedEdgeFetch('https://verify-proxy.xiu.ai/attestation.json', {
      method: 'GET',
    })
    expect(warmPublicResp.status).toBe(200)
    expect(edgeCache.has('https://verify-proxy.xiu.ai/attestation.json')).toBe(true)

    const firstRecord = await makeSyntheticRecord(
      'targeted-alpha',
      'anthropic',
      '2026-01-16T01:00:00.000Z',
      'req_alpha',
    )
    const firstSnap = await sealAttestationSnapshot(manifest, [firstRecord])
    const firstResult = await publishWithQualityGuard({
      orderedRecords: [firstRecord],
      snapshot: firstSnap,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken,
      manifest,
      isPartialTargets: true,
      mergeExisting: true,
      fetchImpl: cachedEdgeFetch,
      stdout: () => {},
      stderr: () => {},
    })
    expect(firstResult.published).toBe(true)
    expect(firstResult.publishedSnapshot?.records).toHaveLength(7)

    const secondRecord = await makeSyntheticRecord(
      'targeted-beta',
      'openai-responses',
      '2026-01-16T01:02:00.000Z',
      'req_beta',
    )
    const secondSnap = await sealAttestationSnapshot(manifest, [secondRecord])
    const secondResult = await publishWithQualityGuard({
      orderedRecords: [secondRecord],
      snapshot: secondSnap,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken,
      manifest,
      isPartialTargets: true,
      mergeExisting: true,
      fetchImpl: cachedEdgeFetch,
      stdout: () => {},
      stderr: () => {},
    })
    expect(secondResult.published).toBe(true)
    expect(secondResult.publishedSnapshot?.records).toHaveLength(8)

    const finalStored = JSON.parse(mem.getStored() ?? '{}') as PublicAttestationSnapshot
    expect(finalStored.records).toHaveLength(8)
    expect(finalStored.records.some((r) => r.model === 'targeted-alpha')).toBe(true)
    expect(finalStored.records.some((r) => r.model === 'targeted-beta')).toBe(true)

    const bypassUrls = seenGetUrls.slice(1)
    expect(bypassUrls).toHaveLength(4)
    expect(new Set(bypassUrls).size).toBe(4)
    expect(bypassUrls.every((u) => new URL(u).searchParams.has('_ts'))).toBe(true)
    expect(seenGetCacheControls.slice(1)).toEqual(['no-store', 'no-store', 'no-store', 'no-store'])
  })

  it('blocks duplicate protocol:model padding attempts on both Worker and client shrink guards', async () => {
    const live29 = await makeSyntheticSnapshot(29, { prefix: 'live-model' })
    const mem = makeMemoryKv(JSON.stringify(live29))

    const baseDup = await makeSyntheticRecord(
      'synthetic-dup',
      'anthropic',
      '2026-01-16T03:00:00.000Z',
      'req_dup',
    )
    const paddedRecords: AttestationModelRecord[] = Array.from({ length: 15 }, (_, idx) =>
      idx === 1
        ? ({ ...baseDup, model: ' synthetic-dup ' } as AttestationModelRecord)
        : { ...baseDup },
    )
    const paddedSnapshot = await sealAttestationSnapshot(manifest, paddedRecords)

    expect(findDuplicateRecordKeys(paddedRecords)).toEqual(['anthropic:synthetic-dup'])
    expect(countUniqueRecordKeys(paddedRecords)).toBe(1)

    const workerReject = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
        },
        body: JSON.stringify(paddedSnapshot),
      }),
      { attestationKv: mem.kv, attestationWriteToken: writeToken },
    )
    expect(workerReject.status).toBe(400)
    const rejectBody = (await workerReject.json()) as { error?: { message?: string } }
    expect(rejectBody.error?.message).toContain('duplicate record key "anthropic:synthetic-dup"')
    expect(mem.getPutCount()).toBe(0)
    expect(mem.getStored()).toBe(JSON.stringify(live29))

    const clientErrors: string[] = []
    const clientBlock = await publishWithQualityGuard({
      orderedRecords: paddedRecords,
      snapshot: paddedSnapshot,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken,
      fetchImpl: makeWorkerFetch(mem.kv, writeToken),
      stdout: () => {},
      stderr: (msg) => {
        clientErrors.push(msg)
      },
    })
    expect(clientBlock.published).toBe(false)
    expect(clientBlock.exitCode).toBe(1)
    expect(clientErrors.join('')).toContain('duplicate protocol:model')
    expect(mem.getPutCount()).toBe(0)

    const mergeErrors: string[] = []
    const mergeBlock = await publishWithQualityGuard({
      orderedRecords: paddedRecords.slice(0, 2),
      snapshot: await sealAttestationSnapshot(manifest, paddedRecords.slice(0, 2)),
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken,
      manifest,
      isPartialTargets: true,
      mergeExisting: true,
      fetchImpl: makeWorkerFetch(mem.kv, writeToken),
      stdout: () => {},
      stderr: (msg) => {
        mergeErrors.push(msg)
      },
    })
    expect(mergeBlock.published).toBe(false)
    expect(mergeBlock.exitCode).toBe(1)
    expect(mergeErrors.join('')).toContain('duplicate protocol:model')
    expect(mem.getPutCount()).toBe(0)

    await expect(sealMergedAttestationSnapshot(live29, paddedRecords.slice(0, 2))).rejects.toThrow(
      /duplicate incoming record key/u,
    )

    const legacyWithDuplicates = await sealAttestationSnapshot(manifest, [
      ...live29.records.slice(0, 4),
      ...Array.from({ length: 16 }, () => ({ ...baseDup })),
    ])
    const dedupedMerged = mergeAttestationRecords(legacyWithDuplicates.records, [
      await makeSyntheticRecord('brand-new', 'gemini', '2026-01-16T04:00:00.000Z'),
    ])
    expect(dedupedMerged).toHaveLength(6)
    expect(findDuplicateRecordKeys(dedupedMerged)).toEqual([])

    const memLegacy5Unique = makeMemoryKv(JSON.stringify(legacyWithDuplicates))
    const incoming2 = await makeSyntheticSnapshot(2, { prefix: 'shrink-probe' })
    const blockedByUnique5 = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
        },
        body: JSON.stringify(incoming2),
      }),
      { attestationKv: memLegacy5Unique.kv, attestationWriteToken: writeToken },
    )
    expect(blockedByUnique5.status).toBe(409)
    const blockedPayload = (await blockedByUnique5.json()) as {
      existingCount?: number
      incomingCount?: number
      minRequiredCount?: number
    }
    expect(blockedPayload.existingCount).toBe(5)
    expect(blockedPayload.incomingCount).toBe(2)
    expect(blockedPayload.minRequiredCount).toBe(3)
    expect(memLegacy5Unique.getPutCount()).toBe(0)

    const incoming3 = await makeSyntheticSnapshot(3, { prefix: 'shrink-ok' })
    const allowedAtUniqueThreshold = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
        },
        body: JSON.stringify(incoming3),
      }),
      { attestationKv: memLegacy5Unique.kv, attestationWriteToken: writeToken },
    )
    expect(allowedAtUniqueThreshold.status).toBe(200)
    expect(memLegacy5Unique.getPutCount()).toBe(1)
  })

  it('strictly parses --targets, preserves colons in model IDs, and rejects malformed or duplicate entries', () => {
    expect(SUPPORTED_ATTESTATION_PROTOCOLS).toEqual([
      'anthropic',
      'openai-responses',
      'openai-chat',
      'gemini',
    ])

    expect(
      parseAttestationTargets(
        'anthropic:claude-sonnet-5-5, openai-responses:gpt-5-4, openai-chat:org/model:variant, gemini:gemini-3-pro,',
      ),
    ).toEqual([
      { protocol: 'anthropic', model: 'claude-sonnet-5-5' },
      { protocol: 'openai-responses', model: 'gpt-5-4' },
      { protocol: 'openai-chat', model: 'org/model:variant' },
      { protocol: 'gemini', model: 'gemini-3-pro' },
    ])

    const invalidCases: readonly { readonly raw: string; readonly pattern: RegExp }[] = [
      {
        raw: 'anthropic:claude-sonnet-5-5,claude-opus-5-5',
        pattern: /Invalid --targets entry "claude-opus-5-5"/u,
      },
      {
        raw: 'claude-opus-5-5',
        pattern: /Invalid --targets entry "claude-opus-5-5"/u,
      },
      {
        raw: 'bedrock:claude-sonnet-5-5',
        pattern: /Invalid protocol "bedrock"/u,
      },
      {
        raw: 'anthropic:',
        pattern: /model ID cannot be empty/u,
      },
      {
        raw: ':claude-sonnet-5-5',
        pattern: /Invalid --targets entry ":claude-sonnet-5-5"/u,
      },
      {
        raw: 'anthropic:claude-sonnet-5-5, anthropic:claude-sonnet-5-5',
        pattern: /Duplicate target "anthropic:claude-sonnet-5-5"/u,
      },
      {
        raw: '',
        pattern: /No valid protocol:model entries/u,
      },
      {
        raw: ' , , ',
        pattern: /No valid protocol:model entries/u,
      },
      {
        raw: 'anthropic:claude-sonnet-5-5\nopenai-chat:gpt-5',
        pattern: /single comma-separated line/u,
      },
      {
        raw: 'anthropic:claude-sonnet-5-5\r\n',
        pattern: /single comma-separated line/u,
      },
    ]

    for (const tc of invalidCases) {
      expect(() => parseAttestationTargets(tc.raw), tc.raw).toThrow(tc.pattern)
    }
  })

  it('aborts attestation-cron CLI immediately with non-zero exit and zero upstream requests on invalid --targets', async () => {
    let requestCount = 0
    const server = createServer((_req, res) => {
      requestCount += 1
      res.writeHead(500, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: { message: 'Should not be called' } }))
    })
    await new Promise<void>((resolveReady, rejectReady) => {
      server.once('error', rejectReady)
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', rejectReady)
        resolveReady()
      })
    })

    const tempDir = await mkdtemp(join(tmpdir(), 'api-verify-invalid-targets-'))
    const { port } = server.address() as AddressInfo
    const origin = `http://127.0.0.1:${port}`

    try {
      const missingPrefix = await runCronCli(
        [
          '--base-url',
          origin,
          '--claude-tracks',
          'api',
          '--targets',
          'anthropic:claude-sonnet-5-5,claude-opus-5-5',
          '--no-publish',
          '--out',
          join(tempDir, 'out-missing.json'),
        ],
        { XIUAI_VERIFY_API_KEY: 'test-synthetic-key-0001' },
      )
      expect(missingPrefix.exitCode).toBe(1)
      expect(missingPrefix.stderr).toContain('Invalid --targets entry "claude-opus-5-5"')
      expect(requestCount).toBe(0)

      const emptyFlag = await runCronCli(
        [
          '--base-url',
          origin,
          '--claude-tracks',
          'api',
          '--targets',
          '',
          '--no-publish',
          '--out',
          join(tempDir, 'out-empty.json'),
        ],
        { XIUAI_VERIFY_API_KEY: 'test-synthetic-key-0001' },
      )
      expect(emptyFlag.exitCode).toBe(1)
      expect(emptyFlag.stderr).toContain('No valid protocol:model entries parsed from --targets')
      expect(requestCount).toBe(0)
    } finally {
      server.close()
      await rm(tempDir, { recursive: true, force: true }).catch(() => {})
    }
  })

  it('prevents lost updates with Worker X-Expected-Snapshot-Sha256 CAS and client automatic conflict re-merge', async () => {
    const live6 = await makeSyntheticSnapshot(6, { prefix: 'cas-base' })
    const recordB = await makeSyntheticRecord(
      'concurrent-writer-b',
      'openai-responses',
      '2026-01-16T05:00:00.000Z',
      'req_writer_b',
    )
    const recordA = await makeSyntheticRecord(
      'concurrent-writer-a',
      'anthropic',
      '2026-01-16T05:01:00.000Z',
      'req_writer_a',
    )
    const live7WithB = await sealMergedAttestationSnapshot(live6, [recordB], { manifest })
    const staleA = await sealMergedAttestationSnapshot(live6, [recordA], { manifest })

    const memDirect = makeMemoryKv(JSON.stringify(live7WithB))
    const stalePutResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
          [SNAPSHOT_EXPECTED_SHA256_HEADER]: live6.snapshotSha256 ?? '',
          [SNAPSHOT_SHRINK_OVERRIDE_HEADER]: '1',
        },
        body: JSON.stringify(staleA),
      }),
      { attestationKv: memDirect.kv, attestationWriteToken: writeToken },
    )
    expect(stalePutResp.status).toBe(409)
    const staleBody = (await stalePutResp.json()) as {
      readonly error?: { readonly code?: string; readonly message?: string }
      readonly expectedSha256?: string
      readonly existingSha256?: string | null
    }
    expect(staleBody.error?.code).toBe('snapshot_conflict')
    expect(staleBody.expectedSha256).toBe(live6.snapshotSha256)
    expect(staleBody.existingSha256).toBe(live7WithB.snapshotSha256)
    expect(memDirect.getPutCount()).toBe(0)
    expect(memDirect.getStored()).toBe(JSON.stringify(live7WithB))

    const memEmpty = makeMemoryKv()
    const emptyCasResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
          [SNAPSHOT_EXPECTED_SHA256_HEADER]: live6.snapshotSha256 ?? '',
        },
        body: JSON.stringify(staleA),
      }),
      { attestationKv: memEmpty.kv, attestationWriteToken: writeToken },
    )
    expect(emptyCasResp.status).toBe(409)
    expect(((await emptyCasResp.json()) as { error?: { code?: string } }).error?.code).toBe(
      'snapshot_conflict',
    )

    const memRace = makeMemoryKv(JSON.stringify(live6))
    const workerFetch = makeWorkerFetch(memRace.kv, writeToken)
    let injectedConcurrentWrite = false
    const seenExpectedHeaders: string[] = []
    const retryLogs: string[] = []

    const racingFetch: typeof fetch = async (input, init) => {
      const method = init?.method ?? 'GET'
      if (method === 'PUT') {
        const hdrs = new Headers(init?.headers)
        seenExpectedHeaders.push(hdrs.get(SNAPSHOT_EXPECTED_SHA256_HEADER) ?? '')
        if (!injectedConcurrentWrite) {
          injectedConcurrentWrite = true
          const writerBResp = await workerFetch('https://verify-proxy.xiu.ai/attestation.json', {
            method: 'PUT',
            headers: {
              'content-type': 'application/json',
              authorization: `Bearer ${writeToken}`,
              [SNAPSHOT_EXPECTED_SHA256_HEADER]: live6.snapshotSha256 ?? '',
            },
            body: JSON.stringify(live7WithB),
          })
          expect(writerBResp.status).toBe(200)
        }
      }
      return workerFetch(input, init)
    }

    const snapA = await sealAttestationSnapshot(manifest, [recordA])
    const recovered = await publishWithQualityGuard({
      orderedRecords: [recordA],
      snapshot: snapA,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken,
      manifest,
      isPartialTargets: true,
      mergeExisting: true,
      fetchImpl: racingFetch,
      stdout: () => {},
      stderr: (msg) => {
        retryLogs.push(msg)
      },
    })
    expect(recovered.published).toBe(true)
    expect(recovered.exitCode).toBe(0)
    expect(recovered.publishedSnapshot?.records).toHaveLength(8)
    expect(seenExpectedHeaders).toEqual([live6.snapshotSha256, live7WithB.snapshotSha256])
    expect(retryLogs.join('')).toContain('Optimistic lock conflict on merge attempt 1/3')

    const finalStored = JSON.parse(memRace.getStored() ?? '{}') as PublicAttestationSnapshot
    expect(finalStored.records).toHaveLength(8)
    expect(finalStored.records.some((r) => r.model === 'concurrent-writer-b')).toBe(true)
    expect(finalStored.records.some((r) => r.model === 'concurrent-writer-a')).toBe(true)

    const memAlwaysRace = makeMemoryKv(JSON.stringify(live6))
    const alwaysWorkerFetch = makeWorkerFetch(memAlwaysRace.kv, writeToken)
    let raceSeq = 0
    const perpetualRaceFetch: typeof fetch = async (input, init) => {
      if ((init?.method ?? 'GET') === 'PUT') {
        raceSeq += 1
        const current = JSON.parse(memAlwaysRace.getStored() ?? '{}') as PublicAttestationSnapshot
        const intruder = await makeSyntheticRecord(
          `intruder-${raceSeq}`,
          'gemini',
          `2026-01-16T06:0${raceSeq}:00.000Z`,
          `req_intruder_${raceSeq}`,
        )
        const nextSnap = await sealMergedAttestationSnapshot(current, [intruder], { manifest })
        await memAlwaysRace.kv.put('attestation:latest:v1', JSON.stringify(nextSnap))
      }
      return alwaysWorkerFetch(input, init)
    }

    await expect(
      publishWithQualityGuard({
        orderedRecords: [recordA],
        snapshot: snapA,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken,
        manifest,
        isPartialTargets: true,
        mergeExisting: true,
        fetchImpl: perpetualRaceFetch,
        stdout: () => {},
        stderr: () => {},
      }),
    ).rejects.toThrow(/HTTP 409 snapshot_conflict/u)
    expect(raceSeq).toBe(3)
    const preserved = JSON.parse(memAlwaysRace.getStored() ?? '{}') as PublicAttestationSnapshot
    expect(preserved.records.some((r) => r.model === 'intruder-3')).toBe(true)
    expect(preserved.records.some((r) => r.model === 'concurrent-writer-a')).toBe(false)
  })

  it('recomputes and verifies content SHA-256 on both fetched existing snapshots and post-PUT readbacks', async () => {
    const genuine = await makeSyntheticSnapshot(6, { prefix: 'integrity' })
    const tamperedExisting: PublicAttestationSnapshot = {
      ...genuine,
      records: genuine.records.map((record, idx) =>
        idx === 0 ? { ...record, overallStatus: 'fail', requestId: 'req_tampered' } : record,
      ),
    }

    const fetchResult = await fetchExistingAttestationSnapshot(
      'https://verify-proxy.xiu.ai/attestation.json',
      async () => Response.json(tamperedExisting),
    )
    expect(fetchResult.state).toBe('error')
    if (fetchResult.state === 'error') {
      expect(fetchResult.reason).toContain('snapshotSha256 mismatch')
    }

    const incomingRec = await makeSyntheticRecord('new-integrity-model', 'anthropic')
    const incomingSnap = await sealAttestationSnapshot(manifest, [incomingRec])
    let putCount = 0
    const errs: string[] = []
    const blockedMerge = await publishWithQualityGuard({
      orderedRecords: [incomingRec],
      snapshot: incomingSnap,
      publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
      writeToken,
      manifest,
      isPartialTargets: true,
      mergeExisting: true,
      fetchImpl: async (_input, init) => {
        if ((init?.method ?? 'GET') === 'PUT') {
          putCount += 1
          return Response.json({ ok: true })
        }
        return Response.json(tamperedExisting)
      },
      stdout: () => {},
      stderr: (msg) => {
        errs.push(msg)
      },
    })
    expect(blockedMerge.published).toBe(false)
    expect(blockedMerge.exitCode).toBe(1)
    expect(putCount).toBe(0)
    expect(errs.join('')).toContain('snapshotSha256 mismatch')

    const tamperedReadback: PublicAttestationSnapshot = {
      ...genuine,
      records: genuine.records.slice(0, 1),
    }
    await expect(
      publishAttestationSnapshot(
        'https://verify-proxy.xiu.ai/attestation.json',
        writeToken,
        genuine,
        async (_input, init) => {
          if ((init?.method ?? 'GET') === 'PUT') return Response.json({ ok: true })
          return Response.json(tamperedReadback)
        },
        () => {},
      ),
    ).rejects.toThrow(/Publish readback content SHA-256 mismatch/u)

    await expect(
      publishAttestationSnapshot(
        'https://verify-proxy.xiu.ai/attestation.json',
        writeToken,
        genuine,
        async (_input, init) => {
          if ((init?.method ?? 'GET') === 'PUT') return Response.json({ ok: true })
          return Response.json({ snapshotSha256: genuine.snapshotSha256 })
        },
        () => {},
      ),
    ).rejects.toThrow(/failed schema validation/u)
  })

  it('rejects --merge-existing across mismatched endpoints or dubiasBaseline identities while normalizing trailing slashes', async () => {
    const existing = await makeSyntheticSnapshot(6, { prefix: 'provenance' })
    const incoming = await makeSyntheticRecord('provenance-update', 'anthropic')

    const trailingSlashOk = await sealMergedAttestationSnapshot(existing, [incoming], {
      manifest,
      endpoint: 'https://router-api.xiu.ai/',
    })
    expect(trailingSlashOk.endpoint).toBe('https://router-api.xiu.ai')
    expect(trailingSlashOk.records).toHaveLength(7)

    await expect(
      sealMergedAttestationSnapshot(existing, [incoming], {
        manifest,
        endpoint: 'https://other-gateway.example.com',
      }),
    ).rejects.toThrow(/across different endpoints.*--sync-catalog/u)

    const mismatchedDetectorManifest: DubiasManifest = {
      ...manifest,
      detector: {
        ...manifest.detector,
        detector_sha256: 'f'.repeat(64),
      },
    }
    await expect(
      sealMergedAttestationSnapshot(existing, [incoming], {
        manifest: mismatchedDetectorManifest,
        endpoint: existing.endpoint,
      }),
    ).rejects.toThrow(/different dubiasBaseline.*detectorSha256.*--sync-catalog/u)

    const mismatchedSourceRunManifest: DubiasManifest = {
      ...manifest,
      detector: {
        ...manifest.detector,
        source_run: 'synthetic-different-run-9999',
      },
    }
    await expect(
      sealMergedAttestationSnapshot(existing, [incoming], {
        manifest: mismatchedSourceRunManifest,
        endpoint: existing.endpoint,
      }),
    ).rejects.toThrow(/different dubiasBaseline.*sourceRun.*--sync-catalog/u)

    const mismatchedTokenizerManifest: DubiasManifest = {
      ...manifest,
      tokenizer: {
        ...manifest.tokenizer,
        bank_sha256: 'e'.repeat(64),
      },
    }
    await expect(
      sealMergedAttestationSnapshot(existing, [incoming], {
        manifest: mismatchedTokenizerManifest,
        endpoint: existing.endpoint,
      }),
    ).rejects.toThrow(/different dubiasBaseline.*tokenizerBankSha256.*--sync-catalog/u)

    const mem = makeMemoryKv(JSON.stringify(existing))
    const crossEndpointSnap = await sealAttestationSnapshot(manifest, [incoming], {
      endpoint: 'https://staging-gateway.example.com',
    })
    await expect(
      publishWithQualityGuard({
        orderedRecords: [incoming],
        snapshot: crossEndpointSnap,
        publishUrl: 'https://verify-proxy.xiu.ai/attestation.json',
        writeToken,
        manifest,
        isPartialTargets: true,
        mergeExisting: true,
        fetchImpl: makeWorkerFetch(mem.kv, writeToken),
        stdout: () => {},
        stderr: () => {},
      }),
    ).rejects.toThrow(/across different endpoints/u)
    expect(mem.getPutCount()).toBe(0)
  })

  it('enforces strict Worker record schema validation and fails closed on corrupted KV snapshots', async () => {
    const validRecord = await makeSyntheticRecord('schema-valid', 'anthropic')
    const ccTrack = stripRecordTracks({
      ...validRecord,
      clientTrack: 'claude-code',
    })
    const apiTrack = stripRecordTracks({
      ...validRecord,
      clientTrack: 'standard-api',
    })
    const dualTrackRecord = mergeDualTrackAttestationRecord(ccTrack, apiTrack)
    expect(dualTrackRecord).not.toBeNull()

    const sealRawPayload = async (records: readonly unknown[]) => {
      const unsigned = {
        schema: 'xiuai-public-attestation-v1',
        status: 'live',
        generatedAt: '2026-01-16T07:00:00.000Z',
        cadenceHours: 24,
        endpoint: 'https://router-api.xiu.ai',
        dubiasBaseline: createPendingAttestationSnapshot(manifest).dubiasBaseline,
        records,
      }
      const snapshotSha256 = await computeAttestationSnapshotSha256(
        unsigned as unknown as Omit<PublicAttestationSnapshot, 'snapshotSha256'>,
      )
      return { ...unsigned, snapshotSha256 }
    }

    const invalidRecordCases: readonly { readonly name: string; readonly record: unknown }[] = [
      {
        name: 'missing l1Checks array',
        record: { ...validRecord, l1Checks: undefined },
      },
      {
        name: 'invalid overallStatus',
        record: { ...validRecord, overallStatus: 'unknown' },
      },
      {
        name: 'invalid protocol',
        record: { ...validRecord, protocol: 'bedrock' },
      },
      {
        name: 'invalid checkedAt',
        record: { ...validRecord, checkedAt: 'not-a-timestamp' },
      },
      {
        name: 'malformed reportSha256',
        record: { ...validRecord, reportSha256: 'short-hash' },
      },
      {
        name: 'unknown track key',
        record: {
          ...validRecord,
          tracks: { 'custom-track': apiTrack },
        },
      },
      {
        name: 'empty tracks object',
        record: {
          ...validRecord,
          tracks: {},
        },
      },
      {
        name: 'track missing l1Checks',
        record: {
          ...validRecord,
          tracks: { 'standard-api': { ...apiTrack, l1Checks: null } },
        },
      },
      {
        name: 'missing l2Checks array',
        record: { ...validRecord, l2Checks: undefined },
      },
      {
        name: 'missing l3Checks array',
        record: { ...validRecord, l3Checks: undefined },
      },
      {
        name: 'missing l3TopCandidates array',
        record: { ...validRecord, l3TopCandidates: undefined },
      },
      {
        name: 'missing l4Tasks array',
        record: { ...validRecord, l4Tasks: undefined },
      },
      {
        name: 'null element in l3TopCandidates',
        record: { ...validRecord, l3TopCandidates: [null] },
      },
      {
        name: 'malformed candidate in l3TopCandidates',
        record: {
          ...validRecord,
          l3TopCandidates: [{ model: '', score: 0.9, probability: 0.9 }],
        },
      },
      {
        name: 'null element in l4Tasks',
        record: { ...validRecord, l4Tasks: [null] },
      },
      {
        name: 'invalid status in l4Tasks',
        record: {
          ...validRecord,
          l4Tasks: [{ id: 'task-1', title: 'Sanity', status: 'bogus', summary: 'bad' }],
        },
      },
      {
        name: 'track model mismatch',
        record: {
          ...validRecord,
          tracks: { 'standard-api': { ...apiTrack, model: 'different-model' } },
        },
      },
    ]

    for (const tc of invalidRecordCases) {
      const mem = makeMemoryKv()
      const payload = await sealRawPayload([tc.record])
      const resp = await proxyRequest(
        new Request('https://verify-proxy.xiu.ai/attestation.json', {
          method: 'PUT',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${writeToken}`,
          },
          body: JSON.stringify(payload),
        }),
        { attestationKv: mem.kv, attestationWriteToken: writeToken },
      )
      expect(resp.status, tc.name).toBe(400)
      expect(mem.getPutCount(), tc.name).toBe(0)
    }

    const memRichRecord = makeMemoryKv()
    const richRecord: AttestationModelRecord = {
      ...(dualTrackRecord as AttestationModelRecord),
      l3TopCandidates: [
        {
          model: 'synthetic-model-1',
          displayName: 'Synthetic Model 1',
          family: 'claude',
          familyName: 'Claude',
          score: 12.4,
          probability: 0.96,
        },
      ],
      l4Tasks: [
        {
          id: 'l4-state-1',
          kind: 'state_machine',
          title: 'State machine check',
          status: 'pass',
          latencyMs: 320,
          reasoningObserved: true,
          summary: 'Passed',
        },
      ],
    }
    const validDualSnap = await sealAttestationSnapshot(manifest, [richRecord])
    const dualOkResp = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
        },
        body: JSON.stringify(validDualSnap),
      }),
      { attestationKv: memRichRecord.kv, attestationWriteToken: writeToken },
    )
    expect(dualOkResp.status).toBe(200)
    expect(memRichRecord.getPutCount()).toBe(1)

    const genuineLive6 = await makeSyntheticSnapshot(6, { prefix: 'kv-sha' })
    const tamperedKvLive: PublicAttestationSnapshot = {
      ...genuineLive6,
      records: genuineLive6.records.map((rec, idx) =>
        idx === 0 ? { ...rec, requestId: 'req_kv_tampered' } : rec,
      ),
    }
    const memTamperedKv = makeMemoryKv(JSON.stringify(tamperedKvLive))
    const recoverySnap = await makeSyntheticSnapshot(1, { prefix: 'recovery' })

    const tamperedCasBlocked = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
          [SNAPSHOT_EXPECTED_SHA256_HEADER]: genuineLive6.snapshotSha256 ?? '',
          [SNAPSHOT_SHRINK_OVERRIDE_HEADER]: '1',
        },
        body: JSON.stringify(recoverySnap),
      }),
      { attestationKv: memTamperedKv.kv, attestationWriteToken: writeToken },
    )
    expect(tamperedCasBlocked.status).toBe(409)
    const tamperedCasBody = (await tamperedCasBlocked.json()) as {
      error?: { code?: string; message?: string }
      existingSha256?: string | null
    }
    expect(tamperedCasBody.error?.code).toBe('snapshot_conflict')
    expect(tamperedCasBody.existingSha256).toBeNull()
    expect(tamperedCasBody.error?.message).toContain('snapshotSha256 mismatch')
    expect(memTamperedKv.getPutCount()).toBe(0)

    const tamperedShrinkBlocked = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
        },
        body: JSON.stringify(recoverySnap),
      }),
      { attestationKv: memTamperedKv.kv, attestationWriteToken: writeToken },
    )
    expect(tamperedShrinkBlocked.status).toBe(409)
    const tamperedShrinkBody = (await tamperedShrinkBlocked.json()) as {
      error?: { code?: string; message?: string }
    }
    expect(tamperedShrinkBody.error?.code).toBe('existing_snapshot_corrupted')
    expect(tamperedShrinkBody.error?.message).toContain('snapshotSha256 mismatch')
    expect(memTamperedKv.getPutCount()).toBe(0)

    const tamperedRecovered = await proxyRequest(
      new Request('https://verify-proxy.xiu.ai/attestation.json', {
        method: 'PUT',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${writeToken}`,
          [SNAPSHOT_SHRINK_OVERRIDE_HEADER]: '1',
        },
        body: JSON.stringify(recoverySnap),
      }),
      { attestationKv: memTamperedKv.kv, attestationWriteToken: writeToken },
    )
    expect(tamperedRecovered.status).toBe(200)
    expect(memTamperedKv.getPutCount()).toBe(1)

    const corruptedKvSamples = [
      '{not-valid-json',
      JSON.stringify({ unexpected: true }),
      JSON.stringify({
        schema: 'xiuai-public-attestation-v1',
        status: 'live',
        records: [],
      }),
    ]

    for (const corrupted of corruptedKvSamples) {
      const memCorrupted = makeMemoryKv(corrupted)
      const blocked = await proxyRequest(
        new Request('https://verify-proxy.xiu.ai/attestation.json', {
          method: 'PUT',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${writeToken}`,
          },
          body: JSON.stringify(recoverySnap),
        }),
        { attestationKv: memCorrupted.kv, attestationWriteToken: writeToken },
      )
      expect(blocked.status, corrupted).toBe(409)
      const body = (await blocked.json()) as { error?: { code?: string } }
      expect(body.error?.code, corrupted).toBe('existing_snapshot_corrupted')
      expect(memCorrupted.getPutCount(), corrupted).toBe(0)
      expect(memCorrupted.getStored(), corrupted).toBe(corrupted)

      const recovered = await proxyRequest(
        new Request('https://verify-proxy.xiu.ai/attestation.json', {
          method: 'PUT',
          headers: {
            'content-type': 'application/json',
            authorization: `Bearer ${writeToken}`,
            [SNAPSHOT_SHRINK_OVERRIDE_HEADER]: '1',
          },
          body: JSON.stringify(recoverySnap),
        }),
        { attestationKv: memCorrupted.kv, attestationWriteToken: writeToken },
      )
      expect(recovered.status, corrupted).toBe(200)
      expect(memCorrupted.getPutCount(), corrupted).toBe(1)
    }
  })

  it('validates content SHA-256, endpoint, and dubiasBaseline before reusing local --resume snapshots', async () => {
    const validSnap = await makeSyntheticSnapshot(2, { prefix: 'resume-ok' })
    const ok = await validateResumeAttestationSnapshot(validSnap, {
      endpoint: 'https://router-api.xiu.ai/',
      manifest,
    })
    expect(ok.ok).toBe(true)
    if (ok.ok) {
      expect(ok.records.size).toBe(2)
    }

    const tamperedResume: PublicAttestationSnapshot = {
      ...validSnap,
      records: validSnap.records.map((rec, idx) =>
        idx === 0 ? { ...rec, requestId: 'req_tampered_resume' } : rec,
      ),
    }
    const shaFail = await validateResumeAttestationSnapshot(tamperedResume, {
      endpoint: validSnap.endpoint,
      manifest,
    })
    expect(shaFail.ok).toBe(false)
    if (!shaFail.ok) expect(shaFail.reason).toContain('snapshotSha256 mismatch')

    const endpointFail = await validateResumeAttestationSnapshot(validSnap, {
      endpoint: 'https://other-gateway.example.com',
      manifest,
    })
    expect(endpointFail.ok).toBe(false)
    if (!endpointFail.ok) expect(endpointFail.reason).toContain('endpoint mismatch')

    const differentBaselineManifest: DubiasManifest = {
      ...manifest,
      detector: {
        ...manifest.detector,
        source_run: 'synthetic-other-baseline-run',
      },
    }
    const baselineFail = await validateResumeAttestationSnapshot(validSnap, {
      endpoint: validSnap.endpoint,
      manifest: differentBaselineManifest,
    })
    expect(baselineFail.ok).toBe(false)
    if (!baselineFail.ok) expect(baselineFail.reason).toContain('dubiasBaseline mismatch')

    let upstreamCalls = 0
    const server = createServer((req, res) => {
      let bodyText = ''
      req.on('data', (chunk: Buffer | string) => {
        bodyText += String(chunk)
      })
      req.on('end', () => {
        upstreamCalls += 1
        const parsed = bodyText ? (JSON.parse(bodyText) as { model?: string }) : {}
        const model = parsed.model ?? 'claude-haiku-5-5'
        const sampleNumbers = Array.from({ length: 320 }, (_, idx) => (idx * 37 + 17) % 100).join(
          ' ',
        )
        res.writeHead(200, {
          'content-type': 'text/event-stream',
          'request-id': `req_reprobed_${model}`,
        })
        res.end(
          `${[
            `data: ${JSON.stringify({ type: 'message_start', message: { id: 'msg_reprobed', model, usage: { input_tokens: 45, output_tokens: 0 } } })}`,
            `data: ${JSON.stringify({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })}`,
            `data: ${JSON.stringify({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: sampleNumbers } })}`,
            `data: ${JSON.stringify({ type: 'content_block_stop', index: 0 })}`,
            `data: ${JSON.stringify({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 160 } })}`,
            `data: ${JSON.stringify({ type: 'message_stop' })}`,
          ].join('\n\n')}\n\n`,
        )
      })
    })
    await new Promise<void>((resolveReady, rejectReady) => {
      server.once('error', rejectReady)
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', rejectReady)
        resolveReady()
      })
    })

    const tempDir = await mkdtemp(join(tmpdir(), 'api-verify-resume-guard-'))
    const { port } = server.address() as AddressInfo
    const origin = `http://127.0.0.1:${port}`

    try {
      const cachedRecord = await makeSyntheticRecord(
        'claude-haiku-5-5',
        'anthropic',
        '2026-01-16T08:00:00.000Z',
        'req_cached_valid',
      )

      const validResumePath = join(tempDir, 'resume-valid.json')
      const validResumeSnap = await sealAttestationSnapshot(manifest, [cachedRecord], {
        endpoint: origin,
      })
      await writeFile(validResumePath, JSON.stringify(validResumeSnap), 'utf8')
      upstreamCalls = 0
      const reusedRun = await runCronCli(
        [
          '--base-url',
          origin,
          '--claude-tracks',
          'api',
          '--targets',
          'anthropic:claude-haiku-5-5',
          '--resume',
          '--no-publish',
          '--claude-delay-ms',
          '0',
          '--claude-jitter-ms',
          '0',
          '--retry-cooldown-ms',
          '0',
          '--out',
          validResumePath,
        ],
        { XIUAI_VERIFY_API_KEY: 'test-synthetic-key-0001' },
      )
      expect(reusedRun.exitCode).toBe(0)
      expect(upstreamCalls).toBe(0)

      const rejectedCases: readonly {
        readonly name: string
        readonly snapshot: PublicAttestationSnapshot
        readonly expectedWarn: string
      }[] = [
        {
          name: 'different endpoint',
          snapshot: await sealAttestationSnapshot(manifest, [cachedRecord], {
            endpoint: 'https://different-endpoint.example.com',
          }),
          expectedWarn: 'endpoint mismatch',
        },
        {
          name: 'different baseline',
          snapshot: await sealAttestationSnapshot(differentBaselineManifest, [cachedRecord], {
            endpoint: origin,
          }),
          expectedWarn: 'dubiasBaseline mismatch',
        },
        {
          name: 'tampered SHA',
          snapshot: {
            ...validResumeSnap,
            records: [{ ...cachedRecord, requestId: 'req_tampered_local' }],
          },
          expectedWarn: 'snapshotSha256 mismatch',
        },
      ]

      for (const tc of rejectedCases) {
        const resumePath = join(tempDir, `resume-${tc.name.replace(/\s+/gu, '-')}.json`)
        await writeFile(resumePath, JSON.stringify(tc.snapshot), 'utf8')
        upstreamCalls = 0
        const run = await runCronCli(
          [
            '--base-url',
            origin,
            '--claude-tracks',
            'api',
            '--targets',
            'anthropic:claude-haiku-5-5',
            '--resume',
            '--no-publish',
            '--claude-delay-ms',
            '0',
            '--claude-jitter-ms',
            '0',
            '--retry-cooldown-ms',
            '0',
            '--out',
            resumePath,
          ],
          { XIUAI_VERIFY_API_KEY: 'test-synthetic-key-0001' },
        )
        expect(run.exitCode, tc.name).toBe(0)
        expect(run.stderr, tc.name).toContain('[resume warn] Ignoring local resume snapshot')
        expect(run.stderr, tc.name).toContain(tc.expectedWarn)
        expect(upstreamCalls, tc.name).toBeGreaterThan(0)
        const updated = JSON.parse(await readFile(resumePath, 'utf8')) as PublicAttestationSnapshot
        expect(updated.records[0]?.requestId, tc.name).toBe('req_reprobed_claude-haiku-5-5')
      }
    } finally {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {})
      await new Promise<void>((resolveClose) => {
        server.close(() => resolveClose())
      })
    }
  })
})
