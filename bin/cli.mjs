#!/usr/bin/env node
import { existsSync, readFileSync } from 'node:fs'
import { readFile, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PACKAGE_META = JSON.parse(readFileSync(join(PACKAGE_ROOT, 'package.json'), 'utf8'))
const REPO_URL =
  typeof PACKAGE_META.repository?.url === 'string'
    ? PACKAGE_META.repository.url.replace(/^git\+/u, '').replace(/\.git$/u, '')
    : 'https://github.com/xiuai-labs/api-verify'
const HOMEPAGE_URL = PACKAGE_META.homepage || 'https://xiu.ai/verify'
const DATA_DIR = join(PACKAGE_ROOT, 'data')
const DIST_INDEX = join(PACKAGE_ROOT, 'dist', 'index.js')
const DIST_CLAUDE_CODE = join(PACKAGE_ROOT, 'dist', 'claude-code-runner.js')

async function loadVerifyModules() {
  if (existsSync(DIST_INDEX) && existsSync(DIST_CLAUDE_CODE)) {
    const [core, cc] = await Promise.all([
      import(pathToFileURL(DIST_INDEX).href),
      import(pathToFileURL(DIST_CLAUDE_CODE).href),
    ])
    return { core, cc }
  }
  const [core, cc] = await Promise.all([
    import('../src/index.ts'),
    import('../src/claude-code-runner.ts'),
  ])
  return { core, cc }
}

function printUsage() {
  process.stdout.write(
    [
      `${PACKAGE_META.name} v${PACKAGE_META.version}`,
      `Repository: ${REPO_URL} | Homepage: ${HOMEPAGE_URL}`,
      '',
      'Usage: api-verify --base-url <url> --protocol <anthropic|openai-responses|openai-chat|gemini> --model <id>',
      '       api-verify --via-claude-code --base-url <url> --model <claude-model-id>',
      '',
      'Environment:',
      '  API_VERIFY_KEY or XIUAI_API_KEY   Target API key (never written to reports)',
      '  CLAUDE_CLI                        Optional path to the official Claude Code binary',
      '',
      'Options:',
      '  --base-url <url>          Target API base URL (e.g. https://router-api.xiu.ai)',
      '  --protocol <proto>        anthropic | openai-responses | openai-chat | gemini',
      '  --model <model>           Exact model ID to verify',
      '  --via-claude-code, --cc   Verify via real local Claude Code CLI over transparent proxy (anthropic)',
      '  --claude-cli-path <path>  Custom path to the official claude executable',
      '  --api-key <key>           Optional API key override (prefer env var)',
      '  --layers <csv>            Subset of layers: 1,2,3,4 (default: auto; CC track skips L2/L3 unless explicitly requested)',
      '  --image-mode              Send Layer 3 fingerprint challenges as randomized PNG images',
      '  --with-ec2                Opt into 62-class EC2 active tokenizer probing (off by default)',
      '  --no-ec2                  Disable 62-class EC2 active tokenizer probing (default)',
      '  --needle-16k              Enable Layer 4 16K long-context needle retrieval check',
      '  --json                    Print sanitized JSON report + SHA-256 to stdout',
      '  --out <path>              Write sanitized JSON report to file',
      '  -v, --version             Show package version',
      '  -h, --help                Show this help',
      '',
    ].join('\n'),
  )
}

async function loadBundledAssets(decodeCompressedDetector) {
  const [manifestRaw, detectorGz, tokenizerRaw] = await Promise.all([
    readFile(join(DATA_DIR, 'dubias-manifest.json'), 'utf8'),
    readFile(join(DATA_DIR, 'shared-detector.bin.gz')),
    readFile(join(DATA_DIR, 'tokenizer-bank.json'), 'utf8'),
  ])
  const manifest = JSON.parse(manifestRaw)
  const { detector } = await decodeCompressedDetector(
    new Uint8Array(detectorGz),
    manifest.detector.detector_sha256,
  )
  const tokenizerBank = JSON.parse(tokenizerRaw)
  return { manifest, detector, tokenizerBank }
}

async function main() {
  const { values } = parseArgs({
    options: {
      'base-url': { type: 'string' },
      protocol: { type: 'string' },
      model: { type: 'string' },
      'via-claude-code': { type: 'boolean', default: false },
      cc: { type: 'boolean', default: false },
      'claude-cli-path': { type: 'string' },
      'api-key': { type: 'string' },
      layers: { type: 'string' },
      'image-mode': { type: 'boolean', default: false },
      'with-ec2': { type: 'boolean', default: false },
      'no-ec2': { type: 'boolean', default: false },
      'tokenizer-ec2': { type: 'boolean', default: false },
      'needle-16k': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      out: { type: 'string' },
      version: { type: 'boolean', short: 'v', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  })

  if (values.version) {
    process.stdout.write(`${PACKAGE_META.name} ${PACKAGE_META.version}\n`)
    return
  }

  if (values.help) {
    printUsage()
    return
  }

  const viaClaudeCode = Boolean(values['via-claude-code'] || values.cc)
  const baseUrl = values['base-url']
  const protocol = values.protocol ?? (viaClaudeCode ? 'anthropic' : undefined)
  const model = values.model
  const apiKey = values['api-key'] ?? process.env.API_VERIFY_KEY ?? process.env.XIUAI_API_KEY ?? ''

  if (!baseUrl || !protocol || !model) {
    printUsage()
    process.exitCode = 1
    return
  }
  if (!['anthropic', 'openai-responses', 'openai-chat', 'gemini'].includes(protocol)) {
    console.error(`Unsupported protocol: ${protocol}`)
    process.exitCode = 1
    return
  }
  if (viaClaudeCode && protocol !== 'anthropic') {
    console.error('--via-claude-code only supports the anthropic protocol.')
    process.exitCode = 1
    return
  }
  if (!apiKey) {
    console.error('Missing API key. Pass via API_VERIFY_KEY / XIUAI_API_KEY env var or --api-key.')
    process.exitCode = 1
    return
  }

  const { core, cc } = await loadVerifyModules()
  const {
    decodeCompressedDetector,
    defaultLayersForTarget,
    renderPromptToBitmapPng,
    runVerificationSuite,
    sanitizeReportForExport,
  } = core
  const { detectClaudeCliVersion, runClaudeCodeVerificationSuite } = cc

  const claudeCliPath = values['claude-cli-path'] ?? process.env.CLAUDE_CLI ?? 'claude'
  if (viaClaudeCode) {
    const cliCheck = await detectClaudeCliVersion(claudeCliPath)
    if (!cliCheck.available) {
      console.error(
        `Official Claude Code CLI ("${claudeCliPath}") was not found on this machine.\nInstall it with:\n  npm i -g @anthropic-ai/claude-code\nOr pass a custom executable via --claude-cli-path <path>.`,
      )
      process.exitCode = 1
      return
    }
    if (!values.json) {
      process.stderr.write(`[claude-code] Detected ${cliCheck.version ?? claudeCliPath}\n`)
    }
  }

  const { manifest, detector, tokenizerBank } = await loadBundledAssets(decodeCompressedDetector)
  const autoLayers = defaultLayersForTarget(protocol, model)
  const requestedLayers = values.layers
    ? new Set(values.layers.split(',').map((s) => s.trim()))
    : null

  const enableEc2 =
    !values['no-ec2'] &&
    Boolean(values['with-ec2'] || values['tokenizer-ec2'] || autoLayers.layer2TokenizerEc2)
  const layers = {
    layer1: requestedLayers ? requestedLayers.has('1') : autoLayers.layer1,
    layer2: requestedLayers ? requestedLayers.has('2') : autoLayers.layer2,
    layer2TokenizerEc2: enableEc2,
    layer3: requestedLayers ? requestedLayers.has('3') : viaClaudeCode ? false : autoLayers.layer3,
    layer3ImageMode: Boolean(values['image-mode']),
    layer4: requestedLayers ? requestedLayers.has('4') : autoLayers.layer4,
    layer4Needle16k: Boolean(values['needle-16k']),
  }

  const onProgress = values.json
    ? undefined
    : (ev) => {
        process.stderr.write(`[${ev.layer}] (${ev.completed}/${ev.total}) ${ev.step}\n`)
      }

  const report = viaClaudeCode
    ? await runClaudeCodeVerificationSuite({
        baseUrl,
        apiKey,
        model,
        manifest,
        detector,
        claudeCliPath,
        layers: {
          layer1: layers.layer1,
          layer2: layers.layer2,
          layer3: layers.layer3,
          layer4: layers.layer4,
          layer4Needle16k: layers.layer4Needle16k,
        },
        onProgress,
      })
    : await runVerificationSuite({
        target: { baseUrl, apiKey, protocol, model, transportMode: 'direct' },
        layers,
        manifest,
        detector,
        tokenizerBank,
        imageRenderer: renderPromptToBitmapPng,
        onProgress,
      })

  const exported = await sanitizeReportForExport(report, apiKey)

  if (values.out) {
    await writeFile(values.out, `${JSON.stringify(exported, null, 2)}\n`, 'utf8')
  }

  if (values.json) {
    process.stdout.write(`${JSON.stringify(exported, null, 2)}\n`)
  } else {
    const safe = exported.report
    process.stdout.write(
      [
        `Overall: ${safe.overallStatus.toUpperCase()} (${safe.durationMs}ms)`,
        `Target:  ${safe.target.baseUrl} | ${safe.target.protocol} | ${safe.target.model}`,
        ...(safe.clientTrack
          ? [
              `Track:   ${safe.clientTrack}${safe.clientIdentity ? ` (${safe.clientIdentity})` : ''}`,
            ]
          : []),
        `Dubias:  ${safe.baseline.modelCount} models | SHA-256 ${safe.baseline.detectorSha256.slice(0, 16)}...`,
        ...(safe.circuitBreak
          ? [`Circuit: ${safe.circuitBreak.kind} — ${safe.circuitBreak.message}`]
          : []),
        ...(safe.layer1
          ? [`Layer 1: ${safe.layer1.status} (${safe.layer1.checks.length} checks)`]
          : []),
        ...(safe.layer2 ? [`Layer 2: ${safe.layer2.status} (${safe.layer2.mode})`] : []),
        ...(safe.layer3
          ? [
              `Layer 3: ${safe.layer3.status} (${safe.layer3.openSetGate.decision}${safe.layer3.openSetGate.acceptedModel ? ` -> ${safe.layer3.openSetGate.acceptedModel}` : ''})`,
            ]
          : []),
        ...(safe.layer4
          ? [
              `Layer 4: ${safe.layer4.status} (${safe.layer4.tasks.filter((t) => t.status === 'pass').length}/${safe.layer4.tasks.length} passed)`,
            ]
          : []),
        `Report SHA-256: ${exported.sha256}`,
        '',
      ].join('\n'),
    )
  }

  if (report.overallStatus === 'fail' || report.overallStatus === 'aborted') {
    process.exitCode = 2
  }
}

await main()
