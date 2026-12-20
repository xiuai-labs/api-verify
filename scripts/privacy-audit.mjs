import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gunzipSync } from 'node:zlib'

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const REQUIRED_FILES = [
  'LICENSE',
  'THIRD_PARTY_NOTICES.md',
  'README.md',
  'package.json',
  'worker/proxy.js',
  'bin/cli.mjs',
  'data/dubias-manifest.json',
  'data/shared-detector.bin.gz',
  'data/tokenizer-bank.json',
]

const FORBIDDEN_PATTERNS = [
  { name: 'private-workspace-import', regex: /@(?:web|shared|api|pool)\//u },
  {
    name: 'hardcoded-secret',
    regex:
      /\b(?:sk-ant-[a-zA-Z0-9_-]{16,}|sk-[a-zA-Z0-9]{24,}|AIza[0-9A-Za-z_-]{30,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})\b/u,
  },
  { name: 'local-home-path', regex: /(?:\/Users\/[a-zA-Z0-9._-]+|\/home\/[a-zA-Z0-9._-]+)/u },
  {
    name: 'personal-email',
    regex: /\b[a-zA-Z0-9._%+-]+@(?:gmail|163|qq|icloud|outlook)\.[a-z]{2,}\b/iu,
  },
]

const TEXT_EXTENSIONS = /\.(?:ts|tsx|js|mjs|cjs|json|jsonc|md|yml|yaml|txt)$/iu

function collectFiles(dir) {
  const results = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') continue
    const full = join(dir, entry.name)
    if (entry.isDirectory()) results.push(...collectFiles(full))
    else results.push(full)
  }
  return results
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex')
}

function runAudit() {
  const failures = []

  for (const rel of REQUIRED_FILES) {
    const full = join(PACKAGE_ROOT, rel)
    try {
      if (!statSync(full).isFile()) failures.push(`Missing required file: ${rel}`)
    } catch {
      failures.push(`Missing required file: ${rel}`)
    }
  }

  const pkg = JSON.parse(readFileSync(join(PACKAGE_ROOT, 'package.json'), 'utf8'))
  if (pkg.name !== '@xiuai/api-verify') {
    failures.push(`package.json name must be "@xiuai/api-verify", got ${JSON.stringify(pkg.name)}`)
  }
  if (
    typeof pkg.version !== 'string' ||
    !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/u.test(pkg.version)
  ) {
    failures.push(`package.json version must be valid semver, got ${JSON.stringify(pkg.version)}`)
  }
  if (pkg.license !== 'MIT') failures.push(`package.json license must be MIT, got ${pkg.license}`)
  if (pkg.author !== 'XiuAI Team') {
    failures.push(`package.json author must be "XiuAI Team", got ${JSON.stringify(pkg.author)}`)
  }
  if (pkg.homepage !== 'https://xiu.ai/verify') {
    failures.push(
      `package.json homepage must be "https://xiu.ai/verify", got ${JSON.stringify(pkg.homepage)}`,
    )
  }
  if (pkg.repository?.url !== 'git+https://github.com/xiuai-labs/api-verify.git') {
    failures.push(
      `package.json repository.url must point to xiuai-labs/api-verify, got ${JSON.stringify(pkg.repository?.url)}`,
    )
  }
  if (pkg.bugs?.url !== 'https://github.com/xiuai-labs/api-verify/issues') {
    failures.push(
      `package.json bugs.url must point to xiuai-labs/api-verify/issues, got ${JSON.stringify(pkg.bugs?.url)}`,
    )
  }
  if (pkg.publishConfig?.access !== 'public') {
    failures.push(
      `package.json publishConfig.access must be "public", got ${JSON.stringify(pkg.publishConfig?.access)}`,
    )
  }
  if (pkg.main !== './dist/index.js' || pkg.types !== './dist/index.d.ts') {
    failures.push(
      `package.json main/types must point to ./dist/index.js and ./dist/index.d.ts, got main=${JSON.stringify(pkg.main)} types=${JSON.stringify(pkg.types)}`,
    )
  }
  const collectExportTargets = (value) => {
    if (typeof value === 'string') return [value]
    if (value && typeof value === 'object') {
      return Object.values(value).flatMap((child) => collectExportTargets(child))
    }
    return []
  }
  for (const target of collectExportTargets(pkg.exports)) {
    if (target.endsWith('.ts') && !target.endsWith('.d.ts')) {
      failures.push(`package.json exports must not point to TypeScript source: ${target}`)
    }
  }
  const filesList = Array.isArray(pkg.files) ? pkg.files : []
  for (const entry of filesList) {
    if (
      entry === 'src' ||
      entry.startsWith('src/') ||
      entry === 'scripts' ||
      entry.startsWith('scripts/') ||
      /\.test\./u.test(entry)
    ) {
      failures.push(`package.json files whitelist must exclude non-runtime path: ${entry}`)
    }
  }
  const deps = Object.keys(pkg.dependencies ?? {})
  if (deps.length > 0) {
    failures.push(
      `Open-source package must have zero runtime dependencies, found: ${deps.join(', ')}`,
    )
  }

  const manifest = JSON.parse(readFileSync(join(PACKAGE_ROOT, 'data/dubias-manifest.json'), 'utf8'))
  const detectorRaw = gunzipSync(readFileSync(join(PACKAGE_ROOT, 'data/shared-detector.bin.gz')))
  const actualDetectorSha = sha256(detectorRaw)
  if (actualDetectorSha !== manifest.detector.detector_sha256) {
    failures.push(
      `Detector SHA-256 mismatch: manifest=${manifest.detector.detector_sha256}, actual=${actualDetectorSha}`,
    )
  }
  const tokenizerRaw = readFileSync(join(PACKAGE_ROOT, 'data/tokenizer-bank.json'))
  const actualTokenizerSha = sha256(tokenizerRaw)
  if (actualTokenizerSha !== manifest.tokenizer.bank_sha256) {
    failures.push(
      `Tokenizer bank SHA-256 mismatch: manifest=${manifest.tokenizer.bank_sha256}, actual=${actualTokenizerSha}`,
    )
  }

  const files = collectFiles(PACKAGE_ROOT)
  let scannedTextFiles = 0
  for (const full of files) {
    const rel = relative(PACKAGE_ROOT, full)
    if (rel === 'scripts/privacy-audit.mjs') continue
    if (!TEXT_EXTENSIONS.test(rel)) continue
    if (rel.endsWith('.generated.ts')) continue
    scannedTextFiles += 1
    const content = readFileSync(full, 'utf8')
    const lines = content.split('\n')
    for (const rule of FORBIDDEN_PATTERNS) {
      lines.forEach((line, idx) => {
        if (rule.regex.test(line)) {
          failures.push(`${rel}:${idx + 1} [${rule.name}] ${line.trim().slice(0, 120)}`)
        }
      })
    }
  }

  if (failures.length > 0) {
    console.error(`privacy-audit failed with ${failures.length} issue(s):`)
    for (const item of failures) console.error(`  - ${item}`)
    process.exit(1)
  }

  process.stdout.write(
    `privacy-audit passed: ${scannedTextFiles} text files clean, 0 private/secret findings, Dubias ${manifest.detector.model_count}-model SHA-256 verified (${actualDetectorSha.slice(0, 16)}...)\n`,
  )
}

runAudit()
