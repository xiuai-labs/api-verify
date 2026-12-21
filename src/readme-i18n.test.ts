import { existsSync, readFileSync, statSync } from 'node:fs'
import { dirname, isAbsolute, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

type ReadmeLocale = 'en' | 'zh-CN' | 'zh-TW' | 'ja' | 'ru'

type ReadmeSpec = {
  readonly locale: ReadmeLocale
  readonly file: string
  readonly label: string
  readonly xiuPrefix: string
  readonly docsPrefix: string
  readonly statusPrefix: string
}

type FencedCodeBlock = {
  readonly lang: string
  readonly executableLines: readonly string[]
  readonly trailingWhitespaceAfterBackslashLines: readonly number[]
}

type ExtractedRelativeLink = {
  readonly raw: string
  readonly filePath: string
  readonly anchor: string | null
  readonly source: 'markdown' | 'reference' | 'bare'
}

type ExtractedExternalUrl = {
  readonly raw: string
  readonly index: number
  readonly source: 'markdown' | 'reference' | 'autolink' | 'code' | 'bare'
}

type ValidationInput = {
  readonly rootDir: string
  readonly readmes: Readonly<Record<ReadmeLocale, string>>
  readonly expectedVersion?: string
}

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const README_SPECS: readonly ReadmeSpec[] = [
  {
    locale: 'en',
    file: 'README.md',
    label: 'English',
    xiuPrefix: '',
    docsPrefix: '/en',
    statusPrefix: '',
  },
  {
    locale: 'zh-CN',
    file: 'README.zh-CN.md',
    label: '简体中文',
    xiuPrefix: '/zh',
    docsPrefix: '',
    statusPrefix: '/zh',
  },
  {
    locale: 'zh-TW',
    file: 'README.zh-TW.md',
    label: '繁體中文',
    xiuPrefix: '/zh-hant',
    docsPrefix: '/zh-hant',
    statusPrefix: '/zh-hant',
  },
  {
    locale: 'ja',
    file: 'README.ja.md',
    label: '日本語',
    xiuPrefix: '/ja',
    docsPrefix: '/ja',
    statusPrefix: '/ja',
  },
  {
    locale: 'ru',
    file: 'README.ru.md',
    label: 'Русский',
    xiuPrefix: '/ru',
    docsPrefix: '/ru',
    statusPrefix: '/ru',
  },
]

const SWITCHER_TARGETS = new Set(README_SPECS.map((spec) => `./${spec.file}`))
const NON_LOCALIZED_XIU_PATHS = new Set(['/llms.txt', '/llms-full.txt'])
const LOCALIZABLE_HOSTS = new Set(['xiu.ai', 'docs.xiu.ai', 'status.xiu.ai'])
const ALLOWED_PUBLIC_EMAILS = new Set(['contact@xiu.ai'])
const ALLOWED_PUBLIC_REPOS = new Set([
  'xiuai-labs/api-verify',
  'xiuai-labs/xiu-examples',
  'xiuai-labs/homebrew-tap',
])

const SECRET_RULES: readonly { readonly name: string; readonly regex: RegExp }[] = [
  { name: 'generic-sk-key', regex: /\bsk-[A-Za-z0-9_-]{16,}/u },
  { name: 'github-token', regex: /\bgh[pousr]_[A-Za-z0-9]{20,}/u },
  { name: 'github-fine-grained-token', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}/u },
  { name: 'google-api-key', regex: /\bAIza[0-9A-Za-z_-]{20,}/u },
  { name: 'aws-access-key', regex: /\bAKIA[0-9A-Z]{16}\b/u },
  { name: 'private-key-block', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/u },
]

function expectedSwitcherLine(currentLocale: ReadmeLocale): string {
  return README_SPECS.map((spec) =>
    spec.locale === currentLocale ? `**${spec.label}**` : `[${spec.label}](./${spec.file})`,
  ).join(' | ')
}

function splitFencedCodeBlocks(markdown: string): {
  readonly blocks: readonly FencedCodeBlock[]
  readonly outsideText: string
} {
  const lines = markdown.split('\n')
  const blocks: FencedCodeBlock[] = []
  const outsideLines: string[] = []
  let inFence = false
  let fenceChar = ''
  let fenceLen = 0
  let currentLang = ''
  let currentLines: string[] = []

  for (const line of lines) {
    if (!inFence) {
      const openMatch = /^(`{3,}|~{3,})([^\n]*)$/u.exec(line)
      if (openMatch?.[1]) {
        inFence = true
        fenceChar = openMatch[1][0] ?? '`'
        fenceLen = openMatch[1].length
        currentLang = (openMatch[2] ?? '').trim().toLowerCase()
        currentLines = []
        outsideLines.push('')
        continue
      }
      outsideLines.push(line)
    } else {
      const trimmed = line.trim()
      const closeRegex = new RegExp(`^${fenceChar}{${fenceLen},}$`, 'u')
      if (closeRegex.test(trimmed)) {
        const executableLines: string[] = []
        const trailingWhitespaceAfterBackslashLines: number[] = []
        for (let idx = 0; idx < currentLines.length; idx += 1) {
          const rawLine = (currentLines[idx] ?? '').replace(/\r$/u, '')
          const stripped = rawLine.trim()
          if (stripped.length === 0 || stripped.startsWith('#') || stripped.startsWith('//')) {
            continue
          }
          if (/\\[ \t]+$/u.test(rawLine)) {
            trailingWhitespaceAfterBackslashLines.push(idx + 1)
          }
          executableLines.push(rawLine)
        }
        blocks.push({
          lang: currentLang,
          executableLines,
          trailingWhitespaceAfterBackslashLines,
        })
        inFence = false
        currentLang = ''
        currentLines = []
        outsideLines.push('')
        continue
      }
      currentLines.push(line)
      outsideLines.push('')
    }
  }

  return { blocks, outsideText: outsideLines.join('\n') }
}

function maskRange(chars: string[], start: number, end: number): void {
  for (let i = start; i < end; i += 1) {
    if (chars[i] !== '\n') chars[i] = ' '
  }
}

function parseLinkDestination(rawDest: string): string {
  const trimmed = rawDest.trim()
  if (trimmed.startsWith('<') && trimmed.endsWith('>')) {
    return trimmed.slice(1, -1).trim()
  }
  return trimmed
}

function parseRelativeTarget(target: string): {
  readonly filePath: string
  readonly anchor: string | null
} {
  const hashIdx = target.indexOf('#')
  const withoutHash = hashIdx >= 0 ? target.slice(0, hashIdx) : target
  const anchor = hashIdx >= 0 ? target.slice(hashIdx + 1) : null
  const filePath = withoutHash.split('?')[0] ?? ''
  return { filePath, anchor: anchor && anchor.length > 0 ? anchor : null }
}

function extractDocumentArtifacts(markdown: string): {
  readonly blocks: readonly FencedCodeBlock[]
  readonly outsideText: string
  readonly inlineCodes: readonly string[]
  readonly externalUrls: readonly ExtractedExternalUrl[]
  readonly relativeLinks: readonly ExtractedRelativeLink[]
} {
  const { blocks, outsideText } = splitFencedCodeBlocks(markdown)
  const working = [...outsideText]
  const externalUrls: ExtractedExternalUrl[] = []
  const relativeLinks: ExtractedRelativeLink[] = []
  const inlineCodes: string[] = []

  const classifyLinkDestination = (
    dest: string,
    start: number,
    source: 'markdown' | 'reference',
  ): void => {
    if (dest.length === 0) return
    if (/^https?:\/\//iu.test(dest)) {
      externalUrls.push({ raw: dest, index: start, source })
      return
    }
    if (/^mailto:/iu.test(dest)) {
      return
    }
    const parsed = parseRelativeTarget(dest)
    relativeLinks.push({
      raw: dest,
      filePath: parsed.filePath,
      anchor: parsed.anchor,
      source,
    })
  }

  const inlineLinkRegex =
    /!?\[((?:\\.|[^\]])*?)\]\(\s*(<[^>\n]+>|[^\s)]+)(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)/gu
  for (const match of outsideText.matchAll(inlineLinkRegex)) {
    const start = match.index ?? 0
    const full = match[0] ?? ''
    const label = match[1] ?? ''
    const dest = parseLinkDestination(match[2] ?? '')
    for (const codeMatch of label.matchAll(/`([^`\n]+)`/gu)) {
      if (codeMatch[1]) inlineCodes.push(codeMatch[1])
    }
    classifyLinkDestination(dest, start, 'markdown')
    maskRange(working, start, start + full.length)
  }

  const afterInlineLinks = working.join('')
  const refDefRegex =
    /^[ \t]{0,3}\[([^\]]+)\]:[ \t]*(<[^>\n]+>|[^\s]+)(?:[ \t]+(?:"[^"]*"|'[^']*'|\([^)]*\)))?[ \t]*$/gmu
  for (const match of afterInlineLinks.matchAll(refDefRegex)) {
    const start = match.index ?? 0
    const full = match[0] ?? ''
    const dest = parseLinkDestination(match[2] ?? '')
    classifyLinkDestination(dest, start, 'reference')
    maskRange(working, start, start + full.length)
  }

  const afterLinks = working.join('')
  const autoLinkRegex = /<(https?:\/\/[^>\s]+)>/giu
  for (const match of afterLinks.matchAll(autoLinkRegex)) {
    const start = match.index ?? 0
    const full = match[0] ?? ''
    const dest = match[1] ?? ''
    externalUrls.push({ raw: dest, index: start, source: 'autolink' })
    maskRange(working, start, start + full.length)
  }

  const afterAutolinks = working.join('')
  const inlineCodeRegex = /`([^`\n]+)`/gu
  for (const match of afterAutolinks.matchAll(inlineCodeRegex)) {
    const start = match.index ?? 0
    const full = match[0] ?? ''
    const inner = match[1] ?? ''
    inlineCodes.push(inner)
    if (/^https?:\/\/\S+$/iu.test(inner)) {
      externalUrls.push({ raw: inner, index: start, source: 'code' })
    }
    maskRange(working, start, start + full.length)
  }

  const plainText = working.join('')
  const bareUrlRegex = /https?:\/\/[A-Za-z0-9._~:/?#[\]@!$&'*+,;=%-]+/giu
  for (const match of plainText.matchAll(bareUrlRegex)) {
    const start = match.index ?? 0
    const cleaned = (match[0] ?? '').replace(/[.,;:!?)\]}]+$/u, '')
    if (cleaned.length > 0) {
      externalUrls.push({ raw: cleaned, index: start, source: 'bare' })
    }
    maskRange(working, start, start + (match[0] ?? '').length)
  }

  const plainWithoutUrls = working.join('')
  const bareRelativeRegex = /(?:^|[\s(（【"'「『])(\.\.?\/[A-Za-z0-9._/-]+(?:#[A-Za-z0-9._-]+)?)/gu
  for (const match of plainWithoutUrls.matchAll(bareRelativeRegex)) {
    const rawCandidate = (match[1] ?? '').replace(/[.,;:!?)\]}]+$/u, '')
    if (rawCandidate.length > 0) {
      const parsed = parseRelativeTarget(rawCandidate)
      relativeLinks.push({
        raw: rawCandidate,
        filePath: parsed.filePath,
        anchor: parsed.anchor,
        source: 'bare',
      })
    }
  }

  externalUrls.sort((a, b) => a.index - b.index)

  return {
    blocks,
    outsideText,
    inlineCodes,
    externalUrls,
    relativeLinks,
  }
}

function githubHeadingSlug(rawHeading: string): string {
  const cleaned = rawHeading
    .trim()
    .replace(/`([^`]+)`/gu, '$1')
    .replace(/\[([^\]]+)\]\([^)]+\)/gu, '$1')
    .replace(/[*_~]/gu, '')
    .toLowerCase()
  return cleaned
    .replace(/[^\p{L}\p{N}\s-]/gu, '')
    .trim()
    .replace(/\s+/gu, '-')
}

function extractHeadingAnchors(markdown: string): ReadonlySet<string> {
  const { outsideText } = splitFencedCodeBlocks(markdown)
  const anchors = new Set<string>()
  const counts = new Map<string, number>()
  for (const line of outsideText.split('\n')) {
    const match = /^#{1,6}\s+(.+?)\s*#*$/u.exec(line)
    if (!match?.[1]) continue
    const base = githubHeadingSlug(match[1])
    if (!base) continue
    const seen = counts.get(base) ?? 0
    counts.set(base, seen + 1)
    anchors.add(seen === 0 ? base : `${base}-${seen}`)
  }
  return anchors
}

function validateAndCanonicalizeExternalUrl(
  rawUrl: string,
  spec: ReadmeSpec,
): { readonly error: string | null; readonly canonical: string } {
  if (/^http:\/\//iu.test(rawUrl)) {
    return { error: `insecure http:// URL is forbidden: ${rawUrl}`, canonical: rawUrl }
  }
  if (/^https:\/\/cli\.xiu\.ai\/desktop\/alpha\/v<version>\/checksums\.txt$/u.test(rawUrl)) {
    return { error: null, canonical: rawUrl }
  }
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    return { error: `invalid URL: ${rawUrl}`, canonical: rawUrl }
  }

  if (parsed.protocol !== 'https:') {
    return { error: `non-https URL is forbidden: ${rawUrl}`, canonical: rawUrl }
  }

  if (parsed.hostname === 'xiu.ai') {
    if (/^(?:\/(?:en|zh|zh-hant|ja|ru))?\/desktop(?:\/|$)/iu.test(parsed.pathname)) {
      return { error: `forbidden /desktop path: ${rawUrl}`, canonical: rawUrl }
    }
    if (NON_LOCALIZED_XIU_PATHS.has(parsed.pathname)) {
      return { error: null, canonical: rawUrl }
    }
    if (spec.locale === 'en') {
      if (/^\/(?:en|zh|zh-hant|ja|ru)(?:\/|$)/iu.test(parsed.pathname)) {
        return {
          error: `en xiu.ai URL must not carry a locale prefix: ${rawUrl}`,
          canonical: rawUrl,
        }
      }
      return { error: null, canonical: rawUrl }
    }
    if (parsed.pathname !== spec.xiuPrefix && !parsed.pathname.startsWith(`${spec.xiuPrefix}/`)) {
      return {
        error: `${spec.locale} xiu.ai URL must use ${spec.xiuPrefix} prefix: ${rawUrl}`,
        canonical: rawUrl,
      }
    }
    const stripped = parsed.pathname.slice(spec.xiuPrefix.length) || '/'
    return {
      error: null,
      canonical: `${parsed.origin}${stripped}${parsed.search}${parsed.hash}`,
    }
  }

  if (parsed.hostname === 'docs.xiu.ai') {
    if (spec.locale === 'zh-CN') {
      if (/^\/(?:en|zh|zh-cn|zh-hant|ja|ru)(?:\/|$)/iu.test(parsed.pathname)) {
        return {
          error: `zh-CN docs.xiu.ai URL must be unprefixed at root: ${rawUrl}`,
          canonical: rawUrl,
        }
      }
      return {
        error: null,
        canonical: `${parsed.origin}/en${parsed.pathname}${parsed.search}${parsed.hash}`,
      }
    }
    if (!parsed.pathname.startsWith(`${spec.docsPrefix}/`)) {
      return {
        error: `${spec.locale} docs.xiu.ai URL must use ${spec.docsPrefix}/ prefix: ${rawUrl}`,
        canonical: rawUrl,
      }
    }
    const stripped = parsed.pathname.slice(spec.docsPrefix.length) || '/'
    return {
      error: null,
      canonical: `${parsed.origin}/en${stripped}${parsed.search}${parsed.hash}`,
    }
  }

  if (parsed.hostname === 'status.xiu.ai') {
    if (spec.locale === 'en') {
      if (/^\/(?:en|zh|zh-hant|ja|ru)(?:\/|$)/iu.test(parsed.pathname)) {
        return {
          error: `en status.xiu.ai URL must not carry a locale prefix: ${rawUrl}`,
          canonical: rawUrl,
        }
      }
      return { error: null, canonical: rawUrl }
    }
    if (
      parsed.pathname !== spec.statusPrefix &&
      !parsed.pathname.startsWith(`${spec.statusPrefix}/`)
    ) {
      return {
        error: `${spec.locale} status.xiu.ai URL must use ${spec.statusPrefix} prefix: ${rawUrl}`,
        canonical: rawUrl,
      }
    }
    const stripped = parsed.pathname.slice(spec.statusPrefix.length) || '/'
    return {
      error: null,
      canonical: `${parsed.origin}${stripped}${parsed.search}${parsed.hash}`,
    }
  }

  return { error: null, canonical: rawUrl }
}

function normalizeInlineCodeToken(token: string, spec: ReadmeSpec): string {
  if (/^https:\/\//u.test(token)) {
    try {
      const parsed = new URL(token)
      if (LOCALIZABLE_HOSTS.has(parsed.hostname)) {
        const checked = validateAndCanonicalizeExternalUrl(token, spec)
        if (!checked.error) return checked.canonical
      }
    } catch {
      return token
    }
  }
  return token
}

function toMultiset(items: readonly string[]): ReadonlyMap<string, number> {
  const counts = new Map<string, number>()
  for (const item of items) {
    counts.set(item, (counts.get(item) ?? 0) + 1)
  }
  return counts
}

function diffMultisets(
  expected: ReadonlyMap<string, number>,
  actual: ReadonlyMap<string, number>,
): { readonly missing: readonly string[]; readonly extra: readonly string[] } {
  const missing: string[] = []
  const extra: string[] = []
  for (const [key, count] of expected.entries()) {
    const got = actual.get(key) ?? 0
    if (got < count) missing.push(`${key} (expected ${count}, got ${got})`)
  }
  for (const [key, count] of actual.entries()) {
    const exp = expected.get(key) ?? 0
    if (count > exp) extra.push(`${key} (expected ${exp}, got ${count})`)
  }
  return { missing, extra }
}

function extractTableRowCounts(outsideText: string): readonly number[] {
  const counts: number[] = []
  const lines = outsideText.split('\n')
  let idx = 0
  while (idx < lines.length) {
    if ((lines[idx] ?? '').startsWith('|') && (lines[idx + 1] ?? '').startsWith('|---')) {
      let dataRows = 0
      idx += 2
      while (idx < lines.length && (lines[idx] ?? '').startsWith('|')) {
        dataRows += 1
        idx += 1
      }
      counts.push(dataRows)
      continue
    }
    idx += 1
  }
  return counts
}

function normalizeAnchor(rawAnchor: string): string {
  try {
    return decodeURIComponent(rawAnchor).toLowerCase()
  } catch {
    return rawAnchor.toLowerCase()
  }
}

function extractCriticalMetrics(outsideText: string): {
  readonly httpStatusCodes: readonly string[]
  readonly orderedErrorCodes: readonly string[]
  readonly comparatorThresholds: readonly string[]
  readonly thresholds: readonly string[]
} {
  const statusCodes = new Set<string>()
  for (const match of outsideText.matchAll(/\bHTTP\s+(\d{3})(?:\s*\/\s*(\d{3}))?/gu)) {
    if (match[1]) statusCodes.add(match[1])
    if (match[2]) statusCodes.add(match[2])
  }
  const orderedErrorCodes: string[] = []
  for (const match of outsideText.matchAll(
    /\b(?:HTTP\s+)?(\d{3})\s+([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b/gu,
  )) {
    if (match[1] && match[2]) {
      statusCodes.add(match[1])
      orderedErrorCodes.push(`${match[1]} ${match[2]}`)
    }
  }

  const comparatorThresholds: string[] = []
  for (const match of outsideText.matchAll(/([<>]=?|≥|≤)\s*(\d+\.\d+\.\d+)/gu)) {
    if (match[1] && match[2]) comparatorThresholds.push(`${match[1]}${match[2]}`)
  }
  for (const match of outsideText.matchAll(/([<>]=?|≥|≤)\s*(\d+(?:\.\d+)?%)/gu)) {
    if (match[1] && match[2]) comparatorThresholds.push(`${match[1]} ${match[2]}`)
  }
  for (const match of outsideText.matchAll(/([<>]=?|≥|≤)\s*(\d+(?:\.\d+)?×)/gu)) {
    if (match[1] && match[2]) comparatorThresholds.push(`${match[1]} ${match[2]}`)
  }
  for (const match of outsideText.matchAll(
    /([<>]=?|≥|≤)\s*(\d+(?:[,\s]\d{3})*)(?!\.\d|\d|%|×)/gu,
  )) {
    if (match[1] && match[2]) {
      comparatorThresholds.push(`${match[1]} ${match[2].replace(/[,\s]/gu, '')}`)
    }
  }

  const thresholds = new Set<string>()
  for (const match of outsideText.matchAll(/\b(\d+(?:\.\d+)?)%/gu)) {
    if (match[1]) thresholds.add(`${match[1]}%`)
  }
  for (const match of outsideText.matchAll(/\b(\d+(?:\.\d+)?)×/gu)) {
    if (match[1]) thresholds.add(`${match[1]}×`)
  }
  for (const match of outsideText.matchAll(/\b(\d+)\s*KiB\b/gu)) {
    if (match[1]) thresholds.add(`${match[1]} KiB`)
  }
  for (const match of outsideText.matchAll(/≥\s*(\d+(?:[,\s]\d{3})*)/gu)) {
    if (match[1]) thresholds.add(`≥ ${match[1].replace(/[,\s]/gu, '')}`)
  }
  for (const match of outsideText.matchAll(/\b(max-age=\d+|stale-while-revalidate=\d+)\b/gu)) {
    if (match[1]) thresholds.add(match[1])
  }

  return {
    httpStatusCodes: [...statusCodes].sort(),
    orderedErrorCodes,
    comparatorThresholds: comparatorThresholds.sort(),
    thresholds: [...thresholds].sort(),
  }
}

function checkPublicSafety(markdown: string, spec: ReadmeSpec): readonly string[] {
  const errors: string[] = []

  for (const rule of SECRET_RULES) {
    if (rule.regex.test(markdown)) {
      errors.push(`${spec.file}: matched forbidden credential pattern [${rule.name}]`)
    }
  }

  const emailRegex = /(?<![A-Za-z0-9._%+/-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/gu
  for (const match of markdown.matchAll(emailRegex)) {
    const email = (match[1] ?? '').toLowerCase()
    if (!ALLOWED_PUBLIC_EMAILS.has(email)) {
      errors.push(`${spec.file}: non-whitelisted email address found: ${email}`)
    }
  }

  if (/\bPR\s*#\d+\b/iu.test(markdown)) {
    errors.push(`${spec.file}: bare internal PR reference (PR #<n>) is forbidden`)
  }

  for (const match of markdown.matchAll(
    /https?:\/\/github\.com\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)\/pull\/\d+/giu,
  )) {
    const repo = (match[1] ?? '').toLowerCase()
    if (!ALLOWED_PUBLIC_REPOS.has(repo)) {
      errors.push(`${spec.file}: non-whitelisted GitHub pull request URL: ${match[0]}`)
    }
  }

  const maskedAllowedPullUrls = markdown.replace(
    /https:\/\/github\.com\/(?:xiuai-labs\/(?:api-verify|xiu-examples|homebrew-tap))\/pull\/\d+/giu,
    '',
  )
  if (/\/pull\/\d+\b/iu.test(maskedAllowedPullUrls)) {
    errors.push(`${spec.file}: unexpected /pull/<n> reference outside whitelisted public repos`)
  }

  for (const match of markdown.matchAll(
    /http:\/\/(?:xiu\.ai|docs\.xiu\.ai|status\.xiu\.ai)\S*/giu,
  )) {
    errors.push(`${spec.file}: insecure official http:// URL is forbidden: ${match[0]}`)
  }

  if (
    /https?:\/\/xiu\.ai(?:\/(?:en|zh|zh-hant|ja|ru))?\/desktop(?=$|[/?#\s)"'`>\]])/iu.test(markdown)
  ) {
    errors.push(`${spec.file}: forbidden /desktop URL found`)
  }

  if (/https?:\/\/docs\.xiu\.ai\/(?:zh|zh-cn)(?=$|[/?#\s)"'`>\]])/iu.test(markdown)) {
    errors.push(`${spec.file}: forbidden docs.xiu.ai/zh or /zh-cn path found`)
  }

  if (/https?:\/\/(?:xiu\.ai|status\.xiu\.ai)\/en(?=$|[/?#\s)"'`>\]])/iu.test(markdown)) {
    errors.push(`${spec.file}: forbidden /en prefix on xiu.ai or status.xiu.ai found`)
  }

  return errors
}

export function validateReadmeI18nBundle(input: ValidationInput): readonly string[] {
  const errors: string[] = []
  const parsedByLocale = new Map<ReadmeLocale, ReturnType<typeof extractDocumentArtifacts>>()
  const anchorsCache = new Map<string, ReadonlySet<string>>()

  const getAnchorsForFile = (fullPath: string): ReadonlySet<string> => {
    const cached = anchorsCache.get(fullPath)
    if (cached) return cached
    const matchedSpec = README_SPECS.find((spec) => resolve(input.rootDir, spec.file) === fullPath)
    const content = matchedSpec ? input.readmes[matchedSpec.locale] : readFileSync(fullPath, 'utf8')
    const anchors = extractHeadingAnchors(content)
    anchorsCache.set(fullPath, anchors)
    return anchors
  }

  for (const spec of README_SPECS) {
    const content = input.readmes[spec.locale]
    if (!content || content.trim().length === 0) {
      errors.push(`${spec.file}: file is empty`)
      continue
    }

    const lines = content.split('\n')
    if (!/^#\s+\S/u.test(lines[0] ?? '')) {
      errors.push(`${spec.file}: line 1 must be an H1 heading`)
    }
    if ((lines[1] ?? '') !== '') {
      errors.push(`${spec.file}: line 2 must be blank`)
    }
    const expectedLine = expectedSwitcherLine(spec.locale)
    if ((lines[2] ?? '') !== expectedLine) {
      errors.push(`${spec.file}: line 3 switcher mismatch (expected "${expectedLine}")`)
    }
    if ((lines[3] ?? '') !== '') {
      errors.push(`${spec.file}: line 4 must be blank`)
    }

    errors.push(...checkPublicSafety(content, spec))

    const artifacts = extractDocumentArtifacts(content)
    parsedByLocale.set(spec.locale, artifacts)

    for (let blockIdx = 0; blockIdx < artifacts.blocks.length; blockIdx += 1) {
      const block = artifacts.blocks[blockIdx]
      if (block && block.trailingWhitespaceAfterBackslashLines.length > 0) {
        errors.push(
          `${spec.file}: code block #${blockIdx + 1} has trailing whitespace after line-continuation backslash (line(s) ${block.trailingWhitespaceAfterBackslashLines.join(', ')})`,
        )
      }
    }

    const currentFileFullPath = resolve(input.rootDir, spec.file)
    for (const relLink of artifacts.relativeLinks) {
      if (relLink.filePath === '') {
        if (!relLink.anchor) {
          errors.push(`${spec.file}: empty fragment link is invalid: ${relLink.raw}`)
          continue
        }
        const anchors = getAnchorsForFile(currentFileFullPath)
        if (!anchors.has(normalizeAnchor(relLink.anchor))) {
          errors.push(`${spec.file}: missing anchor #${relLink.anchor} in ${spec.file}`)
        }
        continue
      }
      const target = resolve(input.rootDir, relLink.filePath)
      const relFromRoot = relative(input.rootDir, target)
      if (relFromRoot.startsWith('..') || isAbsolute(relFromRoot)) {
        errors.push(`${spec.file}: relative link escapes package root: ${relLink.raw}`)
        continue
      }
      if (!existsSync(target)) {
        errors.push(`${spec.file}: relative link target does not exist: ${relLink.raw}`)
        continue
      }
      if (relLink.anchor) {
        if (!statSync(target).isFile() || !target.toLowerCase().endsWith('.md')) {
          errors.push(`${spec.file}: anchor target is not a Markdown file: ${relLink.raw}`)
        } else {
          const anchors = getAnchorsForFile(target)
          if (!anchors.has(normalizeAnchor(relLink.anchor))) {
            errors.push(`${spec.file}: missing anchor #${relLink.anchor} in ${relLink.filePath}`)
          }
        }
      }
    }

    if (input.expectedVersion) {
      const expectedToken = `v${input.expectedVersion}`
      if (!artifacts.inlineCodes.includes(expectedToken)) {
        errors.push(`${spec.file}: missing package version token \`${expectedToken}\``)
      }
    }
  }

  const enSpec = README_SPECS[0]
  const enArtifacts = enSpec ? parsedByLocale.get(enSpec.locale) : undefined
  if (!enSpec || !enArtifacts) {
    errors.push('README.md: failed to parse English baseline')
    return errors
  }

  const enCanonicalUrls: string[] = []
  for (const item of enArtifacts.externalUrls) {
    const checked = validateAndCanonicalizeExternalUrl(item.raw, enSpec)
    if (checked.error) errors.push(`${enSpec.file}: ${checked.error}`)
    enCanonicalUrls.push(checked.canonical)
  }

  const enInlineMultiset = toMultiset(
    enArtifacts.inlineCodes.map((token) => normalizeInlineCodeToken(token, enSpec)),
  )
  const enH2Count = enArtifacts.outsideText
    .split('\n')
    .filter((line) => line.startsWith('## ')).length
  const enTableRowCounts = extractTableRowCounts(enArtifacts.outsideText)
  const enMetrics = extractCriticalMetrics(enArtifacts.outsideText)
  const enNonSwitcherRelLinks = [
    ...new Set(
      enArtifacts.relativeLinks
        .filter((link) => !SWITCHER_TARGETS.has(link.filePath))
        .map((link) => link.raw),
    ),
  ].sort()

  for (const spec of README_SPECS.filter((item) => item.locale !== 'en')) {
    const artifacts = parsedByLocale.get(spec.locale)
    if (!artifacts) continue

    if (artifacts.blocks.length !== enArtifacts.blocks.length) {
      errors.push(
        `${spec.file}: fenced code block count mismatch (expected ${enArtifacts.blocks.length}, got ${artifacts.blocks.length})`,
      )
    } else {
      for (let i = 0; i < enArtifacts.blocks.length; i += 1) {
        const expBlock = enArtifacts.blocks[i]
        const gotBlock = artifacts.blocks[i]
        if (!expBlock || !gotBlock) continue
        if (gotBlock.lang !== expBlock.lang) {
          errors.push(
            `${spec.file}: code block #${i + 1} language mismatch (expected "${expBlock.lang}", got "${gotBlock.lang}")`,
          )
        }
        if (JSON.stringify(gotBlock.executableLines) !== JSON.stringify(expBlock.executableLines)) {
          errors.push(`${spec.file}: code block #${i + 1} executable lines drifted from README.md`)
        }
      }
    }

    const gotInlineMultiset = toMultiset(
      artifacts.inlineCodes.map((token) => normalizeInlineCodeToken(token, spec)),
    )
    const inlineDiff = diffMultisets(enInlineMultiset, gotInlineMultiset)
    if (inlineDiff.missing.length > 0) {
      errors.push(`${spec.file}: missing inline code tokens: ${inlineDiff.missing.join(', ')}`)
    }
    if (inlineDiff.extra.length > 0) {
      errors.push(`${spec.file}: unexpected inline code tokens: ${inlineDiff.extra.join(', ')}`)
    }

    const gotCanonicalUrls: string[] = []
    for (const item of artifacts.externalUrls) {
      const checked = validateAndCanonicalizeExternalUrl(item.raw, spec)
      if (checked.error) errors.push(`${spec.file}: ${checked.error}`)
      gotCanonicalUrls.push(checked.canonical)
    }
    if (JSON.stringify(gotCanonicalUrls) !== JSON.stringify(enCanonicalUrls)) {
      errors.push(
        `${spec.file}: external URL slot alignment mismatch (expected ${JSON.stringify(enCanonicalUrls)}, got ${JSON.stringify(gotCanonicalUrls)})`,
      )
    }

    const gotH2Count = artifacts.outsideText
      .split('\n')
      .filter((line) => line.startsWith('## ')).length
    if (gotH2Count !== enH2Count) {
      errors.push(
        `${spec.file}: H2 section count mismatch (expected ${enH2Count}, got ${gotH2Count})`,
      )
    }

    const gotTableRowCounts = extractTableRowCounts(artifacts.outsideText)
    if (JSON.stringify(gotTableRowCounts) !== JSON.stringify(enTableRowCounts)) {
      errors.push(
        `${spec.file}: table row counts mismatch (expected ${JSON.stringify(enTableRowCounts)}, got ${JSON.stringify(gotTableRowCounts)})`,
      )
    }

    const gotMetrics = extractCriticalMetrics(artifacts.outsideText)
    if (JSON.stringify(gotMetrics.httpStatusCodes) !== JSON.stringify(enMetrics.httpStatusCodes)) {
      errors.push(
        `${spec.file}: HTTP status codes mismatch (expected ${JSON.stringify(enMetrics.httpStatusCodes)}, got ${JSON.stringify(gotMetrics.httpStatusCodes)})`,
      )
    }
    if (
      JSON.stringify(gotMetrics.orderedErrorCodes) !== JSON.stringify(enMetrics.orderedErrorCodes)
    ) {
      errors.push(
        `${spec.file}: ordered HTTP error code sequence mismatch (expected ${JSON.stringify(enMetrics.orderedErrorCodes)}, got ${JSON.stringify(gotMetrics.orderedErrorCodes)})`,
      )
    }
    if (
      JSON.stringify(gotMetrics.comparatorThresholds) !==
      JSON.stringify(enMetrics.comparatorThresholds)
    ) {
      errors.push(
        `${spec.file}: comparator thresholds mismatch (expected ${JSON.stringify(enMetrics.comparatorThresholds)}, got ${JSON.stringify(gotMetrics.comparatorThresholds)})`,
      )
    }
    if (JSON.stringify(gotMetrics.thresholds) !== JSON.stringify(enMetrics.thresholds)) {
      errors.push(
        `${spec.file}: critical thresholds mismatch (expected ${JSON.stringify(enMetrics.thresholds)}, got ${JSON.stringify(gotMetrics.thresholds)})`,
      )
    }

    const gotNonSwitcherRelLinks = [
      ...new Set(
        artifacts.relativeLinks
          .filter((link) => !SWITCHER_TARGETS.has(link.filePath))
          .map((link) => link.raw),
      ),
    ].sort()
    if (JSON.stringify(gotNonSwitcherRelLinks) !== JSON.stringify(enNonSwitcherRelLinks)) {
      errors.push(
        `${spec.file}: relative links mismatch (expected ${JSON.stringify(enNonSwitcherRelLinks)}, got ${JSON.stringify(gotNonSwitcherRelLinks)})`,
      )
    }
  }

  return errors
}

function loadActualReadmes(): Record<ReadmeLocale, string> {
  const result = {} as Record<ReadmeLocale, string>
  for (const spec of README_SPECS) {
    const full = resolve(PACKAGE_ROOT, spec.file)
    expect(existsSync(full), `${spec.file} must exist`).toBe(true)
    result[spec.locale] = readFileSync(full, 'utf8')
  }
  return result
}

describe('5-language README bidirectional anti-drift checks', () => {
  const pkg = JSON.parse(readFileSync(resolve(PACKAGE_ROOT, 'package.json'), 'utf8')) as {
    readonly version: string
  }
  const actualReadmes = loadActualReadmes()

  it('passes all strict bidirectional checks and package version parity on real repository READMEs', () => {
    const errors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: actualReadmes,
      expectedVersion: pkg.version,
    })
    expect(errors).toEqual([])
  })

  it('mutation: catches shortened CLI flag (--needle-16k -> --needle) and shortened code block command', () => {
    const shortenedFlag = {
      ...actualReadmes,
      'zh-CN': actualReadmes['zh-CN'].replace('--needle-16k', '--needle'),
    }
    const flagErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: shortenedFlag,
      expectedVersion: pkg.version,
    })
    expect(flagErrors.some((msg) => msg.includes('--needle-16k'))).toBe(true)

    const shortenedCmd = {
      ...actualReadmes,
      ja: actualReadmes.ja.replace('node bin/cli.mjs \\', 'node bin/cli.mjs'),
    }
    const cmdErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: shortenedCmd,
      expectedVersion: pkg.version,
    })
    expect(cmdErrors.some((msg) => msg.includes('code block #2'))).toBe(true)

    const trailingSpaceBackslash = {
      ...actualReadmes,
      'zh-CN': actualReadmes['zh-CN'].replace(
        '--base-url https://router-api.xiu.ai \\',
        '--base-url https://router-api.xiu.ai \\ ',
      ),
    }
    const backslashErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: trailingSpaceBackslash,
      expectedVersion: pkg.version,
    })
    expect(
      backslashErrors.some((msg) =>
        msg.includes('trailing whitespace after line-continuation backslash'),
      ),
    ).toBe(true)
  })

  it('mutation: catches altered status code, swapped error code order, flipped comparators, threshold drift, and version drift', () => {
    const alteredStatus = {
      ...actualReadmes,
      ru: actualReadmes.ru.replace('HTTP 409 snapshot_conflict', 'HTTP 200 snapshot_conflict'),
    }
    const statusErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: alteredStatus,
      expectedVersion: pkg.version,
    })
    expect(statusErrors.some((msg) => msg.includes('HTTP 409 snapshot_conflict'))).toBe(true)

    const swappedErrorCodes = {
      ...actualReadmes,
      'zh-CN': actualReadmes['zh-CN']
        .replace('HTTP 409 snapshot_conflict', '__TMP_CODE__')
        .replace('HTTP 409 existing_snapshot_corrupted', 'HTTP 409 snapshot_conflict')
        .replace('__TMP_CODE__', 'HTTP 409 existing_snapshot_corrupted'),
    }
    const swapErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: swappedErrorCodes,
      expectedVersion: pkg.version,
    })
    expect(
      swapErrors.some((msg) => msg.includes('ordered HTTP error code sequence mismatch')),
    ).toBe(true)

    const flippedComparator = {
      ...actualReadmes,
      'zh-TW': actualReadmes['zh-TW'].replace(
        '< Math.ceil(existingCount * 0.5)',
        '> Math.ceil(existingCount * 0.5)',
      ),
    }
    const compErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: flippedComparator,
      expectedVersion: pkg.version,
    })
    expect(compErrors.some((msg) => msg.includes('< Math.ceil(existingCount * 0.5)'))).toBe(true)

    const flippedPercentComparator = {
      ...actualReadmes,
      'zh-CN': actualReadmes['zh-CN'].replace('< 75%', '> 75%'),
    }
    const percentCompErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: flippedPercentComparator,
      expectedVersion: pkg.version,
    })
    expect(percentCompErrors.some((msg) => msg.includes('comparator thresholds mismatch'))).toBe(
      true,
    )

    const driftedThreshold = {
      ...actualReadmes,
      'zh-CN': actualReadmes['zh-CN'].replace('75%', '50%'),
    }
    const thresholdErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: driftedThreshold,
      expectedVersion: pkg.version,
    })
    expect(thresholdErrors.some((msg) => msg.includes('critical thresholds mismatch'))).toBe(true)

    const driftedVersion = {
      ...actualReadmes,
      en: actualReadmes.en.replace(`\`v${pkg.version}\``, '`v0.0.0`'),
    }
    const versionErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: driftedVersion,
      expectedVersion: pkg.version,
    })
    expect(versionErrors.some((msg) => msg.includes(`v${pkg.version}`))).toBe(true)
  })

  it('mutation: catches misleading link label vs destination mismatch and wrong domain', () => {
    const mismatchedDest = {
      ...actualReadmes,
      'zh-CN': actualReadmes['zh-CN'].replace(
        '`https://xiu.ai/zh/verify`',
        '[https://xiu.ai/zh/verify](https://xiu.ai/zh/pricing)',
      ),
    }
    const destErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: mismatchedDest,
      expectedVersion: pkg.version,
    })
    expect(destErrors.some((msg) => msg.includes('external URL slot alignment mismatch'))).toBe(
      true,
    )

    const wrongDomain = {
      ...actualReadmes,
      ja: actualReadmes.ja.replace('https://xiu.ai/ja/verify', 'https://evil.example/ja/verify'),
    }
    const domainErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: wrongDomain,
      expectedVersion: pkg.version,
    })
    expect(domainErrors.some((msg) => msg.includes('external URL slot alignment mismatch'))).toBe(
      true,
    )
  })

  it('mutation: catches bare broken relative link, markdown broken link, and invalid heading anchor', () => {
    const bareBroken = {
      ...actualReadmes,
      'zh-CN': `${actualReadmes['zh-CN']}\nSee ./missing-file.md\n`,
    }
    const bareErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: bareBroken,
      expectedVersion: pkg.version,
    })
    expect(bareErrors.some((msg) => msg.includes('./missing-file.md'))).toBe(true)

    const mdBroken = {
      ...actualReadmes,
      ja: `${actualReadmes.ja}\n[broken](./no-such-dir)\n`,
    }
    const mdErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: mdBroken,
      expectedVersion: pkg.version,
    })
    expect(mdErrors.some((msg) => msg.includes('./no-such-dir'))).toBe(true)

    const badAnchor = {
      ...actualReadmes,
      ru: `${actualReadmes.ru}\n[jump](./README.md#non-existent-anchor)\n`,
    }
    const anchorErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: badAnchor,
      expectedVersion: pkg.version,
    })
    expect(anchorErrors.some((msg) => msg.includes('missing anchor #non-existent-anchor'))).toBe(
      true,
    )

    const standardRelBroken = {
      ...actualReadmes,
      en: `${actualReadmes.en}\n[broken](missing.md)\n`,
    }
    expect(
      validateReadmeI18nBundle({
        rootDir: PACKAGE_ROOT,
        readmes: standardRelBroken,
        expectedVersion: pkg.version,
      }).some((msg) => msg.includes('missing.md')),
    ).toBe(true)

    const inPageBadAnchor = {
      ...actualReadmes,
      'zh-CN': `${actualReadmes['zh-CN']}\n[jump](#missing)\n`,
    }
    expect(
      validateReadmeI18nBundle({
        rootDir: PACKAGE_ROOT,
        readmes: inPageBadAnchor,
        expectedVersion: pkg.version,
      }).some((msg) => msg.includes('missing anchor #missing')),
    ).toBe(true)

    const bareFileBadAnchor = {
      ...actualReadmes,
      'zh-TW': `${actualReadmes['zh-TW']}\n[jump](README.md#missing)\n`,
    }
    expect(
      validateReadmeI18nBundle({
        rootDir: PACKAGE_ROOT,
        readmes: bareFileBadAnchor,
        expectedVersion: pkg.version,
      }).some((msg) => msg.includes('missing anchor #missing in README.md')),
    ).toBe(true)

    const refDefBroken = {
      ...actualReadmes,
      ja: `${actualReadmes.ja}\n[bad]: nonexistent.md\n`,
    }
    expect(
      validateReadmeI18nBundle({
        rootDir: PACKAGE_ROOT,
        readmes: refDefBroken,
        expectedVersion: pkg.version,
      }).some((msg) => msg.includes('nonexistent.md')),
    ).toBe(true)
  })

  it('mutation: catches insecure http://, forbidden /desktop, and bad locale prefixes', () => {
    const badHttpDesktop = {
      ...actualReadmes,
      en: `${actualReadmes.en}\nhttp://xiu.ai/desktop\n`,
    }
    const httpErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: badHttpDesktop,
      expectedVersion: pkg.version,
    })
    expect(httpErrors.some((msg) => msg.includes('insecure'))).toBe(true)
    expect(httpErrors.some((msg) => msg.includes('/desktop'))).toBe(true)

    const badDocsZh = {
      ...actualReadmes,
      'zh-CN': `${actualReadmes['zh-CN']}\nhttps://docs.xiu.ai/zh/router/integrations/\n`,
    }
    const docsErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: badDocsZh,
      expectedVersion: pkg.version,
    })
    expect(docsErrors.some((msg) => msg.includes('docs.xiu.ai'))).toBe(true)
  })

  it('mutation: catches synthetic credentials, non-whitelisted email, bare PR ref, and broken switcher', () => {
    const fakeKey = ['sk', 'testfakekey1234567890abcdef'].join('-')
    const withSecret = {
      ...actualReadmes,
      'zh-CN': `${actualReadmes['zh-CN']}\n${fakeKey}\n`,
    }
    const secretErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: withSecret,
      expectedVersion: pkg.version,
    })
    expect(secretErrors.some((msg) => msg.includes('generic-sk-key'))).toBe(true)

    const fakeGho = ['gho', '1234567890abcdef1234567890abcdef1234'].join('_')
    const withGho = {
      ...actualReadmes,
      en: `${actualReadmes.en}\n${fakeGho}\n`,
    }
    expect(
      validateReadmeI18nBundle({
        rootDir: PACKAGE_ROOT,
        readmes: withGho,
        expectedVersion: pkg.version,
      }).some((msg) => msg.includes('github-token')),
    ).toBe(true)

    const withEmail = {
      ...actualReadmes,
      'zh-TW': `${actualReadmes['zh-TW']}\nuser@example.com\n`,
    }
    const emailErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: withEmail,
      expectedVersion: pkg.version,
    })
    expect(emailErrors.some((msg) => msg.includes('non-whitelisted email'))).toBe(true)

    const withCommaEmail = {
      ...actualReadmes,
      ru: `${actualReadmes.ru}\ncontact@xiu.ai,person@example.org\n`,
    }
    const commaEmailErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: withCommaEmail,
      expectedVersion: pkg.version,
    })
    expect(commaEmailErrors.some((msg) => msg.includes('person@example.org'))).toBe(true)

    const withBarePr = {
      ...actualReadmes,
      ja: `${actualReadmes.ja}\nSee PR #999 for details.\n`,
    }
    const prErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: withBarePr,
      expectedVersion: pkg.version,
    })
    expect(prErrors.some((msg) => msg.includes('bare internal PR reference'))).toBe(true)

    const withNonWhitelistedPull = {
      ...actualReadmes,
      en: `${actualReadmes.en}\nhttps://github.com/org/private-repo/pull/42\n`,
    }
    const pullErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: withNonWhitelistedPull,
      expectedVersion: pkg.version,
    })
    expect(pullErrors.some((msg) => msg.includes('non-whitelisted GitHub pull request URL'))).toBe(
      true,
    )

    const brokenSwitcherLink = {
      ...actualReadmes,
      ru: actualReadmes.ru.replace('**Русский**', '[Русский](./README.ru.md)'),
    }
    const switcherLinkErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: brokenSwitcherLink,
      expectedVersion: pkg.version,
    })
    expect(switcherLinkErrors.some((msg) => msg.includes('switcher mismatch'))).toBe(true)

    const missingLocaleSwitcher = {
      ...actualReadmes,
      en: actualReadmes.en.replace(' | [Русский](./README.ru.md)', ''),
    }
    const missingLocaleErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: missingLocaleSwitcher,
      expectedVersion: pkg.version,
    })
    expect(missingLocaleErrors.some((msg) => msg.includes('switcher mismatch'))).toBe(true)

    const reorderedSwitcher = {
      ...actualReadmes,
      'zh-CN': actualReadmes['zh-CN'].replace(
        '[English](./README.md) | **简体中文**',
        '**简体中文** | [English](./README.md)',
      ),
    }
    const reorderedErrors = validateReadmeI18nBundle({
      rootDir: PACKAGE_ROOT,
      readmes: reorderedSwitcher,
      expectedVersion: pkg.version,
    })
    expect(reorderedErrors.some((msg) => msg.includes('switcher mismatch'))).toBe(true)
  })
})
