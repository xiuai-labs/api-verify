import { sha256Hex } from './dubias/index.ts'
import type { CheckStatus, VerifyReport } from './types.ts'

export type SanitizedReportExport = {
  readonly report: VerifyReport
  readonly sha256: string
}

const KEY_LIKE_PATTERN =
  /\b(?:sk-[a-zA-Z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|oapi_[a-zA-Z0-9_-]{12,})\b/gu

function scrubSecrets(value: unknown, secret?: string): unknown {
  if (typeof value === 'string') {
    let clean = value.replace(KEY_LIKE_PATTERN, '[REDACTED]')
    if (secret && secret.length >= 4) clean = clean.replaceAll(secret, '[REDACTED]')
    return clean
  }
  if (Array.isArray(value)) return value.map((item) => scrubSecrets(item, secret))
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value)) {
      if (k === 'apiKey' || k === 'authorization') continue
      out[k] = scrubSecrets(v, secret)
    }
    return out
  }
  return value
}

export async function sanitizeReportForExport(
  report: VerifyReport,
  apiKeyToScrub?: string,
): Promise<SanitizedReportExport> {
  const cleaned = scrubSecrets(report, apiKeyToScrub) as VerifyReport
  const sha256 = await sha256Hex(new TextEncoder().encode(JSON.stringify(cleaned)))
  return { report: cleaned, sha256 }
}

export type SanitizedBatchExport = {
  readonly schema: 'xiuai-api-verify-batch-v1'
  readonly exportedAt: string
  readonly endpoint: string
  readonly scope: string
  readonly total: number
  readonly passed: number
  readonly review: number
  readonly anomaly: number
  readonly reports: readonly VerifyReport[]
  readonly sha256: string
}

export async function sanitizeBatchReportsForExport(
  reports: readonly VerifyReport[],
  meta: { readonly endpoint: string; readonly scope: string },
  apiKeyToScrub?: string,
): Promise<SanitizedBatchExport> {
  const cleanedReports = reports.map((r) => scrubSecrets(r, apiKeyToScrub) as VerifyReport)
  const payload = {
    schema: 'xiuai-api-verify-batch-v1' as const,
    exportedAt: new Date().toISOString(),
    endpoint: scrubSecrets(meta.endpoint, apiKeyToScrub) as string,
    scope: meta.scope,
    total: cleanedReports.length,
    passed: cleanedReports.filter((r) => r.overallStatus === 'pass').length,
    review: cleanedReports.filter((r) => r.overallStatus === 'warn').length,
    anomaly: cleanedReports.filter(
      (r) => r.overallStatus === 'fail' || r.overallStatus === 'aborted',
    ).length,
    reports: cleanedReports,
  }
  const sha256 = await sha256Hex(new TextEncoder().encode(JSON.stringify(payload)))
  return { ...payload, sha256 }
}

function statusBadgeText(status: CheckStatus): string {
  if (status === 'pass') return 'PASS'
  if (status === 'warn') return 'WARN'
  if (status === 'fail') return 'FAIL'
  if (status === 'aborted') return 'ABORTED'
  return 'SKIP'
}

function statusInkColor(status: CheckStatus): string {
  if (status === 'pass') return '#17813f'
  if (status === 'warn') return '#9a6608'
  if (status === 'fail' || status === 'aborted') return '#c42a30'
  return '#6c7082'
}

export async function renderReportCardPngDataUrl(
  report: VerifyReport,
  apiKeyToScrub?: string,
): Promise<string | null> {
  if (typeof document === 'undefined' || typeof document.createElement !== 'function') return null
  const { report: safe, sha256 } = await sanitizeReportForExport(report, apiKeyToScrub)

  const width = 1040
  const rows: { label: string; status: CheckStatus; detail: string }[] = [
    {
      label: 'L1 Protocol & Cryptography',
      status: safe.layer1?.status ?? 'skip',
      detail: safe.layer1
        ? `Model: ${safe.layer1.returnedModel ?? 'n/a'} · TTFT: ${safe.layer1.jitter?.ttftMs ?? 'n/a'}ms · Checks: ${safe.layer1.checks.filter((c) => c.status === 'pass').length}/${safe.layer1.checks.length}`
        : 'Not executed',
    },
    {
      label: 'L2 Tokenizer & Zero-Injection',
      status: safe.layer2?.status ?? 'skip',
      detail: safe.layer2
        ? safe.layer2.mode === 'claude_code_builtin'
          ? 'Covered by Standard API track (Claude Code built-in context)'
          : safe.layer2.mode === 'ec2_active'
            ? `EC2 active (${safe.layer2.ec2?.answered ?? 0} probes) · Top: ${safe.layer2.ec2?.verdict?.topClassId ?? 'n/a'}`
            : 'S1 differential token accounting (Claude-safe default)'
        : 'Not executed',
    },
    {
      label: 'L3 Dubias Fingerprint + Open-Set Gate',
      status: safe.layer3?.status ?? 'skip',
      detail: safe.layer3
        ? safe.clientTrack === 'claude-code' && safe.layer3.status === 'skip'
          ? 'Covered by Standard API track (Claude Code built-in prompt)'
          : `${safe.layer3.openSetGate.decision}${safe.layer3.openSetGate.acceptedModel ? ` · ${safe.layer3.openSetGate.acceptedModel}` : ''}`
        : 'Not executed',
    },
    {
      label: 'L4 Flagship Anti-Downgrade Probe',
      status: safe.layer4?.status ?? 'skip',
      detail: safe.layer4
        ? `${safe.layer4.tasks.filter((t) => t.status === 'pass').length}/${safe.layer4.tasks.length} deterministic engineering probes passed`
        : 'Not executed',
    },
  ]

  const height = 500
  const canvas = document.createElement('canvas')
  canvas.width = width
  canvas.height = height
  const ctx = canvas.getContext('2d')
  if (!ctx) return null

  ctx.fillStyle = '#ffffff'
  ctx.fillRect(0, 0, width, height)

  ctx.strokeStyle = '#e2e3eb'
  ctx.lineWidth = 2
  ctx.strokeRect(20, 20, width - 40, height - 40)

  ctx.fillStyle = '#e06a3c'
  ctx.fillRect(52, 52, 8, 28)

  ctx.fillStyle = '#111318'
  ctx.font = '600 24px system-ui, -apple-system, sans-serif'
  ctx.fillText('XiuAI Open API Verification Report', 72, 74)

  ctx.fillStyle = statusInkColor(safe.overallStatus)
  ctx.font = '600 16px ui-monospace, Menlo, monospace'
  ctx.fillText(`OVERALL: ${statusBadgeText(safe.overallStatus)}`, width - 240, 74)

  ctx.fillStyle = '#43475a'
  ctx.font = '400 14px ui-monospace, Menlo, monospace'
  ctx.fillText(
    `Endpoint: ${safe.target.baseUrl}  |  Protocol: ${safe.target.protocol}  |  Model: ${safe.target.model}`,
    52,
    112,
  )
  ctx.fillText(
    `Timestamp: ${safe.createdAt}  |  Duration: ${safe.durationMs}ms  |  API Key: Redacted`,
    52,
    134,
  )

  ctx.strokeStyle = '#e2e3eb'
  ctx.lineWidth = 1
  ctx.beginPath()
  ctx.moveTo(52, 154)
  ctx.lineTo(width - 52, 154)
  ctx.stroke()

  let y = 196
  for (const row of rows) {
    ctx.fillStyle = '#111318'
    ctx.font = '600 15px system-ui, -apple-system, sans-serif'
    ctx.fillText(row.label, 52, y)

    ctx.fillStyle = statusInkColor(row.status)
    ctx.font = '600 13px ui-monospace, Menlo, monospace'
    ctx.fillText(statusBadgeText(row.status), width - 130, y)

    ctx.fillStyle = '#43475a'
    ctx.font = '400 13px ui-monospace, Menlo, monospace'
    ctx.fillText(row.detail.slice(0, 96), 52, y + 22)

    ctx.strokeStyle = '#eff0f4'
    ctx.beginPath()
    ctx.moveTo(52, y + 38)
    ctx.lineTo(width - 52, y + 38)
    ctx.stroke()
    y += 62
  }

  ctx.fillStyle = '#6c7082'
  ctx.font = '400 12px ui-monospace, Menlo, monospace'
  ctx.fillText(
    `Dubias baseline (${safe.baseline.modelCount} models): ${safe.baseline.detectorSha256.slice(0, 32)}...`,
    52,
    height - 64,
  )
  ctx.fillText(`Report SHA-256: ${sha256}`, 52, height - 42)

  return canvas.toDataURL('image/png')
}
