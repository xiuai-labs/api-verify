import type { DubiasManifest, PromptImageRenderer, SharedDetector } from './dubias/index.ts'
import {
  deriveLayer1AuthenticityStatus,
  deriveProtocolObservation,
  runLayer1Protocol,
} from './layer1-protocol.ts'
import { runLayer2Tokenizer, type TokenizerBank } from './layer2-tokenizer.ts'
import { extractBaselineMeta, runLayer3Fingerprint } from './layer3-fingerprint.ts'
import { runLayer4Sanity } from './layer4-sanity.ts'
import { createAutoTransport, isFlagshipModel } from './protocols.ts'
import { CircuitBreakError } from './sse.ts'
import type {
  ApiProtocol,
  CheckStatus,
  CircuitBreakInfo,
  Layer1Result,
  Layer2Result,
  Layer3Result,
  Layer4Result,
  LayerSelection,
  VerifyProgressEvent,
  VerifyReport,
  VerifyTargetConfig,
  VerifyTransport,
} from './types.ts'

export function defaultLayersForTarget(_protocol: ApiProtocol, model: string): LayerSelection {
  return {
    layer1: true,
    layer2: true,
    layer2TokenizerEc2: false,
    layer3: true,
    layer3ImageMode: false,
    layer4: isFlagshipModel(model),
    layer4Needle16k: false,
  }
}

function aggregateStatus(
  statuses: readonly (CheckStatus | undefined)[],
  circuitBreak: CircuitBreakInfo | null,
): CheckStatus {
  if (circuitBreak) return 'aborted'
  const active = statuses.filter((s): s is CheckStatus => s !== undefined && s !== 'skip')
  if (active.length === 0) return 'skip'
  if (active.some((s) => s === 'fail')) return 'fail'
  if (active.some((s) => s === 'warn')) return 'warn'
  return 'pass'
}

export type RunVerificationOptions = {
  readonly target: VerifyTargetConfig
  readonly layers?: Partial<LayerSelection>
  readonly manifest: DubiasManifest
  readonly detector?: SharedDetector
  readonly tokenizerBank?: TokenizerBank
  readonly transport?: VerifyTransport
  readonly imageRenderer?: PromptImageRenderer
  readonly signal?: AbortSignal
  readonly onProgress?: (event: VerifyProgressEvent) => void
  readonly claudeThrottleMs?: number
  readonly sanitySeed?: number
}

export async function runVerificationSuite(options: RunVerificationOptions): Promise<VerifyReport> {
  const startedAt = performance.now()
  const defaults = defaultLayersForTarget(options.target.protocol, options.target.model)
  const layers: LayerSelection = { ...defaults, ...options.layers }
  const transport =
    options.transport ??
    createAutoTransport(options.target.proxyUrl, options.target.transportMode ?? 'auto')

  let layer1: Layer1Result | null = null
  let layer2: Layer2Result | null = null
  let layer3: Layer3Result | null = null
  let layer4: Layer4Result | null = null
  let circuitBreak: CircuitBreakInfo | null = null

  try {
    if (layers.layer1) {
      layer1 = await runLayer1Protocol(options.target, transport, {
        signal: options.signal,
        onStep: (step, completed, total) =>
          options.onProgress?.({ layer: 'layer1', step, completed, total }),
      })
    }

    if (layers.layer2) {
      layer2 = await runLayer2Tokenizer(options.target, transport, {
        bank: options.tokenizerBank,
        enableEc2: layers.layer2TokenizerEc2,
        layer1Result: layer1,
        claudeThrottleMs: options.claudeThrottleMs,
        signal: options.signal,
        onStep: (step, completed, total) =>
          options.onProgress?.({ layer: 'layer2', step, completed, total }),
      })
    }

    if (layers.layer3 && options.detector) {
      layer3 = await runLayer3Fingerprint(options.target, transport, {
        manifest: options.manifest,
        detector: options.detector,
        imageMode: layers.layer3ImageMode,
        imageRenderer: options.imageRenderer,
        signal: options.signal,
        onStep: (step, completed, total) =>
          options.onProgress?.({ layer: 'layer3', step, completed, total }),
      })
    }

    if (layers.layer4) {
      layer4 = await runLayer4Sanity(options.target, transport, {
        includeNeedle16k: layers.layer4Needle16k,
        seed: options.sanitySeed,
        signal: options.signal,
        onStep: (step, completed, total) =>
          options.onProgress?.({ layer: 'layer4', step, completed, total }),
      })
    }
  } catch (error) {
    if (error instanceof CircuitBreakError) {
      circuitBreak = error.info
    } else {
      throw error
    }
  }

  const baseline = extractBaselineMeta(options.manifest)
  const layer1Authenticity = layer1
    ? (layer1.authenticityStatus ?? deriveLayer1AuthenticityStatus(layer1.checks))
    : undefined
  const overallStatus = aggregateStatus(
    [layer1Authenticity, layer2?.status, layer3?.status, layer4?.status],
    circuitBreak,
  )
  const protocolObservation = deriveProtocolObservation(layer1)

  return {
    schema: 'xiuai-api-verify-report-v1',
    createdAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - startedAt),
    clientTrack: 'standard-api',
    clientIdentity: null,
    target: {
      baseUrl: options.target.baseUrl,
      protocol: options.target.protocol,
      model: options.target.model,
      transportMode: options.target.transportMode ?? 'auto',
    },
    overallStatus,
    authenticityStatus: overallStatus,
    protocolObservation,
    circuitBreak,
    layer1,
    layer2,
    layer3,
    layer4,
    baseline,
  }
}
