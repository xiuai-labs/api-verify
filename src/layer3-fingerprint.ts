import {
  ANOMALOUS_MINIMUM,
  anomalousSamples,
  buildChallengeSet,
  buildSingleChallenge,
  type DubiasManifest,
  evaluateOpenSetGate,
  type ImagePromptPayload,
  matchModelInLibrary,
  type PromptImageRenderer,
  parseNumbers,
  renderPromptToCanvasPng,
  type SharedDetector,
  type SharedScoreOutput,
  scoreSharedOutputs,
} from './dubias/index.ts'
import {
  buildProtocolHeaders,
  DEFAULT_TIMEOUT_MS,
  GEMINI_GENTLE_THROTTLE_MS,
  resolveCompletionUrl,
  sanitizeAnthropicBody,
  sendWithRetry,
  sleepWithSignal,
} from './protocols.ts'
import { readProtocolResponse } from './sse.ts'
import type {
  ApiProtocol,
  ChallengeLanguage,
  CheckItemResult,
  CheckStatus,
  DubiasBaselineMeta,
  FingerprintChallenge,
  FingerprintSampleResult,
  Layer3Result,
  VerifyTargetConfig,
  VerifyTransport,
} from './types.ts'

export function extractBaselineMeta(manifest: DubiasManifest): DubiasBaselineMeta {
  return {
    upstreamRepo: manifest.upstream.repository,
    detectorSchema: manifest.detector.schema,
    sourceRun: manifest.detector.source_run,
    bankBuiltAt: manifest.detector.bank_built_at,
    modelCount: manifest.detector.model_count,
    detectorSha256: manifest.detector.detector_sha256,
    baseSha256: manifest.detector.base_sha256,
    rerankVersion: manifest.detector.rerank_version,
    tokenizerBankSha256: manifest.tokenizer.bank_sha256,
    tokenizerClasses: manifest.tokenizer.classes,
  }
}

export function buildChallengeRequestBody(
  protocol: ApiProtocol,
  model: string,
  prompt: string | ImagePromptPayload,
): Record<string, unknown> {
  if (protocol === 'gemini') {
    const parts =
      typeof prompt === 'string'
        ? [{ text: prompt }]
        : [
            { inlineData: { mimeType: 'image/png', data: prompt.pngBase64 } },
            { text: prompt.instructionText },
          ]
    return { contents: [{ role: 'user', parts }] }
  }
  const content =
    typeof prompt === 'string'
      ? prompt
      : protocol === 'anthropic'
        ? [
            {
              type: 'image',
              source: { type: 'base64', media_type: 'image/png', data: prompt.pngBase64 },
            },
            { type: 'text', text: prompt.instructionText },
          ]
        : protocol === 'openai-responses'
          ? [
              {
                type: 'input_image',
                image_url: `data:image/png;base64,${prompt.pngBase64}`,
                detail: 'auto',
              },
              { type: 'input_text', text: prompt.instructionText },
            ]
          : [
              {
                type: 'image_url',
                image_url: { url: `data:image/png;base64,${prompt.pngBase64}` },
              },
              { type: 'text', text: prompt.instructionText },
            ]

  if (protocol === 'anthropic') {
    return sanitizeAnthropicBody(
      {
        model,
        max_tokens: 8192,
        stream: true,
        messages: [{ role: 'user', content }],
      },
      model,
    )
  }
  if (protocol === 'openai-responses') {
    return {
      model,
      input: [{ role: 'user', content }],
      max_output_tokens: 8192,
      stream: true,
      store: false,
    }
  }
  return {
    model,
    messages: [{ role: 'user', content }],
    max_tokens: 8192,
    stream: true,
    stream_options: { include_usage: true },
  }
}

export function analyzeSampleReply(
  challenge: FingerprintChallenge,
  text: string,
  usedImageMode: boolean,
  error?: string,
): FingerprintSampleResult {
  const numbers = parseNumbers(text)
  const minimum = Math.max(80, Math.ceil((challenge.expectedCount || 300) * 0.55))
  const rawNums = Array.from(text.matchAll(/-?\d+/gu), (m) => Number(m[0]))
  const outOfRange = rawNums.filter((n) => n < 1 || n > 355).length
  const minValue = numbers.length > 0 ? Math.min(...numbers) : null
  const distributionAnomaly = minValue !== null && minValue >= ANOMALOUS_MINIMUM
  return {
    index: challenge.index,
    language: challenge.language,
    expectedCount: challenge.expectedCount,
    prompt: challenge.prompt,
    text,
    parsedNumbers: numbers.length,
    minimumNumbers: minimum,
    accepted: !error && numbers.length >= minimum,
    minValue,
    distributionAnomaly,
    rawOutOfRangeCount: outOfRange,
    usedImageMode,
    ...(error ? { error } : {}),
  }
}

export function evaluateScoredFingerprint(options: {
  readonly samples: readonly FingerprintSampleResult[]
  readonly scored: SharedScoreOutput
  readonly manifest: DubiasManifest
  readonly claimedModel?: string
  readonly manualMode: boolean
  readonly imageMode: boolean
  readonly confidenceThreshold?: number
  readonly rivalRatioThreshold?: number
}): Layer3Result {
  const baseline = extractBaselineMeta(options.manifest)
  const libraryModelIds = options.manifest.models.map((m) => m.id)
  const anomalous = anomalousSamples(options.samples.map((s) => s.text))
  const { scored } = options
  const normalizedSequenceShape = scored.sequenceShape
    ? {
        ...scored.sequenceShape,
        looksLikePrng: scored.sequenceShape.looksLikePrng ?? !scored.sequenceShape.modelLike,
      }
    : null
  const looksLikePrng = normalizedSequenceShape?.looksLikePrng === true

  const openSetGate = evaluateOpenSetGate({
    claimedModel: options.claimedModel,
    libraryModelIds,
    libraryModels: options.manifest.models,
    candidates: scored.candidates,
    sequenceShape: normalizedSequenceShape,
    usedOutputs: scored.usedOutputs,
    confidenceThreshold: options.confidenceThreshold,
    rivalRatioThreshold: options.rivalRatioThreshold,
  })

  const checks: CheckItemResult[] = []

  if (normalizedSequenceShape) {
    checks.push({
      id: 'l3-sequence-shape',
      layer: 'layer3',
      title: 'Sequence-shape anti-PRNG screening',
      status: looksLikePrng ? 'warn' : 'pass',
      summary: !looksLikePrng
        ? `Human/LLM-like numeric sequence confirmed (lag-1 autocorr=${normalizedSequenceShape.autocorrelation}, step<=20=${(normalizedSequenceShape.smallStepShare * 100).toFixed(1)}%, lag1-3<=20=${(normalizedSequenceShape.nearbyPairShare * 100).toFixed(1)}%).`
        : `Sequence shape flagged as non-LLM/PRNG (lag-1 autocorr=${normalizedSequenceShape.autocorrelation}, step<=20=${(normalizedSequenceShape.smallStepShare * 100).toFixed(1)}%).`,
      metrics: {
        autocorrelation: normalizedSequenceShape.autocorrelation,
        smallStepShare: normalizedSequenceShape.smallStepShare,
        nearbyPairShare: normalizedSequenceShape.nearbyPairShare,
        modelLike: normalizedSequenceShape.modelLike,
        looksLikePrng,
      },
    })
  }

  checks.push({
    id: 'l3-distribution-anomaly',
    layer: 'layer3',
    title: 'Sample distribution lower-bound check (min >= 200)',
    status: anomalous.length === 0 ? 'pass' : 'warn',
    summary:
      anomalous.length === 0
        ? 'All samples span below 200 with no abnormal truncation or upper-range bias.'
        : `Sample(s) ${anomalous.map((i) => `#${i + 1}`).join(', ')} have minimum integer >= ${ANOMALOUS_MINIMUM}; regenerate prompt and re-run affected sample(s).`,
    metrics: {
      anomalousCount: anomalous.length,
    },
  })

  const top1 = scored.candidates[0]
  const hasDistributionAnomaly = anomalous.length > 0
  const exactClaimedTop1 =
    openSetGate.matchedLibraryModel !== null &&
    top1 !== undefined &&
    top1.model === openSetGate.matchedLibraryModel

  let attributionStatus: CheckStatus = 'warn'
  let attributionSummary = openSetGate.reason
  if (openSetGate.decision === 'accepted') {
    if (openSetGate.matchedLibraryModel && openSetGate.acceptedModel) {
      attributionStatus =
        openSetGate.acceptedModel === openSetGate.matchedLibraryModel ? 'pass' : 'fail'
    } else {
      attributionStatus = 'pass'
    }
  } else if (openSetGate.decision === 'rejected_out_of_library') {
    attributionStatus = 'skip'
  } else if (openSetGate.decision === 'rejected_non_model_sequence' || looksLikePrng) {
    attributionStatus = 'warn'
  } else if (openSetGate.decision === 'rejected_low_confidence') {
    const thresholdPct = (openSetGate.confidenceThreshold * 100).toFixed(0)
    const top1Pct =
      openSetGate.top1Probability !== null
        ? `${(openSetGate.top1Probability * 100).toFixed(1)}%`
        : 'n/a'
    if (!hasDistributionAnomaly && !looksLikePrng && exactClaimedTop1 && top1) {
      attributionStatus = 'skip'
      attributionSummary = `Top-1 matches claimed model ${top1.displayName ?? top1.model} at ${top1Pct}, below the ${thresholdPct}% strong-attribution threshold; recorded as neutral reference.`
    } else {
      attributionStatus = 'warn'
      if (top1) {
        const candidateLabel = top1.displayName ?? top1.model
        attributionSummary = exactClaimedTop1
          ? `Top-1 is ${candidateLabel} at ${top1Pct} (below the ${thresholdPct}% threshold), with sample distribution anomaly (min >= ${ANOMALOUS_MINIMUM}).`
          : `Low confidence (${top1Pct} < ${thresholdPct}% threshold); top-1 candidate points to ${candidateLabel}.`
      }
    }
  } else if (openSetGate.decision === 'insufficient_samples') {
    if (!hasDistributionAnomaly) {
      attributionStatus = 'skip'
      attributionSummary = `${openSetGate.reason} No cross-model deviation detected; recorded as neutral reference.`
    } else {
      attributionStatus = 'warn'
    }
  } else {
    attributionStatus = 'warn'
  }

  checks.push({
    id: 'l3-open-set-attribution',
    layer: 'layer3',
    title: 'Dubias 84-model fingerprint + ModelTrace open-set gate',
    status: attributionStatus,
    summary: attributionSummary,
    metrics: {
      decision: openSetGate.decision,
      acceptedModel: openSetGate.acceptedModel ?? 'withheld',
      matchedLibraryModel: openSetGate.matchedLibraryModel ?? 'out-of-library',
      top1Probability:
        openSetGate.top1Probability !== null
          ? Math.round(openSetGate.top1Probability * 1000) / 1000
          : null,
      rivalRatio: openSetGate.rivalRatio,
      imageMode: options.imageMode,
    },
  })

  const overallStatus: CheckStatus =
    attributionStatus === 'fail' || checks.some((c) => c.status === 'fail')
      ? 'fail'
      : attributionStatus === 'warn' || checks.some((c) => c.status === 'warn')
        ? 'warn'
        : attributionStatus === 'skip'
          ? 'skip'
          : 'pass'

  return {
    status: overallStatus,
    manualMode: options.manualMode,
    imageMode: options.imageMode,
    baseline,
    samples: options.samples,
    sequenceShape: normalizedSequenceShape,
    anomalousSampleIndexes: anomalous,
    topCandidates: scored.candidates.slice(0, 8),
    openSetGate,
    checks,
  }
}

export function evaluateFingerprintSamples(options: {
  readonly samples: readonly FingerprintSampleResult[]
  readonly manifest: DubiasManifest
  readonly detector: SharedDetector
  readonly claimedModel?: string
  readonly manualMode: boolean
  readonly imageMode: boolean
  readonly confidenceThreshold?: number
  readonly rivalRatioThreshold?: number
}): Layer3Result {
  const scored = scoreSharedOutputs(
    options.samples.map((s) => ({ text: s.text, expectedCount: s.expectedCount })),
    options.manifest.models,
    options.manifest.detector.bank_built_at,
    options.detector,
  )

  return evaluateScoredFingerprint({
    samples: options.samples,
    scored,
    manifest: options.manifest,
    claimedModel: options.claimedModel,
    manualMode: options.manualMode,
    imageMode: options.imageMode,
    confidenceThreshold: options.confidenceThreshold,
    rivalRatioThreshold: options.rivalRatioThreshold,
  })
}

export async function runSingleFingerprintChallenge(
  config: VerifyTargetConfig,
  transport: VerifyTransport,
  challenge: FingerprintChallenge,
  options: {
    readonly imageMode: boolean
    readonly imageRenderer?: PromptImageRenderer
    readonly signal?: AbortSignal
  },
): Promise<FingerprintSampleResult> {
  try {
    const renderer = options.imageRenderer ?? renderPromptToCanvasPng
    const payload = options.imageMode ? await renderer(challenge.prompt) : challenge.prompt
    const body = buildChallengeRequestBody(config.protocol, config.model, payload)
    const url = resolveCompletionUrl(config.baseUrl, config.protocol, config.model, true)
    const timeout = AbortSignal.timeout(config.timeoutMs ?? DEFAULT_TIMEOUT_MS)
    const combined = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout
    const start = performance.now()
    const response = await sendWithRetry(transport, {
      url,
      method: 'POST',
      protocol: config.protocol,
      apiKey: config.apiKey,
      headers: buildProtocolHeaders(config.protocol, config.apiKey, true),
      body,
      signal: combined,
      kind: 'completion',
    })
    const parsed = await readProtocolResponse(response, config.protocol, config.apiKey, start)
    const truncated =
      parsed.finishReason === 'incomplete' ||
      parsed.finishReason === 'max_output_tokens' ||
      parsed.finishReason === 'length'
    if (truncated && parseNumbers(parsed.text).length < challenge.expectedCount) {
      return analyzeSampleReply(
        challenge,
        parsed.text,
        options.imageMode,
        `Truncated upstream completion (${parsed.finishReason})`,
      )
    }
    return analyzeSampleReply(challenge, parsed.text, options.imageMode)
  } catch (error) {
    if (error instanceof Error && error.name === 'CircuitBreakError') throw error
    if (options.signal?.aborted) throw error
    const message = error instanceof Error ? error.message : String(error)
    return analyzeSampleReply(challenge, '', options.imageMode, message)
  }
}

export const DEFAULT_L3_SAMPLE_RETRIES = 2
export const DEFAULT_L3_SAMPLE_RETRY_DELAY_MS = 1500
export const DEFAULT_L3_ANOMALY_RETRIES = 1

export function buildReplacementChallenge(
  original: FingerprintChallenge,
  usedLengths: number[],
  options: {
    readonly language?: ChallengeLanguage
    readonly excludeLanguages?: readonly ChallengeLanguage[]
    readonly englishOnly: boolean
  },
): FingerprintChallenge {
  const excludedLengths = [...usedLengths, original.expectedCount]
  const excludedLanguages = options.language
    ? undefined
    : (options.excludeLanguages ?? [original.language])
  let replacement = buildSingleChallenge(original.index, {
    language: options.language,
    excludeLanguages: excludedLanguages,
    excludeLengths: excludedLengths,
    englishOnly: options.englishOnly,
  })
  for (let attempt = 0; attempt < 4 && replacement.prompt === original.prompt; attempt += 1) {
    replacement = buildSingleChallenge(original.index, {
      language: options.language,
      excludeLanguages: excludedLanguages,
      excludeLengths: [...excludedLengths, replacement.expectedCount],
      englishOnly: options.englishOnly,
    })
  }
  usedLengths.push(replacement.expectedCount)
  return replacement
}

function shouldAdoptAnomalyResample(
  current: FingerprintSampleResult,
  candidate: FingerprintSampleResult,
): boolean {
  if (candidate.accepted && !candidate.distributionAnomaly) return true
  if (!current.accepted) {
    return candidate.accepted || candidate.parsedNumbers > current.parsedNumbers
  }
  if (candidate.accepted) {
    return (
      current.minValue === null ||
      (candidate.minValue !== null && candidate.minValue < current.minValue)
    )
  }
  return false
}

export function shouldCollectSecondFingerprintRound(result: Layer3Result): boolean {
  const acceptedCount = result.samples.filter((s) => s.accepted).length
  if (acceptedCount < 3) return false
  if (result.sequenceShape?.modelLike !== true) return false
  return (
    result.openSetGate.decision === 'rejected_low_confidence' ||
    result.openSetGate.decision === 'rejected_close_rival'
  )
}

export async function runLayer3Fingerprint(
  config: VerifyTargetConfig,
  transport: VerifyTransport,
  options: {
    readonly manifest: DubiasManifest
    readonly detector: SharedDetector
    readonly imageMode: boolean
    readonly imageRenderer?: PromptImageRenderer
    readonly challenges?: readonly FingerprintChallenge[]
    readonly languages?: readonly ChallengeLanguage[]
    readonly sampleRetries?: number
    readonly sampleRetryDelayMs?: number
    readonly anomalyRetries?: number
    readonly maxRounds?: number
    readonly confidenceThreshold?: number
    readonly rivalRatioThreshold?: number
    readonly throttleMs?: number
    readonly signal?: AbortSignal
    readonly onStep?: (step: string, completed: number, total: number) => void
  },
): Promise<Layer3Result> {
  const matched = matchModelInLibrary(config.model, options.manifest.models)
  if (matched === null) {
    return evaluateFingerprintSamples({
      samples: [],
      manifest: options.manifest,
      detector: options.detector,
      claimedModel: config.model,
      manualMode: false,
      imageMode: options.imageMode,
      confidenceThreshold: options.confidenceThreshold,
      rivalRatioThreshold: options.rivalRatioThreshold,
    })
  }

  const maxRetries = Math.max(0, options.sampleRetries ?? DEFAULT_L3_SAMPLE_RETRIES)
  const retryDelayMs = options.sampleRetryDelayMs ?? DEFAULT_L3_SAMPLE_RETRY_DELAY_MS
  const maxAnomalyRetries = Math.max(0, options.anomalyRetries ?? DEFAULT_L3_ANOMALY_RETRIES)
  const maxRounds = Math.max(1, options.maxRounds ?? 2)
  const geminiThrottleMs = options.throttleMs ?? GEMINI_GENTLE_THROTTLE_MS
  const englishOnly = options.imageMode && typeof document === 'undefined'
  const usedLengths: number[] = []

  const collectRound = async (
    roundChallenges: readonly FingerprintChallenge[],
    roundNumber: number,
  ): Promise<FingerprintSampleResult[]> => {
    for (const challenge of roundChallenges) {
      usedLengths.push(challenge.expectedCount)
    }
    const out: FingerprintSampleResult[] = []
    for (let i = 0; i < roundChallenges.length; i += 1) {
      const challenge = roundChallenges[i]
      if (!challenge) continue
      const prefix =
        roundNumber > 1 ? `Round ${roundNumber} fingerprint challenge` : 'Fingerprint challenge'
      options.onStep?.(
        options.imageMode
          ? `${prefix} ${i + 1}/${roundChallenges.length} (Prompt Image Mode)`
          : `${prefix} ${i + 1}/${roundChallenges.length}`,
        i,
        roundChallenges.length,
      )
      let activeChallenge = challenge
      const usedLanguages: ChallengeLanguage[] = [challenge.language]
      let result = await runSingleFingerprintChallenge(config, transport, activeChallenge, {
        imageMode: options.imageMode,
        imageRenderer: options.imageRenderer,
        signal: options.signal,
      })
      for (let retry = 0; retry < maxRetries && !result.accepted; retry += 1) {
        await sleepWithSignal(retryDelayMs, options.signal)
        activeChallenge = buildReplacementChallenge(activeChallenge, usedLengths, {
          excludeLanguages: englishOnly ? undefined : usedLanguages,
          englishOnly,
        })
        usedLanguages.push(activeChallenge.language)
        options.onStep?.(
          `Retrying ${prefix.toLowerCase()} ${i + 1}/${roundChallenges.length} (attempt ${retry + 2})`,
          i,
          roundChallenges.length,
        )
        const retried = await runSingleFingerprintChallenge(config, transport, activeChallenge, {
          imageMode: options.imageMode,
          imageRenderer: options.imageRenderer,
          signal: options.signal,
        })
        if (retried.accepted || retried.parsedNumbers > result.parsedNumbers) {
          result = retried
        }
      }
      for (
        let resample = 0;
        resample < maxAnomalyRetries && result.distributionAnomaly && !options.signal?.aborted;
        resample += 1
      ) {
        const resampleDelayMs =
          config.protocol === 'gemini' ? Math.max(retryDelayMs, geminiThrottleMs) : retryDelayMs
        if (resampleDelayMs > 0) {
          await sleepWithSignal(resampleDelayMs, options.signal)
        }
        const replacement = buildReplacementChallenge(activeChallenge, usedLengths, {
          language: options.languages?.[i],
          englishOnly,
        })
        activeChallenge = replacement
        usedLanguages.push(replacement.language)
        options.onStep?.(
          `Resampling ${prefix.toLowerCase()} ${i + 1}/${roundChallenges.length} (min >= ${ANOMALOUS_MINIMUM} anomaly)`,
          i,
          roundChallenges.length,
        )
        const resampled = await runSingleFingerprintChallenge(config, transport, replacement, {
          imageMode: options.imageMode,
          imageRenderer: options.imageRenderer,
          signal: options.signal,
        })
        if (shouldAdoptAnomalyResample(result, resampled)) {
          result = resampled
        }
      }
      out.push(result)
      if (config.protocol === 'gemini' && geminiThrottleMs > 0 && i + 1 < roundChallenges.length) {
        await sleepWithSignal(geminiThrottleMs, options.signal)
      }
    }
    return out
  }

  const round1Challenges =
    options.challenges ??
    buildChallengeSet({
      englishOnly,
      languages: options.languages,
    })

  const round1Samples = await collectRound(round1Challenges, 1)
  options.onStep?.(
    'Scoring with Dubias 84-model detector + ModelTrace gate',
    round1Challenges.length,
    round1Challenges.length,
  )

  const firstEval = evaluateFingerprintSamples({
    samples: round1Samples,
    manifest: options.manifest,
    detector: options.detector,
    claimedModel: config.model,
    manualMode: false,
    imageMode: options.imageMode,
    confidenceThreshold: options.confidenceThreshold,
    rivalRatioThreshold: options.rivalRatioThreshold,
  })

  if (maxRounds < 2 || !shouldCollectSecondFingerprintRound(firstEval)) {
    return firstEval
  }

  if (config.protocol === 'gemini' && geminiThrottleMs > 0) {
    await sleepWithSignal(geminiThrottleMs, options.signal)
  }
  const round2Challenges = buildChallengeSet({
    englishOnly: options.imageMode && typeof document === 'undefined',
    languages: options.languages,
    startIndex: round1Challenges.length,
    excludeLengths: round1Challenges.map((c) => c.expectedCount),
  })
  const round2Samples = await collectRound(round2Challenges, 2)
  const combinedSamples = [...round1Samples, ...round2Samples]
  options.onStep?.(
    'Scoring 6 combined samples with Dubias 84-model detector + ModelTrace gate',
    combinedSamples.length,
    combinedSamples.length,
  )

  return evaluateFingerprintSamples({
    samples: combinedSamples,
    manifest: options.manifest,
    detector: options.detector,
    claimedModel: config.model,
    manualMode: false,
    imageMode: options.imageMode,
    confidenceThreshold: options.confidenceThreshold,
    rivalRatioThreshold: options.rivalRatioThreshold,
  })
}
