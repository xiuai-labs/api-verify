import { normalizeModelId } from '../protocols.ts'
import type { FingerprintCandidate, OpenSetGateDecision, SequenceShapeReport } from '../types.ts'

export const DEFAULT_OPEN_SET_CONFIDENCE_FLOOR = 0.75
export const DEFAULT_OPEN_SET_RIVAL_RATIO = 1.65

function canonicalLibraryKey(id: string): string {
  return normalizeModelId(id)
    .replace(/-\d{8}$/u, '')
    .replace(/(\d)-(\d)/gu, '$1.$2')
    .replace(/-preview$/u, '')
    .replace(/-latest$/u, '')
}

export type LibraryModelDescriptor =
  | string
  | {
      readonly id: string
      readonly display_name?: string
    }

function expandLibraryAliases(entry: LibraryModelDescriptor): readonly string[] {
  if (typeof entry === 'string') return [entry]
  const aliases = [entry.id]
  const display = entry.display_name?.trim()
  if (!display?.includes('/')) {
    if (display && display !== entry.id) aliases.push(display)
    return aliases
  }
  const parts = display
    .split('/')
    .map((p) => p.trim())
    .filter(Boolean)
  const first = parts[0] ?? ''
  const familyPrefix = /^([a-z][a-z0-9]*-)/iu.exec(first)?.[1] ?? ''
  for (const part of parts) {
    aliases.push(part)
    if (familyPrefix && /^\d/u.test(part)) {
      aliases.push(`${familyPrefix}${part}`)
    }
  }
  return aliases
}

export function matchModelInLibrary(
  claimedModel: string | undefined,
  libraryModels: readonly LibraryModelDescriptor[],
): string | null {
  if (!claimedModel?.trim()) return null
  const normalizedClaim = normalizeModelId(claimedModel)
  if (/uncensored/iu.test(normalizedClaim)) return null
  const canonicalClaim = canonicalLibraryKey(claimedModel)

  for (const entry of libraryModels) {
    const id = typeof entry === 'string' ? entry : entry.id
    const aliases = expandLibraryAliases(entry)
    if (aliases.some((alias) => normalizeModelId(alias) === normalizedClaim)) {
      return id
    }
  }
  for (const entry of libraryModels) {
    const id = typeof entry === 'string' ? entry : entry.id
    const aliases = expandLibraryAliases(entry)
    if (aliases.some((alias) => canonicalLibraryKey(alias) === canonicalClaim)) {
      return id
    }
  }
  return null
}

export type OpenSetGateInput = {
  readonly claimedModel?: string
  readonly libraryModelIds: readonly string[]
  readonly libraryModels?: readonly LibraryModelDescriptor[]
  readonly candidates: readonly FingerprintCandidate[]
  readonly sequenceShape: SequenceShapeReport | null
  readonly usedOutputs: number
  readonly confidenceThreshold?: number
  readonly rivalRatioThreshold?: number
}

export function evaluateOpenSetGate(input: OpenSetGateInput): OpenSetGateDecision {
  const confidenceThreshold = input.confidenceThreshold ?? DEFAULT_OPEN_SET_CONFIDENCE_FLOOR
  const rivalRatioThreshold = input.rivalRatioThreshold ?? DEFAULT_OPEN_SET_RIVAL_RATIO

  const hasClaim = Boolean(input.claimedModel?.trim())
  const matchedLibraryModel = hasClaim
    ? matchModelInLibrary(input.claimedModel, input.libraryModels ?? input.libraryModelIds)
    : null
  const claimedInLibrary = hasClaim ? matchedLibraryModel !== null : null

  if (hasClaim && matchedLibraryModel === null) {
    return {
      decision: 'rejected_out_of_library',
      acceptedModel: null,
      top1Probability: input.candidates[0]?.probability ?? null,
      top2Probability: input.candidates[1]?.probability ?? null,
      rivalRatio: null,
      claimedInLibrary: false,
      matchedLibraryModel: null,
      confidenceThreshold,
      rivalRatioThreshold,
      reason: `Claimed model "${input.claimedModel}" is not enrolled in the 84-model community baseline; fingerprint attribution is skipped to avoid forced closed-set misattribution. Rely on L1/L2/L4 checks.`,
    }
  }

  if (input.usedOutputs < 3) {
    return {
      decision: 'insufficient_samples',
      acceptedModel: null,
      top1Probability: null,
      top2Probability: null,
      rivalRatio: null,
      claimedInLibrary,
      matchedLibraryModel,
      confidenceThreshold,
      rivalRatioThreshold,
      reason: `Only ${input.usedOutputs}/3 valid numeric challenge replies were collected; three valid replies are required for calibrated attribution.`,
    }
  }

  if (input.sequenceShape && !input.sequenceShape.modelLike) {
    return {
      decision: 'rejected_non_model_sequence',
      acceptedModel: null,
      top1Probability: null,
      top2Probability: null,
      rivalRatio: null,
      claimedInLibrary,
      matchedLibraryModel,
      confidenceThreshold,
      rivalRatioThreshold,
      reason:
        'Sequence autocorrelation and local step distribution resemble programmatic PRNG/sorted output rather than an LLM; attribution rejected.',
    }
  }

  const top1 = input.candidates[0]
  const top2 = input.candidates[1]
  const p1 = top1?.probability ?? null
  const p2 = top2?.probability ?? null
  const rivalRatio =
    p1 !== null && p2 !== null ? (p2 > 1e-9 ? Math.round((p1 / p2) * 100) / 100 : 999) : null

  if (!top1 || p1 === null || p1 < confidenceThreshold) {
    return {
      decision: 'rejected_low_confidence',
      acceptedModel: null,
      top1Probability: p1,
      top2Probability: p2,
      rivalRatio,
      claimedInLibrary,
      matchedLibraryModel,
      confidenceThreshold,
      rivalRatioThreshold,
      reason: `Top-1 closed-set confidence (${p1 !== null ? `${(p1 * 100).toFixed(1)}%` : 'unavailable'}) is below the ${(confidenceThreshold * 100).toFixed(0)}% open-set acceptance gate; attribution withheld.`,
    }
  }

  if (rivalRatio !== null && rivalRatio < rivalRatioThreshold) {
    return {
      decision: 'rejected_close_rival',
      acceptedModel: null,
      top1Probability: p1,
      top2Probability: p2,
      rivalRatio,
      claimedInLibrary,
      matchedLibraryModel,
      confidenceThreshold,
      rivalRatioThreshold,
      reason: `Top-1 vs. Top-2 dominance ratio (${rivalRatio.toFixed(2)}x) is below the ${rivalRatioThreshold.toFixed(2)}x threshold; sibling models are too close to declare a unique match.`,
    }
  }

  return {
    decision: 'accepted',
    acceptedModel: top1.model,
    top1Probability: p1,
    top2Probability: p2,
    rivalRatio,
    claimedInLibrary,
    matchedLibraryModel,
    confidenceThreshold,
    rivalRatioThreshold,
    reason: `Passed open-set acceptance gate: ${top1.displayName} at ${(p1 * 100).toFixed(1)}% calibrated confidence${rivalRatio !== null ? ` (${rivalRatio.toFixed(2)}x over runner-up)` : ''}.`,
  }
}
