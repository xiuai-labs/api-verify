export { buildChallengeSet, buildSingleChallenge } from './challenges.ts'
export {
  type DubiasBankModelMeta,
  type DubiasManifest,
  decodeCompressedDetector,
  decodeDetector,
  gunzipBytes,
  type SharedDetector,
  sha256Hex,
} from './detector-codec.ts'
export {
  ALPHA,
  ANOMALOUS_MINIMUM,
  anomalousSamples,
  countNumbers,
  DIMENSION,
  hellingerFeature,
  orderedBlockFeature,
  parseNumbers,
  requestedNumbers,
  VALUE_MAX,
  VALUE_MIN,
} from './fingerprint-core.ts'
export {
  DEFAULT_OPEN_SET_CONFIDENCE_FLOOR,
  DEFAULT_OPEN_SET_RIVAL_RATIO,
  evaluateOpenSetGate,
  matchModelInLibrary,
  type OpenSetGateInput,
} from './open-set-gate.ts'
export {
  type PositionalHead,
  positionalDecision,
  positionalFeatures,
} from './positional.ts'
export {
  type ImagePromptPayload,
  type PromptImageRenderer,
  pickGenericImageInstruction,
  renderPromptToBitmapPng,
  renderPromptToCanvasPng,
} from './prompt-image.ts'
export { packGroup, rerank } from './rerank.ts'
export {
  baseRanking,
  calibrateRanking,
  inspectSequenceShape,
  rankingTemperature,
  rankSharedNumbers,
  type SharedScoreOutput,
  scoreSharedOutputs,
  supportsSharedDetector,
} from './shared-detector.ts'
