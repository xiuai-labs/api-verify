import { type DubiasManifest, type ImagePromptPayload, type PromptImageRenderer, type SharedDetector, type SharedScoreOutput } from './dubias/index.js';
import type { ApiProtocol, ChallengeLanguage, DubiasBaselineMeta, FingerprintChallenge, FingerprintSampleResult, Layer3Result, VerifyTargetConfig, VerifyTransport } from './types.js';
export declare function extractBaselineMeta(manifest: DubiasManifest): DubiasBaselineMeta;
export declare function buildChallengeRequestBody(protocol: ApiProtocol, model: string, prompt: string | ImagePromptPayload): Record<string, unknown>;
export declare function analyzeSampleReply(challenge: FingerprintChallenge, text: string, usedImageMode: boolean, error?: string): FingerprintSampleResult;
export declare function evaluateScoredFingerprint(options: {
    readonly samples: readonly FingerprintSampleResult[];
    readonly scored: SharedScoreOutput;
    readonly manifest: DubiasManifest;
    readonly claimedModel?: string;
    readonly manualMode: boolean;
    readonly imageMode: boolean;
    readonly confidenceThreshold?: number;
    readonly rivalRatioThreshold?: number;
}): Layer3Result;
export declare function evaluateFingerprintSamples(options: {
    readonly samples: readonly FingerprintSampleResult[];
    readonly manifest: DubiasManifest;
    readonly detector: SharedDetector;
    readonly claimedModel?: string;
    readonly manualMode: boolean;
    readonly imageMode: boolean;
    readonly confidenceThreshold?: number;
    readonly rivalRatioThreshold?: number;
}): Layer3Result;
export declare function runSingleFingerprintChallenge(config: VerifyTargetConfig, transport: VerifyTransport, challenge: FingerprintChallenge, options: {
    readonly imageMode: boolean;
    readonly imageRenderer?: PromptImageRenderer;
    readonly signal?: AbortSignal;
}): Promise<FingerprintSampleResult>;
export declare const DEFAULT_L3_SAMPLE_RETRIES = 2;
export declare const DEFAULT_L3_SAMPLE_RETRY_DELAY_MS = 1500;
export declare const DEFAULT_L3_ANOMALY_RETRIES = 1;
export declare function buildReplacementChallenge(original: FingerprintChallenge, usedLengths: number[], options: {
    readonly language?: ChallengeLanguage;
    readonly excludeLanguages?: readonly ChallengeLanguage[];
    readonly englishOnly: boolean;
}): FingerprintChallenge;
export declare function shouldCollectSecondFingerprintRound(result: Layer3Result): boolean;
export declare function runLayer3Fingerprint(config: VerifyTargetConfig, transport: VerifyTransport, options: {
    readonly manifest: DubiasManifest;
    readonly detector: SharedDetector;
    readonly imageMode: boolean;
    readonly imageRenderer?: PromptImageRenderer;
    readonly challenges?: readonly FingerprintChallenge[];
    readonly languages?: readonly ChallengeLanguage[];
    readonly sampleRetries?: number;
    readonly sampleRetryDelayMs?: number;
    readonly anomalyRetries?: number;
    readonly maxRounds?: number;
    readonly confidenceThreshold?: number;
    readonly rivalRatioThreshold?: number;
    readonly throttleMs?: number;
    readonly signal?: AbortSignal;
    readonly onStep?: (step: string, completed: number, total: number) => void;
}): Promise<Layer3Result>;
