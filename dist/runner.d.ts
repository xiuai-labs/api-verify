import type { DubiasManifest, PromptImageRenderer, SharedDetector } from './dubias/index.js';
import { type TokenizerBank } from './layer2-tokenizer.js';
import type { ApiProtocol, LayerSelection, VerifyProgressEvent, VerifyReport, VerifyTargetConfig, VerifyTransport } from './types.js';
export declare function defaultLayersForTarget(_protocol: ApiProtocol, model: string): LayerSelection;
export type RunVerificationOptions = {
    readonly target: VerifyTargetConfig;
    readonly layers?: Partial<LayerSelection>;
    readonly manifest: DubiasManifest;
    readonly detector?: SharedDetector;
    readonly tokenizerBank?: TokenizerBank;
    readonly transport?: VerifyTransport;
    readonly imageRenderer?: PromptImageRenderer;
    readonly signal?: AbortSignal;
    readonly onProgress?: (event: VerifyProgressEvent) => void;
    readonly claudeThrottleMs?: number;
    readonly sanitySeed?: number;
};
export declare function runVerificationSuite(options: RunVerificationOptions): Promise<VerifyReport>;
