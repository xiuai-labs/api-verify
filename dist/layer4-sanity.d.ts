import { type UpstreamRefusal } from './sse.js';
import type { CheckStatus, Layer4Result, SanityTaskResult, SanityTaskSpec, VerifyTargetConfig, VerifyTransport } from './types.js';
export declare function generateStateMachineTask(seed?: number): SanityTaskSpec;
export declare function generateBoundaryCodeTask(seed?: number): SanityTaskSpec;
export declare function generateNeedle16kTask(seed?: number): SanityTaskSpec;
export declare function extractJsonAnswer(rawText: string, expectedKeys?: readonly string[]): Readonly<Record<string, string | number | boolean>> | null;
export declare function gradeSanityTask(spec: SanityTaskSpec, rawText: string, reasoningObserved: boolean, latencyMs: number): SanityTaskResult;
export declare function buildRefusedSanityResult(spec: SanityTaskSpec, refusal: UpstreamRefusal, latencyMs: number): SanityTaskResult;
export declare function summarizeSanityStatus(tasks: readonly SanityTaskResult[]): CheckStatus;
export declare function runLayer4Sanity(config: VerifyTargetConfig, transport: VerifyTransport, options: {
    readonly includeNeedle16k: boolean;
    readonly seed?: number;
    readonly signal?: AbortSignal;
    readonly onStep?: (step: string, completed: number, total: number) => void;
}): Promise<Layer4Result>;
