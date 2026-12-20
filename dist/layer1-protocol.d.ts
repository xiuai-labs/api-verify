import { type AnthropicContentBlock } from './sse.ts';
import type { CheckItemResult, CheckStatus, Layer1Result, ProtocolObservation, VerifyTargetConfig, VerifyTransport } from './types.ts';
export declare function decodeGeminiResponseIdTimestamp(responseId: string): {
    readonly unixSeconds: number;
    readonly iso: string;
    readonly deltaSeconds: number;
    readonly plausible: boolean;
} | null;
export declare function deriveLayer1AuthenticityStatus(checks: readonly CheckItemResult[]): CheckStatus;
export declare function deriveProtocolObservation(layer1: Layer1Result | null): ProtocolObservation | null;
export declare function runLayer1Protocol(config: VerifyTargetConfig, transport: VerifyTransport, options?: {
    readonly signal?: AbortSignal;
    readonly onStep?: (step: string, completed: number, total: number) => void;
    readonly throttleMs?: number;
}): Promise<Layer1Result>;
export type { AnthropicContentBlock };
