import type { ApiProtocol, CircuitBreakInfo, SseJitterMetrics, TokenUsageSummary } from './types.js';
export type AnthropicContentBlock = {
    readonly type: 'text';
    readonly text: string;
} | {
    readonly type: 'thinking';
    readonly thinking: string;
    readonly signature?: string;
} | {
    readonly type: 'redacted_thinking';
    readonly data: string;
} | {
    readonly type: 'tool_use';
    readonly id: string;
    readonly name: string;
    readonly input: Record<string, unknown>;
};
export type UpstreamRefusal = {
    readonly category: string | null;
    readonly explanation: string | null;
};
export declare function describeUpstreamRefusal(refusal: UpstreamRefusal): string;
export type GeminiPart = {
    readonly text?: string;
    readonly thought?: boolean;
    readonly thoughtSignature?: string;
    readonly [key: string]: unknown;
};
export type ParsedCompletion = {
    readonly text: string;
    readonly reasoningText: string;
    readonly model: string | null;
    readonly responseId: string | null;
    readonly requestId: string | null;
    readonly finishReason: string | null;
    readonly refusal: UpstreamRefusal | null;
    readonly usage: TokenUsageSummary;
    readonly jitter: SseJitterMetrics;
    readonly sseEventTypes: readonly string[];
    readonly anthropicBlocks: readonly AnthropicContentBlock[];
    readonly signatureDeltaCount: number;
    readonly thinkingSignatureChars: number;
    readonly redactedThinkingCount: number;
    readonly geminiParts: readonly GeminiPart[];
    readonly geminiThoughtSignatures: readonly string[];
    readonly rawError?: string;
};
export declare class CircuitBreakError extends Error {
    readonly info: CircuitBreakInfo;
    constructor(info: CircuitBreakInfo);
}
export declare function redactSecret(text: string, apiKey: string): string;
export declare function inspectHttpFailure(status: number, headers: Headers, bodyText: string, protocol: ApiProtocol, apiKey: string): CircuitBreakInfo | null;
export declare function computeJitterMetrics(streamed: boolean, startTimeMs: number, chunkTimestamps: readonly number[], endTimeMs: number): SseJitterMetrics;
export declare function readProtocolResponse(response: Response, protocol: ApiProtocol, apiKey: string, startTimeMs: number, onDelta?: (text: string) => void): Promise<ParsedCompletion>;
