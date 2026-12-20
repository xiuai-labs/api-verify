import type { ApiProtocol, ModelSupportResult, SupportedModelFamily, VerifyTargetConfig, VerifyTransport, VerifyTransportRequest } from './types.ts';
export declare const DEFAULT_TIMEOUT_MS = 180000;
export declare const ANTHROPIC_VERSION = "2023-06-01";
export declare function isFlagshipModel(modelId: string): boolean;
export declare function normalizeModelId(modelId: string): string;
export declare function inferProtocolForModel(modelId: string): ApiProtocol;
export declare function isStrictClaudeSamplingModel(modelId: string): boolean;
export declare function supportsAdaptiveClaudeThinking(modelId: string): boolean;
export declare function isLocalhostUrl(url: URL): boolean;
export declare function normalizeBaseUrl(rawBaseUrl: string): URL;
export declare function resolveCompletionUrl(baseUrl: string, protocol: ApiProtocol, model: string, stream: boolean): string;
export declare function resolveModelsUrl(baseUrl: string, protocol: ApiProtocol): string;
export declare function buildProtocolHeaders(protocol: ApiProtocol, apiKey: string, stream: boolean, isModelsList?: boolean): Record<string, string>;
export declare function isXiuAiEndpoint(baseUrl: string): boolean;
export type AnthropicEffort = 'low' | 'medium' | 'high';
export declare function buildSafeAnthropicThinking(model: string, effort?: AnthropicEffort): Record<string, unknown>;
export declare const XIUAI_DEFAULT_ATTESTATION_TARGETS: readonly {
    readonly protocol: ApiProtocol;
    readonly model: string;
}[];
export declare function classifySupportedTextModel(modelId: string): ModelSupportResult;
export declare function isCrossFamilyModelMismatch(requestedModel: string, returnedModel: string | null | undefined): boolean;
export declare function isProtocolEndpointUnsupportedError(errorOrMessage: unknown): boolean;
export declare function selectThreeFamilyTextTargets(rawModelIds: readonly string[]): readonly {
    readonly protocol: ApiProtocol;
    readonly model: string;
}[];
export type SupportedRemoteModelItem = {
    readonly entry: RemoteModelEntry;
    readonly family: SupportedModelFamily;
    readonly protocol: ApiProtocol;
};
export type PartitionedRemoteModels = {
    readonly supported: readonly SupportedRemoteModelItem[];
    readonly byFamily: {
        readonly claude: readonly SupportedRemoteModelItem[];
        readonly openai: readonly SupportedRemoteModelItem[];
        readonly gemini: readonly SupportedRemoteModelItem[];
    };
    readonly unsupported: readonly RemoteModelEntry[];
};
export declare function partitionRemoteModelsBySupport(entries: readonly RemoteModelEntry[]): PartitionedRemoteModels;
export declare function sanitizeAnthropicBody(body: Record<string, unknown>, model: string, options?: {
    readonly allowLegacyThinkingFallback?: boolean;
}): Record<string, unknown>;
export declare const DEFAULT_RETRY_DELAYS_MS: readonly [2000, 5000, 10000];
export declare const DEFAULT_BAD_GATEWAY_RETRY_DELAYS_MS: readonly [2000, 5000];
export declare const MAX_RETRY_AFTER_MS = 30000;
export declare const GEMINI_GENTLE_THROTTLE_MS = 350;
export declare function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void>;
export declare function parseRetryAfterMs(headerValue: string | null): number | null;
export declare function sendWithRetry(transport: VerifyTransport, request: VerifyTransportRequest, options?: {
    readonly retryDelaysMs?: readonly number[];
}): Promise<Response>;
export declare function createDirectTransport(fetchImpl?: typeof fetch): VerifyTransport;
export declare function createProxyTransport(proxyUrl: string, fetchImpl?: typeof fetch): VerifyTransport;
export declare function createAutoTransport(proxyUrl: string | undefined, mode: 'direct' | 'proxy' | 'auto', fetchImpl?: typeof fetch): VerifyTransport;
export type RemoteModelEntry = {
    readonly id: string;
    readonly displayName?: string;
    readonly ownedBy?: string;
};
export declare function fetchAvailableModels(config: Pick<VerifyTargetConfig, 'baseUrl' | 'apiKey' | 'protocol' | 'transportMode' | 'proxyUrl' | 'timeoutMs'>, transport?: VerifyTransport, signal?: AbortSignal): Promise<readonly RemoteModelEntry[]>;
