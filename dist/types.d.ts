export type ApiProtocol = 'anthropic' | 'openai-responses' | 'openai-chat' | 'gemini';
export type ClientTrack = 'standard-api' | 'claude-code';
export type TransportMode = 'direct' | 'proxy' | 'auto';
export type CheckStatus = 'pass' | 'warn' | 'fail' | 'skip' | 'aborted';
export type VerifyLayerId = 'layer1' | 'layer2' | 'layer3' | 'layer4';
export type CheckDimension = 'authenticity' | 'protocol_native';
export type SupportedModelFamily = 'claude' | 'openai' | 'gemini';
export type ModelSupportResult = {
    readonly supported: true;
    readonly family: SupportedModelFamily;
    readonly protocol: ApiProtocol;
} | {
    readonly supported: false;
    readonly reason: 'empty' | 'non_text' | 'unsupported_family';
};
export type ProtocolPassThroughMode = 'native_signed' | 'native_stream' | 'compat_wrapped' | 'unavailable';
export type ProtocolObservation = {
    readonly nativePassThrough: ProtocolPassThroughMode;
    readonly thinkingSignatureObserved: boolean | null;
    readonly thinkingMode: 'adaptive' | 'enabled' | 'none' | 'not_applicable';
    readonly promptCacheReadObserved: boolean | null;
    readonly trueStreamingObserved: boolean | null;
    readonly ttftMs: number | null;
    readonly summary: string;
};
export type ChallengeLanguage = 'zh' | 'en' | 'ja' | 'ko' | 'fr' | 'ru' | 'de' | 'es' | 'pt' | 'it' | 'vi' | 'zh-hant';
export type VerifyTargetConfig = {
    readonly baseUrl: string;
    readonly apiKey: string;
    readonly protocol: ApiProtocol;
    readonly model: string;
    readonly transportMode?: TransportMode;
    readonly proxyUrl?: string;
    readonly timeoutMs?: number;
};
export type LayerSelection = {
    readonly layer1: boolean;
    readonly layer2: boolean;
    readonly layer2TokenizerEc2: boolean;
    readonly layer3: boolean;
    readonly layer3ImageMode: boolean;
    readonly layer4: boolean;
    readonly layer4Needle16k: boolean;
};
export type CircuitBreakInfo = {
    readonly kind: 'non_cc_toggle_required' | 'ban_scope_block' | 'template_block';
    readonly httpStatus: number;
    readonly banScope?: string;
    readonly message: string;
    readonly consoleHint?: string;
};
export type VerifyTransportRequest = {
    readonly url: string;
    readonly method: 'GET' | 'POST';
    readonly protocol: ApiProtocol;
    readonly apiKey: string;
    readonly headers: Readonly<Record<string, string>>;
    readonly body?: Readonly<Record<string, unknown>>;
    readonly signal: AbortSignal;
    readonly kind: 'completion' | 'models';
};
export type VerifyTransport = (request: VerifyTransportRequest) => Promise<Response>;
export type SseJitterMetrics = {
    readonly streamed: boolean;
    readonly chunkCount: number;
    readonly ttftMs: number | null;
    readonly totalMs: number;
    readonly intervalP50Ms: number | null;
    readonly intervalP95Ms: number | null;
    readonly burstRatio: number;
    readonly suspectedBuffered: boolean;
};
export type TokenUsageSummary = {
    readonly inputTokens: number | null;
    readonly outputTokens: number | null;
    readonly cacheCreationInputTokens: number | null;
    readonly cacheReadInputTokens: number | null;
    readonly totalInputTokens: number | null;
    readonly reasoningTokens: number | null;
};
export type CheckItemResult = {
    readonly id: string;
    readonly layer: VerifyLayerId;
    readonly dimension?: CheckDimension;
    readonly title: string;
    readonly status: CheckStatus;
    readonly summary: string;
    readonly metrics?: Readonly<Record<string, string | number | boolean | null>>;
    readonly rawNote?: string;
};
export type Layer1Result = {
    readonly status: CheckStatus;
    readonly authenticityStatus?: CheckStatus;
    readonly observation?: ProtocolObservation;
    readonly protocol: ApiProtocol;
    readonly returnedModel: string | null;
    readonly requestId: string | null;
    readonly checks: readonly CheckItemResult[];
    readonly jitter: SseJitterMetrics | null;
    readonly differentialDelta: {
        readonly shortInputTokens: number | null;
        readonly longInputTokens: number | null;
        readonly observedDelta: number | null;
        readonly expectedMinDelta: number;
        readonly expectedMaxDelta: number;
    } | null;
};
export type TokenizerProbeStep = {
    readonly probeId: string | null;
    readonly state: 'done' | 'failed';
    readonly tokens?: number;
    readonly responseModel?: string;
    readonly error?: string;
};
export type TokenizerObservation = {
    readonly probe: string | null;
    readonly tokens: number;
    readonly responseModel?: string;
};
export type TokenizerClassScore = {
    readonly id: string;
    readonly lab: string;
    readonly labName: string;
    readonly series: string;
    readonly exact: number;
    readonly related: number;
    readonly matched: number;
    readonly compared: number;
    readonly overhead: number;
};
export type TokenizerVerdictSummary = {
    readonly kind: 'exact' | 'related' | 'unknown';
    readonly topClassId: string;
    readonly topLabName: string;
    readonly topSeries: string;
    readonly confidence: number;
    readonly claimStatus: 'consistent' | 'inconsistent' | 'uncertain' | 'unmapped';
    readonly claimProbability: number | null;
    readonly expectedClasses: readonly string[];
};
export type Layer2Result = {
    readonly status: CheckStatus;
    readonly mode: 'differential_only' | 'ec2_active' | 'claude_code_builtin';
    readonly checks: readonly CheckItemResult[];
    readonly ec2?: {
        readonly answered: number;
        readonly baselineDrift: boolean;
        readonly unknownProbability: number;
        readonly verdict: TokenizerVerdictSummary | null;
        readonly topClasses: readonly TokenizerClassScore[];
        readonly steps: readonly TokenizerProbeStep[];
    };
};
export type FingerprintChallenge = {
    readonly index: number;
    readonly expectedCount: number;
    readonly language: ChallengeLanguage;
    readonly prompt: string;
};
export type FingerprintSampleResult = {
    readonly index: number;
    readonly language: ChallengeLanguage;
    readonly expectedCount: number;
    readonly prompt: string;
    readonly text: string;
    readonly parsedNumbers: number;
    readonly minimumNumbers: number;
    readonly accepted: boolean;
    readonly minValue: number | null;
    readonly distributionAnomaly: boolean;
    readonly rawOutOfRangeCount: number;
    readonly usedImageMode: boolean;
    readonly error?: string;
};
export type SequenceShapeReport = {
    readonly autocorrelation: number;
    readonly smallStepShare: number;
    readonly nearbyPairShare: number;
    readonly modelLike: boolean;
    readonly looksLikePrng?: boolean;
};
export type FingerprintCandidate = {
    readonly model: string;
    readonly displayName: string;
    readonly family: string;
    readonly familyName: string;
    readonly score: number;
    readonly probability: number | null;
};
export type OpenSetGateDecision = {
    readonly decision: 'accepted' | 'rejected_out_of_library' | 'rejected_low_confidence' | 'rejected_close_rival' | 'rejected_non_model_sequence' | 'insufficient_samples' | 'skipped';
    readonly acceptedModel: string | null;
    readonly top1Probability: number | null;
    readonly top2Probability: number | null;
    readonly rivalRatio: number | null;
    readonly claimedInLibrary: boolean | null;
    readonly matchedLibraryModel: string | null;
    readonly confidenceThreshold: number;
    readonly rivalRatioThreshold: number;
    readonly reason: string;
};
export type DubiasBaselineMeta = {
    readonly upstreamRepo: string;
    readonly detectorSchema: string;
    readonly sourceRun: string;
    readonly bankBuiltAt: string;
    readonly modelCount: number;
    readonly detectorSha256: string;
    readonly baseSha256: string;
    readonly rerankVersion: number;
    readonly tokenizerBankSha256: string;
    readonly tokenizerClasses: number;
};
export type Layer3Result = {
    readonly status: CheckStatus;
    readonly manualMode: boolean;
    readonly imageMode: boolean;
    readonly baseline: DubiasBaselineMeta;
    readonly samples: readonly FingerprintSampleResult[];
    readonly sequenceShape: SequenceShapeReport | null;
    readonly anomalousSampleIndexes: readonly number[];
    readonly topCandidates: readonly FingerprintCandidate[];
    readonly openSetGate: OpenSetGateDecision;
    readonly checks: readonly CheckItemResult[];
};
export type SanityTaskKind = 'state_machine' | 'boundary_code' | 'needle_16k';
export type SanityTaskSpec = {
    readonly id: string;
    readonly kind: SanityTaskKind;
    readonly title: string;
    readonly prompt: string;
    readonly expectedAnswer: Readonly<Record<string, string | number | boolean>>;
    readonly seed: string;
    readonly contextTokensEstimate?: number;
};
export type SanityTaskResult = {
    readonly id: string;
    readonly kind: SanityTaskKind;
    readonly title: string;
    readonly status: CheckStatus;
    readonly expected: Readonly<Record<string, string | number | boolean>>;
    readonly actual: Readonly<Record<string, string | number | boolean>> | null;
    readonly rawExcerpt: string;
    readonly reasoningObserved: boolean;
    readonly latencyMs: number;
    readonly summary: string;
};
export type Layer4Result = {
    readonly status: CheckStatus;
    readonly flagshipAutoDetected: boolean;
    readonly tierLabel: 'flagship' | 'standard';
    readonly tasks: readonly SanityTaskResult[];
    readonly checks: readonly CheckItemResult[];
};
export type VerifyProgressEvent = {
    readonly layer: VerifyLayerId;
    readonly step: string;
    readonly completed: number;
    readonly total: number;
    readonly detail?: string;
};
export type VerifyReport = {
    readonly schema: 'xiuai-api-verify-report-v1';
    readonly createdAt: string;
    readonly durationMs: number;
    readonly clientTrack?: ClientTrack;
    readonly clientIdentity?: string | null;
    readonly target: {
        readonly baseUrl: string;
        readonly protocol: ApiProtocol;
        readonly model: string;
        readonly transportMode: TransportMode;
    };
    readonly overallStatus: CheckStatus;
    readonly authenticityStatus?: CheckStatus;
    readonly protocolObservation?: ProtocolObservation | null;
    readonly circuitBreak: CircuitBreakInfo | null;
    readonly layer1: Layer1Result | null;
    readonly layer2: Layer2Result | null;
    readonly layer3: Layer3Result | null;
    readonly layer4: Layer4Result | null;
    readonly baseline: DubiasBaselineMeta;
};
export type AttestationProviderGroup = 'claude' | 'openai' | 'gemini' | 'open-source';
export type AttestationSanityTaskSummary = {
    readonly id: string;
    readonly kind: SanityTaskKind;
    readonly title: string;
    readonly status: CheckStatus;
    readonly latencyMs: number;
    readonly reasoningObserved: boolean;
    readonly summary: string;
};
export type AttestationTrackRecord = {
    readonly model: string;
    readonly providerGroup: AttestationProviderGroup;
    readonly protocol: ApiProtocol;
    readonly clientTrack?: ClientTrack;
    readonly clientIdentity?: string | null;
    readonly checkedAt: string;
    readonly durationMs: number;
    readonly overallStatus: CheckStatus;
    readonly returnedModel: string | null;
    readonly requestId: string | null;
    readonly ttftMs: number | null;
    readonly sseChunkCount: number | null;
    readonly sseStreamed: boolean | null;
    readonly l1ProtocolStatus: CheckStatus;
    readonly l1SignatureOrTimestamp: string | null;
    readonly l1Checks: readonly CheckItemResult[];
    readonly l2TokenizerStatus: CheckStatus;
    readonly l2TokenizerSummary: string | null;
    readonly l2TokenizerTopClass: string | null;
    readonly l2Checks: readonly CheckItemResult[];
    readonly l3FingerprintStatus: CheckStatus;
    readonly l3Decision: OpenSetGateDecision['decision'] | 'skipped';
    readonly l3Summary: string;
    readonly l3TopCandidates: readonly FingerprintCandidate[];
    readonly l3SequenceModelLike: boolean | null;
    readonly l3Checks: readonly CheckItemResult[];
    readonly l4SanityStatus: CheckStatus;
    readonly l4TierLabel: 'flagship' | 'standard' | 'skipped';
    readonly l4PassedCount: number;
    readonly l4TotalCount: number;
    readonly l4Tasks: readonly AttestationSanityTaskSummary[];
    readonly cliCommand: string;
    readonly reportSha256: string;
};
export type AttestationModelRecord = AttestationTrackRecord & {
    readonly tracks?: {
        readonly 'claude-code'?: AttestationTrackRecord;
        readonly 'standard-api'?: AttestationTrackRecord;
    };
};
export type PublicAttestationSnapshot = {
    readonly schema: 'xiuai-public-attestation-v1';
    readonly status: 'live' | 'pending_first_run';
    readonly generatedAt: string | null;
    readonly cadenceHours: number;
    readonly endpoint: string;
    readonly dubiasBaseline: DubiasBaselineMeta;
    readonly snapshotSha256: string | null;
    readonly records: readonly AttestationModelRecord[];
};
