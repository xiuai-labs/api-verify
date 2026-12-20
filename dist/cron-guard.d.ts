import type { DubiasManifest } from './dubias/index.js';
import type { ApiProtocol, AttestationModelRecord, AttestationTrackRecord, CircuitBreakInfo, ClientTrack, PublicAttestationSnapshot } from './types.js';
export declare const DEFAULT_INTER_MODEL_DELAY_MS = 4500;
export declare const DEFAULT_INTER_MODEL_JITTER_MS = 3500;
export declare const DEFAULT_CLAUDE_DELAY_MS = 18000;
export declare const DEFAULT_CLAUDE_JITTER_MS = 10000;
export declare const DEFAULT_TRANSIENT_RETRY_COOLDOWN_MS = 45000;
export declare function isTransientRetryableTrackFailure(record: AttestationTrackRecord): boolean;
export type LaneDelayConfig = {
    readonly delayMs?: number;
    readonly jitterMs?: number;
    readonly claudeDelayMs?: number;
    readonly claudeJitterMs?: number;
};
export type AbortedAttestationModel = {
    readonly model: string;
    readonly protocol: ApiProtocol;
    readonly tracks: readonly string[];
};
export type PublishQualityGuardResult = {
    readonly allowed: boolean;
    readonly abortedCount: number;
    readonly abortedModels: readonly AbortedAttestationModel[];
    readonly diagnostic: string;
};
export type LaneTargetItem = {
    readonly protocol: ApiProtocol;
    readonly model: string;
};
export declare function parseNonNegativeInt(raw: unknown, fallback: number): number;
export declare function computeLaneDelayMs(laneName: string, config: LaneDelayConfig, randomFn?: () => number): number;
export declare function collectAbortedAttestationModels(records: readonly AttestationModelRecord[]): readonly AbortedAttestationModel[];
export declare function evaluatePublishQualityGuard(records: readonly AttestationModelRecord[], options?: {
    readonly allowAbortedPublish?: boolean;
}): PublishQualityGuardResult;
export declare function isClientRestrictionCircuitBreak(circuitBreak: Pick<CircuitBreakInfo, 'kind'> | null | undefined): boolean;
export declare function makeClientRestrictedSkippedTrackRecord(manifest: DubiasManifest, baseUrl: string, item: LaneTargetItem, clientTrack: ClientTrack, durationMs: number, reason?: string): Promise<AttestationTrackRecord>;
export declare function makeAbortedTrackRecord(manifest: DubiasManifest, baseUrl: string, item: LaneTargetItem, clientTrack: ClientTrack, reason: string): Promise<AttestationTrackRecord>;
export declare function runProviderLane(params: {
    readonly laneName: string;
    readonly items: readonly LaneTargetItem[];
    readonly manifest: DubiasManifest;
    readonly baseUrl: string;
    readonly claudeTracksMode: 'both' | 'cc' | 'api';
    readonly claudeCliAvailable: boolean;
    readonly existingRecords: ReadonlyMap<string, AttestationModelRecord>;
    readonly resultsByKey: Map<string, AttestationModelRecord>;
    readonly runClaudeCodeTrack: (laneName: string, item: LaneTargetItem) => Promise<AttestationTrackRecord>;
    readonly runStandardApiTrack: (laneName: string, item: LaneTargetItem) => Promise<AttestationTrackRecord>;
    readonly waitLaneGap: (laneName: string) => Promise<void>;
    readonly transientRetryCooldownMs?: number;
    readonly waitCooldown?: (ms: number) => Promise<void>;
    readonly log?: (msg: string) => void;
}): Promise<void>;
export declare function publishAttestationSnapshot(publishUrl: string, writeToken: string, snapshot: PublicAttestationSnapshot, fetchImpl?: typeof fetch, stdout?: (msg: string) => void): Promise<void>;
export declare function publishWithQualityGuard(params: {
    readonly orderedRecords: readonly AttestationModelRecord[];
    readonly snapshot: PublicAttestationSnapshot;
    readonly publishUrl: string;
    readonly writeToken: string;
    readonly allowAbortedPublish?: boolean;
    readonly fetchImpl?: typeof fetch;
    readonly stdout?: (msg: string) => void;
    readonly stderr?: (msg: string) => void;
}): Promise<{
    readonly published: boolean;
    readonly exitCode: number;
    readonly guard: PublishQualityGuardResult;
}>;
