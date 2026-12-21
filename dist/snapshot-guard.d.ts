import type { DubiasManifest } from './dubias/index.js';
import type { ApiProtocol, AttestationModelRecord, DubiasBaselineMeta, PublicAttestationSnapshot } from './types.js';
export declare const SNAPSHOT_SHRINK_MIN_EXISTING_RECORDS = 5;
export declare const SNAPSHOT_SHRINK_MIN_RATIO = 0.5;
export declare const SNAPSHOT_SHRINK_OVERRIDE_HEADER = "X-Allow-Snapshot-Shrink";
export declare const SNAPSHOT_EXPECTED_SHA256_HEADER = "X-Expected-Snapshot-Sha256";
export declare const SUPPORTED_ATTESTATION_PROTOCOLS: readonly ApiProtocol[];
export declare function buildUncachedSnapshotUrl(publishUrl: string, timestampMs?: number): string;
export declare function parseAttestationTargets(raw: string): readonly {
    readonly protocol: ApiProtocol;
    readonly model: string;
}[];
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
export type CronPublishMode = 'dry-run' | 'full-publish' | 'merge-existing' | 'partial-overwrite';
export type CronPublishConfigInput = {
    readonly hasTargets: boolean;
    readonly syncCatalog: boolean;
    readonly publishUrl: string;
    readonly writeToken: string;
    readonly noPublish: boolean;
    readonly mergeExisting: boolean;
    readonly allowPartialOverwrite: boolean;
};
export type CronPublishConfigValidation = {
    readonly ok: true;
    readonly mode: CronPublishMode;
} | {
    readonly ok: false;
    readonly reason: string;
};
export type SnapshotShrinkGuardResult = {
    readonly allowed: boolean;
    readonly existingCount: number;
    readonly incomingCount: number;
    readonly minRequiredCount: number;
    readonly overridden: boolean;
    readonly diagnostic: string;
};
export type ExistingSnapshotFetchResult = {
    readonly state: 'not_found';
    readonly httpStatus: 404;
} | {
    readonly state: 'pending_or_empty';
    readonly httpStatus: 200;
    readonly recordCount: number;
} | {
    readonly state: 'live';
    readonly httpStatus: 200;
    readonly snapshot: PublicAttestationSnapshot;
} | {
    readonly state: 'error';
    readonly httpStatus: number | null;
    readonly reason: string;
};
export type ResumeSnapshotValidationResult = {
    readonly ok: true;
    readonly records: ReadonlyMap<string, AttestationModelRecord>;
} | {
    readonly ok: false;
    readonly reason: string;
};
export declare function validateResumeAttestationSnapshot(parsed: unknown, options: {
    readonly endpoint: string;
    readonly manifest?: DubiasManifest;
    readonly expectedBaseline?: DubiasBaselineMeta;
}): Promise<ResumeSnapshotValidationResult>;
export declare function findDuplicateRecordKeys(records: readonly Pick<AttestationModelRecord, 'protocol' | 'model'>[]): readonly string[];
export declare function countUniqueRecordKeys(records: readonly Pick<AttestationModelRecord, 'protocol' | 'model'>[]): number;
export declare function collectAbortedAttestationModels(records: readonly AttestationModelRecord[]): readonly AbortedAttestationModel[];
export declare function evaluatePublishQualityGuard(records: readonly AttestationModelRecord[], options?: {
    readonly allowAbortedPublish?: boolean;
}): PublishQualityGuardResult;
export declare function validateCronPublishConfig(input: CronPublishConfigInput): CronPublishConfigValidation;
export declare function mergeAttestationRecords(existingRecords: readonly AttestationModelRecord[], incomingRecords: readonly AttestationModelRecord[]): readonly AttestationModelRecord[];
export declare function sealMergedAttestationSnapshot(existing: PublicAttestationSnapshot, incomingRecords: readonly AttestationModelRecord[], options?: {
    readonly manifest?: DubiasManifest;
    readonly expectedBaseline?: DubiasBaselineMeta;
    readonly endpoint?: string;
    readonly cadenceHours?: number;
    readonly generatedAt?: string;
}): Promise<PublicAttestationSnapshot>;
export declare function evaluateSnapshotShrinkGuard(existingCount: number, incomingCount: number, options?: {
    readonly allowSnapshotShrink?: boolean;
    readonly minExistingRecords?: number;
    readonly minRatio?: number;
}): SnapshotShrinkGuardResult;
export declare function fetchExistingAttestationSnapshot(publishUrl: string, fetchImpl?: typeof fetch): Promise<ExistingSnapshotFetchResult>;
export declare function publishAttestationSnapshot(publishUrl: string, writeToken: string, snapshot: PublicAttestationSnapshot, fetchImpl?: typeof fetch, stdout?: (msg: string) => void, options?: {
    readonly allowSnapshotShrink?: boolean;
    readonly expectedExistingSha256?: string;
}): Promise<void>;
export declare function publishWithQualityGuard(params: {
    readonly orderedRecords: readonly AttestationModelRecord[];
    readonly snapshot: PublicAttestationSnapshot;
    readonly publishUrl: string;
    readonly writeToken: string;
    readonly manifest?: DubiasManifest;
    readonly isPartialTargets?: boolean;
    readonly noPublish?: boolean;
    readonly mergeExisting?: boolean;
    readonly allowPartialOverwrite?: boolean;
    readonly allowAbortedPublish?: boolean;
    readonly allowSnapshotShrink?: boolean;
    readonly fetchImpl?: typeof fetch;
    readonly stdout?: (msg: string) => void;
    readonly stderr?: (msg: string) => void;
}): Promise<{
    readonly published: boolean;
    readonly exitCode: number;
    readonly guard: PublishQualityGuardResult;
    readonly shrinkGuard?: SnapshotShrinkGuardResult;
    readonly publishedSnapshot?: PublicAttestationSnapshot;
    readonly mergedFromExistingCount?: number;
}>;
