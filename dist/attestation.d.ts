import { type DubiasManifest } from './dubias/index.js';
import type { ApiProtocol, AttestationModelRecord, AttestationProviderGroup, AttestationTrackRecord, CheckStatus, ClientTrack, LayerSelection, PublicAttestationSnapshot, VerifyReport } from './types.js';
export declare const ATTESTATION_SCHEMA: "xiuai-public-attestation-v1";
export declare function attestationLayersForTarget(_protocol: ApiProtocol, model: string, options?: {
    readonly withEc2?: boolean;
}): LayerSelection;
export declare function buildCliVerifyCommand(baseUrl: string, protocol: ApiProtocol, model: string, clientTrack?: ClientTrack): string;
export declare function createPendingAttestationSnapshot(manifest: DubiasManifest, options?: {
    readonly endpoint?: string;
    readonly cadenceHours?: number;
}): PublicAttestationSnapshot;
export declare function classifyProviderGroup(model: string): AttestationProviderGroup;
export declare function stripRecordTracks(record: AttestationModelRecord): AttestationTrackRecord;
export declare function trackStatusPriority(status: CheckStatus): number;
export declare function aggregateDualTrackStatus(ccStatus: CheckStatus | null | undefined, apiStatus: CheckStatus | null | undefined): CheckStatus;
export declare function pickPrimaryAttestationTrack(ccRecord: AttestationTrackRecord | null, apiRecord: AttestationTrackRecord | null): AttestationTrackRecord | null;
export declare function preferredTrackForAttestationRecord(record: AttestationModelRecord): ClientTrack;
export declare function hasSubstantiveFingerprintEvidence(track: AttestationTrackRecord | null): boolean;
export declare function resolveFingerprintAttestationTrack(record: AttestationModelRecord): AttestationTrackRecord;
export declare function mergeDualTrackAttestationRecord(ccRecord: AttestationTrackRecord | null, apiRecord: AttestationTrackRecord | null): AttestationModelRecord | null;
export declare function normalizeDualTrackAttestationRecord(record: AttestationModelRecord): AttestationModelRecord;
export declare function reportToAttestationRecord(report: VerifyReport): Promise<AttestationModelRecord>;
export declare function resolveActiveAttestationTrack(record: AttestationModelRecord, selectedTrack?: ClientTrack): AttestationTrackRecord;
export declare function attestationRecordToVerifyReport(record: AttestationModelRecord, snapshot: PublicAttestationSnapshot, selectedTrack?: ClientTrack): VerifyReport;
export declare function computeAttestationSnapshotSha256(snapshot: Omit<PublicAttestationSnapshot, 'snapshotSha256'>): Promise<string>;
export declare function sealAttestationSnapshot(manifest: DubiasManifest, records: readonly AttestationModelRecord[], options?: {
    readonly endpoint?: string;
    readonly cadenceHours?: number;
    readonly generatedAt?: string;
}): Promise<PublicAttestationSnapshot>;
export declare function isValidAttestationSnapshot(value: unknown): value is PublicAttestationSnapshot;
