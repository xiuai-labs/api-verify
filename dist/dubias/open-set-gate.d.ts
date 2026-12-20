import type { FingerprintCandidate, OpenSetGateDecision, SequenceShapeReport } from '../types.js';
export declare const DEFAULT_OPEN_SET_CONFIDENCE_FLOOR = 0.75;
export declare const DEFAULT_OPEN_SET_RIVAL_RATIO = 1.65;
export type LibraryModelDescriptor = string | {
    readonly id: string;
    readonly display_name?: string;
};
export declare function matchModelInLibrary(claimedModel: string | undefined, libraryModels: readonly LibraryModelDescriptor[]): string | null;
export type OpenSetGateInput = {
    readonly claimedModel?: string;
    readonly libraryModelIds: readonly string[];
    readonly libraryModels?: readonly LibraryModelDescriptor[];
    readonly candidates: readonly FingerprintCandidate[];
    readonly sequenceShape: SequenceShapeReport | null;
    readonly usedOutputs: number;
    readonly confidenceThreshold?: number;
    readonly rivalRatioThreshold?: number;
};
export declare function evaluateOpenSetGate(input: OpenSetGateInput): OpenSetGateDecision;
