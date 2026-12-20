import type { FingerprintCandidate, SequenceShapeReport } from '../types.js';
import type { DubiasBankModelMeta, Matrix, SharedDetector, Vector } from './detector-codec.js';
export declare function supportsSharedDetector(builtAt: string, models: readonly DubiasBankModelMeta[], artifact: SharedDetector): boolean;
export declare function rankingTemperature(artifact: SharedDetector): number | undefined;
export declare function calibrateRanking(ranking: Vector, artifact: SharedDetector): number[] | null;
export declare function baseRanking(numbers: Matrix, a: SharedDetector['ranker']): number[];
export declare function rankSharedNumbers(numbers: Matrix, artifact: SharedDetector): number[];
export declare function inspectSequenceShape(numbers: Matrix, hasRerank: boolean): SequenceShapeReport;
export type SharedScoreOutput = {
    readonly decision: 'scored' | 'not_model' | 'unscorable';
    readonly sequenceShape: SequenceShapeReport | null;
    readonly candidates: readonly FingerprintCandidate[];
    readonly usedOutputs: number;
};
export declare function scoreSharedOutputs(outputs: readonly {
    readonly text: string;
    readonly expectedCount: number;
}[], models: readonly DubiasBankModelMeta[], builtAt: string, artifact: SharedDetector): SharedScoreOutput;
