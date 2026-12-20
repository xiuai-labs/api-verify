import type { ChallengeLanguage, FingerprintChallenge } from '../types.ts';
export declare function buildSingleChallenge(index: number, options?: {
    readonly language?: ChallengeLanguage;
    readonly excludeLanguages?: readonly ChallengeLanguage[];
    readonly excludeLengths?: readonly number[];
    readonly englishOnly?: boolean;
}): FingerprintChallenge;
export declare function buildChallengeSet(options?: {
    readonly englishOnly?: boolean;
    readonly languages?: readonly ChallengeLanguage[];
    readonly startIndex?: number;
    readonly excludeLengths?: readonly number[];
}): readonly FingerprintChallenge[];
