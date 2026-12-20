export const VALUE_MIN = 1;
export const VALUE_MAX = 355;
export const DIMENSION = VALUE_MAX - VALUE_MIN + 1;
export const ALPHA = 0.5;
export const ANOMALOUS_MINIMUM = 200;
export function parseNumbers(text) {
    const runs = [];
    let current = [];
    let previousEnd = 0;
    const source = String(text);
    for (const match of source.matchAll(/\d+/gu)) {
        const start = match.index ?? 0;
        const separator = source.slice(previousEnd, start);
        const value = Number(match[0]);
        if (current.length > 0 && /\p{L}/u.test(separator)) {
            runs.push(current);
            current = [];
        }
        if (value >= VALUE_MIN && value <= VALUE_MAX)
            current.push(value);
        previousEnd = start + match[0].length;
    }
    if (current.length > 0)
        runs.push(current);
    return runs.reduce((best, run) => (run.length > best.length ? run : best), []);
}
export function requestedNumbers(numbers, expectedCount) {
    return expectedCount > 0 ? numbers.slice(0, expectedCount) : [...numbers];
}
export function countNumbers(numbers) {
    const counts = Array(DIMENSION).fill(0);
    for (const num of numbers) {
        const idx = num - VALUE_MIN;
        if (idx >= 0 && idx < DIMENSION) {
            counts[idx] = (counts[idx] ?? 0) + 1;
        }
    }
    return counts;
}
export function hellingerFeature(counts) {
    const total = counts.reduce((sum, value) => sum + value, 0) + ALPHA * DIMENSION;
    return counts.map((value) => Math.sqrt((value + ALPHA) / total));
}
function splitIntoFour(values) {
    const base = Math.floor(values.length / 4);
    const remainder = values.length % 4;
    const chunks = [];
    let start = 0;
    for (let index = 0; index < 4; index += 1) {
        const size = base + (index < remainder ? 1 : 0);
        chunks.push(values.slice(start, start + size));
        start += size;
    }
    return chunks;
}
export function orderedBlockFeature(numbers) {
    const pieces = [];
    for (const chunk of splitIntoFour(numbers)) {
        const bins = Array(16).fill(0.5);
        for (const value of chunk) {
            const index = Math.min(15, Math.floor(((value - 1) / 355) * 16));
            bins[index] = (bins[index] ?? 0.5) + 1;
        }
        const total = bins.reduce((sum, value) => sum + value, 0);
        pieces.push(...bins.map((value) => Math.sqrt(value / total)));
    }
    const lastDigits = Array(10).fill(0.5);
    for (const value of numbers) {
        const d = value % 10;
        lastDigits[d] = (lastDigits[d] ?? 0.5) + 1;
    }
    const lastTotal = lastDigits.reduce((sum, value) => sum + value, 0);
    pieces.push(...lastDigits.map((value) => Math.sqrt(value / lastTotal)));
    return pieces;
}
export function anomalousSamples(texts) {
    return texts.flatMap((text, index) => {
        const numbers = parseNumbers(text);
        return numbers.length > 0 && Math.min(...numbers) >= ANOMALOUS_MINIMUM ? [index] : [];
    });
}
