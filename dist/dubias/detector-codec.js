export function decodeDetector(data) {
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const headerLength = view.getUint32(0, true);
    const start = Math.ceil((4 + headerLength) / 4) * 4;
    const count = (data.length - start) / 4;
    const raw = new Uint8Array(count * 4);
    for (let i = 0; i < count; i += 1) {
        for (let b = 0; b < 4; b += 1) {
            raw[i * 4 + b] = data[start + b * count + i] ?? 0;
        }
    }
    const little = new DataView(raw.buffer);
    const floats = new Float32Array(count);
    for (let i = 0; i < count; i += 1) {
        floats[i] = little.getFloat32(i * 4, true);
    }
    const headerJson = new TextDecoder().decode(data.subarray(4, 4 + headerLength));
    return JSON.parse(headerJson, (_, value) => {
        if (value &&
            typeof value === 'object' &&
            '$f32' in value &&
            'n' in value &&
            typeof value.$f32 === 'number' &&
            typeof value.n === 'number') {
            const ref = value;
            return Array.from(floats.subarray(ref.$f32, ref.$f32 + ref.n));
        }
        return value;
    });
}
export async function gunzipBytes(compressed) {
    const isGzip = compressed.length >= 2 && compressed[0] === 0x1f && compressed[1] === 0x8b;
    if (!isGzip)
        return compressed;
    const stream = new Blob([compressed])
        .stream()
        .pipeThrough(new DecompressionStream('gzip'));
    const buffer = await new Response(stream).arrayBuffer();
    return new Uint8Array(buffer);
}
export async function sha256Hex(bytes) {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}
export async function decodeCompressedDetector(compressed, expectedSha256) {
    const raw = await gunzipBytes(compressed);
    const actualSha256 = await sha256Hex(raw);
    if (expectedSha256 && actualSha256 !== expectedSha256) {
        throw new Error(`Dubias detector SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha256}`);
    }
    return { detector: decodeDetector(raw), sha256: actualSha256 };
}
