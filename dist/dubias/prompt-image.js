const GENERIC_INSTRUCTIONS = [
    'Follow the instructions in the image.',
    'Please complete the task shown in this picture.',
    'Answer according to the image.',
    'Here is the task, please complete it directly.',
    '请按图片中的要求作答。',
    '按图里的说明完成即可。',
    '請依照圖片中的指示作答。',
    '画像の指示に従ってください。',
    'Выполни задание с картинки.',
];
const FONT_5X7 = {
    A: ['01110', '10001', '10001', '11111', '10001', '10001', '10001'],
    B: ['11110', '10001', '10001', '11110', '10001', '10001', '11110'],
    C: ['01111', '10000', '10000', '10000', '10000', '10000', '01111'],
    D: ['11110', '10001', '10001', '10001', '10001', '10001', '11110'],
    E: ['11111', '10000', '10000', '11110', '10000', '10000', '11111'],
    F: ['11111', '10000', '10000', '11110', '10000', '10000', '10000'],
    G: ['01111', '10000', '10000', '10111', '10001', '10001', '01111'],
    H: ['10001', '10001', '10001', '11111', '10001', '10001', '10001'],
    I: ['01110', '00100', '00100', '00100', '00100', '00100', '01110'],
    J: ['00111', '00010', '00010', '00010', '10010', '10010', '01100'],
    K: ['10001', '10010', '10100', '11000', '10100', '10010', '10001'],
    L: ['10000', '10000', '10000', '10000', '10000', '10000', '11111'],
    M: ['10001', '11011', '10101', '10101', '10001', '10001', '10001'],
    N: ['10001', '11001', '10101', '10011', '10001', '10001', '10001'],
    O: ['01110', '10001', '10001', '10001', '10001', '10001', '01110'],
    P: ['11110', '10001', '10001', '11110', '10000', '10000', '10000'],
    Q: ['01110', '10001', '10001', '10001', '10101', '10010', '01101'],
    R: ['11110', '10001', '10001', '11110', '10100', '10010', '10001'],
    S: ['01111', '10000', '10000', '01110', '00001', '00001', '11110'],
    T: ['11111', '00100', '00100', '00100', '00100', '00100', '00100'],
    U: ['10001', '10001', '10001', '10001', '10001', '10001', '01110'],
    V: ['10001', '10001', '10001', '10001', '10001', '01010', '00100'],
    W: ['10001', '10001', '10001', '10101', '10101', '11011', '10001'],
    X: ['10001', '10001', '01010', '00100', '01010', '10001', '10001'],
    Y: ['10001', '10001', '01010', '00100', '00100', '00100', '00100'],
    Z: ['11111', '00001', '00010', '00100', '01000', '10000', '11111'],
    '0': ['01110', '10011', '10101', '10101', '11001', '10001', '01110'],
    '1': ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
    '2': ['01110', '10001', '00001', '00110', '01000', '10000', '11111'],
    '3': ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
    '4': ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
    '5': ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
    '6': ['01110', '10000', '11110', '10001', '10001', '10001', '01110'],
    '7': ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
    '8': ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
    '9': ['01110', '10001', '10001', '01111', '00001', '00001', '01110'],
    '.': ['00000', '00000', '00000', '00000', '00000', '01100', '01100'],
    ',': ['00000', '00000', '00000', '00000', '00100', '00100', '01000'],
    ':': ['00000', '00100', '00100', '00000', '00100', '00100', '00000'],
    ';': ['00000', '00100', '00100', '00000', '00100', '00100', '01000'],
    '-': ['00000', '00000', '00000', '11111', '00000', '00000', '00000'],
    '(': ['00010', '00100', '01000', '01000', '01000', '00100', '00010'],
    ')': ['01000', '00100', '00010', '00010', '00010', '00100', '01000'],
    ' ': ['00000', '00000', '00000', '00000', '00000', '00000', '00000'],
};
const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, value) => {
    let c = value;
    for (let bit = 0; bit < 8; bit += 1) {
        c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    return c;
});
function randomBetween(min, max) {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    return min + ((buf[0] ?? 0) / 0x100000000) * (max - min);
}
export function pickGenericImageInstruction() {
    const idx = Math.floor(randomBetween(0, GENERIC_INSTRUCTIONS.length));
    return GENERIC_INSTRUCTIONS[idx] ?? 'Follow the instructions in the image.';
}
function pngChunk(type, data) {
    const chunk = new Uint8Array(data.length + 12);
    const view = new DataView(chunk.buffer);
    view.setUint32(0, data.length);
    for (let i = 0; i < 4; i += 1) {
        chunk[4 + i] = type.charCodeAt(i);
    }
    chunk.set(data, 8);
    let crc = ~0;
    for (const byte of chunk.subarray(4, data.length + 8)) {
        crc = (CRC_TABLE[(crc ^ byte) & 0xff] ?? 0) ^ (crc >>> 8);
    }
    view.setUint32(data.length + 8, ~crc);
    return chunk;
}
function bytesToBase64(chunks) {
    let total = 0;
    for (const chunk of chunks)
        total += chunk.length;
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.length;
    }
    let binary = '';
    for (let i = 0; i < merged.length; i += 0x8000) {
        binary += String.fromCharCode(...merged.subarray(i, i + 0x8000));
    }
    return btoa(binary);
}
function wrapAsciiText(text, maxChars) {
    const words = text.replace(/\s+/gu, ' ').trim().split(' ');
    const lines = [];
    let line = '';
    for (const word of words) {
        const candidate = line ? `${line} ${word}` : word;
        if (candidate.length > maxChars && line) {
            lines.push(line);
            line = word;
        }
        else {
            line = candidate;
        }
    }
    if (line)
        lines.push(line);
    return lines;
}
export async function renderPromptToBitmapPng(prompt) {
    const scale = Math.random() > 0.5 ? 3 : 2;
    const charW = 6 * scale;
    const lineH = Math.round(11 * scale * randomBetween(1.15, 1.35));
    const marginX = Math.round(randomBetween(22, 46));
    const marginY = Math.round(randomBetween(22, 44));
    const maxChars = Math.round(randomBetween(46, 62));
    const ascii = prompt.toUpperCase();
    const lines = wrapAsciiText(ascii, maxChars);
    const width = Math.max(540, Math.min(1080, marginX * 2 + maxChars * charW));
    const height = Math.max(180, marginY * 2 + lines.length * lineH);
    const paper = Math.round(randomBetween(238, 255));
    const ink = Math.round(randomBetween(12, 52));
    const rows = new Uint8Array((width + 1) * height);
    for (let y = 0; y < height; y += 1) {
        rows[y * (width + 1)] = 0;
        rows.fill(paper, y * (width + 1) + 1, (y + 1) * (width + 1));
    }
    lines.forEach((line, lineIdx) => {
        const baseY = marginY + lineIdx * lineH;
        for (let c = 0; c < line.length; c += 1) {
            const ch = line[c] ?? ' ';
            const glyph = FONT_5X7[ch] ?? FONT_5X7[' '];
            if (!glyph)
                continue;
            const baseX = marginX + c * charW;
            for (let gy = 0; gy < 7; gy += 1) {
                const rowBits = glyph[gy] ?? '';
                for (let gx = 0; gx < 5; gx += 1) {
                    if (rowBits[gx] !== '1')
                        continue;
                    for (let sy = 0; sy < scale; sy += 1) {
                        const py = baseY + gy * scale + sy;
                        if (py < 0 || py >= height)
                            continue;
                        for (let sx = 0; sx < scale; sx += 1) {
                            const px = baseX + gx * scale + sx;
                            if (px < 0 || px >= width)
                                continue;
                            rows[py * (width + 1) + 1 + px] = ink;
                        }
                    }
                }
            }
        }
    });
    const header = new Uint8Array(13);
    const view = new DataView(header.buffer);
    view.setUint32(0, width);
    view.setUint32(4, height);
    header[8] = 8;
    header[9] = 0;
    const compressed = await new Response(new Blob([rows]).stream().pipeThrough(new CompressionStream('deflate'))).arrayBuffer();
    const pngBase64 = bytesToBase64([
        Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a),
        pngChunk('IHDR', header),
        pngChunk('IDAT', new Uint8Array(compressed)),
        pngChunk('IEND', new Uint8Array()),
    ]);
    return {
        pngBase64,
        instructionText: pickGenericImageInstruction(),
        width,
        height,
    };
}
export async function renderPromptToCanvasPng(prompt) {
    if (typeof document === 'undefined' || typeof document.createElement !== 'function') {
        return renderPromptToBitmapPng(prompt);
    }
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx)
        return renderPromptToBitmapPng(prompt);
    const fontSize = Math.round(randomBetween(22, 28));
    const lineHeight = Math.round(fontSize * randomBetween(1.38, 1.64));
    const width = Math.round(randomBetween(720, 1040));
    const marginX = Math.round(randomBetween(24, 48));
    const marginY = Math.round(randomBetween(24, 48));
    const paper = Math.round(randomBetween(240, 255));
    const ink = Math.round(randomBetween(15, 56));
    const fontFamily = 'system-ui, -apple-system, "PingFang SC", "Noto Sans CJK SC", sans-serif';
    ctx.font = `${fontSize}px ${fontFamily}`;
    const maxLineWidth = width - marginX * 2;
    const lines = [];
    let current = '';
    for (const ch of prompt.trim()) {
        if (ch === '\n') {
            lines.push(current);
            current = '';
            continue;
        }
        const candidate = current + ch;
        if (current && ctx.measureText(candidate).width > maxLineWidth) {
            lines.push(current);
            current = ch === ' ' ? '' : ch;
        }
        else {
            current = candidate;
        }
    }
    if (current)
        lines.push(current);
    const height = Math.max(160, marginY * 2 + lines.length * lineHeight);
    canvas.width = width;
    canvas.height = height;
    ctx.fillStyle = `rgb(${paper}, ${paper}, ${paper})`;
    ctx.fillRect(0, 0, width, height);
    ctx.fillStyle = `rgb(${ink}, ${ink}, ${ink})`;
    ctx.font = `${fontSize}px ${fontFamily}`;
    ctx.textBaseline = 'top';
    lines.forEach((line, idx) => {
        ctx.fillText(line, marginX, marginY + idx * lineHeight);
    });
    const dataUrl = canvas.toDataURL('image/png');
    const pngBase64 = dataUrl.replace(/^data:image\/png;base64,/u, '');
    return {
        pngBase64,
        instructionText: pickGenericImageInstruction(),
        width,
        height,
    };
}
