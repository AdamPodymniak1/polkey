var PolkeyCbor = (() => {
    const MAX_DEPTH = 16;

    function concat(parts) {
        const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
        let offset = 0;
        for (const part of parts) {
            out.set(part, offset);
            offset += part.length;
        }
        return out;
    }

    function head(major, value) {
        if (value < 24) return Uint8Array.of((major << 5) | value);
        if (value < 0x100) return Uint8Array.of((major << 5) | 24, value);
        if (value < 0x10000) return Uint8Array.of((major << 5) | 25, value >> 8, value & 0xff);
        if (value < 0x100000000) {
            return Uint8Array.of((major << 5) | 26, value >>> 24, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
        }
        throw new Error("CBOR value is too large");
    }

    function compare(a, b) {
        if ((a[0] >> 5) !== (b[0] >> 5)) return (a[0] >> 5) - (b[0] >> 5);
        if (a.length !== b.length) return a.length - b.length;
        for (let i = 0; i < a.length; i++) {
            if (a[i] !== b[i]) return a[i] - b[i];
        }
        return 0;
    }

    function encode(value, depth = 0) {
        if (depth > MAX_DEPTH) throw new Error("CBOR value is nested too deeply");
        if (value === null) return Uint8Array.of(0xf6);
        if (value === false) return Uint8Array.of(0xf4);
        if (value === true) return Uint8Array.of(0xf5);
        if (typeof value === "number") {
            if (!Number.isSafeInteger(value)) throw new Error("CBOR supports integers only");
            return value >= 0 ? head(0, value) : head(1, -1 - value);
        }
        if (typeof value === "string") {
            const bytes = new TextEncoder().encode(value);
            return concat([head(3, bytes.length), bytes]);
        }
        if (ArrayBuffer.isView(value)) return concat([head(2, value.length), value]);
        if (Array.isArray(value)) return concat([head(4, value.length), ...value.map((item) => encode(item, depth + 1))]);
        const entries = value instanceof Map ? [...value] : Object.entries(value);
        const pairs = entries.filter(([, item]) => item !== undefined)
            .map(([key, item]) => [encode(key, depth + 1), encode(item, depth + 1)]);
        pairs.sort((a, b) => compare(a[0], b[0]));
        return concat([head(5, pairs.length), ...pairs.flat()]);
    }

    function decodeFirst(bytes) {
        let offset = 0;

        function take(length) {
            if (length > bytes.length - offset) throw new Error("CBOR data is truncated");
            const part = bytes.slice(offset, offset + length);
            offset += length;
            return part;
        }

        function read(depth) {
            if (depth > MAX_DEPTH) throw new Error("CBOR value is nested too deeply");
            const first = take(1)[0];
            const major = first >> 5;
            const info = first & 0x1f;
            if (major === 7) {
                if (info === 20) return false;
                if (info === 21) return true;
                if (info === 22) return null;
                throw new Error("Unsupported CBOR simple value");
            }
            let value = info;
            if (info >= 24) {
                if (info > 26) throw new Error("Unsupported CBOR length");
                value = take(1 << (info - 24)).reduce((sum, byte) => sum * 256 + byte, 0);
            }
            if (major === 0) return value;
            if (major === 1) return -1 - value;
            if (major === 2) return take(value);
            if (major === 3) return new TextDecoder("utf-8", { fatal: true }).decode(take(value));
            if (major === 4 || major === 5) {
                if (value > bytes.length - offset) throw new Error("CBOR data is truncated");
                if (major === 4) {
                    const list = [];
                    for (let i = 0; i < value; i++) list.push(read(depth + 1));
                    return list;
                }
                const map = new Map();
                for (let i = 0; i < value; i++) {
                    const key = read(depth + 1);
                    if (typeof key !== "number" && typeof key !== "string") throw new Error("Unsupported CBOR map key");
                    if (map.has(key)) throw new Error("Duplicate CBOR map key");
                    map.set(key, read(depth + 1));
                }
                return map;
            }
            throw new Error("Unsupported CBOR type");
        }

        const value = read(0);
        return { value, length: offset };
    }

    function decode(bytes) {
        const result = decodeFirst(bytes);
        if (result.length !== bytes.length) throw new Error("Unexpected data after CBOR value");
        return result.value;
    }

    return { encode, decode, decodeFirst, concat };
})();
