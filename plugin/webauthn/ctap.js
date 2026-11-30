var PolkeyCtap = (() => {
    const PIN_PROTOCOL = 1;
    const PERMISSION_REGISTER = 0x01;
    const PERMISSION_ASSERT = 0x02;

    class CtapError extends Error {
        constructor(code) {
            super(`The key answered with error 0x${code.toString(16).padStart(2, "0")}`);
            this.name = "CtapError";
            this.code = code;
        }
    }

    async function sha256(bytes) {
        return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    }

    async function hmac(keyBytes, data) {
        const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
        return new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
    }

    async function aesKey(secret) {
        return crypto.subtle.importKey("raw", secret, { name: "AES-CBC" }, false, ["encrypt", "decrypt"]);
    }

    async function encryptBlocks(key, data) {
        if (data.length === 0 || data.length % 16) throw new Error("Data is not a whole number of blocks");
        const out = await crypto.subtle.encrypt({ name: "AES-CBC", iv: new Uint8Array(16) }, key, data);
        return new Uint8Array(out).slice(0, data.length);
    }

    async function decryptBlocks(key, data) {
        if (data.length === 0 || data.length % 16) throw new Error("Data is not a whole number of blocks");
        const padding = await crypto.subtle.encrypt({ name: "AES-CBC", iv: data.slice(data.length - 16) }, key, new Uint8Array(0));
        const joined = PolkeyCbor.concat([data, new Uint8Array(padding)]);
        return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv: new Uint8Array(16) }, key, joined));
    }

    function create(transport) {
        let cachedInfo = null;

        async function command(code, parameters, signal) {
            const request = parameters === undefined
                ? Uint8Array.of(code)
                : PolkeyCbor.concat([Uint8Array.of(code), PolkeyCbor.encode(parameters)]);
            const response = await transport(request, signal);
            if (!response || response.length === 0) throw new Error("Empty answer from the key");
            if (response[0] !== 0) throw new CtapError(response[0]);
            return response.length === 1 ? new Map() : PolkeyCbor.decode(response.slice(1));
        }

        async function getInfo() {
            if (cachedInfo) return cachedInfo;
            const info = await command(0x04);
            const options = info.get(4) || new Map();
            cachedInfo = {
                aaguid: info.get(3),
                options: Object.fromEntries(options),
                maxCredentialCount: info.get(7) || 1,
                maxCredentialIdLength: info.get(8) || 1023,
                transports: info.get(9) || ["usb"],
                algorithms: (info.get(10) || []).map((entry) => entry.get("alg")),
                forcePinChange: info.get(12) === true,
                extensions: info.get(2) || []
            };
            return cachedInfo;
        }

        async function keyAgreement() {
            const reply = await command(0x06, new Map([[1, PIN_PROTOCOL], [2, 2]]));
            const peer = reply.get(1);
            const point = PolkeyCbor.concat([Uint8Array.of(4), peer.get(-2), peer.get(-3)]);
            const peerKey = await crypto.subtle.importKey("raw", point, { name: "ECDH", namedCurve: "P-256" }, false, []);
            const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
            const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: peerKey }, pair.privateKey, 256));
            const secret = await sha256(shared);
            const own = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
            const cose = new Map([[1, 2], [3, -25], [-1, 1], [-2, own.slice(1, 33)], [-3, own.slice(33, 65)]]);
            return { cose, secret, key: await aesKey(secret) };
        }

        async function pinRetries() {
            return (await command(0x06, new Map([[1, PIN_PROTOCOL], [2, 1]]))).get(3);
        }

        async function pinToken(pin, permissions, rpId) {
            const info = await getInfo();
            const agreement = await keyAgreement();
            const hash = (await sha256(new TextEncoder().encode(pin.normalize("NFC")))).slice(0, 16);
            const encrypted = await encryptBlocks(agreement.key, hash);
            const scoped = info.options.pinUvAuthToken === true;
            const parameters = new Map([[1, PIN_PROTOCOL], [2, scoped ? 9 : 5], [3, agreement.cose], [6, encrypted]]);
            if (scoped) {
                parameters.set(9, permissions);
                parameters.set(10, rpId);
            }
            const reply = await command(0x06, parameters);
            return decryptBlocks(agreement.key, reply.get(2));
        }

        async function uvToken(permissions, rpId) {
            const agreement = await keyAgreement();
            const reply = await command(0x06, new Map([[1, PIN_PROTOCOL], [2, 6], [3, agreement.cose],
                [9, permissions], [10, rpId]]));
            return decryptBlocks(agreement.key, reply.get(2));
        }

        async function authenticate(token, clientDataHash) {
            return (await hmac(token, clientDataHash)).slice(0, 16);
        }

        async function hmacSecretInput(salts) {
            const agreement = await keyAgreement();
            const encrypted = await encryptBlocks(agreement.key, PolkeyCbor.concat(salts));
            const tag = (await hmac(agreement.secret, encrypted)).slice(0, 16);
            return {
                input: new Map([[1, agreement.cose], [2, encrypted], [3, tag]]),
                decrypt: (output) => decryptBlocks(agreement.key, output)
            };
        }

        return { command, getInfo, pinRetries, pinToken, uvToken, authenticate, hmacSecretInput };
    }

    return { create, CtapError, sha256, PERMISSION_REGISTER, PERMISSION_ASSERT, PIN_PROTOCOL };
})();
