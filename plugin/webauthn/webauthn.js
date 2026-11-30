var PolkeyWebAuthn = (() => {
    const ML_DSA_OIDS = { [-48]: 0x11, [-49]: 0x12, [-50]: 0x13 };

    function toBase64Url(bytes) {
        let binary = "";
        for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }

    function fromBase64Url(text) {
        if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) throw new TypeError("Invalid base64url value");
        const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
        return Uint8Array.from(binary, (character) => character.charCodeAt(0));
    }

    function clientData(type, challenge, origin) {
        return new TextEncoder().encode(JSON.stringify({ type, challenge: toBase64Url(challenge), origin, crossOrigin: false }));
    }

    function derLength(length) {
        if (length < 0x80) return Uint8Array.of(length);
        if (length < 0x100) return Uint8Array.of(0x81, length);
        return Uint8Array.of(0x82, length >> 8, length & 0xff);
    }

    function der(tag, ...parts) {
        const body = PolkeyCbor.concat(parts);
        return PolkeyCbor.concat([Uint8Array.of(tag), derLength(body.length), body]);
    }

    function derInteger(bytes) {
        let start = 0;
        while (start < bytes.length - 1 && bytes[start] === 0) start++;
        const trimmed = bytes.slice(start);
        return trimmed[0] & 0x80 ? der(0x02, Uint8Array.of(0), trimmed) : der(0x02, trimmed);
    }

    function bitString(bytes) {
        return der(0x03, Uint8Array.of(0), bytes);
    }

    function subjectPublicKeyInfo(cose) {
        const algorithm = cose.get(3);
        const oid = (...bytes) => der(0x06, Uint8Array.from(bytes));
        if (algorithm === -7) {
            const point = PolkeyCbor.concat([Uint8Array.of(4), cose.get(-2), cose.get(-3)]);
            return der(0x30, der(0x30, oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01),
                oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07)), bitString(point));
        }
        if (algorithm === -8) return der(0x30, der(0x30, oid(0x2b, 0x65, 0x70)), bitString(cose.get(-2)));
        if (algorithm === -257) {
            const key = der(0x30, derInteger(cose.get(-1)), derInteger(cose.get(-2)));
            return der(0x30, der(0x30, oid(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01), der(0x05)), bitString(key));
        }
        if (algorithm in ML_DSA_OIDS) {
            return der(0x30, der(0x30, oid(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, ML_DSA_OIDS[algorithm])),
                bitString(cose.get(-1)));
        }
        return null;
    }

    function parseAuthData(authData) {
        if (!authData || authData.length < 37) throw new Error("Authenticator data is too short");
        const parsed = {
            rpIdHash: authData.slice(0, 32),
            flags: authData[32],
            credentialId: null,
            publicKey: null,
            extensions: new Map()
        };
        let offset = 37;
        if (parsed.flags & 0x40) {
            const length = (authData[53] << 8) | authData[54];
            if (authData.length < 55 + length) throw new Error("Authenticator data is truncated");
            parsed.credentialId = authData.slice(55, 55 + length);
            const key = PolkeyCbor.decodeFirst(authData.slice(55 + length));
            parsed.publicKey = key.value;
            offset = 55 + length + key.length;
        }
        if (parsed.flags & 0x80) parsed.extensions = PolkeyCbor.decode(authData.slice(offset));
        return parsed;
    }

    function attestationObject(response, keepStatement) {
        const authData = response.get(2);
        return PolkeyCbor.encode({
            fmt: keepStatement ? response.get(1) : "none",
            attStmt: keepStatement ? response.get(3) : new Map(),
            authData
        });
    }

    function bytes(value, name) {
        try {
            return fromBase64Url(value);
        } catch (error) {
            throw new TypeError(`Invalid ${name}`);
        }
    }

    function descriptors(list, name) {
        if (list === undefined) return [];
        if (!Array.isArray(list)) throw new TypeError(`Invalid ${name}`);
        return list.filter((entry) => entry && entry.type === "public-key").map((entry) => bytes(entry.id, name));
    }

    function creationOptions(options) {
        if (!options || typeof options !== "object") throw new TypeError("Missing options");
        const user = options.user || {};
        const userId = bytes(user.id, "user id");
        if (userId.length < 1 || userId.length > 64) throw new TypeError("The user id must be 1 to 64 bytes long");
        if (typeof user.name !== "string") throw new TypeError("Missing user name");
        const rp = options.rp || {};
        const selection = options.authenticatorSelection || {};
        const residentKey = selection.residentKey || (selection.requireResidentKey ? "required" : "discouraged");
        let parameters = Array.isArray(options.pubKeyCredParams) ? options.pubKeyCredParams : [];
        if (parameters.length === 0) parameters = [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }];
        return {
            challenge: bytes(options.challenge, "challenge"),
            rpId: rp.id,
            rpName: typeof rp.name === "string" ? rp.name : "",
            userId,
            userName: user.name,
            displayName: typeof user.displayName === "string" ? user.displayName : user.name,
            algorithms: parameters.filter((entry) => entry && entry.type === "public-key" && Number.isInteger(entry.alg))
                .map((entry) => entry.alg),
            exclude: descriptors(options.excludeCredentials, "excluded credential"),
            attachment: selection.authenticatorAttachment,
            residentKey,
            userVerification: selection.userVerification || "preferred",
            attestation: options.attestation || "none",
            extensions: options.extensions || {}
        };
    }

    function requestOptions(options) {
        if (!options || typeof options !== "object") throw new TypeError("Missing options");
        return {
            challenge: bytes(options.challenge, "challenge"),
            rpId: options.rpId,
            allow: descriptors(options.allowCredentials, "allowed credential"),
            userVerification: options.userVerification || "preferred",
            extensions: options.extensions || {}
        };
    }

    return { toBase64Url, fromBase64Url, clientData, subjectPublicKeyInfo, parseAuthData, attestationObject,
        creationOptions, requestOptions };
})();
