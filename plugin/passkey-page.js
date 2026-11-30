(() => {
    const credentials = navigator.credentials;
    if (!credentials || !window.PublicKeyCredential || window.__polkeyPasskeys) return;
    Object.defineProperty(window, "__polkeyPasskeys", { value: true });

    const original = { create: credentials.create, get: credentials.get };
    const waiting = new Map();

    function encode(source) {
        const bytes = ArrayBuffer.isView(source)
            ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
            : new Uint8Array(source);
        if (!(source instanceof ArrayBuffer) && !ArrayBuffer.isView(source)) throw new TypeError("Expected a buffer");
        let binary = "";
        for (const byte of bytes) binary += String.fromCharCode(byte);
        return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }

    function decode(text) {
        const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
        return Uint8Array.from(binary, (character) => character.charCodeAt(0)).buffer;
    }

    function descriptors(list) {
        if (list === undefined) return undefined;
        return Array.from(list, (entry) => ({ type: entry.type, id: encode(entry.id) }));
    }

    function evaluation(value) {
        if (!value) return undefined;
        const result = { first: encode(value.first) };
        if (value.second !== undefined) result.second = encode(value.second);
        return result;
    }

    function extensions(source) {
        if (!source) return {};
        const result = {};
        for (const name of ["credProps", "credentialProtectionPolicy", "enforceCredentialProtectionPolicy", "hmacCreateSecret"]) {
            if (source[name] !== undefined) result[name] = source[name];
        }
        if (source.prf) {
            result.prf = {};
            if (source.prf.eval) result.prf.eval = evaluation(source.prf.eval);
            if (source.prf.evalByCredential) {
                result.prf.evalByCredential = {};
                for (const [id, value] of Object.entries(source.prf.evalByCredential)) {
                    result.prf.evalByCredential[id] = evaluation(value);
                }
            }
        }
        return result;
    }

    function serialise(kind, source) {
        const common = { challenge: encode(source.challenge), extensions: extensions(source.extensions) };
        if (kind === "get") {
            return Object.assign(common, {
                rpId: source.rpId,
                allowCredentials: descriptors(source.allowCredentials),
                userVerification: source.userVerification
            });
        }
        const selection = source.authenticatorSelection;
        return Object.assign(common, {
            rp: { id: source.rp.id, name: source.rp.name },
            user: { id: encode(source.user.id), name: source.user.name, displayName: source.user.displayName },
            pubKeyCredParams: Array.from(source.pubKeyCredParams || [], (entry) => ({ type: entry.type, alg: entry.alg })),
            excludeCredentials: descriptors(source.excludeCredentials),
            authenticatorSelection: selection ? {
                authenticatorAttachment: selection.authenticatorAttachment,
                residentKey: selection.residentKey,
                requireResidentKey: selection.requireResidentKey,
                userVerification: selection.userVerification
            } : undefined,
            attestation: source.attestation
        });
    }

    function define(target, values) {
        for (const [name, value] of Object.entries(values)) {
            Object.defineProperty(target, name, { value, enumerable: true, configurable: true });
        }
        return target;
    }

    function extensionResults(raw) {
        const result = JSON.parse(JSON.stringify(raw || {}));
        if (result.prf && result.prf.results) {
            for (const name of Object.keys(result.prf.results)) result.prf.results[name] = decode(result.prf.results[name]);
        }
        return result;
    }

    function build(kind, data) {
        let response;
        let json;
        if (kind === "create") {
            response = define(Object.create(window.AuthenticatorAttestationResponse.prototype), {
                clientDataJSON: decode(data.response.clientDataJSON),
                attestationObject: decode(data.response.attestationObject),
                getAuthenticatorData: () => decode(data.response.authenticatorData),
                getPublicKey: () => data.response.publicKey ? decode(data.response.publicKey) : null,
                getPublicKeyAlgorithm: () => data.response.publicKeyAlgorithm,
                getTransports: () => data.response.transports.slice()
            });
            json = {
                clientDataJSON: data.response.clientDataJSON,
                attestationObject: data.response.attestationObject,
                authenticatorData: data.response.authenticatorData,
                publicKey: data.response.publicKey || undefined,
                publicKeyAlgorithm: data.response.publicKeyAlgorithm,
                transports: data.response.transports.slice()
            };
        } else {
            response = define(Object.create(window.AuthenticatorAssertionResponse.prototype), {
                clientDataJSON: decode(data.response.clientDataJSON),
                authenticatorData: decode(data.response.authenticatorData),
                signature: decode(data.response.signature),
                userHandle: data.response.userHandle ? decode(data.response.userHandle) : null
            });
            json = {
                clientDataJSON: data.response.clientDataJSON,
                authenticatorData: data.response.authenticatorData,
                signature: data.response.signature,
                userHandle: data.response.userHandle || undefined
            };
        }
        return define(Object.create(window.PublicKeyCredential.prototype), {
            id: data.id,
            rawId: decode(data.id),
            type: "public-key",
            authenticatorAttachment: "cross-platform",
            response,
            getClientExtensionResults: () => extensionResults(data.clientExtensionResults),
            toJSON: () => ({
                id: data.id,
                rawId: data.id,
                type: "public-key",
                authenticatorAttachment: "cross-platform",
                response: json,
                clientExtensionResults: JSON.parse(JSON.stringify(data.clientExtensionResults || {}))
            })
        });
    }

    function ask(kind, options, signal) {
        return new Promise((resolve, reject) => {
            const id = crypto.randomUUID();
            const abort = () => {
                waiting.delete(id);
                window.postMessage({ polkey: "abort", id }, window.location.origin);
                reject(signal.reason || new DOMException("The operation was aborted.", "AbortError"));
            };
            if (signal) {
                if (signal.aborted) return abort();
                signal.addEventListener("abort", abort, { once: true });
            }
            waiting.set(id, (reply) => {
                if (signal) signal.removeEventListener("abort", abort);
                resolve(reply);
            });
            window.postMessage({ polkey: "request", id, kind, options }, window.location.origin);
        });
    }

    window.addEventListener("message", (event) => {
        if (event.source !== window || !event.data || event.data.polkey !== "reply") return;
        const done = waiting.get(event.data.id);
        if (!done) return;
        waiting.delete(event.data.id);
        done(event.data.reply);
    });

    async function handle(kind, options) {
        let serialised;
        try {
            if (!window.isSecureContext) throw new TypeError("Insecure context");
            serialised = serialise(kind, options.publicKey);
        } catch (error) {
            return original[kind].call(credentials, options);
        }
        const reply = await ask(kind, serialised, options.signal);
        if (!reply || reply.action === "fallback") return original[kind].call(credentials, options);
        if (reply.error) {
            if (reply.error.name === "TypeError") throw new TypeError(reply.error.message);
            throw new DOMException(reply.error.message, reply.error.name);
        }
        return build(kind, reply.result);
    }

    for (const kind of ["create", "get"]) {
        Object.defineProperty(credentials, kind, {
            configurable: true,
            writable: true,
            value: function (options) {
                if (!options || !options.publicKey || options.mediation === "conditional") {
                    return original[kind].call(credentials, options);
                }
                return handle(kind, options);
            }
        });
    }
})();
