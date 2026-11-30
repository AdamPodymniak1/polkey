var PolkeyProvider = (() => {
    const CRED_PROTECT = { userVerificationOptional: 1, userVerificationOptionalWithCredentialIDList: 2, userVerificationRequired: 3 };
    const FORCED_RESIDENT = [-257, -48, -49, -50];

    class ProviderError extends Error {
        constructor(name, message) {
            super(message);
            this.name = name;
        }
    }

    function translate(error) {
        if (error instanceof ProviderError || error instanceof TypeError) return error;
        if (error && error.name === "AbortError") return new ProviderError("AbortError", "The operation was cancelled");
        if (!(error instanceof PolkeyCtap.CtapError)) return new ProviderError("NotAllowedError", error.message || String(error));
        const messages = {
            0x19: ["InvalidStateError", "This key is already registered for the account"],
            0x26: ["NotSupportedError", "The key supports none of the requested algorithms"],
            0x27: ["NotAllowedError", "Another operation on the key cancelled this one"],
            0x28: ["NotAllowedError", "The key has no room for more passkeys"],
            0x2d: ["NotAllowedError", "The operation was cancelled"],
            0x2e: ["NotAllowedError", "The key holds no passkey for this site"],
            0x2f: ["NotAllowedError", "The key was not touched in time"],
            0x30: ["NotAllowedError", "The key refused the operation"],
            0x32: ["NotAllowedError", "The PIN is blocked"],
            0x34: ["NotAllowedError", "Too many wrong PINs; reconnect the power of the key"],
            0x37: ["NotAllowedError", "Change the PIN of the key first"],
            0x3a: ["NotAllowedError", "The key was not touched in time"],
            0x3c: ["NotAllowedError", "Fingerprint verification is blocked; use the PIN"]
        };
        const known = messages[error.code];
        return known ? new ProviderError(known[0], known[1]) : new ProviderError("NotAllowedError", error.message);
    }

    async function pinAuthorisation(client, permission, rpId, clientDataHash, ui) {
        for (;;) {
            const retries = await client.pinRetries();
            if (retries === 0) throw new ProviderError("NotAllowedError", "The PIN is blocked");
            const pin = await ui.askPin(retries);
            if (pin === null) throw new ProviderError("NotAllowedError", "The PIN was not entered");
            try {
                const token = await client.pinToken(pin, permission, rpId);
                return { param: await client.authenticate(token, clientDataHash) };
            } catch (error) {
                if (!(error instanceof PolkeyCtap.CtapError) || error.code !== 0x31) throw error;
                ui.notice("Wrong PIN");
            }
        }
    }

    async function authorise(client, info, requirement, permission, rpId, clientDataHash, ui, usePin) {
        const pinSet = info.options.clientPin === true;
        const fingerReady = info.options.uv === true;
        const needed = requirement !== "discouraged" || (permission === PolkeyCtap.PERMISSION_REGISTER && pinSet);
        if (!needed) return {};
        if (info.forcePinChange) throw new ProviderError("NotAllowedError", "Change the PIN of the key first");
        if (fingerReady && !usePin) {
            if (info.options.pinUvAuthToken !== true) return { uv: true, fingerprint: true };
            ui.notice("Touch the fingerprint sensor of the key");
            const token = await client.uvToken(permission, rpId);
            return { param: await client.authenticate(token, clientDataHash), fingerprint: true };
        }
        if (pinSet) return pinAuthorisation(client, permission, rpId, clientDataHash, ui);
        if (requirement === "required") {
            throw new ProviderError("NotAllowedError", "Set a PIN or enrol a fingerprint on the key first");
        }
        return {};
    }

    async function withVerification(client, info, requirement, permission, rpId, clientDataHash, ui, run) {
        let usedFingerprint = false;
        try {
            const auth = await authorise(client, info, requirement, permission, rpId, clientDataHash, ui, false);
            usedFingerprint = auth.fingerprint === true;
            return await run(auth);
        } catch (error) {
            const fingerprintTried = usedFingerprint || (info.options.uv === true && requirement !== "discouraged");
            const fallback = fingerprintTried && info.options.clientPin === true && error instanceof PolkeyCtap.CtapError &&
                [0x2b, 0x3c, 0x3f].includes(error.code);
            if (!fallback) throw error;
            ui.notice("Fingerprint verification is not available, enter the PIN");
            return run(await authorise(client, info, requirement, permission, rpId, clientDataHash, ui, true));
        }
    }

    function addAuthorisation(parameters, options, auth, paramKey, protocolKey) {
        if (auth.uv) options.set("uv", true);
        if (auth.param) {
            parameters.set(paramKey, auth.param);
            parameters.set(protocolKey, PolkeyCtap.PIN_PROTOCOL);
        }
    }

    function batches(info, ids) {
        const usable = ids.filter((id) => id.length > 0 && id.length <= info.maxCredentialIdLength);
        const size = Math.max(1, Math.min(info.maxCredentialCount, 8));
        const result = [];
        for (let start = 0; start < usable.length; start += size) result.push(usable.slice(start, start + size));
        return result;
    }

    function descriptorList(ids) {
        return ids.map((id) => new Map([["type", "public-key"], ["id", id]]));
    }

    async function findCredential(client, rpId, clientDataHash, groups, auth, signal) {
        for (const group of groups) {
            const parameters = new Map([[1, rpId], [2, clientDataHash], [3, descriptorList(group)]]);
            const flags = new Map([["up", false]]);
            if (auth.param) addAuthorisation(parameters, flags, auth, 6, 7);
            parameters.set(5, flags);
            try {
                const reply = await client.command(0x02, parameters, signal);
                const found = reply.get(1);
                return found ? found.get("id") : group[0];
            } catch (error) {
                if (!(error instanceof PolkeyCtap.CtapError) || error.code !== 0x2e) throw error;
            }
        }
        return null;
    }

    async function register(client, request, ui, signal) {
        const { options, rpId, origin } = request;
        if (options.attachment === "platform") throw new ProviderError("NotSupportedError", "A platform authenticator was requested");
        const clientDataJSON = PolkeyWebAuthn.clientData("webauthn.create", options.challenge, origin);
        const clientDataHash = await PolkeyCtap.sha256(clientDataJSON);
        const info = await client.getInfo();
        const algorithms = options.algorithms.filter((algorithm) => info.algorithms.includes(algorithm));
        if (algorithms.length === 0) throw new ProviderError("NotSupportedError", "The key supports none of the requested algorithms");

        const resident = options.residentKey === "required" || options.residentKey === "preferred";
        const extensions = options.extensions;
        const requested = new Map();
        const protection = CRED_PROTECT[extensions.credentialProtectionPolicy];
        if (protection) {
            if (extensions.enforceCredentialProtectionPolicy && !info.extensions.includes("credProtect")) {
                throw new ProviderError("NotAllowedError", "The key cannot enforce credential protection");
            }
            requested.set("credProtect", protection);
        }
        if (extensions.prf !== undefined || extensions.hmacCreateSecret) requested.set("hmac-secret", true);

        const groups = batches(info, options.exclude);
        const permission = PolkeyCtap.PERMISSION_REGISTER | (groups.length > 1 ? PolkeyCtap.PERMISSION_ASSERT : 0);
        const response = await withVerification(client, info, options.userVerification, permission, rpId, clientDataHash, ui, async (auth) => {
            let exclude = groups;
            if (groups.length > 1) {
                const found = await findCredential(client, rpId, clientDataHash, groups, auth, signal);
                exclude = found ? [[found]] : [];
            }
            const flags = new Map();
            if (resident) flags.set("rk", true);
            const parameters = new Map([
                [1, clientDataHash],
                [2, new Map([["id", rpId], ["name", options.rpName || rpId]])],
                [3, new Map([["id", options.userId], ["name", options.userName], ["displayName", options.displayName]])],
                [4, algorithms.map((algorithm) => new Map([["alg", algorithm], ["type", "public-key"]]))]
            ]);
            if (exclude.length) parameters.set(5, descriptorList(exclude[0]));
            if (requested.size) parameters.set(6, requested);
            addAuthorisation(parameters, flags, auth, 8, 9);
            if (flags.size) parameters.set(7, flags);
            ui.notice("Confirm on the key");
            return client.command(0x01, parameters, signal);
        });

        const authData = response.get(2);
        const parsed = PolkeyWebAuthn.parseAuthData(authData);
        if (!parsed.credentialId || !parsed.publicKey) throw new ProviderError("UnknownError", "The key returned no credential");
        const algorithm = parsed.publicKey.get(3);
        const results = {};
        if (extensions.credProps) results.credProps = { rk: resident || FORCED_RESIDENT.includes(algorithm) };
        if (extensions.prf !== undefined) results.prf = { enabled: parsed.extensions.get("hmac-secret") === true };
        if (extensions.hmacCreateSecret) results.hmacCreateSecret = parsed.extensions.get("hmac-secret") === true;
        const spki = PolkeyWebAuthn.subjectPublicKeyInfo(parsed.publicKey);
        const encode = PolkeyWebAuthn.toBase64Url;
        return {
            id: encode(parsed.credentialId),
            response: {
                clientDataJSON: encode(clientDataJSON),
                attestationObject: encode(PolkeyWebAuthn.attestationObject(response, options.attestation !== "none")),
                authenticatorData: encode(authData),
                publicKey: spki ? encode(spki) : null,
                publicKeyAlgorithm: algorithm,
                transports: [...info.transports].sort()
            },
            clientExtensionResults: results
        };
    }

    async function prfSalts(prf, credentialId) {
        if (!prf) return null;
        let evaluation = prf.eval;
        if (credentialId && prf.evalByCredential) {
            evaluation = prf.evalByCredential[PolkeyWebAuthn.toBase64Url(credentialId)] || evaluation;
        }
        if (!evaluation || !evaluation.first) return null;
        const salts = [];
        for (const value of [evaluation.first, evaluation.second]) {
            if (!value) continue;
            const prefix = PolkeyCbor.concat([new TextEncoder().encode("WebAuthn PRF"), Uint8Array.of(0)]);
            salts.push(await PolkeyCtap.sha256(PolkeyCbor.concat([prefix, PolkeyWebAuthn.fromBase64Url(value)])));
        }
        return salts;
    }

    async function assert(client, request, ui, signal) {
        const { options, rpId, origin } = request;
        const clientDataJSON = PolkeyWebAuthn.clientData("webauthn.get", options.challenge, origin);
        const clientDataHash = await PolkeyCtap.sha256(clientDataJSON);
        const info = await client.getInfo();

        const groups = batches(info, options.allow);
        if (options.allow.length > 0 && groups.length === 0) {
            throw new ProviderError("NotAllowedError", "The key holds no passkey for this site");
        }
        const prf = options.extensions.prf;
        const wantsPrf = !!(prf && (prf.eval || prf.evalByCredential));
        const requirement = wantsPrf ? "required" : options.userVerification;
        const permission = PolkeyCtap.PERMISSION_ASSERT;
        let chosen = null;
        let salts = null;
        let secretInput = null;
        const response = await withVerification(client, info, requirement, permission, rpId, clientDataHash, ui, async (auth) => {
            const perCredential = !!(prf && prf.evalByCredential);
            const single = groups.length === 1 && groups[0].length === 1;
            chosen = single ? groups[0][0] : null;
            if (groups.length > 1 || (groups.length === 1 && !single && perCredential)) {
                const search = perCredential ? groups.flat().map((id) => [id]) : groups;
                chosen = await findCredential(client, rpId, clientDataHash, search, auth, signal);
                if (!chosen) throw new ProviderError("NotAllowedError", "The key holds no passkey for this site");
            }
            const allow = chosen ? [chosen] : groups[0];
            salts = await prfSalts(prf, chosen);
            const parameters = new Map([[1, rpId], [2, clientDataHash]]);
            if (allow) parameters.set(3, descriptorList(allow));
            if (salts) {
                secretInput = await client.hmacSecretInput(salts);
                parameters.set(4, new Map([["hmac-secret", secretInput.input]]));
            }
            const flags = new Map();
            addAuthorisation(parameters, flags, auth, 6, 7);
            if (flags.size) parameters.set(5, flags);
            ui.notice("Confirm on the key");
            return client.command(0x02, parameters, signal);
        });

        const replies = [response];
        const total = response.get(5) || 1;
        for (let index = 1; index < total; index++) replies.push(await client.command(0x08, undefined, signal));
        let selected = replies[0];
        if (replies.length > 1) {
            const accounts = replies.map((reply) => {
                const user = reply.get(4);
                return {
                    name: user ? user.get("name") || "" : "",
                    displayName: user ? user.get("displayName") || "" : "",
                    id: user ? PolkeyWebAuthn.toBase64Url(user.get("id")) : ""
                };
            });
            const index = await ui.chooseAccount(accounts);
            if (index === null || !replies[index]) throw new ProviderError("NotAllowedError", "No account was chosen");
            selected = replies[index];
        }

        const authData = selected.get(2);
        const descriptor = selected.get(1);
        const credentialId = descriptor ? descriptor.get("id") : chosen;
        if (!credentialId) throw new ProviderError("UnknownError", "The key did not name the credential");
        const results = {};
        if (options.extensions.prf !== undefined) {
            const output = PolkeyWebAuthn.parseAuthData(authData).extensions.get("hmac-secret");
            if (salts && output) {
                const secret = await secretInput.decrypt(output);
                results.prf = { results: { first: PolkeyWebAuthn.toBase64Url(secret.slice(0, 32)) } };
                if (salts.length > 1) results.prf.results.second = PolkeyWebAuthn.toBase64Url(secret.slice(32, 64));
            } else {
                results.prf = {};
            }
        }
        const user = selected.get(4);
        const encode = PolkeyWebAuthn.toBase64Url;
        return {
            id: encode(credentialId),
            response: {
                clientDataJSON: encode(clientDataJSON),
                authenticatorData: encode(authData),
                signature: encode(selected.get(3)),
                userHandle: user && user.get("id") && user.get("id").length ? encode(user.get("id")) : null
            },
            clientExtensionResults: results
        };
    }

    async function run(kind, client, request, ui, signal) {
        try {
            return kind === "create" ? await register(client, request, ui, signal) : await assert(client, request, ui, signal);
        } catch (error) {
            throw translate(error);
        }
    }

    return { run, ProviderError };
})();
