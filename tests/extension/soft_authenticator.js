const nodeCrypto = require("crypto");
const { PolkeyCbor: cbor } = require("./load_provider");

const sha256 = (data) => nodeCrypto.createHash("sha256").update(data).digest();
const hmac = (key, data) => nodeCrypto.createHmac("sha256", key).update(data).digest();
const bytes = (data) => new Uint8Array(data);
const same = (a, b) => Buffer.from(a).equals(Buffer.from(b));

function aes(key, data, decrypt) {
    const cipher = (decrypt ? nodeCrypto.createDecipheriv : nodeCrypto.createCipheriv)("aes-256-cbc", key, Buffer.alloc(16));
    cipher.setAutoPadding(false);
    return Buffer.concat([cipher.update(data), cipher.final()]);
}

const fromJwk = (text) => bytes(Buffer.from(text, "base64url"));

function newKeyPair(algorithm) {
    if (algorithm === -7) {
        const pair = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
        const jwk = pair.publicKey.export({ format: "jwk" });
        return { pair, cose: new Map([[1, 2], [3, -7], [-1, 1], [-2, fromJwk(jwk.x)], [-3, fromJwk(jwk.y)]]) };
    }
    if (algorithm === -8) {
        const pair = nodeCrypto.generateKeyPairSync("ed25519");
        const jwk = pair.publicKey.export({ format: "jwk" });
        return { pair, cose: new Map([[1, 1], [3, -8], [-1, 6], [-2, fromJwk(jwk.x)]]) };
    }
    if (algorithm === -257) {
        const pair = nodeCrypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
        const jwk = pair.publicKey.export({ format: "jwk" });
        return { pair, cose: new Map([[1, 3], [3, -257], [-1, fromJwk(jwk.n)], [-2, fromJwk(jwk.e)]]) };
    }
    const name = { [-48]: "ml-dsa-44", [-49]: "ml-dsa-65", [-50]: "ml-dsa-87" }[algorithm];
    const pair = nodeCrypto.generateKeyPairSync(name);
    const spki = pair.publicKey.export({ format: "der", type: "spki" });
    const length = { [-48]: 1312, [-49]: 1952, [-50]: 2592 }[algorithm];
    return { pair, cose: new Map([[1, 7], [3, algorithm], [-1, bytes(spki.subarray(spki.length - length))]]) };
}

function sign(credential, data) {
    const digest = credential.algorithm === -7 || credential.algorithm === -257 ? "sha256" : null;
    return bytes(nodeCrypto.sign(digest, data, credential.pair.privateKey));
}

class SoftAuthenticator {
    constructor(settings = {}) {
        this.settings = Object.assign({
            pin: null, fingerprint: false, scopedTokens: true, maxCredentials: 8,
            algorithms: [-7, -8, -257, -48, -49, -50], extensions: ["credProtect", "hmac-secret"], transports: ["usb", "nfc"]
        }, settings);
        this.credentials = [];
        this.retries = 8;
        this.log = [];
        this.token = null;
        this.pending = [];
        this.fingerprintError = null;
        this.touches = 0;
        this.agreement = nodeCrypto.createECDH("prime256v1");
        this.agreement.generateKeys();
        this.transport = async (request) => this.handle(request);
    }

    handle(request) {
        const command = request[0];
        const parameters = request.length > 1 ? cbor.decode(request.slice(1)) : new Map();
        this.log.push({ command, parameters, size: request.length });
        try {
            const reply = this.dispatch(command, parameters);
            return reply === null ? Uint8Array.of(0) : cbor.concat([Uint8Array.of(0), cbor.encode(reply)]);
        } catch (error) {
            if (typeof error.code !== "number") throw error;
            return Uint8Array.of(error.code);
        }
    }

    fail(code) {
        throw Object.assign(new Error("ctap"), { code });
    }

    dispatch(command, parameters) {
        if (command === 0x04) return this.getInfo();
        if (command === 0x06) return this.clientPin(parameters);
        if (command === 0x01) return this.makeCredential(parameters);
        if (command === 0x02) return this.getAssertion(parameters);
        if (command === 0x08) {
            if (!this.pending.length) this.fail(0x30);
            return this.pending.shift()();
        }
        return this.fail(0x01);
    }

    getInfo() {
        const options = new Map([["rk", true], ["up", true], ["plat", false], ["clientPin", this.settings.pin !== null],
            ["pinUvAuthToken", this.settings.scopedTokens]]);
        if (this.settings.fingerprint) options.set("uv", true);
        const info = new Map([
            [1, ["FIDO_2_0", "FIDO_2_1"]], [2, this.settings.extensions], [3, new Uint8Array(16).fill(0xab)], [4, options],
            [5, 4096], [6, [1]], [7, this.settings.maxCredentials], [8, 128], [9, this.settings.transports],
            [10, this.settings.algorithms.map((alg) => new Map([["alg", alg], ["type", "public-key"]]))]
        ]);
        if (this.settings.forcePinChange) info.set(12, true);
        return info;
    }

    sharedSecret(peer) {
        const point = Buffer.concat([Buffer.from([4]), Buffer.from(peer.get(-2)), Buffer.from(peer.get(-3))]);
        return sha256(this.agreement.computeSecret(point));
    }

    clientPin(parameters) {
        if (parameters.get(1) !== 1) this.fail(0x02);
        const sub = parameters.get(2);
        if (sub === 1) return new Map([[3, this.retries]]);
        if (sub === 2) {
            const point = this.agreement.getPublicKey();
            return new Map([[1, new Map([[1, 2], [3, -25], [-1, 1],
                [-2, bytes(point.subarray(1, 33))], [-3, bytes(point.subarray(33))]])]]);
        }
        const secret = this.sharedSecret(parameters.get(3));
        const scoped = sub === 9 || sub === 6;
        if (scoped && !this.settings.scopedTokens) this.fail(0x02);
        if (scoped && (!parameters.get(9) || !parameters.get(10))) this.fail(0x14);
        if (sub === 6) {
            if (!this.settings.fingerprint) this.fail(0x2c);
            if (this.fingerprintError) this.fail(this.fingerprintError);
            this.touches++;
        } else if (sub === 5 || sub === 9) {
            if (this.settings.pin === null) this.fail(0x35);
            if (this.retries === 0) this.fail(0x32);
            const hash = aes(secret, Buffer.from(parameters.get(6)), true);
            if (!same(hash, sha256(Buffer.from(this.settings.pin)).subarray(0, 16))) {
                this.retries--;
                this.agreement.generateKeys();
                this.fail(this.retries === 0 ? 0x32 : 0x31);
            }
            this.retries = 8;
        } else {
            this.fail(0x3e);
        }
        const value = nodeCrypto.randomBytes(32);
        this.token = { value, permissions: scoped ? parameters.get(9) : 3, rpId: scoped ? parameters.get(10) : null };
        return new Map([[2, bytes(aes(secret, value, false))]]);
    }

    verification(parameters, paramKey, rpId, hash, permission, options) {
        const param = parameters.get(paramKey);
        if (param) {
            if (parameters.get(paramKey + 1) !== 1 || !this.token) this.fail(0x33);
            if (!same(param, hmac(this.token.value, hash).subarray(0, 16))) this.fail(0x33);
            if (!(this.token.permissions & permission)) this.fail(0x33);
            if (this.token.rpId && this.token.rpId !== rpId) this.fail(0x33);
            return true;
        }
        if (options.get("uv")) {
            if (!this.settings.fingerprint) this.fail(0x2c);
            if (this.fingerprintError) this.fail(this.fingerprintError);
            return true;
        }
        return false;
    }

    find(rpId, id) {
        return this.credentials.find((entry) => entry.rpId === rpId && same(entry.id, id));
    }

    authData(rpId, flags, counter, attested, extensions) {
        const header = Buffer.alloc(5);
        let value = flags;
        if (attested) value |= 0x40;
        if (extensions && extensions.size) value |= 0x80;
        header[0] = value;
        header.writeUInt32BE(counter, 1);
        const parts = [sha256(Buffer.from(rpId)), header];
        if (attested) {
            const length = Buffer.alloc(2);
            length.writeUInt16BE(attested.id.length);
            parts.push(Buffer.alloc(16, 0xab), length, Buffer.from(attested.id), Buffer.from(cbor.encode(attested.cose)));
        }
        if (extensions && extensions.size) parts.push(Buffer.from(cbor.encode(extensions)));
        return bytes(Buffer.concat(parts));
    }

    makeCredential(parameters) {
        const hash = parameters.get(1);
        const rpId = parameters.get(2).get("id");
        const user = parameters.get(3);
        const options = parameters.get(7) || new Map();
        const verified = this.verification(parameters, 8, rpId, hash, 1, options);
        if (!verified && (this.settings.pin !== null || this.settings.fingerprint)) this.fail(0x36);
        const algorithm = parameters.get(4).map((entry) => entry.get("alg")).find((alg) => this.settings.algorithms.includes(alg));
        if (algorithm === undefined) this.fail(0x26);
        for (const descriptor of parameters.get(5) || []) {
            const found = this.find(rpId, descriptor.get("id"));
            if (found && (found.protection < 3 || verified)) {
                this.touches++;
                this.fail(0x19);
            }
        }
        this.touches++;
        const requested = parameters.get(6) || new Map();
        const key = newKeyPair(algorithm);
        const credential = {
            rpId, algorithm, pair: key.pair, cose: key.cose,
            id: bytes(nodeCrypto.randomBytes(64)),
            user: new Map(user),
            resident: options.get("rk") === true || algorithm !== -7 && algorithm !== -8,
            protection: requested.get("credProtect") || 1,
            secrets: [nodeCrypto.randomBytes(32), nodeCrypto.randomBytes(32)],
            counter: 0
        };
        this.credentials = this.credentials.filter((entry) => !(entry.resident && credential.resident &&
            entry.rpId === rpId && same(entry.user.get("id"), user.get("id"))));
        this.credentials.push(credential);
        const extensions = new Map();
        if (requested.has("credProtect")) extensions.set("credProtect", credential.protection);
        if (requested.get("hmac-secret")) extensions.set("hmac-secret", true);
        const authData = this.authData(rpId, 0x01 | (verified ? 0x04 : 0), 0, credential, extensions);
        if (this.token) this.token.permissions = 0;
        const signature = sign(credential, Buffer.concat([authData, hash]));
        return new Map([[1, "packed"], [2, authData], [3, new Map([["alg", algorithm], ["sig", signature]])]]);
    }

    getAssertion(parameters) {
        const rpId = parameters.get(1);
        const hash = parameters.get(2);
        const allow = parameters.get(3);
        const options = parameters.get(5) || new Map();
        const up = options.get("up") !== false;
        const verified = this.verification(parameters, 6, rpId, hash, 2, options);
        if (allow && allow.length > this.settings.maxCredentials) this.fail(0x15);
        let found = allow
            ? allow.map((descriptor) => this.find(rpId, descriptor.get("id"))).filter(Boolean).slice(0, 1)
            : this.credentials.filter((entry) => entry.rpId === rpId && entry.resident).reverse();
        found = found.filter((entry) => verified || entry.protection === 1 || (entry.protection === 2 && allow));
        if (!found.length) this.fail(0x2e);
        if (up) this.touches++;
        const flags = (up ? 0x01 : 0) | (verified ? 0x04 : 0);
        const secretRequest = (parameters.get(4) || new Map()).get("hmac-secret");
        let salts = null;
        let secret = null;
        if (secretRequest) {
            if (!up) this.fail(0x2b);
            secret = this.sharedSecret(secretRequest.get(1));
            const encrypted = Buffer.from(secretRequest.get(2));
            if (!same(secretRequest.get(3), hmac(secret, encrypted).subarray(0, 16))) this.fail(0x33);
            salts = aes(secret, encrypted, true);
        }
        const reply = (credential, total, first) => {
            const extensions = new Map();
            if (salts) {
                const key = credential.secrets[verified ? 1 : 0];
                const outputs = [hmac(key, salts.subarray(0, 32))];
                if (salts.length === 64) outputs.push(hmac(key, salts.subarray(32)));
                extensions.set("hmac-secret", bytes(aes(secret, Buffer.concat(outputs), false)));
            }
            const authData = this.authData(rpId, flags, ++credential.counter, null, extensions);
            const response = new Map([
                [1, new Map([["id", credential.id], ["type", "public-key"]])],
                [2, authData],
                [3, sign(credential, Buffer.concat([authData, hash]))]
            ]);
            if (credential.resident) {
                const user = verified && total > 1 ? credential.user : new Map([["id", credential.user.get("id")]]);
                response.set(4, new Map(user));
            }
            if (total > 1 && first) response.set(5, total);
            return response;
        };
        this.pending = found.slice(1).map((credential) => () => reply(credential, found.length, false));
        const response = reply(found[0], found.length, true);
        if (up && this.token) this.token.permissions = 0;
        return response;
    }
}

module.exports = { SoftAuthenticator };
