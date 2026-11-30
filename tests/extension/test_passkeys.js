const fs = require("fs");
const path = require("path");
const nodeCrypto = require("crypto");
const { plugin, PolkeyCbor: cbor, PolkeyRp: rp, PolkeyCtap: ctap, PolkeyWebAuthn: web, PolkeyProvider: provider } = require("./load_provider");
const { SoftAuthenticator } = require("./soft_authenticator");

let passed = 0;
let failed = 0;
function check(name, ok, detail) {
    if (ok) passed++;
    else { failed++; console.log("FAIL " + name + (detail === undefined ? "" : ` -> ${detail}`)); }
}

const hex = (data) => Buffer.from(data).toString("hex");
const sha256 = (data) => nodeCrypto.createHash("sha256").update(data).digest();
const b64 = (data) => Buffer.from(data).toString("base64url");
const unb64 = (data) => Buffer.from(data, "base64url");

function throws(action) {
    try { action(); } catch (error) { return true; }
    return false;
}

async function rejection(promise) {
    try { await promise; } catch (error) { return error.name; }
    return "resolved";
}

function cborTests() {
    const vectors = [
        [0, "00"], [23, "17"], [24, "1818"], [255, "18ff"], [256, "190100"], [65536, "1a00010000"], [-1, "20"], [-257, "390100"],
        ["", "60"], ["a", "6161"], [new Uint8Array([1, 2]), "420102"], [[1, [2, 3]], "8201820203"], [true, "f5"], [false, "f4"], [null, "f6"]
    ];
    for (const [value, expected] of vectors) check(`cbor encodes ${expected}`, hex(cbor.encode(value)) === expected, hex(cbor.encode(value)));
    const map = new Map([["bb", 1], [-1, 2], [3, 3], ["a", 4], [1, 5]]);
    check("cbor map keys are in canonical order", hex(cbor.encode(map)) === "a501050303200261610462626201", hex(cbor.encode(map)));
    const decoded = cbor.decode(cbor.encode(map));
    check("cbor round trip keeps map entries", decoded.get("bb") === 1 && decoded.get(-1) === 2 && decoded.size === 5);
    for (const bad of ["", "18", "42ff", "9f01ff", "5f4101ff", "fb3ff0000000000000", "a201010102", "0000", "a14100f6",
        "1bffffffffffffffff", "9affffffff", "c000", "62c328", "81".repeat(40) + "00"]) {
        check(`cbor rejects ${bad.slice(0, 24) || "empty input"}`, throws(() => cbor.decode(new Uint8Array(Buffer.from(bad, "hex")))));
    }
    let survived = true;
    for (let round = 0; round < 20000; round++) {
        const input = new Uint8Array(nodeCrypto.randomBytes(1 + (round % 48)));
        try {
            const value = cbor.decode(input);
            cbor.encode(value);
        } catch (error) {
            if (!(error instanceof Error)) survived = false;
        }
    }
    check("cbor survives random input", survived);
}

function rpTests() {
    const list = rp.parseList(fs.readFileSync(path.join(plugin, "webauthn", "public_suffix_list.dat"), "utf8"));
    const accepted = [
        [undefined, "https://login.example.com", "login.example.com"],
        ["login.example.com", "https://login.example.com", "login.example.com"],
        ["example.com", "https://login.example.com", "example.com"],
        ["example.com", "https://a.b.example.com:8443", "example.com"],
        ["example.co.uk", "https://www.example.co.uk", "example.co.uk"],
        ["user.github.io", "https://user.github.io", "user.github.io"],
        ["github.io", "https://github.io", "github.io"],
        ["localhost", "http://localhost:8080", "localhost"],
        [undefined, "http://app.localhost", "app.localhost"],
        ["www.ck", "https://sub.www.ck", "www.ck"],
        ["b.test.ck", "https://a.b.test.ck", "b.test.ck"],
        ["xn--bcher-kva.de", "https://www.xn--bcher-kva.de", "xn--bcher-kva.de"],
        ["example.pl", "https://konto.example.pl", "example.pl"]
    ];
    for (const [requested, origin, expected] of accepted) {
        const result = rp.resolveRpId(requested, origin, list);
        check(`rp ${requested} allowed on ${origin}`, result === expected, result);
    }
    const refused = [
        ["com", "https://example.com"], ["co.uk", "https://example.co.uk"], ["github.io", "https://user.github.io"],
        ["appspot.com", "https://x.appspot.com"], ["test.ck", "https://a.test.ck"], ["ck", "https://www.ck"],
        ["example.com", "https://evilexample.com"], ["example.com", "https://example.com.evil.org"],
        ["other.com", "https://example.com"], ["login.example.com", "https://example.com"],
        ["example.com", "http://example.com"], ["localhost", "http://localhost.evil.com"],
        ["1.1", "https://1.1.1.1"], [undefined, "https://127.0.0.1"], [undefined, "https://[::1]"],
        ["example.com:443", "https://example.com"], ["https://example.com", "https://example.com"],
        ["example.com/", "https://example.com"], ["user@example.com", "https://example.com"],
        ["Example.com", "https://example.com"], [".example.com", "https://www.example.com"],
        ["example.com.", "https://www.example.com"], ["exa%6dple.com", "https://example.com"],
        ["bücher.de", "https://www.xn--bcher-kva.de"], ["", "https://example.com"], [42, "https://example.com"],
        [undefined, "file://"], [undefined, "chrome-extension://abc"], [undefined, "null"], [undefined, "https://example.com/path"],
        ["uk.com", "https://a.uk.com"], ["pl", "https://example.pl"], ["com.pl", "https://sklep.com.pl"]
    ];
    for (const [requested, origin] of refused) {
        const result = rp.resolveRpId(requested, origin, list);
        check(`rp ${requested} refused on ${origin}`, result === null, result);
    }
    check("truncated suffix list is rejected", throws(() => rp.parseList("com\norg\n")));
}

function interface_(pins, choice = 0) {
    const ui = { notices: [], asked: [], accounts: null };
    ui.notice = (text) => ui.notices.push(text);
    ui.askPin = async (retries) => { ui.asked.push(retries); return pins.length ? pins.shift() : null; };
    ui.chooseAccount = async (accounts) => { ui.accounts = accounts; return choice; };
    return ui;
}

const ORIGIN = "https://login.example.com";
const RP_ID = "example.com";

function creation(extra = {}) {
    return web.creationOptions(Object.assign({
        challenge: b64(nodeCrypto.randomBytes(32)),
        rp: { id: RP_ID, name: "Example" },
        user: { id: b64(nodeCrypto.randomBytes(16)), name: "anna@example.com", displayName: "Anna" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "required", userVerification: "preferred" }
    }, extra));
}

function demand(extra = {}) {
    return web.requestOptions(Object.assign({ challenge: b64(nodeCrypto.randomBytes(32)), rpId: RP_ID }, extra));
}

function run(kind, key, options, ui, signal) {
    return provider.run(kind, ctap.create(key.transport), { options, rpId: RP_ID, origin: ORIGIN }, ui, signal);
}

const descriptor = (id) => ({ type: "public-key", id });
const randomIds = (count) => Array.from({ length: count }, () => descriptor(b64(nodeCrypto.randomBytes(64))));

async function verifyRegistration(name, options, result, algorithm) {
    const clientData = JSON.parse(unb64(result.response.clientDataJSON));
    check(`${name}: client data`, unb64(result.response.clientDataJSON).toString() === JSON.stringify({
        type: "webauthn.create", challenge: b64(options.challenge), origin: ORIGIN, crossOrigin: false
    }) && clientData.origin === ORIGIN);
    const attestation = cbor.decode(new Uint8Array(unb64(result.response.attestationObject)));
    const authData = attestation.get("authData");
    check(`${name}: authenticator data repeated`, hex(authData) === hex(unb64(result.response.authenticatorData)));
    check(`${name}: relying party hash`, hex(authData.slice(0, 32)) === sha256(RP_ID).toString("hex"));
    const parsed = web.parseAuthData(authData);
    check(`${name}: credential id`, b64(parsed.credentialId) === result.id);
    check(`${name}: algorithm`, result.response.publicKeyAlgorithm === algorithm);
    return { id: result.id, spki: unb64(result.response.publicKey), algorithm, attestation, authData };
}

function verifyAssertion(registered, options, result) {
    const clientDataJSON = unb64(result.response.clientDataJSON);
    if (JSON.parse(clientDataJSON).challenge !== b64(options.challenge)) return false;
    if (JSON.parse(clientDataJSON).type !== "webauthn.get") return false;
    const data = Buffer.concat([unb64(result.response.authenticatorData), sha256(clientDataJSON)]);
    const key = nodeCrypto.createPublicKey({ key: registered.spki, format: "der", type: "spki" });
    const digest = registered.algorithm === -7 || registered.algorithm === -257 ? "sha256" : null;
    return nodeCrypto.verify(digest, data, key, unb64(result.response.signature));
}

async function algorithmTests() {
    for (const algorithm of [-7, -8, -257, -48, -49, -50]) {
        const key = new SoftAuthenticator();
        const options = creation({ pubKeyCredParams: [{ type: "public-key", alg: algorithm }], extensions: { credProps: true } });
        const result = await run("create", key, options, interface_([]));
        const registered = await verifyRegistration(`alg ${algorithm}`, options, result, algorithm);
        check(`alg ${algorithm}: attestation none`, registered.attestation.get("fmt") === "none" && registered.attestation.get("attStmt").size === 0);
        check(`alg ${algorithm}: transports sorted`, result.response.transports.join() === "nfc,usb");
        check(`alg ${algorithm}: credProps`, result.clientExtensionResults.credProps.rk === true);
        const request = demand({ allowCredentials: [descriptor(result.id)] });
        const asserted = await run("get", key, request, interface_([]));
        check(`alg ${algorithm}: signature verifies with the returned key`, asserted.id === result.id && verifyAssertion(registered, request, asserted));
    }
    const key = new SoftAuthenticator();
    const options = creation({ attestation: "direct" });
    const result = await run("create", key, options, interface_([]));
    const registered = await verifyRegistration("direct", options, result, -7);
    const statement = registered.attestation.get("attStmt");
    const publicKey = nodeCrypto.createPublicKey({ key: registered.spki, format: "der", type: "spki" });
    check("direct attestation keeps the statement", registered.attestation.get("fmt") === "packed" && nodeCrypto.verify("sha256",
        Buffer.concat([registered.authData, sha256(unb64(result.response.clientDataJSON))]), publicKey, statement.get("sig")));
    const empty = await run("create", new SoftAuthenticator(), creation({ pubKeyCredParams: [] }), interface_([]));
    check("empty algorithm list means ES256", empty.response.publicKeyAlgorithm === -7);
    const ordered = await run("create", new SoftAuthenticator(), creation({
        pubKeyCredParams: [{ type: "public-key", alg: -35 }, { type: "public-key", alg: -49 }, { type: "public-key", alg: -7 }]
    }), interface_([]));
    check("first supported algorithm wins", ordered.response.publicKeyAlgorithm === -49);
    check("unknown algorithms are refused", await rejection(run("create", new SoftAuthenticator(),
        creation({ pubKeyCredParams: [{ type: "public-key", alg: -35 }] }), interface_([]))) === "NotSupportedError");
    check("platform attachment is refused", await rejection(run("create", new SoftAuthenticator(),
        creation({ authenticatorSelection: { authenticatorAttachment: "platform" } }), interface_([]))) === "NotSupportedError");
    const discouraged = new SoftAuthenticator();
    const nonResident = await run("create", discouraged, creation({ authenticatorSelection: { residentKey: "discouraged" }, extensions: { credProps: true } }), interface_([]));
    check("non resident credential is reported", nonResident.clientExtensionResults.credProps.rk === false && !discouraged.credentials[0].resident);
    check("non resident credential needs the allow list", await rejection(run("get", discouraged, demand(), interface_([]))) === "NotAllowedError");
}

async function pinTests() {
    for (const scoped of [true, false]) {
        const mode = scoped ? "scoped token" : "legacy token";
        const key = new SoftAuthenticator({ pin: "123456", scopedTokens: scoped });
        const ui = interface_(["111111", "123456"]);
        const options = creation();
        const result = await run("create", key, options, ui);
        const registered = await verifyRegistration(mode, options, result, -7);
        check(`${mode}: wrong PIN is asked again`, ui.asked.join() === "8,7" && ui.notices.includes("Wrong PIN"));
        check(`${mode}: user verified`, (registered.authData[32] & 0x04) !== 0);
        const sub = key.log.filter((entry) => entry.command === 6).map((entry) => entry.parameters.get(2));
        check(`${mode}: subcommand`, sub.includes(scoped ? 9 : 5) && !sub.includes(scoped ? 5 : 9), sub.join());
        const request = demand({ userVerification: "required" });
        const asserted = await run("get", key, request, interface_(["123456"]));
        check(`${mode}: discoverable sign in`, verifyAssertion(registered, request, asserted) && asserted.response.userHandle === b64(options.userId));
    }
    const key = new SoftAuthenticator({ pin: "123456" });
    check("cancelled PIN", await rejection(run("create", key, creation(), interface_([]))) === "NotAllowedError" && key.credentials.length === 0);
    check("blocked PIN", await rejection(run("create", key, creation(), interface_(Array(9).fill("000000")))) === "NotAllowedError" && key.retries === 0);
    const blocked = interface_(["123456"]);
    check("blocked PIN is not asked for", await rejection(run("create", key, creation(), blocked)) === "NotAllowedError" && blocked.asked.length === 0);

    const registeredKey = new SoftAuthenticator({ pin: "123456" });
    const made = await run("create", registeredKey, creation({ authenticatorSelection: { userVerification: "discouraged" } }), interface_(["123456"]));
    const silent = interface_([]);
    const asserted = await run("get", registeredKey, demand({ userVerification: "discouraged", allowCredentials: [descriptor(made.id)] }), silent);
    check("discouraged sign in needs no PIN", silent.asked.length === 0 && (unb64(asserted.response.authenticatorData)[32] & 0x04) === 0);

    const bare = new SoftAuthenticator();
    check("required verification without PIN", await rejection(run("create", bare,
        creation({ authenticatorSelection: { userVerification: "required" } }), interface_([]))) === "NotAllowedError");
    check("forced PIN change is reported", await rejection(run("create", new SoftAuthenticator({ pin: "123456", forcePinChange: true }),
        creation(), interface_(["123456"]))) === "NotAllowedError");

    for (const scoped of [true, false]) {
        const finger = new SoftAuthenticator({ pin: "123456", fingerprint: true, scopedTokens: scoped });
        const ui = interface_([]);
        const options = creation();
        const result = await run("create", finger, options, ui);
        const registered = await verifyRegistration(`fingerprint ${scoped}`, options, result, -7);
        check(`fingerprint ${scoped}: no PIN asked`, ui.asked.length === 0 && (registered.authData[32] & 0x04) !== 0);
        for (const code of [0x2b, 0x3c, 0x3f]) {
            finger.fingerprintError = code;
            const fallback = interface_(["123456"]);
            const request = demand({ userVerification: "required" });
            const asserted = await run("get", finger, request, fallback);
            check(`fingerprint ${scoped}: error ${code} falls back to the PIN`, fallback.asked.length === 1 && verifyAssertion(registered, request, asserted));
        }
    }
}

async function listTests() {
    for (const pin of [null, "123456"]) {
        const mode = pin ? "with PIN" : "without PIN";
        const pins = () => interface_(pin ? [pin] : []);
        const key = new SoftAuthenticator({ pin, maxCredentials: 8 });
        const options = creation();
        const first = await run("create", key, options, pins());
        const registered = await verifyRegistration(mode, options, first, -7);
        for (const position of [0, 7, 8, 19]) {
            const list = randomIds(20);
            list.splice(position, 0, descriptor(first.id));
            const again = await rejection(run("create", key, creation({ excludeCredentials: list }), pins()));
            check(`${mode}: excluded credential at ${position}`, again === "InvalidStateError" && key.credentials.length === 1, again);
            const request = demand({ allowCredentials: list });
            const asserted = await run("get", key, request, pins());
            check(`${mode}: allowed credential at ${position}`, asserted.id === first.id && verifyAssertion(registered, request, asserted));
        }
        check(`${mode}: no list entry matches`, await rejection(run("get", key, demand({ allowCredentials: randomIds(30) }), pins())) === "NotAllowedError");
        check(`${mode}: one unknown credential`, await rejection(run("get", key, demand({ allowCredentials: randomIds(1) }), pins())) === "NotAllowedError");
        check(`${mode}: oversized ids only`, await rejection(run("get", key,
            demand({ allowCredentials: [descriptor(b64(Buffer.alloc(300)))] }), pins())) === "NotAllowedError");
        const other = await run("create", key, creation({ excludeCredentials: randomIds(20) }), pins());
        check(`${mode}: unrelated exclude list passes`, other.id !== first.id && key.credentials.length === 2);
        check(`${mode}: requests stay small`, key.log.every((entry) => entry.size <= 4096));
    }
    const protectedKey = new SoftAuthenticator({ pin: "123456", maxCredentials: 2 });
    const hidden = await run("create", protectedKey, creation({
        extensions: { credentialProtectionPolicy: "userVerificationRequired" }
    }), interface_(["123456"]));
    check("protection policy reaches the key", protectedKey.credentials[0].protection === 3);
    const list = [...randomIds(5), descriptor(hidden.id)];
    const found = await run("get", protectedKey, demand({ allowCredentials: list }), interface_(["123456"]));
    check("protected credential is found in a long list", found.id === hidden.id);
    check("enforced protection without support", await rejection(run("create", new SoftAuthenticator({ extensions: [] }), creation({
        extensions: { credentialProtectionPolicy: "userVerificationRequired", enforceCredentialProtectionPolicy: true }
    }), interface_([]))) === "NotAllowedError");
}

async function accountTests() {
    const key = new SoftAuthenticator({ pin: "123456" });
    const made = [];
    for (const name of ["anna", "bartek", "celina"]) {
        const options = creation({ user: { id: b64(Buffer.from(name)), name, displayName: name.toUpperCase() } });
        const result = await run("create", key, options, interface_(["123456"]));
        made.push(await verifyRegistration(name, options, result, -7));
    }
    for (let choice = 0; choice < 3; choice++) {
        const ui = interface_(["123456"], choice);
        const request = demand();
        const asserted = await run("get", key, request, ui);
        check("all accounts are offered", ui.accounts.map((account) => account.name).join() === "celina,bartek,anna", JSON.stringify(ui.accounts));
        const expected = made[2 - choice];
        check(`account ${choice} signs with its own key`, asserted.id === expected.id && verifyAssertion(expected, request, asserted) &&
            unb64(asserted.response.userHandle).toString() === ["celina", "bartek", "anna"][choice]);
    }
    check("closing the account list", await rejection(run("get", key, demand(), interface_(["123456"], null))) === "NotAllowedError");
}

function prfValue(secret, input) {
    const salt = sha256(Buffer.concat([Buffer.from("WebAuthn PRF"), Buffer.from([0]), input]));
    return nodeCrypto.createHmac("sha256", secret).update(salt).digest("base64url");
}

async function prfTests() {
    const key = new SoftAuthenticator({ pin: "123456" });
    const created = await run("create", key, creation({ extensions: { prf: {} } }), interface_(["123456"]));
    check("prf is reported as enabled", created.clientExtensionResults.prf.enabled === true);
    const secret = key.credentials[0].secrets[1];
    const first = Buffer.from("first input");
    const second = nodeCrypto.randomBytes(100);
    const single = await run("get", key, demand({ allowCredentials: [descriptor(created.id)], extensions: { prf: { eval: { first: b64(first) } } } }), interface_(["123456"]));
    check("prf with one input", single.clientExtensionResults.prf.results.first === prfValue(secret, first) &&
        single.clientExtensionResults.prf.results.second === undefined);
    const double = await run("get", key, demand({ extensions: { prf: { eval: { first: b64(first), second: b64(second) } } } }), interface_(["123456"]));
    check("prf with two inputs", double.clientExtensionResults.prf.results.first === prfValue(secret, first) &&
        double.clientExtensionResults.prf.results.second === prfValue(secret, second));
    const perCredential = await run("get", key, demand({
        allowCredentials: [...randomIds(3), descriptor(created.id)],
        extensions: { prf: { eval: { first: b64(first) }, evalByCredential: { [created.id]: { first: b64(second) } } } }
    }), interface_(["123456"]));
    check("prf input chosen per credential", perCredential.clientExtensionResults.prf.results.first === prfValue(secret, second));
    const discouraged = interface_(["123456"]);
    await run("get", key, demand({ userVerification: "discouraged", extensions: { prf: { eval: { first: b64(first) } } } }), discouraged);
    check("prf always verifies the user", discouraged.asked.length === 1);
    const none = await run("get", key, demand({ allowCredentials: [descriptor(created.id)] }), interface_(["123456"]));
    check("no extension results unless asked", Object.keys(none.clientExtensionResults).length === 0);
}

async function errorTests() {
    const expected = { 0x19: "InvalidStateError", 0x26: "NotSupportedError", 0x27: "NotAllowedError", 0x28: "NotAllowedError",
        0x2d: "NotAllowedError", 0x2e: "NotAllowedError", 0x2f: "NotAllowedError", 0x30: "NotAllowedError", 0x7f: "NotAllowedError" };
    for (const [code, name] of Object.entries(expected)) {
        const key = new SoftAuthenticator();
        const original = key.transport;
        key.transport = async (request) => (request[0] === 1 ? Uint8Array.of(Number(code)) : original(request));
        check(`error ${code} becomes ${name}`, await rejection(run("create", key, creation(), interface_([]))) === name);
    }
    const broken = { transport: async () => { throw new Error("The connection to the key was closed."); } };
    check("transport failure", await rejection(run("get", broken, demand(), interface_([]))) === "NotAllowedError");
    const controller = new AbortController();
    const waiting = {
        transport: (request, signal) => new Promise((resolve, reject) => {
            reject(new DOMException("Cancelled", "AbortError"));
        })
    };
    controller.abort();
    check("abort stays an abort", await rejection(run("get", waiting, demand(), interface_([]), controller.signal)) === "AbortError");
    for (const bad of [{}, { challenge: "!!" }, { challenge: "AAAA", user: { id: "", name: "x" } },
        { challenge: "AAAA", user: { id: b64(Buffer.alloc(65)), name: "x" } }, { challenge: "AAAA", user: { id: "AAAA" } }]) {
        check(`creation options ${JSON.stringify(bad).slice(0, 50)} are rejected`, throws(() => web.creationOptions(bad)));
    }
    check("missing request challenge is rejected", throws(() => web.requestOptions({})));
}

async function main() {
    cborTests();
    rpTests();
    await algorithmTests();
    await pinTests();
    await listTests();
    await accountTests();
    await prfTests();
    await errorTests();
    console.log(`${passed} checks passed, ${failed} failed`);
    process.exit(failed ? 1 : 0);
}

main().catch((error) => {
    console.log(error);
    process.exit(1);
});
