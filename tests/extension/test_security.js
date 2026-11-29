const fs = require("fs");
const path = require("path");
const vm = require("vm");
const { webcrypto } = require("crypto");

const plugin = path.join(__dirname, "..", "..", "plugin");
const read = (name) => fs.readFileSync(path.join(plugin, name), "utf8");
const ID = "abcdef";
const BASE = `chrome-extension://${ID}/`;

let passed = 0;
let failed = 0;
function check(name, ok) {
    if (ok) passed++;
    else { failed++; console.log("FAIL " + name); }
}

function stubElement() {
    return { innerText: "", value: "", disabled: false, scrollTop: 0, scrollHeight: 0, addEventListener() {}, style: {} };
}

function loadDashboard(tabUrl, store = {}) {
    const elements = {};
    const written = [];
    const listeners = [];
    const sent = [];
    const filled = [];
    const state = { tabUrl };
    const context = {
        URL, TextEncoder, TextDecoder, setTimeout, console, BigInt,
        crypto: webcrypto,
        sent,
        written,
        document: { getElementById: (id) => (elements[id] = elements[id] || stubElement()) },
        window: { addEventListener() {}, close() {} },
        navigator: { serial: { getPorts: async () => [], addEventListener() {} } },
        chrome: {
            storage: { local: { get: async (key) => ({ [key]: store[key] }), set: async (values) => Object.assign(store, values) } },
            runtime: {
                id: ID,
                getURL: (p) => BASE + p,
                sendMessage: async () => {},
                onMessage: { addListener: (f) => listeners.push(f) }
            },
            tabs: {
                getCurrent: async () => ({ id: 1 }),
                update: async () => {},
                get: async (id) => ({ id, url: state.tabUrl }),
                sendMessage: async (id, message) => { filled.push({ id, message }); }
            }
        }
    };
    vm.createContext(context);
    vm.runInContext(read("security.js"), context);
    vm.runInContext(read("dashboard.js"), context);
    vm.runInContext("var originalSendSecure = sendSecure; isConnected = true; authState = 'READY'; sendSecure = async (p) => { sent.push(p); };", context);
    const deliver = (message, sender) => {
        let reply;
        listeners.forEach((f) => f(message, sender, (r) => { reply = r; }));
        return reply;
    };
    return { context, deliver, sent, filled, state, elements, written, store };
}

const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
const ECDH = { name: "ECDH", namedCurve: "P-256" };
const hex = (bytes) => Buffer.from(bytes).toString("hex");
const text = (value) => new TextEncoder().encode(value);

async function newIdentity() {
    return webcrypto.subtle.generateKey(ECDSA, true, ["sign", "verify"]);
}

async function deviceReply(hostHex, identity, tamper = false) {
    const hostPub = Buffer.from(hostHex, "hex");
    const ephemeral = await webcrypto.subtle.generateKey(ECDH, true, ["deriveBits"]);
    const devicePub = Buffer.from(await webcrypto.subtle.exportKey("raw", ephemeral.publicKey));
    const identityPub = Buffer.from(await webcrypto.subtle.exportKey("raw", identity.publicKey));
    const transcript = Buffer.concat([Buffer.from("polkey-tunnel-v2"), hostPub, devicePub]);
    const signature = Buffer.from(await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, identity.privateKey, transcript));
    if (tamper) signature[10] ^= 1;
    const peer = await webcrypto.subtle.importKey("raw", hostPub, ECDH, false, []);
    const shared = await webcrypto.subtle.deriveBits({ name: "ECDH", public: peer }, ephemeral.privateKey, 256);
    const base = await webcrypto.subtle.digest("SHA-256", shared);
    const mac = await webcrypto.subtle.importKey("raw", base, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const direction = async (label) => webcrypto.subtle.importKey("raw",
        await webcrypto.subtle.sign("HMAC", mac, Buffer.concat([Buffer.from(label), transcript])), "AES-GCM", false, ["encrypt", "decrypt"]);
    const h2d = await direction("h2d");
    const d2h = await direction("d2h");
    const nonce = (counter) => { const iv = Buffer.alloc(12); iv.writeBigUInt64BE(BigInt(counter), 4); return iv; };
    return {
        line: `DH_ACK:${hex(devicePub)}:${hex(identityPub)}:${hex(signature)}`,
        identity: hex(identityPub),
        async seal(counter, message) {
            const iv = nonce(counter);
            const body = await webcrypto.subtle.encrypt({ name: "AES-GCM", iv }, d2h, text(JSON.stringify(message)));
            return `ENC:${hex(iv)}:${hex(body)}`;
        },
        async open(line) {
            const [, ivHex, bodyHex] = line.trim().split(":");
            const plain = await webcrypto.subtle.decrypt({ name: "AES-GCM", iv: Buffer.from(ivHex, "hex") }, h2d, Buffer.from(bodyHex, "hex"));
            return { counter: Number(Buffer.from(ivHex, "hex").readBigUInt64BE(4)), message: JSON.parse(Buffer.from(plain).toString()) };
        }
    };
}

async function startSession(store) {
    const d = loadDashboard("https://bank.example/", store);
    vm.runInContext("sendRaw = async (t) => { written.push(t); }; sendSecure = originalSendSecure;", d.context);
    await vm.runInContext("startHandshake()", d.context);
    d.hostHex = d.written.shift().trim().slice("DH_INIT:".length);
    d.line = async (line) => { d.context.incoming = line; await vm.runInContext("handleSerialLine(incoming)", d.context); await vm.runInContext("sendQueue", d.context); };
    d.state = () => vm.runInContext("authState", d.context);
    return d;
}

async function tunnelTests() {
    const identity = await newIdentity();
    const attacker = await newIdentity();
    const store = {};

    let d = await startSession(store);
    await vm.runInContext("sendSecure({ cmd: 'VERIFY_PIN', pin: '1234' })", d.context);
    check("nothing is sent before the tunnel exists", d.written.length === 0);

    let device = await deviceReply(d.hostHex, identity, true);
    await d.line(device.line);
    check("bad signature is rejected", d.written.length === 0 && d.state() !== "PAIRING_REQ" && !store.pinnedDevice);

    d = await startSession(store);
    device = await deviceReply(d.hostHex, identity);
    await d.line(device.line);
    check("unknown device needs pairing", d.state() === "PAIRING_REQ" && d.written.length === 0 && !store.pinnedDevice);
    const expectedCode = Buffer.from(await webcrypto.subtle.digest("SHA-256", Buffer.from(device.identity, "hex"))).slice(0, 4).toString("hex").toUpperCase();
    check("pairing code matches the identity key", d.elements.pairingCode.innerText === `${expectedCode.slice(0, 4)}-${expectedCode.slice(4)}`);
    await vm.runInContext("confirmPairing()", d.context);
    await vm.runInContext("sendQueue", d.context);
    check("confirmed pairing is stored", store.pinnedDevice === device.identity);
    let opened = await device.open(d.written[0]);
    check("first command is encrypted with counter 0", opened.counter === 0 && opened.message.cmd === "RESTART_SYSTEM");
    await vm.runInContext("Promise.all([sendSecure({ cmd: 'A' }), sendSecure({ cmd: 'B' }), sendSecure({ cmd: 'C' })])", d.context);
    const order = [];
    for (const line of d.written.slice(1)) order.push(await device.open(line));
    check("parallel sends keep counter order", order.map((o) => o.counter).join() === "1,2,3" && order.map((o) => o.message.cmd).join() === "A,B,C");

    await d.line('{"type":"event","module":"SECURITY","event":"PIN_OK"}');
    check("plaintext event is not trusted", d.state() !== "READY");
    const boot = await device.seal(0, { type: "event", module: "SYS", event: "BOOT", data: { pin_set: true } });
    await d.line(boot);
    check("encrypted event is processed", d.state() === "PIN_REQ");
    const ok = await device.seal(1, { type: "event", module: "SECURITY", event: "PIN_OK" });
    await d.line(ok);
    check("later frame accepted", d.state() === "READY");
    await d.line(boot);
    check("replayed frame is ignored", d.state() === "READY");
    await d.line(await device.seal(2, { type: "event", module: "SECURITY", event: "SESSION_EXPIRED" }));
    check("expired session asks for the PIN", d.state() === "PIN_REQ");

    d = await startSession(store);
    device = await deviceReply(d.hostHex, identity);
    await d.line(device.line);
    check("paired device connects directly", d.state() !== "PAIRING_REQ" && d.written.length === 1);

    d = await startSession(store);
    const impostor = await deviceReply(d.hostHex, attacker);
    await d.line(impostor.line);
    check("different identity is not trusted", d.state() === "PAIRING_REQ" && d.written.length === 0 && store.pinnedDevice === device.identity);
    check("identity change is announced", d.elements.pairingMessage.innerText.startsWith("WARNING"));
}

const popup = { id: ID, url: BASE + "popup.html" };
const page = (url, extra = {}) => ({ id: ID, url, frameId: 0, tab: { id: 7, url }, ...extra });

async function main() {
    let d = loadDashboard("https://bank.example/login");
    for (const type of ["SEND", "CMD_LIST_PASS", "CMD_DELETE_PASS", "CMD_SHOW_PASS", "CMD_UPDATE_SETTINGS",
        "BACKUP_EXPORT", "BACKUP_IMPORT", "CMD_GET_ALL_TOTP", "CMD_DELETE_FIDO", "DISCONNECT", "PING"]) {
        const reply = d.deliver({ target: "dashboard", type, payload: { cmd: "FACTORY_RESET" } }, page("https://evil.example/"));
        check(`content script cannot use ${type}`, reply === undefined && d.sent.length === 0);
    }
    d.deliver({ target: "dashboard", type: "SEND", payload: { cmd: "FACTORY_RESET" } }, { id: "other", url: "chrome-extension://other/x.html" });
    check("other extension is ignored", d.sent.length === 0);
    d.deliver({ target: "dashboard", type: "SEND", payload: { cmd: "STORAGE_INFO" } }, popup);
    check("popup can send commands", d.sent.length === 1 && d.sent[0].cmd === "STORAGE_INFO");

    d = loadDashboard("https://evil.example/");
    d.deliver({ target: "dashboard", type: "GET_PASSWORD", hostname: "bank.example", login: "bob", senderTabId: 99 }, page("https://evil.example/"));
    check("site comes from the sender, not the message", d.sent.length === 1 && d.sent[0].site === "evil.example");

    for (const bad of ["http://bank.example/", "data:text/html,x", "chrome://settings/", "ftp://bank.example/"]) {
        d = loadDashboard(bad);
        d.deliver({ target: "dashboard", type: "GET_PASSWORD", login: "bob" }, page(bad));
        check(`no password for ${bad}`, d.sent.length === 0);
    }
    d = loadDashboard("https://bank.example/");
    d.deliver({ target: "dashboard", type: "GET_PASSWORD", login: "bob" }, page("https://bank.example/", { frameId: 3 }));
    check("subframe is refused", d.sent.length === 0);
    d.deliver({ target: "dashboard", type: "GET_PASSWORD", login: "   " }, page("https://bank.example/"));
    check("empty login is refused", d.sent.length === 0);

    for (const good of ["http://localhost:8080/a", "http://127.0.0.1/", "file:///C:/x/test_vault.html"]) {
        d = loadDashboard(good);
        d.deliver({ target: "dashboard", type: "AUTO_GENERATE", login: "bob" }, page(good));
        check(`allowed page ${good}`, d.sent.length === 1 && d.sent[0].cmd === "SAVE_PASS");
    }

    const target = { tabId: 7, pageKey: "https://bank.example", login: "bob", site: "bank.example" };
    for (const [url, expected] of [["https://bank.example/other", 1], ["https://evil.example/", 0],
        ["https://bank.example.evil.example/", 0], ["http://bank.example/", 0], ["https://bank.example:444/", 0]]) {
        d = loadDashboard(url);
        d.context.target = target;
        await vm.runInContext("fillCredentialsInTab(target, 'secret')", d.context);
        check(`fill after navigating to ${url}`, d.filled.length === expected);
    }

    function loadContent(href) {
        const listeners = [];
        const field = { value: "", name: "", id: "", offsetWidth: 1, offsetHeight: 1, getClientRects: () => [1], dispatchEvent() {} };
        const context = {
            URL, Event: class {}, alert() {}, prompt: () => null,
            window: { location: { href } },
            document: { addEventListener() {}, querySelectorAll: (q) => (q.includes("password") ? [field] : []) },
            chrome: { runtime: { id: ID, getURL: (p) => BASE + p, sendMessage() {}, onMessage: { addListener: (f) => listeners.push(f) } } }
        };
        vm.createContext(context);
        vm.runInContext(read("security.js"), context);
        vm.runInContext(read("content.js"), context);
        return { field, deliver: (m, s) => listeners.forEach((f) => f(m, s, () => {})) };
    }
    const fill = { type: "FILL_CREDENTIALS", password: "secret", pageKey: "https://bank.example" };
    let c = loadContent("https://bank.example/login");
    c.deliver(fill, { id: ID });
    check("content script fills the matching page", c.field.value === "secret");
    c = loadContent("https://evil.example/login");
    c.deliver(fill, { id: ID });
    check("content script refuses another page", c.field.value === "");
    c = loadContent("https://bank.example/login");
    c.deliver(fill, { id: "other" });
    check("content script refuses another sender", c.field.value === "");

    await tunnelTests();

    console.log(`${passed} checks passed, ${failed} failed`);
    process.exit(failed ? 1 : 0);
}

main();
