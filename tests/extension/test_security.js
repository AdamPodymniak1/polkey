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
    return { innerText: "", value: "", disabled: false, scrollTop: 0, scrollHeight: 0, addEventListener() {}, style: {}, dataset: {} };
}

function loadDashboard(tabUrl, store = {}) {
    const elements = {};
    const written = [];
    const listeners = [];
    const sent = [];
    const filled = [];
    const state = { tabUrl };
    const session = {};
    const started = [];
    const context = {
        URL, TextEncoder, TextDecoder, setTimeout, console, BigInt,
        crypto: webcrypto,
        sent,
        written,
        document: { getElementById: (id) => (elements[id] = elements[id] || stubElement()) },
        window: { addEventListener: (name, handler) => { if (name === "DOMContentLoaded") started.push(handler); }, close() {} },
        navigator: { serial: { getPorts: async () => [], addEventListener() {} } },
        chrome: {
            storage: {
                local: { get: async (key) => ({ [key]: store[key] }), set: async (values) => Object.assign(store, values) },
                session: { get: async (key) => ({ [key]: session[key] }), remove: async (key) => { delete session[key]; } }
            },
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
    vm.runInContext(read("bluetooth.js"), context);
    vm.runInContext(read("ctap-link.js"), context);
    vm.runInContext(read("dashboard.js"), context);
    vm.runInContext("var originalSendSecure = sendSecure; isConnected = true; authState = 'READY'; sendSecure = async (p) => { sent.push(p); };", context);
    const deliver = (message, sender) => {
        let reply;
        listeners.forEach((f) => f(message, sender, (r) => { reply = r; }));
        return reply;
    };
    const listen = (message, sender, respond) => listeners.forEach((f) => f(message, sender, respond));
    return { context, deliver, listen, sent, filled, state, elements, written, store, session, start: () => Promise.all(started.map((handler) => handler())) };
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

function fakeBluetooth() {
    const handlers = {};
    const fake = { written: [], failures: 0, disconnects: 0, filters: null, subscribed: false, notify: null };
    const input = {
        async writeValueWithResponse(chunk) {
            if (fake.failures > 0) { fake.failures--; throw new Error("busy"); }
            fake.written.push(Buffer.from(chunk));
        }
    };
    const output = {
        addEventListener: (name, f) => { fake.notify = (text) => f({ target: { value: Buffer.from(text) } }); },
        startNotifications: async () => { fake.subscribed = true; }
    };
    const gatt = {
        connected: false,
        async connect() {
            this.connected = true;
            return { getPrimaryService: async () => ({ getCharacteristic: async (uuid) => (uuid.startsWith("1f58e6d9") ? input : output) }) };
        },
        disconnect() { this.connected = false; fake.disconnects++; if (handlers.lost) handlers.lost(); }
    };
    fake.drop = () => { gatt.connected = false; handlers.lost(); };
    fake.api = {
        requestDevice: async (options) => {
            fake.filters = options.filters;
            return { gatt, addEventListener: (name, f) => { handlers.lost = f; } };
        }
    };
    return fake;
}

async function startBluetooth(store) {
    const d = loadDashboard("https://bank.example/", store);
    const fake = fakeBluetooth();
    let windowClosed = false;
    d.context.navigator.bluetooth = fake.api;
    d.context.window.close = () => { windowClosed = true; };
    vm.runInContext("sendSecure = originalSendSecure; isConnected = false; authState = 'UNKNOWN';", d.context);
    await vm.runInContext("connectBluetooth()", d.context);
    d.fake = fake;
    d.windowClosed = () => windowClosed;
    d.settle = async () => { await new Promise((r) => setTimeout(r, 30)); await vm.runInContext("sendQueue", d.context); };
    d.value = (expression) => vm.runInContext(expression, d.context);
    d.sentText = () => Buffer.concat(fake.written).toString();
    return d;
}

async function retryTests() {
    for (const [failures, expected] of [[0, true], [3, true], [5, true], [6, false]]) {
        const context = { TextDecoder, TextEncoder, console, setTimeout };
        vm.createContext(context);
        vm.runInContext(read("bluetooth.js"), context);
        vm.runInContext("PolkeyBluetooth.CONNECT_PAUSE = 5", context);
        let attempts = 0;
        let lost = 0;
        let handler = null;
        let listening = 0;
        const characteristic = {
            addEventListener() { listening++; },
            removeEventListener() { listening--; },
            startNotifications: async () => { if (attempts <= failures) throw new Error("not ready"); }
        };
        const gatt = {
            connected: false,
            async connect() {
                attempts++;
                if (attempts <= failures && attempts % 2) throw new Error("Connection attempt failed.");
                this.connected = true;
                return { getPrimaryService: async () => ({ getCharacteristic: async () => characteristic }) };
            },
            disconnect() { this.connected = false; setTimeout(() => handler(), 0); }
        };
        context.navigator = { bluetooth: { requestDevice: async () => ({ gatt, addEventListener: (name, f) => { handler = f; } }) } };
        context.onClose = () => lost++;
        let link = null;
        try {
            link = await vm.runInContext("PolkeyBluetooth.open(() => {}, onClose)", context);
        } catch (error) {}
        await new Promise((r) => setTimeout(r, 20));
        check(`bluetooth connects after ${failures} failures`, !!link === expected && attempts === Math.min(failures + 1, 6) && lost === 0);
        if (link) {
            check(`bluetooth keeps one listener after ${failures} failures`, listening === 1);
            gatt.connected = false;
            handler();
            check(`bluetooth reports a later loss after ${failures} failures`, lost === 1);
        }
    }
}

async function bluetoothTests() {
    const context = { TextDecoder, TextEncoder, console };
    vm.createContext(context);
    vm.runInContext(read("bluetooth.js"), context);
    vm.runInContext(read("ctap-link.js"), context);
    const lines = [];
    context.collect = (line) => lines.push(line);
    const feed = vm.runInContext("PolkeyBluetooth.lineReader(collect)", context);
    const data = Buffer.from("pierwsza\r\nzażółć\n\nostatnia\n");
    for (const byte of data) await feed(Buffer.from([byte]));
    check("bluetooth lines survive single byte fragments", lines.join("|") === "pierwsza|zażółć|ostatnia");
    lines.length = 0;
    vm.runInContext("PolkeyBluetooth.MAX_LINE = 8", context);
    const bounded = vm.runInContext("PolkeyBluetooth.lineReader(collect)", context);
    await bounded(Buffer.from("1234567890"));
    await bounded(Buffer.from("abc\nok\n"));
    check("oversized bluetooth line is dropped", lines.join("|") === "ok");

    const identity = await newIdentity();
    const store = {};
    let d = await startBluetooth(store);
    check("bluetooth asks for the management service", d.fake.filters[0].services[0] === "1f58e6d8-7ced-4bae-9a84-469113d44da4");
    check("bluetooth subscribes before the handshake", d.fake.subscribed && d.sentText().startsWith("DH_INIT:"));
    check("handshake fits the write limit", d.fake.written.every((c) => c.length <= 180));
    const device = await deviceReply(d.sentText().trim().slice("DH_INIT:".length), identity);
    d.fake.written.length = 0;
    d.fake.notify(device.line.slice(0, 50));
    d.fake.notify(device.line.slice(50) + "\n");
    await d.settle();
    check("bluetooth pairing is still required", d.value("authState") === "PAIRING_REQ" && d.fake.written.length === 0);
    d.fake.failures = 2;
    await d.value("confirmPairing()");
    await new Promise((r) => setTimeout(r, 500));
    await d.settle();
    let opened = await device.open(d.sentText());
    check("refused writes are retried without duplicates", opened.message.cmd === "RESTART_SYSTEM" && opened.counter === 0);
    d.fake.notify((await device.seal(0, { type: "event", module: "SECURITY", event: "PIN_OK" })) + "\n");
    await d.settle();
    check("bluetooth events are processed", d.value("authState") === "READY");
    d.fake.written.length = 0;
    await d.value("sendSecure({ cmd: 'BACKUP_IMPORT_CHUNK', data: 'ab'.repeat(1024) })");
    opened = await device.open(d.sentText());
    check("long commands are split and rejoin", d.fake.written.length > 20 && d.fake.written.every((c) => c.length <= 180) && opened.message.data.length === 2048);
    let reply;
    d.deliver({ target: "dashboard", type: "PING" }, popup);
    reply = d.deliver({ target: "dashboard", type: "PING" }, popup);
    check("popup learns the transport", reply.transport === "bluetooth" && reply.connected);
    d.fake.drop();
    await new Promise((r) => setTimeout(r, 300));
    check("lost bluetooth link locks without closing the tab", d.value("authState") === "UNKNOWN" && d.value("tunnel") === null && !d.windowClosed());

    d = await startBluetooth(store);
    d.fake.notify('{"type":"error","module":"SYS","error_code":"SESSION_BUSY"}\n');
    await new Promise((r) => setTimeout(r, 300));
    check("busy device ends the bluetooth session", d.value("link") === null && d.fake.disconnects === 1 && !d.windowClosed());

    d = await startBluetooth(store);
    d.fake.notify('{"type":"error","module":"SYS","error_code":"TUNNEL_REQUIRED"}\n');
    await d.settle();
    check("other plaintext errors are ignored", d.value("link") !== null);
    await d.value("disconnect(false)");
    check("manual disconnect closes the link", d.fake.disconnects === 1 && d.value("link") === null);
}

const popup = { id: ID, url: BASE + "popup.html" };
const page = (url, extra = {}) => ({ id: ID, url, frameId: 0, tab: { id: 7, url }, ...extra });

function answer(d, message, sender) {
    return new Promise((resolve) => {
        const timer = setTimeout(() => resolve(undefined), 400);
        d.listen(message, sender, (reply) => { clearTimeout(timer); resolve(reply); });
    });
}

async function popupTests() {
    const login = "bob";
    const fillMessage = (type, pageKey = "https://bank.example") => ({ target: "dashboard", type, login, tabId: 7, pageKey });
    const outsiders = [page("https://evil.example/"), { id: ID, url: BASE + "passkey.html" }, { id: ID, url: BASE + "dashboard.html" },
        { id: "other", url: "chrome-extension://other/popup.html" }];
    for (const type of ["CONNECT", "SHOW_CHOOSER", "CONFIRM_PAIRING", "REJECT_PAIRING", "FILL_PASS", "GENERATE_PASS"]) {
        for (const outsider of outsiders) {
            const d = loadDashboard("https://bank.example/");
            const reply = await answer(d, fillMessage(type), outsider);
            check(`${type} is refused for ${outsider.url}`, reply === undefined && d.sent.length === 0);
        }
    }

    let d = loadDashboard("https://bank.example/");
    let reply = await answer(d, fillMessage("FILL_PASS"), popup);
    check("popup fills a password for the open page", reply.status === "ok" && d.sent.length === 1 &&
        d.sent[0].cmd === "GET_PASS" && d.sent[0].site === "bank.example" && d.sent[0].login === login);

    d = loadDashboard("https://bank.example/");
    reply = await answer(d, fillMessage("GENERATE_PASS"), popup);
    check("popup generates a password for the open page", reply.status === "ok" && d.sent.length === 1 &&
        d.sent[0].cmd === "SAVE_PASS" && d.sent[0].autogen === true && d.sent[0].site === "bank.example");

    d = loadDashboard("https://evil.example/");
    reply = await answer(d, fillMessage("FILL_PASS"), popup);
    check("popup fill stops when the page changed", reply.status === "page-changed" && d.sent.length === 0);

    d = loadDashboard("https://bank.example/");
    vm.runInContext("authState = 'PIN_REQ'", d.context);
    reply = await answer(d, fillMessage("FILL_PASS"), popup);
    check("popup fill needs an unlocked vault", reply.status === "ignored" && d.sent.length === 0);

    d = loadDashboard("https://bank.example/");
    vm.runInContext("isConnected = false; authState = 'UNKNOWN'", d.context);
    for (const link of ["usb", "bluetooth"]) {
        reply = await answer(d, { target: "dashboard", type: "CONNECT", link }, popup);
        check(`connect over ${link} without permission asks for a click`, reply.status === "permission");
    }
    vm.runInContext("link = { kind: 'bluetooth' }", d.context);
    reply = await answer(d, { target: "dashboard", type: "CONNECT", link: "bluetooth" }, popup);
    check("connect reports an open link", reply.status === "connected");

    for (const [name, nearby, expected] of [["in range", 1, "connected"], ["out of range", -1, "absent"]]) {
        d = loadDashboard("https://bank.example/");
        const fake = fakeBluetooth();
        let chooser = 0;
        let watched = 0;
        let stopped = 0;
        const known = [];
        for (let index = 0; index < 2; index++) {
            const device = await fake.api.requestDevice({ filters: [] });
            let seen = null;
            known.push({
                gatt: device.gatt,
                addEventListener: (type, handler) => { if (type === "advertisementreceived") seen = handler; },
                watchAdvertisements: async ({ signal }) => {
                    watched++;
                    signal.addEventListener("abort", () => stopped++);
                    if (index === nearby) setTimeout(seen, 20);
                }
            });
        }
        d.context.navigator.bluetooth = { getDevices: async () => known, requestDevice: async () => { chooser++; throw new Error("chooser"); } };
        d.context.AbortController = AbortController;
        d.context.setTimeout = setTimeout;
        d.context.clearTimeout = clearTimeout;
        vm.runInContext("PolkeyBluetooth.SEARCH_MS = 100; isConnected = false; authState = 'UNKNOWN'", d.context);
        reply = await answer(d, { target: "dashboard", type: "CONNECT", link: "bluetooth" }, popup);
        check(`remembered key ${name} needs no device list`, !!reply && reply.status === expected && chooser === 0 && watched === 2 && stopped === 2);
        check(`remembered key ${name} link state`, vm.runInContext("link ? link.kind : null", d.context) === (expected === "connected" ? "bluetooth" : null) &&
            vm.runInContext("connecting", d.context) === false);
    }

    for (const [requested, expected] of [[undefined, 1], ["bluetooth", 0], ["usb", 0]]) {
        d = loadDashboard("https://bank.example/");
        d.context.navigator.serial.getPorts = async () => [{ getInfo: () => ({ usbVendorId: 0x303a }) }];
        d.context.opened = [];
        vm.runInContext("isConnected = false; connect = async () => { opened.push('usb'); }", d.context);
        if (requested) d.session.requestedLink = requested;
        await d.start();
        check(`terminal started for ${requested || "the user"} opens USB ${expected} times`,
            d.context.opened.length === expected && !("requestedLink" in d.session));
    }

    const serialPort = (vendor, opened) => ({
        getInfo: () => ({ usbVendorId: vendor }),
        open: async () => opened.push(vendor),
        close: async () => {},
        readable: { getReader: () => ({ read: () => new Promise(() => {}), cancel: async () => {}, releaseLock() {} }) },
        writable: { getWriter: () => ({ write: async () => {}, releaseLock() {} }) }
    });
    for (const [name, vendors, expected] of [["after the debug port", [0x1a86, 0x303a], [0x303a]], ["missing", [0x1a86], []]]) {
        d = loadDashboard("https://bank.example/");
        const opened = [];
        const requests = [];
        d.context.navigator.serial.getPorts = async () => vendors.map((vendor) => serialPort(vendor, opened));
        d.context.navigator.serial.requestPort = async (options) => { requests.push(options.filters[0].usbVendorId); throw new Error("no gesture"); };
        vm.runInContext("isConnected = false; authState = 'UNKNOWN'", d.context);
        reply = await answer(d, { target: "dashboard", type: "CONNECT", link: "usb" }, popup);
        check(`only the key port is opened when it is ${name}`, opened.join() === expected.join() &&
            reply.status === (expected.length ? "connected" : "permission"));
        if (!expected.length) {
            await vm.runInContext("connect()", d.context);
            check("the device list offers only the key", requests.join() === String(0x303a) && opened.length === 0);
        }
    }

    d = loadDashboard("https://bank.example/");
    vm.runInContext("isConnected = false; authState = 'UNKNOWN'; connecting = true", d.context);
    setTimeout(() => vm.runInContext("connecting = false; link = { kind: 'bluetooth' }", d.context), 150);
    d.context.setTimeout = setTimeout;
    reply = await answer(d, { target: "dashboard", type: "CONNECT", link: "bluetooth" }, popup);
    check("popup waits for a connection in progress", !!reply && reply.status === "connected");

    const identity = await newIdentity();
    const store = {};
    d = await startSession(store);
    const device = await deviceReply(d.hostHex, identity);
    await d.line(device.line);
    const state = d.deliver({ target: "dashboard", type: "PING" }, popup);
    check("popup learns the pairing code", state.authState === "PAIRING_REQ" && /^[0-9A-F]{4}-[0-9A-F]{4}$/.test(state.pairing.code));
    reply = await answer(d, { target: "dashboard", type: "CONFIRM_PAIRING", code: "0000-0000" }, popup);
    check("stale pairing code is not accepted", reply.status === "stale" && d.written.length === 0 && !store.pinnedDevice);
    reply = await answer(d, { target: "dashboard", type: "CONFIRM_PAIRING", code: state.pairing.code }, popup);
    await vm.runInContext("sendQueue", d.context);
    check("popup can confirm the pairing", reply.status === "ok" && store.pinnedDevice === device.identity && d.written.length === 1);
    await d.line(await device.seal(0, { type: "event", module: "SYS", event: "BOOT", data: { pin_set: true, storage_tampered: true } }));
    check("popup learns about tampered storage", d.deliver({ target: "dashboard", type: "PING" }, popup).tampered === true);
}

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

    await popupTests();
    await tunnelTests();
    await bluetoothTests();
    await retryTests();

    console.log(`${passed} checks passed, ${failed} failed`);
    process.exit(failed ? 1 : 0);
}

main();
