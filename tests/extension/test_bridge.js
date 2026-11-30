const fs = require("fs");
const path = require("path");
const vm = require("vm");

const plugin = path.join(__dirname, "..", "..", "plugin");
const read = (name) => fs.readFileSync(path.join(plugin, name), "utf8");
const ID = "abcdef";
const BASE = `chrome-extension://${ID}/`;

let passed = 0;
let failed = 0;
function check(name, ok, detail) {
    if (ok) passed++;
    else { failed++; console.log("FAIL " + name + (detail === undefined ? "" : ` -> ${detail}`)); }
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 5));

async function outcome(promise) {
    try { return { value: await promise }; } catch (error) { return { error: error.message }; }
}

async function linkTests() {
    const context = { atob, btoa, setTimeout: (f, ms) => setTimeout(f, ms === 120000 ? 40 : ms), clearTimeout };
    vm.createContext(context);
    vm.runInContext(read("ctap-link.js"), context);
    const sent = [];
    const notices = [];
    context.send = (command) => sent.push(command);
    context.notify = (owner, status) => notices.push([owner, status]);
    const link = vm.runInContext("PolkeyCtapLink.create(send, notify)", context);
    const event = (name, data) => link.handle({ type: "event", module: "CTAP", event: name, data });
    const encode = (text) => Buffer.from(text, "binary").toString("base64");

    check("other messages are left alone", link.handle(null) === false && link.handle({ type: "event", module: "SYS", event: "BOOT" }) === false &&
        link.handle({ type: "error", module: "SECURITY", error_code: "PIN_REQ" }) === false);

    let call = link.run("a", "BA==");
    const id = sent[0].id;
    check("command format", sent[0].cmd === "CTAP" && sent[0].data === "BA==" && Number.isInteger(id));
    check("second request is refused", (await outcome(link.run("b", "BA=="))).error.includes("Another"));
    link.cancel("b");
    check("foreign cancel is ignored", sent.length === 1);
    link.cancel("a");
    check("cancel names the request", sent[1].cmd === "CTAP_CANCEL" && sent[1].id === id);
    event("KEEPALIVE", { id: id + 1, status: 9 });
    event("KEEPALIVE", { id, status: 2 });
    check("keepalive reaches the owner", notices.length === 1 && notices[0].join() === "a,2");
    event("RESPONSE", { id: id + 1, seq: 0, last: true, data: encode("x") });
    event("RESPONSE", { id, seq: 0, last: false, data: encode("a") });
    event("RESPONSE", { id, seq: 1, last: false, data: encode("bc") });
    event("RESPONSE", { id, seq: 2, last: true, data: encode("d\x00\xff") });
    check("chunks are joined as bytes", (await call).toString() === encode("abcd\x00\xff"));
    check("late chunks are swallowed", event("RESPONSE", { id, seq: 3, last: true, data: encode("z") }) === true);

    for (const damaged of [{ seq: 1, last: true, data: encode("a") }, { seq: 0, last: true, data: "***" }, { seq: 0, last: true }]) {
        call = outcome(link.run("a", "BA=="));
        event("RESPONSE", Object.assign({ id: sent.at(-1).id }, damaged));
        check("damaged answer is reported", (await call).error.includes("damaged"), JSON.stringify(damaged));
    }
    for (const [code, text] of [["BUSY", "busy"], ["NOT_ALLOWED", "not allow"], ["TOO_LARGE", "too large"], ["BAD_REQUEST", "rejected"], ["SOMETHING", "SOMETHING"]]) {
        call = outcome(link.run("a", "BA=="));
        event(code, { id: sent.at(-1).id });
        check(`${code} is reported`, (await call).error.includes(text));
    }
    for (const message of [{ type: "error", module: "CTAP", error_code: "UNAVAILABLE" }, { type: "error", module: "SECURITY", error_code: "PIN_REQ" },
        { type: "error", module: "SYS", error_code: "UNKNOWN_CMD" }]) {
        call = outcome(link.run("a", "BA=="));
        link.handle(message);
        check(`${message.error_code} ends the request`, !!(await call).error);
    }
    call = outcome(link.run("a", "BA=="));
    link.reset();
    check("closed connection ends the request", (await call).error.includes("closed"));
    check("silent key times out", (await outcome(link.run("a", "BA=="))).error.includes("did not answer"));
    call = link.run("a", "BA==");
    event("RESPONSE", { id: sent.at(-1).id, seq: 0, last: true, data: encode("ok") });
    check("link works after errors", (await call) === encode("ok"));
}

function loadBroker() {
    const state = { local: {}, session: {}, registered: [], windows: [], sent: [], created: [], removed: [], tabUrl: "https://site.example/page", nextWindow: 10 };
    const listeners = {};
    const on = (name) => ({ addListener: (f) => { listeners[name] = f; } });
    const area = (store) => ({
        get: async (key) => ({ [key]: store[key] }),
        set: async (values) => Object.assign(store, JSON.parse(JSON.stringify(values))),
        remove: async (key) => { delete store[key]; }
    });
    const context = {
        URL, encodeURIComponent,
        chrome: {
            storage: { local: area(state.local), session: area(state.session), onChanged: on("changed") },
            scripting: {
                getRegisteredContentScripts: async () => state.registered.slice(),
                registerContentScripts: async (scripts) => {
                    if (scripts.some((script) => state.registered.some((other) => other.id === script.id))) throw new Error("duplicate");
                    state.registered.push(...scripts);
                },
                unregisterContentScripts: async ({ ids }) => { state.registered = state.registered.filter((script) => !ids.includes(script.id)); }
            },
            runtime: { id: ID, getURL: (p) => BASE + p, onMessage: on("message"), onInstalled: on("installed"), onStartup: on("startup") },
            windows: {
                create: async (options) => { const window = { id: state.nextWindow++ }; state.windows.push(window); state.created.push(options); return window; },
                getAll: async () => state.windows.slice(),
                remove: async (id) => { state.removed.push(id); state.windows = state.windows.filter((w) => w.id !== id); },
                onRemoved: on("removed")
            },
            tabs: {
                get: async (id) => ({ id, url: state.tabUrl }),
                sendMessage: async (id, message, options) => { state.sent.push({ id, message, options }); }
            }
        }
    };
    vm.createContext(context);
    vm.runInContext(read("webauthn/rp.js"), context);
    vm.runInContext(read("passkey-broker.js"), context);
    vm.runInContext("PolkeyBroker.start()", context);
    const message = (body, sender) => new Promise((resolve) => {
        const waits = listeners.message(body, sender, resolve);
        if (waits !== true) setTimeout(() => resolve(undefined), 5);
    });
    return { state, listeners, message };
}

const page = (url = "https://site.example/page", extra = {}) => Object.assign({ id: ID, url, frameId: 0, tab: { id: 7, url } }, extra);
const request = (id = "r1", kind = "get") => ({ target: "background", type: "PASSKEY_REQUEST", requestId: id, kind, options: { challenge: "AAAA" } });

async function brokerTests() {
    let broker = loadBroker();
    check("disabled provider falls back", (await broker.message(request(), page())).action === "fallback" && broker.state.created.length === 0);
    broker.state.local.passkeyProvider = true;
    broker.listeners.changed({ passkeyProvider: {} }, "local");
    await tick();
    const ids = broker.state.registered.map((script) => `${script.id}:${script.world}`).join();
    check("enabling registers both scripts", ids === "polkey-passkey-page:MAIN,polkey-passkey-bridge:ISOLATED", ids);
    check("scripts match secure pages only", broker.state.registered.every((script) =>
        script.matches.join() === "https://*/*,http://localhost/*,http://*.localhost/*" && !script.allFrames && script.runAt === "document_start"));
    broker.listeners.installed();
    broker.listeners.startup();
    await tick();
    check("registering twice does not duplicate", broker.state.registered.length === 2);

    for (const [name, sender] of [["subframe", page(undefined, { frameId: 2 })], ["other extension", page(undefined, { id: "zzz" })],
        ["no tab", page(undefined, { tab: undefined })], ["plain http", page("http://site.example/")], ["file page", page("file:///x.html")],
        ["address", page("https://10.0.0.1/")], ["data page", page("data:text/html,x")]]) {
        check(`${name} is refused`, (await broker.message(request(), sender)).action === "fallback" && broker.state.created.length === 0);
    }
    check("unknown kind is refused", (await broker.message(request("r1", "delete"), page())).action === "fallback");

    const hidden = await broker.message(request(), page(undefined, { tab: { id: 7, active: false } }));
    check("background tab cannot open a window", hidden.error && hidden.error.name === "NotAllowedError" && broker.state.created.length === 0);

    const accepted = await broker.message(Object.assign(request(), { origin: "https://bank.example" }), page());
    check("request opens a window", accepted.action === "pending" && broker.state.created.length === 1 &&
        broker.state.created[0].url === BASE + "passkey.html?request=r1" && broker.state.created[0].type === "popup");
    check("origin comes from the sender", broker.state.session.passkeyRequest.origin === "https://site.example" &&
        broker.state.session.passkeyRequest.tabId === 7 && broker.state.session.passkeyRequest.windowId === 10);
    const busy = await broker.message(request("r2"), page("https://other.example/", { tab: { id: 8 } }));
    check("second request is refused while a window is open", busy.error && busy.error.name === "NotAllowedError" && broker.state.created.length === 1);
    await broker.message({ target: "background", type: "PASSKEY_ABORT", requestId: "r1" }, page("https://other.example/", { tab: { id: 8 } }));
    await broker.message({ target: "background", type: "PASSKEY_ABORT", requestId: "r9" }, page());
    await tick();
    check("foreign abort is ignored", broker.state.removed.length === 0);
    await broker.message({ target: "background", type: "PASSKEY_ABORT", requestId: "r1" }, page());
    await tick();
    check("abort closes the window", broker.state.removed.join() === "10" && !broker.state.session.passkeyRequest);

    await broker.message(request("r3"), page());
    broker.listeners.removed(999);
    await tick();
    check("unrelated window is ignored", broker.state.sent.length === 0);
    broker.listeners.removed(11);
    await tick();
    const reply = broker.state.sent[0];
    check("closing the window rejects the request", reply && reply.id === 7 && reply.options.frameId === 0 &&
        reply.message.requestId === "r3" && reply.message.reply.error.name === "NotAllowedError" && !broker.state.session.passkeyRequest);

    broker.state.windows = [];
    await broker.message(request("r4"), page());
    broker.state.tabUrl = "https://elsewhere.example/";
    broker.state.sent.length = 0;
    broker.listeners.removed(12);
    await tick();
    check("navigated tab receives nothing", broker.state.sent.length === 0);

    broker.state.local.passkeyProvider = false;
    broker.listeners.changed({ passkeyProvider: {} }, "local");
    await tick();
    check("disabling removes the scripts", broker.state.registered.length === 0);
}

async function main() {
    await linkTests();
    await brokerTests();
    console.log(`${passed} checks passed, ${failed} failed`);
    process.exit(failed ? 1 : 0);
}

main().catch((error) => {
    console.log(error);
    process.exit(1);
});
