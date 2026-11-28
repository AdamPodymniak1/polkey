const fs = require("fs");
const path = require("path");
const vm = require("vm");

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

function loadDashboard(tabUrl) {
    const listeners = [];
    const sent = [];
    const filled = [];
    const state = { tabUrl };
    const context = {
        URL, TextEncoder, TextDecoder, setTimeout, console,
        sent,
        document: { getElementById: stubElement },
        window: { addEventListener() {}, close() {} },
        navigator: { serial: { getPorts: async () => [], addEventListener() {} } },
        chrome: {
            runtime: {
                id: ID,
                getURL: (p) => BASE + p,
                sendMessage: async () => {},
                onMessage: { addListener: (f) => listeners.push(f) }
            },
            tabs: {
                get: async (id) => ({ id, url: state.tabUrl }),
                sendMessage: async (id, message) => { filled.push({ id, message }); }
            }
        }
    };
    vm.createContext(context);
    vm.runInContext(read("security.js"), context);
    vm.runInContext(read("dashboard.js"), context);
    vm.runInContext("isConnected = true; authState = 'READY'; sendSecure = async (p) => { sent.push(p); };", context);
    const deliver = (message, sender) => {
        let reply;
        listeners.forEach((f) => f(message, sender, (r) => { reply = r; }));
        return reply;
    };
    return { context, deliver, sent, filled, state };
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

    console.log(`${passed} checks passed, ${failed} failed`);
    process.exit(failed ? 1 : 0);
}

main();
