const os = require("os");
const path = require("path");
const { pathToFileURL } = require("url");

const runtime = process.env.POLKEY_RUNTIME || path.join(process.env.TEMP || os.tmpdir(), "polkey-e2e");
const { chromium } = require(path.join(runtime, "node_modules", "playwright"));

let passed = 0;
let failed = 0;
function check(name, ok, detail) {
    if (ok) passed++;
    else failed++;
    console.log((ok ? "OK    " : "BLAD  ") + name + (ok || detail === undefined ? "" : `  -> ${detail}`));
}

function mock() {
    const state = { ping: null, sent: [], listeners: [], url: "https://bank.example/login", terminal: false, connect: "permission", focused: [], created: 0, forgetful: false, opened: [], session: {} };
    window.mock = state;
    Object.defineProperty(navigator, "bluetooth", { configurable: true, get: () => (state.forgetful ? {} : { getDevices: async () => [] }) });
    window.emit = (module, event, data) => state.listeners.forEach((handler) => handler(
        { target: "popup", type: "SERIAL_OUTPUT", json: { type: "event", module, event, data } },
        { id: "x", url: "chrome-extension://x/dashboard.html" }, () => {}));
    window.chrome = {
        storage: { local: { get: async () => ({}), set: async () => {} }, session: { set: async (values) => { Object.assign(state.session, values); } } },
        runtime: {
            id: "x",
            getURL: (file) => "chrome-extension://x/" + file,
            onMessage: { addListener: (handler) => state.listeners.push(handler) },
            sendMessage: (message, callback) => {
                state.sent.push(message);
                let reply = { status: "ok" };
                if (message.type === "PING") reply = state.ping || (state.terminal ? { connected: false, authState: "UNKNOWN" } : null);
                if (message.type === "CONNECT") reply = { status: state.connect };
                if (callback) {
                    callback(reply);
                    return undefined;
                }
                return Promise.resolve(reply);
            }
        },
        tabs: {
            query: (filter, callback) => {
                const list = filter.active ? [{ id: 5, url: state.url }]
                    : state.terminal ? [{ id: 9, url: "chrome-extension://x/dashboard.html" }] : [];
                if (callback) callback(list);
                return Promise.resolve(list);
            },
            create: async (options) => {
                state.opened.push({ ...options, requested: state.session.requestedLink });
                if (options.url !== "dashboard.html") return { id: 11 };
                state.terminal = true;
                state.created++;
                return { id: 9 };
            },
            update: async (id) => { state.focused.push(id); },
            remove: async () => {}
        }
    };
}

async function main() {
    const browser = await chromium.launch();
    const errors = [];
    try {
        const page = await browser.newPage({ viewport: { width: 380, height: 600 } });
        page.on("pageerror", (error) => errors.push(error.message));
        await page.addInitScript(mock);
        await page.goto(pathToFileURL(path.join(__dirname, "..", "..", "plugin", "popup.html")).href);
        const visible = (id) => page.isVisible(`#${id}`);
        const sent = () => page.evaluate(() => window.mock.sent.filter((message) => message.type !== "PING"));
        const clear = () => page.evaluate(() => { window.mock.sent = []; window.mock.focused = []; });
        const commands = async () => (await sent()).filter((message) => message.type === "SEND").map((message) => message.payload);
        const state = async (ping) => {
            await page.evaluate((value) => { window.mock.ping = value; }, ping);
            await page.waitForTimeout(1200);
        };
        const unlocked = { connected: true, authState: "READY", transport: "usb" };

        await page.waitForTimeout(200);
        check("brak terminala: przyciski polaczenia", await visible("connectUsbBtn") && await visible("openBluetoothBtn") && !(await visible("disconnectBtn")));

        await page.click("#connectUsbBtn");
        await page.waitForTimeout(400);
        let log = await sent();
        const focused = () => page.evaluate(() => window.mock.focused);
        check("USB bez zgody: wyjasnienie w popupie, bez przelaczania karty",
            await page.evaluate(() => window.mock.created === 1 && window.mock.opened[0].active === false) &&
            log.some((m) => m.type === "CONNECT" && m.link === "usb") &&
            !log.some((m) => m.type === "SHOW_CHOOSER") && (await focused()).length === 0 &&
            await visible("linkHelp") && !(await visible("linkHelpFlags")));
        check("nowa karta terminala wie, ze laczy popup", await page.evaluate(() => window.mock.opened[0].requested === "usb"));
        await page.click("#linkHelpChooser");
        await page.waitForTimeout(400);
        log = await sent();
        check("USB: karta terminala dopiero po kliknieciu",
            log.some((m) => m.type === "SHOW_CHOOSER" && m.link === "usb" && m.returnTabId === 5) && (await focused()).includes(9));
        await clear();
        await page.evaluate(() => { window.mock.connect = "connected"; });
        await page.click("#connectUsbBtn");
        await page.waitForTimeout(400);
        check("USB ze zgoda: bez przelaczania karty", (await focused()).length === 0 && !(await visible("linkHelp")) &&
            (await page.evaluate(() => window.mock.created)) === 1);

        const bluetooth = async (reply, forgetful) => {
            await clear();
            await page.evaluate(([value, flag]) => { window.mock.connect = value; window.mock.forgetful = flag; }, [reply, forgetful]);
            await page.click("#openBluetoothBtn");
            await page.waitForTimeout(400);
        };
        await page.evaluate(() => { window.mock.terminal = false; window.mock.session = {}; window.mock.opened = []; });
        await bluetooth("connected", false);
        check("Bluetooth bez otwartego terminala: bez automatycznego USB",
            await page.evaluate(() => window.mock.opened.length === 1 && window.mock.opened[0].requested === "bluetooth"));
        check("Bluetooth z zapamietanym kluczem: tylko popup", (await sent()).some((m) => m.type === "CONNECT" && m.link === "bluetooth") &&
            !(await sent()).some((m) => m.type === "SHOW_CHOOSER") && (await focused()).length === 0 && !(await visible("linkHelp")));
        await page.evaluate(() => { window.mock.terminal = false; window.mock.session = {}; window.mock.opened = []; });
        await page.click("#openDashboardBtn");
        await page.waitForTimeout(200);
        check("terminal otwarty recznie laczy sie jak dotad",
            await page.evaluate(() => window.mock.opened.length === 1 && window.mock.opened[0].requested === undefined));
        await bluetooth("permission", false);
        check("Bluetooth pierwszy raz: wybor klucza po kliknieciu", (await focused()).length === 0 &&
            await visible("linkHelp") && !(await visible("linkHelpFlags")) && (await page.innerText("#linkHelpChooser")) === "Choose the key");
        await bluetooth("absent", false);
        check("Bluetooth bez klucza w zasiegu", (await focused()).length === 0 && (await page.innerText("#linkHelpText")).includes("not found nearby"));
        await bluetooth("permission", true);
        check("Bluetooth bez pamieci urzadzen: wskazanie flagi", (await focused()).length === 0 && await visible("linkHelpFlags") &&
            (await page.innerText("#linkHelpText")).includes("new permissions backend"));
        await page.click("#linkHelpFlags");
        check("otwarcie flagi Chrome", await page.evaluate(() => window.mock.opened.some((o) => o.url === "chrome://flags/#enable-web-bluetooth-new-permissions-backend")));
        await page.click("#linkHelpChooser");
        await page.waitForTimeout(400);
        check("Bluetooth bez pamieci: terminal na zyczenie", (await sent()).some((m) => m.type === "SHOW_CHOOSER" && m.link === "bluetooth"));

        await state({ connected: true, authState: "PAIRING_REQ", transport: "usb", pairing: { code: "A1B2-C3D4", message: "New device." } });
        check("parowanie w popupie", await visible("pairingPanel") && (await page.innerText("#pairingCode")) === "A1B2-C3D4");
        await clear();
        await page.click("#pairingConfirm");
        await page.click("#pairingReject");
        log = await sent();
        check("parowanie: potwierdzenie z kodem i odrzucenie",
            log.some((m) => m.type === "CONFIRM_PAIRING" && m.code === "A1B2-C3D4") && log.some((m) => m.type === "REJECT_PAIRING"));

        await state({ connected: true, authState: "NEW_PIN_REQ", transport: "usb" });
        await clear();
        await page.fill("#pinInput", "123456");
        await page.fill("#pinRepeat", "123457");
        await page.click("#submitPinBtn");
        check("nowy PIN: rozne wartosci nie sa wysylane", (await commands()).length === 0 && (await page.innerText("#authNotice")).includes("do not match"));
        await page.fill("#pinRepeat", "123456");
        await page.click("#submitPinBtn");
        check("nowy PIN: wyslanie", (await commands()).some((c) => c.cmd === "CREATE_PIN" && c.pin === "123456"));

        await state({ connected: true, authState: "PIN_REQ", transport: "usb", tampered: true });
        check("naruszona pamiec: reset zamiast PIN", await visible("tamperPanel") && !(await visible("authSection")));
        await clear();
        await page.click("#btnTamperReset");
        await page.click("#dialogCancel");
        await page.waitForTimeout(100);
        check("reset: anulowanie nic nie wysyla", (await commands()).length === 0);
        await page.click("#btnTamperReset");
        await page.click("#dialogOk");
        await page.waitForTimeout(100);
        check("reset: po potwierdzeniu", (await commands()).some((c) => c.cmd === "FACTORY_RESET"));
        await state({ connected: true, authState: "PIN_REQ", transport: "bluetooth", tampered: true });
        check("reset tylko przez USB", await page.isDisabled("#btnTamperReset"));

        await state(unlocked);
        check("odblokowanie pokazuje karty", await page.isVisible("#navTabs") && (await page.innerText("#disconnectBtn")) === "Lock & Close Vault");
        await page.click('[data-tab="tab-dashboard"]');
        await page.waitForTimeout(100);
        await page.evaluate(() => window.emit("PASS", "LIST", { items: [{ website: "github.com", login: "anna" }, { website: "bank.example", login: "<img src=x>" }] }));
        check("lista: tekst pozostaje tekstem", (await page.locator("#passVisual img").count()) === 0);
        check("lista: haslo biezacej strony na gorze", (await page.locator("#passVisual .item-name").first().innerText()) === "bank.example");
        check("lista: wypelnianie tylko dla biezacej strony", (await page.locator('#passVisual button[title^="Fill"]').count()) === 1);
        await clear();
        await page.click('#passVisual button[title^="Fill"]');
        await page.waitForTimeout(100);
        check("wypelnianie strony", (await sent()).some((m) => m.type === "FILL_PASS" && m.tabId === 5 && m.pageKey === "https://bank.example" && m.login === "<img src=x>"));

        await clear();
        await page.click("#btnGeneratePage");
        await page.fill("#dialogInput", "<img src=x>");
        await page.press("#dialogInput", "Enter");
        await page.waitForTimeout(100);
        check("generowanie: istniejacy login odrzucony", !(await sent()).some((m) => m.type === "GENERATE_PASS"));
        await page.click("#btnGeneratePage");
        await page.fill("#dialogInput", "nowy");
        await page.press("#dialogInput", "Enter");
        await page.waitForTimeout(100);
        check("generowanie i wypelnienie", (await sent()).some((m) => m.type === "GENERATE_PASS" && m.login === "nowy"));

        await clear();
        await page.locator('#passVisual button[title^="Delete"]').first().click();
        await page.keyboard.press("Escape");
        await page.waitForTimeout(100);
        check("usuwanie: Escape anuluje", !(await sent()).some((m) => m.type === "CMD_DELETE_PASS"));
        await page.locator('#passVisual button[title^="Delete"]').first().click();
        await page.keyboard.press("Enter");
        await page.waitForTimeout(100);
        check("usuwanie: Enter domyslnie anuluje", !(await sent()).some((m) => m.type === "CMD_DELETE_PASS"));
        await page.locator('#passVisual button[title^="Delete"]').first().click();
        await page.click("#dialogOk");
        await page.waitForTimeout(100);
        check("usuwanie po potwierdzeniu", (await sent()).some((m) => m.type === "CMD_DELETE_PASS" && m.name === "bank.example"));

        await clear();
        await page.locator('#passVisual button[title^="Update"]').first().click();
        await page.click("#dialogOk");
        await page.waitForTimeout(100);
        check("zmiana hasla: puste pole generuje", (await commands()).some((c) => c.cmd === "UPDATE_PASS" && c.autogen === true));

        await page.evaluate(() => { window.mock.url = "chrome://settings/"; });
        await page.click('[data-tab="tab-status"]');
        await page.click('[data-tab="tab-dashboard"]');
        await page.waitForTimeout(100);
        check("strona bez HTTPS: brak paska strony", !(await visible("pageStrip")));

        await page.click('[data-tab="tab-settings"]');
        await page.waitForTimeout(100);
        check("ustawienia pytaja o zabezpieczenia", (await commands()).some((c) => c.cmd === "SECURITY_STATUS"));
        await page.evaluate(() => window.emit("SECURITY", "STATUS", { flash_encryption: false, secure_boot: false, efuse_hmac_key: false, passkey_key_source: "nvs_secret" }));
        check("stan zabezpieczen", (await page.innerText("#securityList")).includes("NVS secret"));
        await clear();
        await page.fill("#currentPinInput", "111111");
        await page.fill("#newPinInput", "222222");
        await page.click("#btnChangePin");
        check("zmiana PIN wymaga powtorzenia", (await commands()).length === 0);
        await page.fill("#repeatPinInput", "222222");
        await page.click("#btnChangePin");
        check("zmiana PIN", (await commands()).some((c) => c.cmd === "UPDATE_PIN" && c.new_pin === "222222"));

        check("brak przewijania poziomego", await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
        check("brak bledow strony", errors.length === 0, errors.join("; "));
    } finally {
        await browser.close();
    }
    console.log(`\nZALICZONE: ${passed}  NIEUDANE: ${failed}`);
    process.exit(failed ? 1 : 0);
}

main();
