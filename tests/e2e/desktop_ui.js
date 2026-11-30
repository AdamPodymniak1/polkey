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
    const listeners = {};
    const state = {
        calls: [],
        errors: {},
        snapshot: { connection: null, provider: { kind: "virtual-key", active: false }, paired: false, link: null },
        info: { versions: ["FIDO_2_1"], pin_set: true, fingerprint: false, algorithms: [-7, -48], aaguid: "abcd" }
    };
    window.mock = state;
    window.mockEmit = (name, payload) => (listeners[name] || []).forEach((handler) => handler({ payload }));
    window.__TAURI__ = {
        core: {
            invoke: async (command, values) => {
                state.calls.push([command, values]);
                if (state.errors[command]) throw state.errors[command];
                if (command === "snapshot") return JSON.parse(JSON.stringify(state.snapshot));
                if (command === "list_ports") return [{ path: "COM7", description: "303a:1001 Polkey", likely: true }, { path: "COM1", description: "", likely: false }];
                if (command === "key_info") return state.info;
                return null;
            }
        },
        event: { listen: async (name, handler) => { (listeners[name] = listeners[name] || []).push(handler); } }
    };
}

async function main() {
    const browser = await chromium.launch();
    const errors = [];
    try {
        const page = await browser.newPage({ viewport: { width: 460, height: 640 } });
        page.on("pageerror", (error) => errors.push(error.message));
        await page.addInitScript(mock);
        await page.goto(pathToFileURL(path.join(__dirname, "..", "..", "desktop", "ui", "index.html")).href);
        await page.waitForFunction(() => document.querySelectorAll("#ports option").length === 2);
        const visible = (id) => page.isVisible(`#${id}`);
        const calls = () => page.evaluate(() => window.mock.calls);
        const last = async (command) => (await calls()).filter((call) => call[0] === command).pop();
        const set = async (changes) => {
            await page.evaluate((value) => { Object.assign(window.mock.snapshot, value); window.mockEmit("changed"); }, changes);
            await page.waitForTimeout(100);
        };

        check("poczatek: formularz polaczenia", await visible("connectSection") && !(await visible("pairing")) && !(await visible("connected")));
        check("poczatek: brak przycisku zapomnienia", !(await visible("forget")));
        await page.click("#connectBluetooth");
        check("polaczenie Bluetooth", (await last("connect"))[1].link === "bluetooth");
        await page.click("#connectUsb");
        check("polaczenie USB wybiera port", (await last("connect"))[1].link === "usb:COM7");

        await set({ connection: { link: "bluetooth", state: "pairing", code: "ABCD-1234", changed: false } });
        check("parowanie: kod", await visible("pairing") && (await page.innerText("#pairingCode")) === "ABCD-1234");
        check("parowanie: bez ostrzezenia", !(await page.innerText("#pairingMessage")).startsWith("WARNING"));
        await page.click("#pairingConfirm");
        check("parowanie: potwierdzenie z kodem", (await last("confirm_pairing"))[1].code === "ABCD-1234");
        await set({ connection: { link: "usb", state: "pairing", code: "FFFF-0000", changed: true } });
        check("parowanie: ostrzezenie o innym kluczu", (await page.innerText("#pairingMessage")).startsWith("WARNING"));
        await page.click("#pairingReject");
        check("parowanie: rezygnacja", !!(await last("disconnect")));

        await set({ connection: { link: "bluetooth", state: "ready", identity: "04aa" }, paired: true });
        check("polaczono: status", (await page.innerText("#status")) === "Connected over Bluetooth");
        check("polaczono: informacje o kluczu", (await page.innerText("#info")).includes("ML-DSA-44"));
        check("polaczono: sekcje", !(await visible("connectSection")) && await visible("disconnect") && await visible("forget"));
        await page.click("#providerStart");
        check("dostawca: wlaczenie", !!(await last("start_provider")));
        await set({ provider: { kind: "virtual-key", active: true } });
        check("dostawca: stan wlaczony", await visible("providerStop") && !(await visible("providerStart")) &&
            (await page.innerText("#providerText")).includes("virtual security key is active"));
        await page.click("#providerStop");
        check("dostawca: wylaczenie", !!(await last("stop_provider")));
        await page.evaluate(() => { window.mock.errors.start_provider = "/dev/uhid cannot be opened"; });
        await set({ provider: { kind: "virtual-key", active: false } });
        await page.click("#providerStart");
        check("dostawca: blad widoczny", (await page.innerText("#error")).includes("/dev/uhid"));

        await set({ connection: { link: "usb", state: "closed", reason: "the connection was lost" } });
        check("rozlaczenie: powod i formularz", (await page.innerText("#status")).includes("the connection was lost") && await visible("connectSection"));
        await set({ provider: { kind: "none", active: false } });
        check("brak dostawcy na nieobslugiwanym systemie", !(await visible("providerStart")));

        await page.evaluate(() => window.mockEmit("prompt", { kind: "notice", text: "<img src=x onerror=alert(1)>" }));
        check("komunikat jest tekstem", (await page.innerText("#promptText")).startsWith("<img") && (await page.locator("#prompt img").count()) === 0);
        await page.evaluate(() => window.mockEmit("prompt", { kind: "pin", id: 5, retries: 7 }));
        check("pytanie o PIN", await visible("pinForm") && (await page.innerText("#promptText")).includes("7 attempts"));
        await page.fill("#pin", "123456");
        await page.press("#pin", "Enter");
        const pin = await last("answer_prompt");
        check("PIN trafia do aplikacji i znika z pola", pin[1].id === 5 && pin[1].answer === "123456" &&
            (await page.inputValue("#pin")) === "" && !(await visible("pinForm")));
        await page.evaluate(() => window.mockEmit("prompt", { kind: "accounts", id: 6, accounts: [
            { name: "anna@example.com", display_name: "Anna", id: "01" }, { name: "", display_name: "", id: "02" }] }));
        check("lista kont", (await page.locator("#accounts button").allInnerTexts()).join("|") === "Anna (anna@example.com)|Account 2");
        await page.locator("#accounts button").nth(1).click();
        check("wybor konta", (await last("answer_prompt"))[1].answer === "1");
        await page.evaluate(() => window.mockEmit("prompt", { kind: "pin", id: 7, retries: 1 }));
        await page.click("#promptCancel");
        const cancelled = await last("answer_prompt");
        check("rezygnacja z PIN", cancelled[1].id === 7 && cancelled[1].answer === null && !(await visible("prompt")));
        await page.evaluate(() => window.mockEmit("prompt", { kind: "done" }));
        check("koniec operacji chowa panel", !(await visible("prompt")));
        const width = await page.evaluate(() => document.documentElement.scrollWidth);
        check("brak przewijania poziomego", width <= 460, width);
        await set({ connection: { link: "bluetooth", state: "ready", identity: "04bb" }, provider: { kind: "windows-plugin", active: false } });
        await page.screenshot({ path: path.join(runtime, "desktop-ui.png"), fullPage: true });
        check("brak bledow strony", errors.length === 0, errors.join(" | "));
    } finally {
        await browser.close();
    }
    console.log(`\nZALICZONE: ${passed}  NIEUDANE: ${failed}`);
    process.exit(failed ? 1 : 0);
}

main().catch((error) => {
    console.log(error);
    process.exit(1);
});
