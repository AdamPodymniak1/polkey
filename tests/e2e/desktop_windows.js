const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawn } = require("child_process");

const runtime = process.env.POLKEY_RUNTIME || path.join(process.env.TEMP || os.tmpdir(), "polkey-e2e");
const { chromium } = require(path.join(runtime, "node_modules", "playwright"));
const executable = process.env.POLKEY_APP || path.join(runtime, "polkey-desktop.exe");
const settings = path.join(process.env.APPDATA, "pl.polkey.desktop");
const bluetooth = process.argv.includes("--ble");
const PORT = 9333;

let passed = 0;
let failed = 0;
function check(name, ok, detail) {
    if (ok) passed++;
    else failed++;
    console.log((ok ? "OK    " : "BLAD  ") + name + (ok || detail === undefined ? "" : `  -> ${detail}`));
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function start() {
    const process_ = spawn(executable, [], {
        stdio: "ignore",
        env: Object.assign({}, process.env, { WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${PORT}` })
    });
    for (let attempt = 0; attempt < 60; attempt++) {
        await sleep(500);
        try {
            const browser = await chromium.connectOverCDP(`http://127.0.0.1:${PORT}`);
            const page = browser.contexts()[0].pages()[0];
            if (page) {
                await page.waitForFunction(() => document.getElementById("status"));
                return { process_, browser, page };
            }
            await browser.close();
        } catch (error) {}
    }
    process_.kill();
    throw new Error("the application did not open its window");
}

async function stop(app) {
    await app.browser.close().catch(() => {});
    app.process_.kill();
    await sleep(1500);
}

async function main() {
    const existed = fs.existsSync(settings);
    const errors = [];
    let app = await start();
    try {
        const { page } = app;
        page.on("pageerror", (error) => errors.push(error.message));
        const invoke = (command, values) => page.evaluate(([c, v]) => window.__TAURI__.core.invoke(c, v)
            .then((value) => ({ value }), (error) => ({ error: String(error) })), [command, values]);
        const snapshot = (await invoke("snapshot")).value;
        check("aplikacja startuje bez polaczenia", snapshot && snapshot.connection === null, JSON.stringify(snapshot));
        check("dostawca Windows niezarejestrowany", snapshot && snapshot.provider.kind === "windows-plugin" && snapshot.provider.active === false,
            JSON.stringify(snapshot && snapshot.provider));
        const ports = await invoke("list_ports");
        check("lista portow szeregowych", Array.isArray(ports.value), JSON.stringify(ports));
        check("informacje bez polaczenia sa odmowione", !!(await invoke("key_info")).error);
        check("rejestracja bez polaczenia jest odmowiona", ((await invoke("start_provider")).error || "").includes("connect"));
        check("nieznany typ polaczenia", ((await invoke("connect", { link: "ftp:x" })).error || "").includes("unknown"));
        check("nieistniejacy port", !!(await invoke("connect", { link: "usb:COM250" })).error);
        check("potwierdzenie bez parowania odrzucone", !!(await invoke("confirm_pairing", { code: "0000-0000" })).error);
        check("polecenia spoza listy sa niedostepne", !!(await invoke("plugin:shell|execute", {})).error);
        check("interfejs pokazuje brak polaczenia", (await page.innerText("#status")) === "Not connected" && await page.isVisible("#connectBluetooth"));

        if (bluetooth) {
            const started = Date.now();
            await page.click("#connectBluetooth");
            await page.waitForFunction(() => !document.getElementById("pairing").classList.contains("hidden") ||
                !document.getElementById("connected").classList.contains("hidden") || document.getElementById("error").textContent,
                null, { timeout: 150000 });
            const failure = await page.innerText("#error");
            check("polaczenie Bluetooth", !failure, failure);
            if (!failure) {
                check("nowy klucz wymaga parowania", await page.isVisible("#pairing"));
                const code = await page.innerText("#pairingCode");
                check("kod parowania", /^[0-9A-F]{4}-[0-9A-F]{4}$/.test(code), code);
                await page.click("#pairingConfirm");
                await page.waitForSelector("#info dd", { timeout: 20000 });
                const info = await page.innerText("#info");
                check("informacje o kluczu przez Bluetooth", info.includes("ML-DSA-87") && info.includes("FIDO_2"), info);
                console.log(`      polaczenie i parowanie: ${Date.now() - started} ms`);
                await page.screenshot({ path: path.join(runtime, "desktop-windows.png") });
                await page.click("#disconnect");
                await page.waitForSelector("#connectBluetooth");
                await sleep(2000);
                await page.click("#connectBluetooth");
                await page.waitForSelector("#info dd", { timeout: 150000 });
                check("ponowne polaczenie bez parowania", !(await page.isVisible("#pairing")));
                let good = 0;
                for (let round = 0; round < 10; round++) {
                    if ((await invoke("key_info")).value) good++;
                }
                check("dziesiec zapytan przez Bluetooth", good === 10, good);
                await stop(app);
                app = await start();
                await app.page.click("#connectBluetooth");
                await app.page.waitForSelector("#info dd", { timeout: 150000 });
                check("po ponownym uruchomieniu klucz jest pamietany", !(await app.page.isVisible("#pairing")) && await app.page.isVisible("#forget"));
                await app.page.click("#forget");
                await app.page.waitForSelector("#connectBluetooth");
                check("zapomnienie klucza", await app.page.isHidden("#forget"));
            }
        }
        check("brak bledow strony", errors.length === 0, errors.join(" | "));
    } finally {
        await stop(app);
        if (!existed) fs.rmSync(settings, { recursive: true, force: true });
    }
    console.log(`\nZALICZONE: ${passed}  NIEUDANE: ${failed}`);
    process.exit(failed ? 1 : 0);
}

main().catch((error) => {
    console.log(error);
    process.exit(1);
});
