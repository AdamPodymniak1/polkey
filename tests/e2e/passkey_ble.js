const fs = require("fs");
const os = require("os");
const path = require("path");
const nodeCrypto = require("crypto");

const simulated = process.env.POLKEY_SIMULATED === "1";
const runtime = process.env.POLKEY_RUNTIME || path.join(process.env.TEMP || os.tmpdir(), "polkey-e2e");
const { chromium } = require(path.join(runtime, "node_modules", "playwright"));
const plugin = path.join(__dirname, "..", "..", "plugin");

const PIN = process.env.POLKEY_PIN || "123456";
const ORIGIN = "https://login.example.com";
const RP_ID = "example.com";
let passed = 0;
let failed = 0;
const records = [];
const times = {};

function check(name, ok, detail) {
    if (ok) passed++;
    else failed++;
    console.log((ok ? "OK    " : "BLAD  ") + name + (ok || detail === undefined ? "" : `  -> ${detail}`));
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const b64 = (data) => Buffer.from(data).toString("base64url");
const unb64 = (data) => Buffer.from(data, "base64url");
const sha256 = (data) => nodeCrypto.createHash("sha256").update(data).digest();

function pageHelpers() {
    const decode = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    const encode = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    window.begin = (kind, spec) => {
        const options = JSON.parse(JSON.stringify(spec.publicKey));
        options.challenge = decode(options.challenge);
        if (options.user) options.user.id = decode(options.user.id);
        for (const list of ["allowCredentials", "excludeCredentials"]) {
            if (options[list]) options[list] = options[list].map((entry) => ({ type: "public-key", id: decode(entry.id) }));
        }
        if (options.extensions && options.extensions.prf && options.extensions.prf.eval) {
            for (const name of Object.keys(options.extensions.prf.eval)) {
                options.extensions.prf.eval[name] = decode(options.extensions.prf.eval[name]);
            }
        }
        const controller = new AbortController();
        window.abortCurrent = () => controller.abort();
        const request = { publicKey: options, signal: controller.signal };
        if (spec.mediation) request.mediation = spec.mediation;
        window.outcome = navigator.credentials[kind](request).then((credential) => {
            const response = credential.response;
            const result = {
                id: credential.id,
                rawId: encode(credential.rawId),
                type: credential.type,
                attachment: credential.authenticatorAttachment,
                isCredential: credential instanceof PublicKeyCredential,
                json: credential.toJSON(),
                extensions: credential.getClientExtensionResults(),
                clientDataJSON: encode(response.clientDataJSON)
            };
            if (kind === "create") {
                result.isResponse = response instanceof AuthenticatorAttestationResponse;
                result.attestationObject = encode(response.attestationObject);
                result.authenticatorData = encode(response.getAuthenticatorData());
                result.publicKey = response.getPublicKey() ? encode(response.getPublicKey()) : null;
                result.algorithm = response.getPublicKeyAlgorithm();
                result.transports = response.getTransports();
            } else {
                result.isResponse = response instanceof AuthenticatorAssertionResponse;
                result.authenticatorData = encode(response.authenticatorData);
                result.signature = encode(response.signature);
                result.userHandle = response.userHandle ? encode(response.userHandle) : null;
            }
            if (result.extensions.prf && result.extensions.prf.results) {
                for (const name of Object.keys(result.extensions.prf.results)) {
                    result.extensions.prf.results[name] = encode(result.extensions.prf.results[name]);
                }
            }
            return result;
        }, (error) => ({ error: error.name, message: error.message }));
    };
}

function creation(name, algorithm = -7, extra = {}) {
    return {
        publicKey: Object.assign({
            challenge: b64(nodeCrypto.randomBytes(32)),
            rp: { id: RP_ID, name: "Example" },
            user: { id: b64(Buffer.from(name)), name: `${name}@example.com`, displayName: name.toUpperCase() },
            pubKeyCredParams: [{ type: "public-key", alg: algorithm }],
            authenticatorSelection: { residentKey: "required", userVerification: "preferred" }
        }, extra)
    };
}

function demand(extra = {}) {
    return { publicKey: Object.assign({ challenge: b64(nodeCrypto.randomBytes(32)), rpId: RP_ID }, extra) };
}

const descriptor = (id) => ({ type: "public-key", id });

async function main() {
    const profile = fs.mkdtempSync(path.join(runtime, "profile-"));
    const context = await chromium.launchPersistentContext(profile, {
        channel: "chromium",
        headless: process.env.POLKEY_HEADED !== "1",
        args: [`--disable-extensions-except=${plugin}`, `--load-extension=${plugin}`]
    });
    context.setDefaultTimeout(45000);
    const errors = [];
    try {
        await context.route(/^https:\/\/([a-z]+\.)?example\.(com|org)\//, (route) => route.fulfill({
            contentType: "text/html",
            body: route.request().url().endsWith("/frame")
                ? "<!DOCTYPE html><p>frame</p>"
                : "<!DOCTYPE html><title>test</title><p>test</p><iframe src=\"/frame\"></iframe>"
        }));
        const worker = context.serviceWorkers()[0] || await context.waitForEvent("serviceworker");
        const extension = new URL(worker.url()).host;
        const watch = (page, label) => {
            page.on("pageerror", (error) => errors.push(`${label}: ${error.message}`));
        };
        context.on("page", (page) => watch(page, "page"));

        const site = await context.newPage();
        await site.addInitScript(pageHelpers);
        await site.goto(`${ORIGIN}/`);
        const native = () => site.evaluate(() => /\[native code\]/.test(Function.prototype.toString.call(navigator.credentials.create)));
        check("domyslnie dostawca jest wylaczony", await native());

        const popup = await context.newPage();
        await popup.goto(`chrome-extension://${extension}/popup.html`);
        await popup.click("#passkeyToggle");
        await sleep(800);
        const scripts = await worker.evaluate(() => chrome.scripting.getRegisteredContentScripts());
        check("wlaczenie rejestruje skrypty", scripts.length === 2, JSON.stringify(scripts));
        await popup.close();
        await site.reload();
        check("po wlaczeniu strona korzysta z dostawcy", !(await native()));
        const frame = site.frames().find((candidate) => candidate.url().endsWith("/frame"));
        check("ramki zachowuja funkcje przegladarki",
            await frame.evaluate(() => /\[native code\]/.test(Function.prototype.toString.call(navigator.credentials.create))));

        const dashboard = await context.newPage();
        if (simulated) await require("./simulated_key").attach(dashboard, PIN);
        await dashboard.goto(`chrome-extension://${extension}/dashboard.html`);
        const session = await context.newCDPSession(dashboard);
        await session.send("DeviceAccess.enable");
        const seen = new Set();
        let chosen = null;
        session.on("DeviceAccess.deviceRequestPrompted", async ({ id, devices }) => {
            for (const device of devices) seen.add(device.name);
            const target = devices.find((device) => device.name === "Polkey") || devices[0];
            if (target && chosen !== id) {
                chosen = id;
                await session.send("DeviceAccess.selectPrompt", { id, deviceId: target.id }).catch((error) => errors.push(error.message));
            }
        });

        async function connect() {
            const started = Date.now();
            for (let attempt = 1; attempt <= 3; attempt++) {
                await dashboard.bringToFront();
                await dashboard.click("#bluetoothBtn");
                const end = Date.now() + 150000;
                while (Date.now() < end) {
                    if (await dashboard.isVisible("#pairingPanel")) await dashboard.click("#pairingConfirm");
                    if (await dashboard.evaluate("tunnel !== null")) {
                        times.connect = Date.now() - started;
                        return true;
                    }
                    await sleep(500);
                }
                console.log(`      proba polaczenia ${attempt} nieudana, widziane: ${[...seen].join(", ")}`);
                console.log((await dashboard.innerText("#terminal")).split("\n").slice(-8).join("\n"));
                await dashboard.evaluate("disconnect(false)");
            }
            return false;
        }

        async function ceremony(label, kind, spec, actions = {}) {
            const started = Date.now();
            await site.bringToFront();
            const opening = context.waitForEvent("page", { timeout: 20000 });
            await site.evaluate(([k, s]) => window.begin(k, s), [kind, spec]);
            let window_;
            try {
                window_ = await opening;
            } catch (error) {
                return { error: "no window", message: await site.evaluate(() => Promise.race([window.outcome,
                    new Promise((resolve) => setTimeout(() => resolve("pending"), 100))])).then(JSON.stringify) };
            }
            await window_.waitForLoadState();
            const info = { site: null, buttons: null, notices: new Set(), askedPin: 0 };
            const pins = (actions.pins || [PIN]).slice();
            try {
                await window_.waitForSelector("#use:not([disabled])");
                info.site = await window_.innerText("#site");
                if (actions.before) await actions.before(window_, info);
                if (!actions.stop) {
                    await window_.click("#use");
                    const end = Date.now() + (actions.wait || 90000);
                    while (!window_.isClosed() && Date.now() < end) {
                        info.notices.add(await window_.innerText("#status"));
                        if (await window_.isVisible("#pinForm")) {
                            info.askedPin++;
                            if (!pins.length) { await window_.click("#cancel"); break; }
                            await window_.fill("#pin", pins.shift());
                            await window_.press("#pin", "Enter");
                        } else if (await window_.isVisible("#accounts button")) {
                            info.buttons = await window_.locator("#accounts button").allInnerTexts();
                            await window_.locator("#accounts button").nth(actions.account || 0).click();
                        } else if (await window_.isVisible("#connect") && actions.connect) {
                            await actions.connect(window_);
                            actions.connect = null;
                        } else if (await window_.isVisible("#use") && (await window_.innerText("#use")) === "Try again") {
                            info.failure = await window_.innerText("#status");
                            await window_.click("#cancel");
                        }
                        await sleep(150);
                    }
                }
            } catch (error) {
                if (!window_.isClosed()) errors.push(`${label}: ${error.message}`);
            }
            const result = await site.evaluate(() => Promise.race([window.outcome,
                new Promise((resolve) => setTimeout(() => resolve({ error: "pending" }), 15000))]));
            if (actions.connectedIn !== undefined) console.log(`      ponowne polaczenie: ${times.connect} ms`);
            if (!window_.isClosed()) await window_.close().catch(() => {});
            result.info = info;
            result.ms = Date.now() - started;
            return result;
        }

        check("polaczenie przez Bluetooth z karty terminala", await connect(), [...seen].join());
        const transport = await dashboard.evaluate("link && link.kind");
        check("lacze to Bluetooth", transport === "bluetooth", transport);

        const made = {};
        for (const algorithm of [-7, -8, -257, -48, -49, -50]) {
            const spec = creation(`alg${-algorithm}`, algorithm, algorithm === -7 ? { extensions: { credProps: true } } : {});
            const result = await ceremony(`create ${algorithm}`, "create", spec);
            const good = !result.error && result.isCredential && result.isResponse && result.algorithm === algorithm &&
                result.rawId === result.id && result.type === "public-key" && result.json.id === result.id &&
                unb64(result.authenticatorData).subarray(0, 32).equals(sha256(RP_ID)) &&
                JSON.parse(unb64(result.clientDataJSON)).origin === ORIGIN;
            check(`BLE rejestracja ${algorithm} (${result.ms} ms)`, good, JSON.stringify(result).slice(0, 300));
            if (!good) continue;
            made[algorithm] = result;
            const request = demand({ allowCredentials: [descriptor(result.id)] });
            const asserted = await ceremony(`get ${algorithm}`, "get", request);
            const ok = !asserted.error && asserted.isResponse && asserted.id === result.id &&
                JSON.parse(unb64(asserted.clientDataJSON)).challenge === request.publicKey.challenge;
            check(`BLE logowanie ${algorithm} (${asserted.ms} ms)`, ok, JSON.stringify(asserted).slice(0, 300));
            if (ok) {
                records.push({
                    algorithm, publicKey: result.publicKey, authenticatorData: asserted.authenticatorData,
                    clientDataJSON: asserted.clientDataJSON, signature: asserted.signature
                });
            }
        }
        check("okno pokazuje domene serwisu", made[-7] && made[-7].info.site === RP_ID);
        check("credProps", made[-7] && made[-7].extensions.credProps && made[-7].extensions.credProps.rk === true);
        check("transporty obejmuja ble", made[-7] && made[-7].transports.includes("ble"), made[-7] && made[-7].transports);

        const discoverable = await ceremony("discoverable", "get", demand(), { account: 1 });
        const offered = (discoverable.info.buttons || []).join(" | ").toLowerCase();
        check("logowanie bez listy z wyborem konta", !discoverable.error && !!discoverable.userHandle &&
            Object.keys(made).every((algorithm) => offered.includes(`alg${-algorithm}@example.com`)),
            `${discoverable.error || ""} ${offered}`);
        if (discoverable.info.buttons) {
            check("wybrane konto jest zwracane", discoverable.info.buttons[1].toLowerCase().includes(unb64(discoverable.userHandle).toString()),
                `${discoverable.info.buttons[1]} / ${unb64(discoverable.userHandle)}`);
        }

        const excluded = await ceremony("excluded", "create", creation("drugi", -7,
            { excludeCredentials: [descriptor(made[-7] ? made[-7].id : "AAAA")] }));
        check("ponowna rejestracja daje InvalidStateError", excluded.error === "InvalidStateError", JSON.stringify(excluded).slice(0, 300));

        const wrong = await ceremony("wrong pin", "get", demand({ allowCredentials: [descriptor(made[-7].id)] }), { pins: ["999999", PIN] });
        check("bledny PIN, potem poprawny", !wrong.error && wrong.info.askedPin === 2, JSON.stringify(wrong).slice(0, 300));

        const quiet = await ceremony("discouraged", "get", demand({ allowCredentials: [descriptor(made[-7].id)], userVerification: "discouraged" }));
        check("bez weryfikacji uzytkownika nie ma pytania o PIN", !quiet.error && quiet.info.askedPin === 0, JSON.stringify(quiet).slice(0, 300));

        const prfCreated = await ceremony("prf create", "create", creation("prf", -7, { extensions: { prf: {} } }));
        check("prf przy rejestracji", !prfCreated.error && prfCreated.extensions.prf.enabled === true, JSON.stringify(prfCreated).slice(0, 300));
        const values = [];
        for (let round = 0; round < 2 && !prfCreated.error; round++) {
            const result = await ceremony("prf get", "get", demand({
                allowCredentials: [descriptor(prfCreated.id)], extensions: { prf: { eval: { first: b64(Buffer.from("wejscie")) } } }
            }));
            if (!result.error && result.extensions.prf.results) values.push(result.extensions.prf.results.first);
        }
        check("prf daje ten sam wynik", values.length === 2 && values[0] === values[1] && unb64(values[0]).length === 32, JSON.stringify(values));

        const cancelled = await ceremony("cancel", "get", demand(), { stop: true, before: (w) => w.click("#cancel") });
        check("przycisk Cancel daje NotAllowedError", cancelled.error === "NotAllowedError", JSON.stringify(cancelled));
        const closed = await ceremony("close", "get", demand(), { stop: true, before: (w) => w.close() });
        check("zamkniecie okna daje NotAllowedError", closed.error === "NotAllowedError", JSON.stringify(closed));
        const aborted = await ceremony("abort", "get", demand(), { stop: true, before: () => site.evaluate(() => window.abortCurrent()) });
        check("AbortSignal daje AbortError", aborted.error === "AbortError", JSON.stringify(aborted));
        await sleep(500);
        check("po przerwaniu nie zostaje okno", !context.pages().some((page) => page.url().includes("passkey.html")));
        const pinRefused = await ceremony("no pin", "get", demand(), { pins: [] });
        check("rezygnacja z PIN daje NotAllowedError", pinRefused.error === "NotAllowedError", JSON.stringify(pinRefused).slice(0, 300));
        const unknown = await ceremony("unknown", "get", demand({ allowCredentials: [descriptor(b64(nodeCrypto.randomBytes(64)))] }));
        check("nieznane poswiadczenie daje NotAllowedError", unknown.error === "NotAllowedError", JSON.stringify(unknown).slice(0, 300));

        await site.bringToFront();
        for (const [label, rpId] of [["obca domena", "example.org"], ["sam sufiks", "com"]]) {
            await site.evaluate(([s]) => window.begin("get", s), [demand({ rpId })]);
            const result = await site.evaluate(() => window.outcome);
            check(`${label} daje SecurityError`, result.error === "SecurityError", JSON.stringify(result));
        }

        const first = context.waitForEvent("page");
        await site.evaluate(([s]) => window.begin("get", s), [demand()]);
        const firstWindow = await first;
        const other = await context.newPage();
        await other.addInitScript(pageHelpers);
        await other.goto("https://example.org/");
        await other.evaluate(([s]) => window.begin("get", s), [demand({ rpId: "example.org" })]);
        const busy = await other.evaluate(() => window.outcome);
        check("drugie rownolegle zadanie jest odrzucane", busy.error === "NotAllowedError", JSON.stringify(busy));
        await firstWindow.close();
        await site.evaluate(() => window.outcome);
        await other.close();

        const virtual = await context.newCDPSession(site);
        await virtual.send("WebAuthn.enable");
        const { authenticatorId } = await virtual.send("WebAuthn.addVirtualAuthenticator", {
            options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true }
        });
        const fallback = await ceremony("fallback", "create", creation("przegladarka"), { stop: true, before: (w) => w.click("#browser") });
        const stored = await virtual.send("WebAuthn.getCredentials", { authenticatorId });
        check("wybor przegladarki oddaje zadanie przegladarce", !fallback.error && stored.credentials.length === 1,
            JSON.stringify(fallback).slice(0, 300));
        await site.evaluate(([s]) => window.begin("get", s), [Object.assign(demand(), { mediation: "conditional" })]);
        await sleep(1500);
        check("tryb conditional omija dostawce", !context.pages().some((page) => page.url().includes("passkey.html")));
        await site.evaluate(() => window.abortCurrent());
        await virtual.send("WebAuthn.disable");

        await dashboard.evaluate("disconnect(false)");
        await sleep(1500);
        const reconnected = await ceremony("reconnect", "get", demand({ allowCredentials: [descriptor(made[-7].id)] }), {
            wait: 600000,
            connectedIn: true,
            connect: async (window_) => {
                check("okno zglasza brak polaczenia", (await window_.innerText("#status")).includes("not connected"));
                await connect();
                await window_.bringToFront();
            }
        });
        check("logowanie po ponownym polaczeniu", !reconnected.error, JSON.stringify(reconnected).slice(0, 300));

        const durations = [];
        let good = 0;
        for (let round = 0; round < 10; round++) {
            const result = await ceremony(`round ${round}`, "get", demand({ allowCredentials: [descriptor(made[round % 2 ? -50 : -7].id)] }));
            if (!result.error) good++;
            durations.push(result.ms);
        }
        check("dziesiec kolejnych logowan", good === 10, good);
        console.log(`      czasy: ${durations.join(", ")} ms; polaczenie: ${times.connect} ms`);

        const toggle = await context.newPage();
        await toggle.goto(`chrome-extension://${extension}/popup.html`);
        await toggle.click("#passkeyToggle");
        await sleep(800);
        await toggle.close();
        await site.reload();
        check("po wylaczeniu strona wraca do funkcji przegladarki", await native());
        const log = await dashboard.innerText("#terminal");
        check("terminal nie pokazuje danych CTAP", !log.includes("\"CTAP\"") && !log.includes(made[-7].id));
        check("brak bledow stron", errors.length === 0, errors.join(" | "));
        await dashboard.evaluate("disconnect(false)");
    } finally {
        fs.writeFileSync(path.join(runtime, "records.json"), JSON.stringify(records));
        await context.close();
        fs.rmSync(profile, { recursive: true, force: true });
    }
    console.log(`\nZALICZONE: ${passed}  NIEUDANE: ${failed}`);
    process.exit(failed ? 1 : 0);
}

main().catch((error) => {
    console.log(error);
    process.exit(1);
});
