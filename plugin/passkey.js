(() => {
    const element = (id) => document.getElementById(id);
    const requestId = new URLSearchParams(window.location.search).get("request");
    let request = null;
    let prepared = null;
    let running = null;
    let finished = false;
    let askingPin = null;

    function show(id, visible) {
        element(id).classList.toggle("hidden", !visible);
    }

    function status(text) {
        element("status").textContent = text;
    }

    function busy(active) {
        element("field").dataset.busy = String(active);
    }

    function toBase64(bytes) {
        let binary = "";
        for (const byte of bytes) binary += String.fromCharCode(byte);
        return btoa(binary);
    }

    function fromBase64(text) {
        return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
    }

    async function finish(reply) {
        if (finished) return;
        finished = true;
        try {
            const tab = await chrome.tabs.get(request.tabId);
            if (new URL(tab.url).origin === request.origin) {
                await chrome.tabs.sendMessage(request.tabId,
                    { type: "PASSKEY_REPLY", requestId, reply }, { frameId: 0 });
            }
        } catch (error) {}
        await chrome.storage.session.remove("passkeyRequest");
        window.close();
    }

    async function keyReady() {
        try {
            const reply = await chrome.runtime.sendMessage({ target: "dashboard", type: "CTAP_STATUS" });
            return !!reply && reply.ready === true;
        } catch (error) {
            return false;
        }
    }

    async function waitForKey(signal) {
        while (!(await keyReady())) {
            if (signal.aborted) throw new DOMException("Cancelled", "AbortError");
            status("The key is not connected.");
            show("connect", true);
            await new Promise((resolve) => setTimeout(resolve, 700));
        }
        show("connect", false);
    }

    async function openTerminal() {
        const url = chrome.runtime.getURL("dashboard.html");
        const tabs = await chrome.tabs.query({});
        const existing = tabs.find((tab) => tab.url === url);
        if (existing) {
            await chrome.tabs.update(existing.id, { active: true });
            await chrome.windows.update(existing.windowId, { focused: true });
        } else {
            await chrome.tabs.create({ url, pinned: true, active: true });
        }
    }

    async function transport(bytes, signal) {
        const cancel = () => chrome.runtime.sendMessage({ target: "dashboard", type: "CTAP_CANCEL", requestId }).catch(() => {});
        if (signal) {
            if (signal.aborted) throw new DOMException("Cancelled", "AbortError");
            signal.addEventListener("abort", cancel, { once: true });
        }
        try {
            const reply = await chrome.runtime.sendMessage({ target: "dashboard", type: "CTAP", requestId, data: toBase64(bytes) });
            if (!reply || !reply.ok) throw new Error(reply ? reply.error : "The terminal tab did not answer");
            return fromBase64(reply.data);
        } finally {
            if (signal) signal.removeEventListener("abort", cancel);
        }
    }

    const ui = {
        notice: (text) => status(text),
        askPin(retries) {
            status(`Enter the PIN (${retries} attempts left).`);
            show("pinForm", true);
            element("pin").value = "";
            element("pin").focus();
            return new Promise((resolve) => { askingPin = resolve; });
        },
        chooseAccount(accounts) {
            status("Choose an account.");
            const list = element("accounts");
            list.textContent = "";
            show("accounts", true);
            return new Promise((resolve) => {
                accounts.forEach((account, index) => {
                    const button = document.createElement("button");
                    button.textContent = account.displayName || account.name ||
                        `Account ${index + 1} (${account.id.slice(0, 12)})`;
                    if (account.name && account.displayName && account.name !== account.displayName) {
                        button.textContent += ` (${account.name})`;
                    }
                    button.onclick = () => {
                        show("accounts", false);
                        resolve(index);
                    };
                    list.appendChild(button);
                });
            });
        }
    };

    async function start() {
        if (running) return;
        running = new AbortController();
        show("use", false);
        busy(true);
        try {
            await waitForKey(running.signal);
            const client = PolkeyCtap.create(transport);
            const result = await PolkeyProvider.run(request.kind, client, prepared, ui, running.signal);
            await finish({ result });
        } catch (error) {
            busy(false);
            show("pinForm", false);
            show("accounts", false);
            show("connect", false);
            if (finished) return;
            status(error.message);
            element("use").textContent = "Try again";
            show("use", true);
            element("cancel").onclick = () => finish({ error: { name: error.name, message: error.message } });
            running = null;
        }
    }

    async function load() {
        request = (await chrome.storage.session.get("passkeyRequest")).passkeyRequest;
        if (!request || request.requestId !== requestId) {
            window.close();
            return;
        }
        const creating = request.kind === "create";
        element("title").textContent = creating ? "Create a passkey" : "Sign in with a passkey";
        let options;
        try {
            options = creating ? PolkeyWebAuthn.creationOptions(request.options) : PolkeyWebAuthn.requestOptions(request.options);
        } catch (error) {
            await finish({ error: { name: "TypeError", message: error.message } });
            return;
        }
        const listText = await (await fetch(chrome.runtime.getURL("webauthn/public_suffix_list.dat"))).text();
        const rpId = PolkeyRp.resolveRpId(options.rpId, request.origin, PolkeyRp.parseList(listText));
        if (!rpId) {
            await finish({ error: { name: "SecurityError", message: "The site may not use this relying party identifier" } });
            return;
        }
        prepared = { options, rpId, origin: request.origin };
        element("site").textContent = rpId;
        element("detail").textContent = `${request.origin}${creating ? `, account ${options.userName}` : ""}`;
        element("use").disabled = false;
    }

    element("use").disabled = true;
    element("use").onclick = start;
    element("connect").onclick = openTerminal;
    element("browser").onclick = () => {
        if (running) running.abort();
        finish({ action: "fallback" });
    };
    element("cancel").onclick = () => {
        if (running) running.abort();
        finish({ error: { name: "NotAllowedError", message: "The passkey request was cancelled" } });
    };
    element("pinForm").onsubmit = (event) => {
        event.preventDefault();
        const pin = element("pin").value;
        if (!pin || !askingPin) return;
        element("pin").value = "";
        show("pinForm", false);
        const resolve = askingPin;
        askingPin = null;
        resolve(pin);
    };
    window.addEventListener("pagehide", () => {
        if (running && !finished) {
            chrome.runtime.sendMessage({ target: "dashboard", type: "CTAP_CANCEL", requestId }).catch(() => {});
        }
    });
    chrome.runtime.onMessage.addListener((message, sender) => {
        if (!VaultSecurity.isExtensionPage(sender) || message.target !== "passkey" || message.requestId !== requestId) return;
        if (message.type === "CTAP_KEEPALIVE" && running) {
            status(message.status === 2 ? "Touch the key." : "The key is working...");
        }
    });
    load().catch((error) => finish({ error: { name: "UnknownError", message: error.message } }));
})();
