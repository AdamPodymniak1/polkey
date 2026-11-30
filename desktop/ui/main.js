(() => {
    const { invoke } = window.__TAURI__.core;
    const { listen } = window.__TAURI__.event;
    const element = (id) => document.getElementById(id);
    const show = (id, visible) => element(id).classList.toggle("hidden", !visible);
    const ALGORITHMS = { "-7": "ES256", "-8": "EdDSA", "-257": "RS256", "-48": "ML-DSA-44", "-49": "ML-DSA-65", "-50": "ML-DSA-87" };
    const TEXTS = {
        "virtual-key": {
            off: "Creates a virtual security key that browsers and programs see as a USB key.",
            on: "The virtual security key is active. Choose \"security key\" when a site asks for a passkey."
        },
        "windows-plugin": {
            off: "Adds Polkey to the passkey providers of Windows.",
            on: "Polkey is registered. Turn it on in Settings, Accounts, Passkeys, Advanced options."
        },
        none: { off: "Not supported on this system.", on: "" }
    };
    let busy = false;
    let pairingCode = null;
    let promptId = null;
    let infoFor = null;

    function busyField() {
        const prompting = !element("prompt").classList.contains("hidden");
        element("field").dataset.busy = String(busy || prompting || pairingCode !== null);
    }

    function fail(error) {
        element("error").textContent = error ? String(error) : "";
    }

    async function action(command, values) {
        if (busy) return;
        busy = true;
        busyField();
        for (const button of document.querySelectorAll("#connectSection button, #providerSection button")) button.disabled = true;
        fail("");
        try {
            await invoke(command, values);
        } catch (error) {
            fail(error);
        }
        busy = false;
        busyField();
        for (const button of document.querySelectorAll("#connectSection button, #providerSection button")) button.disabled = false;
        await refresh();
    }

    async function refreshPorts() {
        const ports = await invoke("list_ports");
        const list = element("ports");
        const previous = list.value;
        list.textContent = "";
        for (const port of ports) {
            const option = document.createElement("option");
            option.value = port.path;
            option.textContent = port.description ? `${port.path} (${port.description})` : port.path;
            list.appendChild(option);
        }
        if (ports.some((port) => port.path === previous)) list.value = previous;
    }

    async function showInfo(identity) {
        if (infoFor === identity) return;
        infoFor = identity;
        const list = element("info");
        list.textContent = "";
        if (!identity) return;
        try {
            const info = await invoke("key_info");
            const rows = [
                ["Protocols", info.versions.join(", ")],
                ["PIN", info.pin_set ? "set" : "not set"],
                ["Fingerprint", info.fingerprint ? "ready" : "not available"],
                ["Algorithms", info.algorithms.map((value) => ALGORITHMS[value] || value).join(", ")],
                ["AAGUID", info.aaguid]
            ];
            for (const [name, value] of rows) {
                const term = document.createElement("dt");
                term.textContent = name;
                const detail = document.createElement("dd");
                detail.textContent = value;
                list.append(term, detail);
            }
        } catch (error) {
            infoFor = null;
            fail(error);
        }
    }

    async function refresh() {
        let snapshot;
        try {
            snapshot = await invoke("snapshot");
        } catch (error) {
            fail(error);
            return;
        }
        const connection = snapshot.connection;
        const state = connection ? connection.state : null;
        const transport = connection && connection.link === "bluetooth" ? "Bluetooth" : "USB";
        element("status").dataset.tone = state === "ready" ? "ok" : state === "pairing" ? "warn" : state === "closed" ? "bad" : "";
        element("status").textContent = state === "ready" ? `Connected over ${transport}`
            : state === "pairing" ? "Waiting for pairing"
            : state === "closed" ? `Disconnected: ${connection.reason}`
            : "Not connected";
        show("connectSection", state !== "ready" && state !== "pairing");
        show("connected", state === "ready");
        show("pairing", state === "pairing");
        show("forget", snapshot.paired);
        pairingCode = state === "pairing" ? connection.code : null;
        if (pairingCode) {
            element("pairingCode").textContent = pairingCode;
            element("pairingMessage").textContent = connection.changed
                ? "WARNING: this is not the key paired before. This is expected only after a factory reset or with a different key. Compare the code with the one on the key screen."
                : "New key. Compare this code with the one on the key screen before pairing.";
        }
        busyField();
        const texts = TEXTS[snapshot.provider.kind] || TEXTS.none;
        element("providerText").textContent = snapshot.provider.active ? texts.on : texts.off;
        show("providerStart", !snapshot.provider.active && snapshot.provider.kind !== "none");
        show("providerStop", snapshot.provider.active);
        await showInfo(state === "ready" ? connection.identity : null);
    }

    function prompt(message) {
        promptId = message.id === undefined ? null : message.id;
        show("prompt", message.kind !== "done");
        show("pinForm", message.kind === "pin");
        show("accounts", message.kind === "accounts");
        show("promptCancel", message.kind === "pin" || message.kind === "accounts");
        element("pin").value = "";
        element("accounts").textContent = "";
        busyField();
        if (message.kind === "notice") element("promptText").textContent = message.text;
        if (message.kind === "pin") {
            element("promptText").textContent = `Enter the PIN (${message.retries} attempts left).`;
            element("pin").focus();
        }
        if (message.kind === "accounts") {
            element("promptText").textContent = "Choose an account.";
            message.accounts.forEach((account, index) => {
                const button = document.createElement("button");
                button.textContent = account.display_name || account.name || `Account ${index + 1}`;
                if (account.name && account.display_name && account.name !== account.display_name) {
                    button.textContent += ` (${account.name})`;
                }
                button.onclick = () => answer(String(index));
                element("accounts").appendChild(button);
            });
        }
    }

    function answer(value) {
        if (promptId === null) return;
        const id = promptId;
        promptId = null;
        show("pinForm", false);
        show("accounts", false);
        show("promptCancel", false);
        element("pin").value = "";
        busyField();
        invoke("answer_prompt", { id, answer: value }).catch(fail);
    }

    element("connectBluetooth").onclick = () => action("connect", { link: "bluetooth" });
    element("connectUsb").onclick = () => {
        const port = element("ports").value;
        if (port) action("connect", { link: `usb:${port}` });
        else fail("No serial port was found.");
    };
    element("refreshPorts").onclick = () => refreshPorts().catch(fail);
    element("pairingConfirm").onclick = () => {
        if (pairingCode) action("confirm_pairing", { code: pairingCode });
    };
    element("pairingReject").onclick = () => action("disconnect");
    element("disconnect").onclick = () => action("disconnect");
    element("providerStart").onclick = () => action("start_provider");
    element("providerStop").onclick = () => action("stop_provider");
    element("forget").onclick = () => action("forget_device");
    element("pinForm").onsubmit = (event) => {
        event.preventDefault();
        if (element("pin").value) answer(element("pin").value);
    };
    element("promptCancel").onclick = () => {
        answer(null);
        show("prompt", false);
    };

    listen("changed", () => refresh()).catch(fail);
    listen("prompt", (event) => prompt(event.payload)).catch(fail);
    refreshPorts().catch(fail);
    refresh();
})();
