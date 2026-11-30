const statusDiv = document.getElementById('status');
const openBtn = document.getElementById('openDashboardBtn');
const usbConnectBtn = document.getElementById('connectUsbBtn');
const bluetoothConnectBtn = document.getElementById('openBluetoothBtn');
const disconnectBtn = document.getElementById('disconnectBtn');
const authSection = document.getElementById('authSection');
const pinInput = document.getElementById('pinInput');
const pinRepeat = document.getElementById('pinRepeat');
const pairingPanel = document.getElementById('pairingPanel');
const tamperPanel = document.getElementById('tamperPanel');
const navTabs = document.getElementById('navTabs');
const vaultMsg = document.getElementById('vaultMessage');
const field = document.getElementById('field');

const passkeyToggle = document.getElementById('passkeyToggle');
chrome.storage.local.get("passkeyProvider").then((stored) => { passkeyToggle.checked = stored.passkeyProvider === true; });
passkeyToggle.onchange = () => chrome.storage.local.set({ passkeyProvider: passkeyToggle.checked });

let isAuthenticated = false;
let currentAuthState = "UNKNOWN";
let lastRefreshedEpochStep = -1;
let totpAnimationFrameId = null;
let connectingFromHere = false;
let linkHelpKind = null;
let pairingCode = null;
let activePage = null;
let passwordItems = [];

const DEVICE_ERRORS = {
    TOUCH_BUSY: "The device is waiting for another confirmation.",
    TOUCH_TIMEOUT: "No confirmation on the device, operation cancelled.",
    TOUCH_CANCELLED: "Operation cancelled on the device.",
    UNKNOWN_FINGER: "Finger not recognised.",
    STORAGE_TAMPERED: "Storage was modified outside the device. Only a factory reset is possible.",
    USB_ONLY: "This operation is only available over USB.",
    SESSION_BUSY: "The device is in use over USB.",
    SESSION_TAKEN: "The session was taken over over USB.",
    NOT_RUNNING: "Bluetooth is not running on the device.",
    NOT_SUPPORTED: "This firmware has no Bluetooth support.",
    SAVE_FAILED: "The device could not save the setting."
};
const BLE_NOTICES = {
    ENABLED: "Bluetooth enabled. The device is restarting.",
    DISABLED: "Bluetooth disabled. The device is restarting.",
    PAIRING_STARTED: "Pairing is open for 60 seconds.",
    PAIRED: "Bluetooth device paired.",
    PAIRING_FAILED: "Bluetooth pairing failed.",
    PAIRING_ENDED: "Bluetooth pairing closed.",
    FORGOTTEN: "Bluetooth pairings removed."
};
const FILL_NOTICES = {
    ok: "Confirm on the device to fill the password.",
    busy: "A password is already being requested.",
    ignored: "Unlock the vault first.",
    "page-changed": "The page changed, nothing was filled.",
    failed: "The request could not be sent."
};
const ICONS = {
    refresh: "M20 11a8 8 0 1 0-2.3 6.3M20 4v7h-7",
    close: "M5 5l14 14M19 5L5 19",
    copy: "M8 8h12v12H8zM4 16V4h12",
    play: "M7 4l13 8-13 8z",
    eye: "M2 12l5-6h10l5 6-5 6H7zM10 10h4v4h-4z",
    edit: "M4 20h4L20 8l-4-4L4 16zM14 6l4 4",
    trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13",
    fill: "M3 12h12M11 8l4 4-4 4M14 4h6v16h-6"
};
let currentTransport = null;

function createIcon(name) {
    const namespace = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(namespace, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(namespace, "path");
    path.setAttribute("d", ICONS[name]);
    svg.appendChild(path);
    return svg;
}

function createElement(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
}

function createIconButton(icon, label, handler, extraClass) {
    const button = createElement('button', extraClass ? `icon ${extraClass}` : 'icon');
    button.title = label;
    button.setAttribute("aria-label", label);
    button.appendChild(createIcon(icon));
    button.onclick = (event) => {
        event.stopPropagation();
        handler();
    };
    return button;
}

document.querySelectorAll('[data-icon]').forEach((button) => button.appendChild(createIcon(button.dataset.icon)));

function ask({ text, action = "Continue", danger = false, input = null }) {
    const dialog = document.getElementById('dialog');
    const entry = document.getElementById('dialogInput');
    const confirmButton = document.getElementById('dialogOk');
    if (dialog.open) return Promise.resolve(null);
    document.getElementById('dialogText').textContent = text;
    confirmButton.textContent = action;
    confirmButton.className = danger ? "danger" : "primary";
    entry.style.display = input ? 'block' : 'none';
    entry.type = input && input.secret ? "password" : "text";
    entry.placeholder = input ? input.placeholder : "";
    entry.value = "";
    dialog.returnValue = "";
    document.body.classList.add("modal-open");
    dialog.showModal();
    if (input) entry.focus();
    else (danger ? document.getElementById('dialogCancel') : confirmButton).focus();
    return new Promise((resolve) => {
        dialog.addEventListener("close", () => {
            const accepted = dialog.returnValue === "ok";
            const value = entry.value;
            entry.value = "";
            document.body.classList.remove("modal-open");
            resolve(accepted ? (input ? value : true) : null);
        }, { once: true });
    });
}

function showAuthNotice(text) {
    const notice = document.getElementById("authNotice");
    notice.textContent = text;
    setTimeout(() => { if (notice.textContent === text) notice.textContent = ""; }, 15000);
}

function showDeviceNotice(text, tone) {
    if (isAuthenticated) showMsg(text, tone);
    else showAuthNotice(text);
}

function showMsg(text, tone = "info") {
    vaultMsg.textContent = text;
    vaultMsg.dataset.tone = tone;
    setTimeout(() => { if (vaultMsg.textContent === text) vaultMsg.textContent = ""; }, 3500);
}

function setStatus(text, tone) {
    if (statusDiv.textContent !== text) statusDiv.textContent = text;
    statusDiv.dataset.tone = tone;
}

function toDashboard(message) {
    return chrome.runtime.sendMessage({ target: "dashboard", ...message });
}

document.querySelectorAll('.tab-btn').forEach(button => {
    button.addEventListener('click', () => {
        if (!isAuthenticated && button.dataset.tab !== "tab-status") return;
        activateTab(button.dataset.tab);

        if (button.dataset.tab === "tab-dashboard") {
            chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "STORAGE_INFO" } });
            refreshActivePage().then(() => document.getElementById('btnListPass').click());
            document.getElementById('btnListFido').click();
        } else if (button.dataset.tab === "tab-totp") {
            document.getElementById('btnListTotp').click();
        } else if (button.dataset.tab === "tab-settings") {
            document.getElementById('btnBleStatus').click();
            document.getElementById('btnSecurity').click();
        }
    });
});

function activateTab(name) {
    document.querySelectorAll('.tab-btn').forEach(button => button.classList.toggle('active', button.dataset.tab === name));
    document.querySelectorAll('.tab-content').forEach(content => content.classList.toggle('active', content.id === name));
}

document.getElementById('btnRegFinger').onclick = () => {
    showMsg("Place finger on sensor...", "warn");
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "ENROLL_FINGER" } });
};

async function factoryReset() {
    if (await ask({ text: "This performs a full factory reset and wipes ALL data and fingerprints.", action: "Wipe everything", danger: true })) {
        showMsg("Factory resetting...", "bad");
        if (!isAuthenticated) showAuthNotice("Confirm the factory reset on the device.");
        chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "FACTORY_RESET" } });
    }
}

document.getElementById('btnFactoryReset').onclick = factoryReset;
document.getElementById('btnTamperReset').onclick = factoryReset;

function show(element, visible) {
    element.style.display = visible ? 'block' : 'none';
}

function checkStatus() {
    chrome.runtime.sendMessage({ target: "dashboard", type: "PING" }, (response) => {
        if (chrome.runtime.lastError || !response) response = null;
        const connected = !!(response && response.connected);
        const state = response ? response.authState : "UNKNOWN";
        currentAuthState = state;
        currentTransport = response ? response.transport : null;
        const overBluetooth = currentTransport === "bluetooth";
        const unlocked = state === "READY" || state === "AWAITING_FINGERPRINT";
        const tampered = connected && !!response.tampered;
        const pairing = state === "PAIRING_REQ" && response.pairing ? response.pairing : null;
        const pinWanted = !tampered && (state === "PIN_REQ" || (state === "NEW_PIN_REQ" && !overBluetooth));

        show(usbConnectBtn, !connected);
        show(bluetoothConnectBtn, !connected);
        show(disconnectBtn, connected);
        if (connected) hideLinkHelp();
        disconnectBtn.textContent = unlocked && !tampered ? "Lock & Close Vault" : "Disconnect";
        show(pairingPanel, !!pairing);
        show(tamperPanel, tampered);
        show(authSection, pinWanted);
        show(pinRepeat, state === "NEW_PIN_REQ");
        pinInput.placeholder = state === "NEW_PIN_REQ" ? "New PIN" : "Enter PIN";

        pairingCode = pairing ? pairing.code : null;
        if (pairing) {
            document.getElementById('pairingCode').textContent = pairing.code;
            document.getElementById('pairingMessage').textContent = pairing.message;
        }

        const resetButton = document.getElementById('btnFactoryReset');
        resetButton.disabled = overBluetooth;
        resetButton.textContent = overBluetooth ? "Factory Reset (USB only)" : "Factory Reset (Wipe All)";
        document.getElementById('btnTamperReset').disabled = overBluetooth;
        field.dataset.busy = String(connectingFromHere || state === "AWAITING_FINGERPRINT" || state === "PAIRING_REQ");

        if (unlocked && !tampered) {
            if (!isAuthenticated) {
                isAuthenticated = true;
                navTabs.style.display = 'flex';
            }
            if (state === "AWAITING_FINGERPRINT") setStatus("Confirm on the device", "warn");
            else setStatus(overBluetooth ? "Vault Unlocked (Bluetooth)" : "Vault Unlocked", "ok");
            return;
        }

        if (isAuthenticated) activateTab("tab-status");
        isAuthenticated = false;
        navTabs.style.display = 'none';

        if (!connected) setStatus(connectingFromHere ? "Connecting..." : "Hardware Disconnected", connectingFromHere ? "warn" : "bad");
        else if (tampered) setStatus("Storage tampered", "bad");
        else if (state === "PAIRING_REQ") setStatus("Compare the pairing code", "warn");
        else if (state === "NEW_PIN_REQ" && overBluetooth) setStatus("Connect over USB to create a PIN", "warn");
        else if (state === "PIN_REQ") setStatus("PIN required", "warn");
        else if (state === "NEW_PIN_REQ") setStatus("New PIN required", "warn");
        else setStatus("Hardware Connected (Locked)", "warn");
    });
}

const submitPin = () => {
    if (!pinInput.value) return;
    const creating = currentAuthState === "NEW_PIN_REQ";
    if (creating && pinInput.value !== pinRepeat.value) {
        showAuthNotice(pinRepeat.value ? "The PINs do not match." : "Repeat the new PIN.");
        pinRepeat.focus();
        return;
    }
    const commandName = creating ? "CREATE_PIN" : "VERIFY_PIN";
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: commandName, pin: pinInput.value } });
    pinInput.value = "";
    pinRepeat.value = "";
};

document.getElementById('submitPinBtn').onclick = submitPin;
pinInput.addEventListener("keyup", (e) => { if (e.key === "Enter") submitPin(); });
pinRepeat.addEventListener("keyup", (e) => { if (e.key === "Enter") submitPin(); });

async function findTerminal() {
    const url = chrome.runtime.getURL("dashboard.html");
    const tabs = await chrome.tabs.query({});
    return tabs.find(tab => tab.url === url) || null;
}

async function ensureTerminal(requestedLink) {
    const existing = await findTerminal();
    if (existing && !existing.discarded) return existing;
    if (requestedLink) await chrome.storage.session.set({ requestedLink });
    if (existing) {
        await chrome.tabs.reload(existing.id);
        return existing;
    }
    return chrome.tabs.create({ url: "dashboard.html", pinned: true, active: false });
}

async function waitForTerminal() {
    for (let attempt = 0; attempt < 40; attempt++) {
        try {
            if (await toDashboard({ type: "PING" })) return true;
        } catch (error) {}
        await new Promise((resolve) => setTimeout(resolve, 100));
    }
    return false;
}

const BLUETOOTH_FLAG = "chrome://flags/#enable-web-bluetooth-new-permissions-backend";

function hideLinkHelp() {
    linkHelpKind = null;
    show(document.getElementById('linkHelp'), false);
}

function showLinkHelp(kind, status) {
    const forgetful = kind === "bluetooth" && !(navigator.bluetooth && navigator.bluetooth.getDevices);
    const flags = document.getElementById('linkHelpFlags');
    const chooser = document.getElementById('linkHelpChooser');
    let text = "Chrome grants access to the USB port only on a full page. Allow it there once; later connections start from this popup.";
    let action = "Choose the USB port";
    if (forgetful) {
        text = "Chrome cannot show its Bluetooth list in this popup and does not remember the key. To connect from here, enable \u201cUse the new permissions backend for Web Bluetooth\u201d in Chrome flags, restart Chrome and choose the key once.";
        action = "Connect on the terminal page";
    } else if (status === "absent") {
        text = "The key was not found nearby. Check that it is powered and Bluetooth is enabled, then connect again.";
        action = "Choose the key again";
    } else if (kind === "bluetooth") {
        text = "Chrome shows its Bluetooth list only on a full page. Choose the key there once; later connections start from this popup.";
        action = "Choose the key";
    }
    linkHelpKind = kind;
    document.getElementById('linkHelpText').textContent = text;
    chooser.textContent = action;
    chooser.className = forgetful || status === "absent" ? "" : "primary";
    flags.className = "primary";
    show(flags, forgetful);
    show(document.getElementById('linkHelp'), true);
}

async function openChooser() {
    const kind = linkHelpKind;
    if (!kind) return;
    const terminalTab = await ensureTerminal(kind);
    if (!(await waitForTerminal())) return;
    const [current] = await chrome.tabs.query({ active: true, currentWindow: true });
    await toDashboard({ type: "SHOW_CHOOSER", link: kind, returnTabId: current ? current.id : null });
    await chrome.tabs.update(terminalTab.id, { active: true });
}

document.getElementById('linkHelpChooser').onclick = openChooser;
document.getElementById('linkHelpFlags').onclick = () => chrome.tabs.create({ url: BLUETOOTH_FLAG });

async function connectKey(kind) {
    if (connectingFromHere) return;
    connectingFromHere = true;
    hideLinkHelp();
    field.dataset.busy = "true";
    setStatus("Connecting...", "warn");
    usbConnectBtn.disabled = true;
    bluetoothConnectBtn.disabled = true;
    try {
        await ensureTerminal(kind);
        if (!(await waitForTerminal())) throw new Error("The terminal tab did not start.");
        const reply = await toDashboard({ type: "CONNECT", link: kind });
        const status = reply ? reply.status : "failed";
        if (status === "permission" || status === "absent") {
            showLinkHelp(kind, status);
        } else if (status === "failed") {
            showAuthNotice("Could not open the connection. Is the key in use by another program?");
        }
    } catch (error) {
        showMsg(error.message, "bad");
    } finally {
        connectingFromHere = false;
        usbConnectBtn.disabled = false;
        bluetoothConnectBtn.disabled = false;
    }
}

usbConnectBtn.onclick = () => connectKey("usb");
bluetoothConnectBtn.onclick = () => connectKey("bluetooth");

openBtn.onclick = async () => {
    const terminalTab = await ensureTerminal();
    await chrome.tabs.update(terminalTab.id, { active: true });
};

document.getElementById('pairingConfirm').onclick = () => {
    if (pairingCode) toDashboard({ type: "CONFIRM_PAIRING", code: pairingCode });
};
document.getElementById('pairingReject').onclick = () => toDashboard({ type: "REJECT_PAIRING" });

async function sendBle(cmd, question) {
    if (question && !(await ask({ text: question, danger: cmd === "BLE_FORGET" || cmd === "BLE_DISABLE" }))) return;
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: cmd } });
}

function closesLink() {
    return currentTransport === "bluetooth" ? " This Bluetooth connection will be closed." : "";
}

document.getElementById('btnBleStatus').onclick = () => sendBle("BLE_STATUS");
document.getElementById('btnBleEnable').onclick = () =>
    sendBle("BLE_ENABLE", "Enable Bluetooth on the key? The device restarts.");
document.getElementById('btnBlePair').onclick = () =>
    sendBle("BLE_PAIR", "Open Bluetooth pairing for 60 seconds?" + closesLink());
document.getElementById('btnBleForget').onclick = () =>
    sendBle("BLE_FORGET", "Remove all Bluetooth pairings on the key?" + closesLink());
document.getElementById('btnBleDisable').onclick = () =>
    sendBle("BLE_DISABLE", "Disable Bluetooth and remove all pairings? The device restarts.");

document.getElementById('btnSecurity').onclick = () => sendBle("SECURITY_STATUS");

function renderSecurity(data) {
    const rows = [
        ["Flash encryption", data.flash_encryption ? "on" : "off", data.flash_encryption],
        ["Secure boot", data.secure_boot ? "on" : "off", data.secure_boot],
        ["eFuse HMAC key", data.efuse_hmac_key ? "present" : "absent", data.efuse_hmac_key],
        ["Passkey key source", data.passkey_key_source === "efuse_hmac" ? "eFuse HMAC" : "NVS secret", data.passkey_key_source === "efuse_hmac"]
    ];
    const list = document.getElementById('securityList');
    list.replaceChildren();
    rows.forEach(([label, value, good]) => {
        const row = createElement('div', 'fact');
        row.appendChild(createElement('span', '', label));
        const detail = createElement('strong', '', value);
        detail.dataset.tone = good ? "ok" : "warn";
        row.appendChild(detail);
        list.appendChild(row);
    });
}

function renderBleStatus(data) {
    let text = "Disabled.";
    if (data.enabled) {
        text = data.running
            ? `Enabled, paired devices: ${Number(data.bonds) || 0}${data.pairing ? ", pairing open" : ""}.`
            : "Enabled but not running.";
    }
    document.getElementById('bleStatus').textContent = text;
    document.getElementById('btnBleEnable').style.display = data.enabled ? 'none' : 'block';
    ['btnBlePair', 'btnBleForget', 'btnBleDisable'].forEach(id => {
        document.getElementById(id).style.display = data.enabled ? 'block' : 'none';
    });
}

function handleBleEvent(json) {
    const passkey = document.getElementById('blePasskey');
    if (json.event === "STATUS" && json.data) return renderBleStatus(json.data);
    if (json.event === "PASSKEY" && json.data) {
        passkey.textContent = `Pairing code: ${json.data.code}`;
        return showMsg("Type the pairing code on the new device.", "warn");
    }
    if (["PAIRED", "PAIRING_FAILED", "PAIRING_ENDED"].includes(json.event)) passkey.textContent = "";
    if (BLE_NOTICES[json.event]) showMsg(BLE_NOTICES[json.event], "ok");
    if (json.event === "PAIRED" || json.event === "FORGOTTEN") sendBle("BLE_STATUS");
}

disconnectBtn.onclick = () => {
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "DISCONNECT" } });
    chrome.tabs.query({}, (tabs) => {
        tabs.forEach(tab => {
            if (tab.url && tab.url.includes("dashboard.html")) chrome.tabs.remove(tab.id);
        });
    });
};

async function refreshActivePage() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const page = tab && tab.url ? VaultSecurity.describePage(tab.url) : null;
    activePage = page ? { ...page, tabId: tab.id } : null;
    document.getElementById('pageStrip').style.display = activePage ? 'flex' : 'none';
    document.getElementById('pageSite').textContent = activePage ? activePage.site : "";
}

async function requestFill(type, login) {
    if (!activePage) return;
    const reply = await toDashboard({ type, login, tabId: activePage.tabId, pageKey: activePage.key });
    const status = reply ? reply.status : "failed";
    showMsg(FILL_NOTICES[status] || FILL_NOTICES.failed, status === "ok" ? "warn" : "bad");
}

document.getElementById('btnGeneratePage').onclick = async () => {
    await refreshActivePage();
    if (!activePage) return;
    const answer = await ask({
        text: `Generate a password for ${activePage.site}, save it on the key and fill it into the page.`,
        action: "Generate",
        input: { placeholder: "Login" }
    });
    if (answer === null) return;
    const login = answer.trim();
    if (!login) return showMsg("Login required!", "warn");
    if (passwordItems.some((item) => item.website === activePage.site && item.login === login)) {
        return showMsg("A password for this login exists already.", "warn");
    }
    await requestFill("GENERATE_PASS", login);
};

function createFavicon(domain) {
    const name = String(domain).trim().replace(/^www\./i, '');
    const icon = createElement('span', 'item-favicon', (name.charAt(0) || '?').toUpperCase());
    let hue = 0;
    for (const ch of name.toLowerCase()) hue = (hue * 31 + ch.charCodeAt(0)) % 360;
    icon.style.background = `hsl(${hue}, 35%, 17%)`;
    icon.style.borderBottomColor = `hsl(${hue}, 80%, 62%)`;
    return icon;
}

function renderStats(total, used, free, usage, passCount, passkeyCount = 0) {
    const fill = createElement('div', 'progress-fill');
    fill.style.width = `${Number(usage) || 0}%`;
    const bar = createElement('div', 'progress-bg');
    bar.appendChild(fill);

    const grid = createElement('div', 'stats-grid');
    [
        ["Used:", `${usage}% (${Math.round(used / 1024)}KB)`],
        ["Free:", `${Math.round(free / 1024)}KB`],
        ["Passwords:", `${passCount}`],
        ["Passkeys:", `${passkeyCount}`]
    ].forEach(([label, value]) => {
        const row = createElement('div');
        row.appendChild(createElement('strong', '', label));
        row.appendChild(document.createTextNode(` ${value}`));
        grid.appendChild(row);
    });

    document.getElementById('statsVisual').replaceChildren(bar, grid);
}

function renderFidoCapacity(used, remaining) {
    const el = document.getElementById('fidoCapacity');
    if (!el) return;

    if (used === undefined || remaining === undefined) {
        el.textContent = "";
        return;
    }

    const total = used + remaining;
    el.textContent = `Discoverable credentials: ${used} used / ${remaining} free (of ${total})`;
    if (remaining <= 10) el.dataset.tone = remaining <= 0 ? "bad" : "warn";
    else delete el.dataset.tone;
}

function emptyRow(text) {
    return createElement('li', 'empty-state', text);
}

function renderList(elementId, itemsArray, type) {
    const ul = document.getElementById(elementId);
    ul.replaceChildren();

    if (itemsArray.length === 0) {
        ul.appendChild(emptyRow("No items found."));
        return;
    }

    const matches = (item) => type === 'pass' && !!activePage && item.website === activePage.site;
    const ordered = type === 'pass' ? [...itemsArray].sort((a, b) => Number(matches(b)) - Number(matches(a))) : itemsArray;

    ordered.forEach(rawItem => {
        let displayDomain = typeof rawItem === "object" ? rawItem.website : rawItem;
        let displayLabel = typeof rawItem === "object" ? `${rawItem.website} | ${rawItem.login}` : rawItem;

        const li = document.createElement('li');
        const labelDiv = createElement('div', 'item-label');
        const textSpan = createElement('span', 'item-text');
        textSpan.title = displayLabel;
        const primary = createElement('span', 'item-name', displayDomain);
        textSpan.appendChild(primary);
        if (typeof rawItem === "object") {
            const secondary = createElement('span', 'item-login', rawItem.login);
            if (rawItem.status === "WEAK") secondary.prepend(createElement('b', 'tag-weak', 'WEAK'));
            textSpan.appendChild(secondary);
        }

        labelDiv.appendChild(createFavicon(displayDomain));
        labelDiv.appendChild(textSpan);

        const actionDiv = createElement('div', 'item-actions');

        if (type === 'pass') {
            if (matches(rawItem)) {
                actionDiv.appendChild(createIconButton("fill", `Fill ${displayLabel} into this page`,
                    () => requestFill("FILL_PASS", rawItem.login), "accent"));
            }
            actionDiv.appendChild(createIconButton("eye", `Display password for ${displayLabel}`, () => window.showPassword(rawItem)));
            actionDiv.appendChild(createIconButton("edit", `Update ${displayLabel}`, () => window.updateItem(type, rawItem)));
        }

        actionDiv.appendChild(createIconButton("trash", `Delete ${displayLabel}`, () => window.deleteItem(type, rawItem), "danger"));

        li.appendChild(labelDiv);
        li.appendChild(actionDiv);
        ul.appendChild(li);
    });
}

function renderTotpList(codesObj) {
    const ul = document.getElementById('totpVisual');
    ul.replaceChildren();
    const entries = Object.entries(codesObj || {});

    lastRefreshedEpochStep = Math.floor(Date.now() / 30000);

    if (entries.length === 0) {
        ul.appendChild(emptyRow("No authenticators found."));
        return;
    }

    entries.forEach(([name, code]) => {
        const li = document.createElement('li');
        li.style.cursor = "pointer";
        li.title = "Click to copy code";
        li.onclick = () => {
            navigator.clipboard.writeText(code);
            showMsg("Code copied!", "ok");
        };

        const formattedCode = code.length === 6 ? `${code.substring(0,3)} ${code.substring(3)}` : code;
        const container = createElement('div', 'totp-item');
        const header = createElement('div', 'totp-header');

        const label = createElement('div', 'item-label');
        label.appendChild(createFavicon(name));
        label.appendChild(createElement('span', '', name));

        const actionArea = createElement('div', 'totp-actions');
        actionArea.appendChild(createElement('div', 'totp-code', formattedCode));
        actionArea.appendChild(createIconButton("trash", `Delete ${name}`, () => window.deleteItem('totp', name), "danger"));
        header.appendChild(label);
        header.appendChild(actionArea);

        const timerBg = createElement('div', 'totp-timer-bg');
        timerBg.appendChild(createElement('div', 'totp-timer-fill'));

        container.appendChild(header);
        container.appendChild(timerBg);
        li.appendChild(container);
        ul.appendChild(li);
    });
}

function updateTotpTimers() {
    const totpTab = document.getElementById('tab-totp');
    if (totpTab && totpTab.classList.contains('active')) {
        const now = Date.now();
        const remainingMs = 30000 - (now % 30000);
        const remainingSec = remainingMs / 1000;
        const currentStep = Math.floor(now / 30000);
        const ratio = remainingMs / 30000;

        document.querySelectorAll('.totp-timer-fill').forEach(bar => {
            bar.style.transform = `scaleX(${ratio})`;
            bar.classList.toggle('urgent', remainingSec <= 5);
        });

        if (lastRefreshedEpochStep !== -1 && lastRefreshedEpochStep !== currentStep) {
            lastRefreshedEpochStep = currentStep;
            document.getElementById('btnListTotp').click();
        }
    }

    totpAnimationFrameId = requestAnimationFrame(updateTotpTimers);
}

if (totpAnimationFrameId) cancelAnimationFrame(totpAnimationFrameId);
requestAnimationFrame(updateTotpTimers);


window.deleteItem = async function(type, item) {
    const identifier = (typeof item === "object") ? `${item.website} (${item.login})` : item;
    if (!(await ask({ text: `Permanently delete '${identifier}'?`, action: "Delete", danger: true }))) return;

    if (type === 'pass') {
        showMsg(`Deleting '${item.website}'...`);
        chrome.runtime.sendMessage({ target: "dashboard", type: "CMD_DELETE_PASS", name: item.website, login: item.login });
    } else if (type === 'fido') {
        showMsg(`Deleting FIDO key '${item}'...`);
        chrome.runtime.sendMessage({ target: "dashboard", type: "CMD_DELETE_FIDO", domain: item });
    } else if (type === 'totp') {
        showMsg(`Deleting TOTP '${item}'...`);
        chrome.runtime.sendMessage({ target: "dashboard", type: "CMD_DELETE_TOTP", name: item });
    }
};

document.getElementById('btnCreatePass').onclick = () => {
    const name = document.getElementById('newPassName').value.trim();
    const login = document.getElementById('newPassLogin').value.trim();
    const val = document.getElementById('newPassValue').value.trim();

    if (!name || !login) return showMsg("Site and Login required!", "warn");

    showMsg(`Creating '${name}'...`);

    const payload = { cmd: "SAVE_PASS", site: name, login: login };
    if (val) payload.pass = val;
    else payload.autogen = true;

    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: payload });

    document.getElementById('newPassName').value = "";
    document.getElementById('newPassLogin').value = "";
    document.getElementById('newPassValue').value = "";
};

function showSyncing(id, text = "Syncing...") {
    document.getElementById(id).replaceChildren(emptyRow(text));
}

document.getElementById('btnListPass').onclick = () => {
    showSyncing('passVisual');
    chrome.runtime.sendMessage({ target: "dashboard", type: "CMD_LIST_PASS" });
};

document.getElementById('btnListFido').onclick = () => {
    showSyncing('fidoVisual');
    document.getElementById('fidoCapacity').textContent = "";
    chrome.runtime.sendMessage({ target: "dashboard", type: "CMD_LIST_FIDO" });
};

document.getElementById('btnRunDiag').onclick = () => {
    showSyncing('diagVisual', "Testing subsystems...");
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "RUN_DIAGNOSTICS" } });
};

document.getElementById('btnWipePass').onclick = async () => {
    if (await ask({ text: "This permanently purges the storage vault.", action: "Purge", danger: true })) {
        showMsg("Purging vault...", "bad");
        chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "PURGE_STORAGE" } });
    }
};

document.getElementById('btnListTotp').onclick = () => {
    showSyncing('totpVisual');
    chrome.runtime.sendMessage({ target: "dashboard", type: "CMD_GET_ALL_TOTP" });
};

document.getElementById('btnAddTotp').onclick = () => {
    const name = document.getElementById('totpAddName').value.trim();
    const secret = document.getElementById('totpAddSecret').value.trim().replace(/\s+/g, '');

    if (!name || !secret) return showMsg("Name and Secret required!", "warn");

    showMsg(`Adding TOTP for '${name}'...`);
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "SAVE_TOTP", name: name, secret: secret } });

    document.getElementById('totpAddName').value = "";
    document.getElementById('totpAddSecret').value = "";
};

document.getElementById('btnSetCrypto').onclick = () => {
    const selectedAlg = parseInt(document.getElementById('cryptoSelect').value, 10);
    showMsg("Updating algorithm...");
    chrome.runtime.sendMessage({
        target: "dashboard",
        type: "CMD_UPDATE_SETTINGS",
        algId: selectedAlg
    });
};

function setBackupStatus(text, tone) {
    const el = document.getElementById('backupStatus');
    if (el) {
        el.textContent = text;
        el.dataset.tone = tone;
    }
}

document.getElementById('btnSaveBackup').onclick = () => {
    const passphraseField = document.getElementById('backupPassphrase');
    const passphrase = passphraseField.value;

    if (!passphrase || passphrase.length < 8) {
        return showMsg("Passphrase must be at least 8 characters!", "warn");
    }

    setBackupStatus("Requesting export from device...", "warn");
    chrome.runtime.sendMessage({ target: "dashboard", type: "BACKUP_EXPORT", passphrase });
    passphraseField.value = "";
};

document.getElementById('btnRestoreBackup').onclick = async () => {
    const passphraseField = document.getElementById('restorePassphrase');
    const passphrase = passphraseField.value;
    const fileInput = document.getElementById('restoreFile');
    const overwrite = document.getElementById('restoreOverwrite').checked;

    if (!passphrase) return showMsg("Enter the backup passphrase!", "warn");
    if (!fileInput.files || fileInput.files.length === 0) return showMsg("Choose a backup file!", "warn");

    const accepted = await ask({
        text: overwrite
            ? "This overwrites existing entries that match ones in the backup."
            : "This restores entries from the backup, skipping any that already exist.",
        action: "Restore",
        danger: overwrite
    });
    if (!accepted) return;

    try {
        const text = (await fileInput.files[0].text()).trim();
        if (!/^[0-9a-fA-F]+$/.test(text)) {
            return showMsg("That doesn't look like a valid backup file.", "warn");
        }

        const digestBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
        const sha256 = Array.from(new Uint8Array(digestBuf)).map(b => b.toString(16).padStart(2, '0')).join('');

        setBackupStatus("Uploading and restoring...", "warn");
        chrome.runtime.sendMessage({ target: "dashboard", type: "BACKUP_IMPORT", hex: text, sha256, passphrase, overwrite });
    } catch (e) {
        showMsg("Couldn't read that file.", "warn");
    }

    passphraseField.value = "";
    fileInput.value = "";
};

document.getElementById('btnChangePin').onclick = () => {
    const currentPin = document.getElementById('currentPinInput').value;
    const newPin = document.getElementById('newPinInput').value;

    if (!currentPin || !newPin) {
        return showMsg("Both PINs required!", "warn");
    }
    if (newPin !== document.getElementById('repeatPinInput').value) {
        return showMsg("The new PINs do not match.", "warn");
    }

    showMsg("Updating PIN...");
    chrome.runtime.sendMessage({
        target: "dashboard",
        type: "SEND",
        payload: { cmd: "UPDATE_PIN", current_pin: currentPin, new_pin: newPin }
    });

    document.getElementById('currentPinInput').value = "";
    document.getElementById('newPinInput').value = "";
    document.getElementById('repeatPinInput').value = "";
};

window.updateItem = async function(type, item) {
    if (type !== 'pass') return;

    const newPass = await ask({
        text: `New password for ${item.website} (${item.login}). Leave blank to auto-generate.`,
        action: "Update",
        input: { placeholder: "New password", secret: true }
    });
    if (newPass === null) return;

    showMsg(`Requesting update for '${item.website}'...`);

    const payload = { cmd: "UPDATE_PASS", site: item.website, login: item.login };
    if (newPass.trim() === "") {
        payload.autogen = true;
    } else {
        payload.pass = newPass;
    }

    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: payload });
};

window.showPassword = async function(item) {
    if (!item) return;
    const site = typeof item === "object" ? item.website : item;
    const login = typeof item === "object" ? item.login : "";
    const label = login ? `${site} (${login})` : site;

    const accepted = await ask({
        text: `Displaying passwords in plain text is dangerous: anyone who sees the screen can read it. Show the password for '${label}'?`,
        action: "Show",
        danger: true
    });
    if (!accepted) return;

    showMsg(`Verify fingerprint on device to display password for '${site}'...`, "warn");
    chrome.runtime.sendMessage({
        target: "dashboard",
        type: "CMD_SHOW_PASS",
        site: site,
        login: login
    });
};

const closeRevealedPassBtn = document.getElementById('btnCloseRevealedPass');
if (closeRevealedPassBtn) {
    closeRevealedPassBtn.onclick = () => {
        const card = document.getElementById('revealedPassCard');
        if (card) card.style.display = 'none';
        const valInput = document.getElementById('revealedPassValue');
        if (valInput) valInput.value = '';
        const labelEl = document.getElementById('revealedPassLabel');
        if (labelEl) labelEl.textContent = '';
    };
}

const copyRevealedPassBtn = document.getElementById('btnCopyRevealedPass');
if (copyRevealedPassBtn) {
    copyRevealedPassBtn.onclick = () => {
        const valInput = document.getElementById('revealedPassValue');
        if (valInput && valInput.value) {
            navigator.clipboard.writeText(valInput.value);
            showMsg("Password copied to clipboard!", "ok");
        }
    };
}

chrome.runtime.onMessage.addListener((message, sender) => {
    if (!VaultSecurity.isExtensionPage(sender)) return;
    if (message.target === "popup" && message.type === "BACKUP_PROGRESS") {
        setBackupStatus(`${message.message} (${message.percent}%)`, "warn");
        return;
    } else if (message.target === "popup" && message.type === "BACKUP_RESULT") {
        setBackupStatus(message.message, message.success ? "ok" : "bad");
        if (message.success) {
            showMsg(message.phase === "export" ? "Backup saved!" : "Restore complete!", "ok");
            if (message.phase === "import") {
                document.getElementById('btnListPass').click();
                document.getElementById('btnListTotp').click();
            }
        }
        return;
    }

    if (message.target === "popup" && message.type === "SERIAL_OUTPUT") {
        const json = message.json;
        if (!json) return;

        if (json.type === "event") {
            if (json.module === "BLE") {
                handleBleEvent(json);
            } else if (json.module === "STORAGE" && json.event === "STATS" && json.data) {
                const d = json.data;
                renderStats(d.total_bytes, d.used_bytes, d.free_bytes, d.usage_percent, d.passwords_count, d.passkeys_count);
            } else if (json.module === "PASS" && json.event === "LIST" && json.data) {
                passwordItems = json.data.items || [];
                renderList('passVisual', passwordItems, 'pass');
            } else if (json.module === "FIDO2" && json.event === "LIST" && json.data) {
                renderList('fidoVisual', json.data.websites || [], 'fido');
                renderFidoCapacity(json.data.discoverable_credentials_used, json.data.discoverable_credentials_remaining);
            } else if (json.module === "TOTP" && json.event === "CODES" && json.data) {
                renderTotpList(json.data.codes || {});
            } else if (json.module === "SECURITY" && json.event === "STATUS" && json.data) {
                renderSecurity(json.data);
            } else if (json.module === "SYS" && json.event === "SETTINGS_UPDATED") {
                showMsg("Crypto algorithm updated!", "ok");
                if (json.data && json.data.algId !== undefined) {
                    document.getElementById('cryptoSelect').value = json.data.algId.toString();
                }
            } else if (json.module === "PASS" && json.event === "SAVED") {
                showMsg("Password saved!", "ok");
                document.getElementById('btnListPass').click();
            } else if (json.module === "PASS" && json.event === "DELETED") {
                showMsg("Password deleted!", "ok");
                document.getElementById('btnListPass').click();
            } else if (json.module === "TOTP" && json.event === "SAVED") {
                showMsg("TOTP Saved!", "ok");
                document.getElementById('btnListTotp').click();
            } else if (json.module === "TOTP" && json.event === "DELETED") {
                showMsg("TOTP deleted!", "ok");
                document.getElementById('btnListTotp').click();
            } else if (json.module === "FIDO2" && json.event === "DELETED") {
                showMsg("FIDO Key deleted!", "ok");
                document.getElementById('btnListFido').click();
            } else if (json.module === "STORAGE" && json.event === "PURGE_COMPLETE") {
                showMsg("Vault Purged.", "ok");
                document.getElementById('btnListPass').click();
                document.getElementById('btnListFido').click();
            } else if (json.module === "SYS" && json.event === "DIAGNOSTICS_COMPLETE" && json.data) {
                const passedAll = json.data.passed === json.data.total;
                const result = createElement('li');
                result.appendChild(createElement('span', passedAll ? 'test-pass' : 'test-fail', passedAll ? 'OK' : 'FAIL'));
                result.appendChild(document.createTextNode(`Diagnostics ${passedAll ? "Passed" : "Failed"} (${json.data.passed}/${json.data.total})`));
                document.getElementById('diagVisual').replaceChildren(result);
            } else if (json.module === "PASS" && json.event === "UPDATED") {
                showMsg("Password updated successfully!", "ok");
                document.getElementById('btnListPass').click();
            } else if (json.module === "PASS" && json.event === "AWAITING_HARDWARE_APPROVAL") {
                showMsg("Verify fingerprint on device...", "warn");
            } else if (json.module === "PASS" && json.event === "DISPLAYED" && json.data) {
                showMsg("Password retrieved!", "ok");

                activateTab("tab-dashboard");

                const card = document.getElementById('revealedPassCard');
                const valInput = document.getElementById('revealedPassValue');
                const labelEl = document.getElementById('revealedPassLabel');
                if (card && valInput && labelEl) {
                    const site = json.data.site || "";
                    const login = json.data.login || "";
                    labelEl.textContent = login ? `${site} (${login})` : site;
                    valInput.value = json.data.password || "";
                    card.style.display = 'block';
                }
            } else if (json.module === "AUTH" && json.event === "FINGERPRINT_ENROLLED") {
                showMsg("Fingerprint enrolled successfully!", "ok");
            } else if (json.module === "SYS" && json.event === "FACTORY_RESET_COMPLETE") {
                showMsg("Factory Reset Complete!", "ok");
                if (isAuthenticated) {
                    document.getElementById('btnListPass').click();
                    document.getElementById('btnListFido').click();
                    document.getElementById('btnListTotp').click();
                }
            } else if (json.module === "AUTH" && json.event === "PIN_UPDATED") {
                showMsg("PIN successfully updated!", "ok");
            } else if (json.module === "AUTH" && json.event === "TOUCH_REQUIRED" && json.data) {
                showDeviceNotice(`Confirm on the device: ${json.data.operation}`, "warn");
            } else if (json.module === "AUTH" && json.event === "PIN_DELAY" && json.data) {
                showDeviceNotice(`Wait ${json.data.seconds} s, then touch the device.`, "warn");
            }
        } else if (json.type === "error") {
            if (json.error_code === "BAD_PIN_ATTEMPT") {
                if (isAuthenticated) {
                    showMsg("Wrong current PIN", "bad");
                } else {
                    showAuthNotice("Wrong PIN - " + json.message);
                }
            } else if (DEVICE_ERRORS[json.error_code]) {
                showDeviceNotice(DEVICE_ERRORS[json.error_code], "bad");
            } else if (json.error_code === "INVALID_SECRET") {
                showMsg("Invalid TOTP secret.", "bad");
            } else if (json.error_code === "PIN_CHANGE_REQ") {
                showMsg("PIN change required. Change your PIN first.", "warn");
            } else if (json.error_code === "PIN_TOO_SHORT") {
                showDeviceNotice("The PIN is too short.", "bad");
            } else if (json.error_code === "PIN_UNCHANGED") {
                showDeviceNotice("The new PIN has to differ from the current one.", "bad");
            } else {
                showDeviceNotice("Error: " + json.error_code, "bad");
            }
        }
    }
});

setInterval(checkStatus, 1000);
refreshActivePage().catch(() => {});
checkStatus();
