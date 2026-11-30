const statusDiv = document.getElementById('status');
const openBtn = document.getElementById('openDashboardBtn');
const bluetoothConnectBtn = document.getElementById('openBluetoothBtn');
const authSection = document.getElementById('authSection');
const pinInput = document.getElementById('pinInput');
const navTabs = document.getElementById('navTabs');
const vaultMsg = document.getElementById('vaultMessage');

const passkeyToggle = document.getElementById('passkeyToggle');
chrome.storage.local.get("passkeyProvider").then((stored) => { passkeyToggle.checked = stored.passkeyProvider === true; });
passkeyToggle.onchange = () => chrome.storage.local.set({ passkeyProvider: passkeyToggle.checked });

let isAuthenticated = false;
let currentAuthState = "UNKNOWN";
let lastRefreshedEpochStep = -1;
let totpAnimationFrameId = null;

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
let currentTransport = null;

function showAuthNotice(text) {
    let notice = document.getElementById("pinErr");
    if (!notice) {
        notice = document.createElement("div");
        notice.id = "pinErr";
        notice.style.color = "orange";
        notice.style.marginBottom = "8px";
        authSection.insertBefore(notice, pinInput);
    }
    notice.innerText = text;
    setTimeout(() => { if (notice.innerText === text) notice.innerText = ""; }, 15000);
}

function showDeviceNotice(text, color) {
    if (isAuthenticated) showMsg(text, color);
    else showAuthNotice(text);
}

function showMsg(text, color = "#00ffff") {
    vaultMsg.innerText = text;
    vaultMsg.style.color = color;
    setTimeout(() => { if (vaultMsg.innerText === text) vaultMsg.innerText = ""; }, 3500);
}

document.querySelectorAll('.tab-btn').forEach(button => {
    button.addEventListener('click', () => {
        if (!isAuthenticated && button.dataset.tab !== "tab-status") return;
        document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(content => content.classList.remove('active'));

        button.classList.add('active');
        document.getElementById(button.dataset.tab).classList.add('active');

        if (button.dataset.tab === "tab-dashboard") {
            chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "STORAGE_INFO" } });
            document.getElementById('btnListPass').click();
            document.getElementById('btnListFido').click();
        } else if (button.dataset.tab === "tab-totp") {
            document.getElementById('btnListTotp').click();
        } else if (button.dataset.tab === "tab-settings") {
            document.getElementById('btnBleStatus').click();
        }
    });
});

document.getElementById('btnRegFinger').onclick = () => {
    showMsg("Place finger on sensor...", "orange");
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "ENROLL_FINGER" } });
};

document.getElementById('btnFactoryReset').onclick = () => {
    if (confirm("WARNING: This will perform a full factory reset, wiping ALL data and fingerprints. Continue?")) {
        showMsg("Factory resetting...", "red");
        chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "FACTORY_RESET" } });
    }
};

function checkStatus() {
    chrome.runtime.sendMessage({ target: "dashboard", type: "PING" }, (response) => {
        if (chrome.runtime.lastError || !response) {
            statusDiv.innerText = "Terminal Closed";
            statusDiv.style.color = "red";
            authSection.style.display = 'none';
            document.getElementById('disconnectBtn').style.display = 'none';
            openBtn.style.display = 'block';
            bluetoothConnectBtn.style.display = 'block';
            navTabs.style.display = 'none';
            isAuthenticated = false;
            currentTransport = null;
        } else {
            openBtn.style.display = 'none';
            bluetoothConnectBtn.style.display = response.connected ? 'none' : 'block';
            document.getElementById('disconnectBtn').style.display = response.connected ? 'block' : 'none';
            currentAuthState = response.authState;
            currentTransport = response.transport;
            const overBluetooth = currentTransport === "bluetooth";
            const resetButton = document.getElementById('btnFactoryReset');
            resetButton.disabled = overBluetooth;
            resetButton.textContent = overBluetooth ? "Factory Reset (USB only)" : "Factory Reset (Wipe All)";
            
            if (response.authState === "READY" || response.authState === "AWAITING_FINGERPRINT") {
                if (!isAuthenticated) {
                    isAuthenticated = true;
                    navTabs.style.display = 'flex';
                    statusDiv.innerText = overBluetooth ? "Vault Unlocked (Bluetooth)" : "Vault Unlocked";
                    statusDiv.style.color = "lime";
                    authSection.style.display = 'none';
                }
            } else {
                isAuthenticated = false;
                navTabs.style.display = 'none';
                document.querySelector('[data-tab="tab-status"]').click();
                
                if (response.authState === "PAIRING_REQ") {
                    statusDiv.innerText = "Confirm pairing in the terminal tab";
                    statusDiv.style.color = "orange";
                    authSection.style.display = 'none';
                } else if (response.authState === "NEW_PIN_REQ" && overBluetooth) {
                    statusDiv.innerText = "Connect over USB to create a PIN";
                    statusDiv.style.color = "orange";
                    authSection.style.display = 'none';
                } else if (response.authState === "PIN_REQ" || response.authState === "NEW_PIN_REQ") {
                    statusDiv.innerText = response.authState === "PIN_REQ" ? "PIN REQUIRED" : "NEW PIN REQUIRED";
                    statusDiv.style.color = "orange";
                    authSection.style.display = 'block';
                } else {
                    statusDiv.innerText = response.connected ? "Hardware Connected (Locked)" : "Hardware Disconnected";
                    statusDiv.style.color = "orange";
                    authSection.style.display = 'none';
                }
            }
        }
    });
}

const submitPin = () => {
    if (!pinInput.value) return;
    const commandName = (currentAuthState === "NEW_PIN_REQ") ? "CREATE_PIN" : "VERIFY_PIN";
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: commandName, pin: pinInput.value } });
    pinInput.value = "";
};

document.getElementById('submitPinBtn').onclick = submitPin;
pinInput.addEventListener("keyup", (e) => { if (e.key === "Enter") submitPin(); });
openBtn.onclick = () => chrome.tabs.create({ url: "dashboard.html", pinned: true, active: false });

bluetoothConnectBtn.onclick = async () => {
    const url = chrome.runtime.getURL("dashboard.html");
    const tabs = await chrome.tabs.query({});
    const existing = tabs.find(tab => tab.url === url);
    if (existing) await chrome.tabs.update(existing.id, { active: true });
    else await chrome.tabs.create({ url: "dashboard.html", pinned: true, active: true });
};

function sendBle(cmd, question) {
    if (question && !confirm(question)) return;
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
        return showMsg("Type the pairing code on the new device.", "orange");
    }
    if (["PAIRED", "PAIRING_FAILED", "PAIRING_ENDED"].includes(json.event)) passkey.textContent = "";
    if (BLE_NOTICES[json.event]) showMsg(BLE_NOTICES[json.event], "lime");
    if (json.event === "PAIRED" || json.event === "FORGOTTEN") sendBle("BLE_STATUS");
}

document.getElementById('disconnectBtn').onclick = () => {
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "DISCONNECT" } });
    chrome.tabs.query({}, (tabs) => {
        tabs.forEach(tab => {
            if (tab.url && tab.url.includes("dashboard.html")) chrome.tabs.remove(tab.id);
        });
    });
};

function createElement(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
}

function createFavicon(domain) {
    const name = String(domain).trim().replace(/^www\./i, '');
    const icon = createElement('span', 'item-favicon item-letter', (name.charAt(0) || '?').toUpperCase());
    let hue = 0;
    for (const ch of name.toLowerCase()) hue = (hue * 31 + ch.charCodeAt(0)) % 360;
    icon.style.background = `hsl(${hue}, 55%, 35%)`;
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
        el.innerText = "";
        return;
    }

    const total = used + remaining;
    el.innerText = `Discoverable credentials: ${used} used / ${remaining} free (of ${total})`;
    el.style.color = remaining <= 0 ? "#ff4444" : (remaining <= 10 ? "#ff8800" : "#888");
}

function renderList(elementId, itemsArray, type) {
    const ul = document.getElementById(elementId);
    ul.innerHTML = "";
    
    if (itemsArray.length === 0) {
        ul.innerHTML = `<div class="empty-state">No items found.</div>`;
        return;
    }
    
    itemsArray.forEach(rawItem => {
        let displayDomain = typeof rawItem === "object" ? rawItem.website : rawItem;
        let displayLabel = typeof rawItem === "object" ? `${rawItem.website} | ${rawItem.login}` : rawItem;
        
        const li = document.createElement('li');
        const labelDiv = document.createElement('div');
        labelDiv.className = "item-label";
        
        const img = createFavicon(displayDomain);

        const textSpan = createElement('span', '', displayLabel);
        if (typeof rawItem === "object" && rawItem.status === "WEAK") {
            const weak = createElement('span', '', '⚠️ WEAK');
            weak.style.cssText = "color: #ff8800; font-size: 10px; margin-left: 6px; font-weight: bold;";
            textSpan.appendChild(document.createTextNode(' '));
            textSpan.appendChild(weak);
        }
        
        labelDiv.appendChild(img);
        labelDiv.appendChild(textSpan);
        
        const actionDiv = document.createElement('div');
        
        if (type === 'pass') {
            const showBtn = document.createElement('button');
            showBtn.className = "icon-btn";
            showBtn.innerHTML = "👁️";
            showBtn.title = `Display password for ${displayLabel}`;
            showBtn.onclick = () => window.showPassword(rawItem);
            actionDiv.appendChild(showBtn);

            const updateBtn = document.createElement('button');
            updateBtn.className = "icon-btn";
            updateBtn.innerHTML = "✏️";
            updateBtn.title = `Update ${displayLabel}`;
            updateBtn.onclick = () => window.updateItem(type, rawItem);
            actionDiv.appendChild(updateBtn);
        }

        const delBtn = document.createElement('button');
        delBtn.className = "icon-btn btn-del";
        delBtn.innerHTML = "🗑️";
        delBtn.title = `Delete ${displayLabel}`;
        delBtn.onclick = () => window.deleteItem(type, rawItem);
        
        actionDiv.appendChild(delBtn);
        
        li.appendChild(labelDiv);
        li.appendChild(actionDiv);
        ul.appendChild(li);
    });
}

function renderTotpList(codesObj) {
    const ul = document.getElementById('totpVisual');
    ul.innerHTML = "";
    const entries = Object.entries(codesObj || {});
    
    lastRefreshedEpochStep = Math.floor(Date.now() / 30000);

    if (entries.length === 0) return ul.innerHTML = `<div class="empty-state">No authenticators found.</div>`;
    
    entries.forEach(([name, code]) => {
        const li = document.createElement('li');
        li.style.cursor = "pointer";
        li.title = "Click to copy code";
        li.onclick = () => {
            navigator.clipboard.writeText(code);
            showMsg("Code copied!", "lime");
        };
        
        const formattedCode = code.length === 6 ? `${code.substring(0,3)} ${code.substring(3)}` : code;
        const container = document.createElement('div');
        container.className = "totp-item";
        
        const header = document.createElement('div');
        header.className = "totp-header";
        
        const label = document.createElement('div');
        label.className = "item-label";
        label.appendChild(createFavicon(name));
        label.appendChild(createElement('span', '', name));
        
        const actionArea = document.createElement('div');
        actionArea.style.display = "flex"; actionArea.style.alignItems = "center"; actionArea.style.gap = "8px";
        
        const codeDiv = document.createElement('div');
        codeDiv.className = "totp-code"; codeDiv.innerText = formattedCode;
        
        const delBtn = document.createElement('button');
        delBtn.className = "icon-btn btn-del"; delBtn.innerHTML = "🗑️"; delBtn.title = `Delete ${name}`;
        delBtn.onclick = (e) => { e.stopPropagation(); window.deleteItem('totp', name); };
        
        actionArea.appendChild(codeDiv); actionArea.appendChild(delBtn);
        header.appendChild(label); header.appendChild(actionArea);
        
        const timerBg = document.createElement('div');
        timerBg.className = "totp-timer-bg"; timerBg.innerHTML = `<div class="totp-timer-fill"></div>`;
        
        container.appendChild(header); container.appendChild(timerBg);
        li.appendChild(container); ul.appendChild(li);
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
            bar.style.backgroundColor = remainingSec <= 5 ? '#ff4444' : '#00ffff';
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


window.deleteItem = function(type, item) {
    const identifier = (typeof item === "object") ? `${item.website} (${item.login})` : item;
    if (!confirm(`Are you sure you want to permanently delete '${identifier}'?`)) return;
    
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
    
    if (!name || !login) return showMsg("Site and Login required!", "orange");
    
    showMsg(`Creating '${name}'...`);
    
    const payload = { cmd: "SAVE_PASS", site: name, login: login };
    if (val) payload.pass = val;
    else payload.autogen = true;

    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: payload });

    document.getElementById('newPassName').value = "";
    document.getElementById('newPassLogin').value = "";
    document.getElementById('newPassValue').value = "";
};

document.getElementById('btnListPass').onclick = () => {
    document.getElementById('passVisual').innerHTML = '<div class="empty-state">Syncing...</div>';
    chrome.runtime.sendMessage({ target: "dashboard", type: "CMD_LIST_PASS" });
};

document.getElementById('btnListFido').onclick = () => {
    document.getElementById('fidoVisual').innerHTML = '<div class="empty-state">Syncing...</div>';
    document.getElementById('fidoCapacity').innerText = "";
    chrome.runtime.sendMessage({ target: "dashboard", type: "CMD_LIST_FIDO" });
};

document.getElementById('btnRunDiag').onclick = () => {
    document.getElementById('diagVisual').innerHTML = '<div class="empty-state">Testing subsystems...</div>';
    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "RUN_DIAGNOSTICS" } });
};

document.getElementById('btnWipePass').onclick = () => {
    if (confirm("WARNING: This will permanently purge the storage vault. Continue?")) {
        showMsg("Purging vault...", "red");
        chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: { cmd: "PURGE_STORAGE" } });
    }
};

document.getElementById('btnListTotp').onclick = () => {
    document.getElementById('totpVisual').innerHTML = '<div class="empty-state">Syncing...</div>';
    chrome.runtime.sendMessage({ target: "dashboard", type: "CMD_GET_ALL_TOTP" });
};

document.getElementById('btnAddTotp').onclick = () => {
    const name = document.getElementById('totpAddName').value.trim();
    const secret = document.getElementById('totpAddSecret').value.trim().replace(/\s+/g, '');
    
    if (!name || !secret) return showMsg("Name and Secret required!", "orange");
    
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

function setBackupStatus(text, color) {
    const el = document.getElementById('backupStatus');
    if (el) { el.innerText = text; el.style.color = color; }
}

document.getElementById('btnSaveBackup').onclick = () => {
    const passphraseField = document.getElementById('backupPassphrase');
    const passphrase = passphraseField.value;

    if (!passphrase || passphrase.length < 8) {
        return showMsg("Passphrase must be at least 8 characters!", "orange");
    }

    setBackupStatus("Requesting export from device...", "#00ffff");
    chrome.runtime.sendMessage({ target: "dashboard", type: "BACKUP_EXPORT", passphrase });
    passphraseField.value = "";
};

document.getElementById('btnRestoreBackup').onclick = async () => {
    const passphraseField = document.getElementById('restorePassphrase');
    const passphrase = passphraseField.value;
    const fileInput = document.getElementById('restoreFile');
    const overwrite = document.getElementById('restoreOverwrite').checked;

    if (!passphrase) return showMsg("Enter the backup passphrase!", "orange");
    if (!fileInput.files || fileInput.files.length === 0) return showMsg("Choose a backup file!", "orange");

    if (!confirm(overwrite
        ? "This will overwrite any existing entries that match ones in the backup. Continue?"
        : "This restores entries from the backup, skipping any that already exist. Continue?")) {
        return;
    }

    try {
        const text = (await fileInput.files[0].text()).trim();
        if (!/^[0-9a-fA-F]+$/.test(text)) {
            return showMsg("That doesn't look like a valid backup file.", "orange");
        }

        const digestBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
        const sha256 = Array.from(new Uint8Array(digestBuf)).map(b => b.toString(16).padStart(2, '0')).join('');

        setBackupStatus("Uploading and restoring...", "#00ffff");
        chrome.runtime.sendMessage({ target: "dashboard", type: "BACKUP_IMPORT", hex: text, sha256, passphrase, overwrite });
    } catch (e) {
        showMsg("Couldn't read that file.", "orange");
    }

    passphraseField.value = "";
    fileInput.value = "";
};

document.getElementById('btnChangePin').onclick = () => {
    const currentPin = document.getElementById('currentPinInput').value;
    const newPin = document.getElementById('newPinInput').value;

    if (!currentPin || !newPin) {
        return showMsg("Both PINs required!", "orange");
    }

    showMsg("Updating PIN...");
    chrome.runtime.sendMessage({
        target: "dashboard",
        type: "SEND",
        payload: { cmd: "UPDATE_PIN", current_pin: currentPin, new_pin: newPin }
    });

    document.getElementById('currentPinInput').value = "";
    document.getElementById('newPinInput').value = "";
};

window.updateItem = function(type, item) {
    if (type !== 'pass') return;

    if (!confirm(`Are you sure you want to update the password for ${item.website}?`)) {
        return;
    }

    const newPass = prompt(`Enter new password for ${item.website} (${item.login})\nLeave blank to auto-generate:`);
    if (newPass === null) {
        return;
    }

    showMsg(`Requesting update for '${item.website}'...`);

    const payload = { cmd: "UPDATE_PASS", site: item.website, login: item.login };
    if (newPass.trim() === "") {
        payload.autogen = true;
    } else {
        payload.pass = newPass;
    }

    chrome.runtime.sendMessage({ target: "dashboard", type: "SEND", payload: payload });
};

window.showPassword = function(item) {
    if (!item) return;
    const site = typeof item === "object" ? item.website : item;
    const login = typeof item === "object" ? item.login : "";
    const label = login ? `${site} (${login})` : site;

    const warning = `⚠️ DANGER / SECURITY WARNING ⚠️\n\nDisplaying stored passwords in plain text is VERY DANGEROUS! Anyone viewing your screen or unauthorized software could compromise your account.\n\nDo you REALLY want to display the password for '${label}'?`;
    if (!confirm(warning)) {
        return;
    }

    showMsg(`Verify fingerprint on device to display password for '${site}'...`, "orange");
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
        if (labelEl) labelEl.innerText = '';
    };
}

const copyRevealedPassBtn = document.getElementById('btnCopyRevealedPass');
if (copyRevealedPassBtn) {
    copyRevealedPassBtn.onclick = () => {
        const valInput = document.getElementById('revealedPassValue');
        if (valInput && valInput.value) {
            navigator.clipboard.writeText(valInput.value);
            showMsg("Password copied to clipboard!", "lime");
        }
    };
}

chrome.runtime.onMessage.addListener((message, sender) => {
    if (!VaultSecurity.isExtensionPage(sender)) return;
    if (message.target === "popup" && message.type === "BACKUP_PROGRESS") {
        setBackupStatus(`${message.message} (${message.percent}%)`, "#00ffff");
        return;
    } else if (message.target === "popup" && message.type === "BACKUP_RESULT") {
        setBackupStatus(message.message, message.success ? "lime" : "orange");
        if (message.success) {
            showMsg(message.phase === "export" ? "Backup saved!" : "Restore complete!", "lime");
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
                renderList('passVisual', json.data.items || [], 'pass');
            } else if (json.module === "FIDO2" && json.event === "LIST" && json.data) {
                renderList('fidoVisual', json.data.websites || [], 'fido');
                renderFidoCapacity(json.data.discoverable_credentials_used, json.data.discoverable_credentials_remaining);
            } else if (json.module === "TOTP" && json.event === "CODES" && json.data) {
                renderTotpList(json.data.codes || {});
            } else if (json.module === "SYS" && json.event === "SETTINGS_UPDATED") {
                showMsg("Crypto algorithm updated!", "lime");
                if (json.data && json.data.algId !== undefined) {
                    document.getElementById('cryptoSelect').value = json.data.algId.toString();
                }
            } else if (json.module === "PASS" && json.event === "SAVED") {
                showMsg("Password saved!", "lime");
                document.getElementById('btnListPass').click();
            } else if (json.module === "PASS" && json.event === "DELETED") {
                showMsg("Password deleted!", "lime");
                document.getElementById('btnListPass').click();
            } else if (json.module === "TOTP" && json.event === "SAVED") {
                showMsg("TOTP Saved!", "lime");
                document.getElementById('btnListTotp').click();
            } else if (json.module === "TOTP" && json.event === "DELETED") {
                showMsg("TOTP deleted!", "lime");
                document.getElementById('btnListTotp').click();
            } else if (json.module === "FIDO2" && json.event === "DELETED") {
                showMsg("FIDO Key deleted!", "lime");
                document.getElementById('btnListFido').click();
            } else if (json.module === "STORAGE" && json.event === "PURGE_COMPLETE") {
                showMsg("Vault Purged.", "lime");
                document.getElementById('btnListPass').click();
                document.getElementById('btnListFido').click();
            } else if (json.module === "SYS" && json.event === "DIAGNOSTICS_COMPLETE" && json.data) {
                const ul = document.getElementById('diagVisual');
                const result = createElement('li');
                result.appendChild(createElement('span', 'test-pass', '✔️'));
                result.appendChild(document.createTextNode(` Diagnostics Passed (${json.data.passed}/${json.data.total})`));
                ul.replaceChildren(result);
            } else if (json.module === "PASS" && json.event === "UPDATED") {
                showMsg("Password updated successfully!", "lime");
                document.getElementById('btnListPass').click();
            } else if (json.module === "PASS" && json.event === "AWAITING_HARDWARE_APPROVAL") {
                showMsg("Verify fingerprint on device...", "orange");
            } else if (json.module === "PASS" && json.event === "DISPLAYED" && json.data) {
                showMsg("Password retrieved!", "lime");

                // Switch to Vault tab (password screen) if not active
                const vaultTabBtn = document.querySelector('[data-tab="tab-dashboard"]');
                const vaultTabContent = document.getElementById('tab-dashboard');
                if (vaultTabBtn && vaultTabContent && !vaultTabContent.classList.contains('active')) {
                    document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
                    document.querySelectorAll('.tab-content').forEach(content => content.classList.remove('active'));
                    vaultTabBtn.classList.add('active');
                    vaultTabContent.classList.add('active');
                }

                const card = document.getElementById('revealedPassCard');
                const valInput = document.getElementById('revealedPassValue');
                const labelEl = document.getElementById('revealedPassLabel');
                if (card && valInput && labelEl) {
                    const site = json.data.site || "";
                    const login = json.data.login || "";
                    labelEl.innerText = login ? `${site} (${login})` : site;
                    valInput.value = json.data.password || "";
                    card.style.display = 'block';
                }
            } else if (json.module === "AUTH" && json.event === "FINGERPRINT_ENROLLED") {
                showMsg("Fingerprint enrolled successfully!", "lime");
            } else if (json.module === "SYS" && json.event === "FACTORY_RESET_COMPLETE") {
                showMsg("Factory Reset Complete!", "lime");
                document.getElementById('btnListPass').click();
                document.getElementById('btnListFido').click();
                document.getElementById('btnListTotp').click();
            } else if (json.module === "AUTH" && json.event === "PIN_UPDATED") {
                showMsg("PIN successfully updated!", "lime");
            } else if (json.module === "AUTH" && json.event === "TOUCH_REQUIRED" && json.data) {
                showDeviceNotice(`Confirm on the device: ${json.data.operation}`, "orange");
            } else if (json.module === "AUTH" && json.event === "PIN_DELAY" && json.data) {
                showDeviceNotice(`Wait ${json.data.seconds} s, then touch the device.`, "orange");
            }
        } else if (json.type === "error") {
            if (json.error_code === "BAD_PIN_ATTEMPT") {
                if (isAuthenticated) {
                    showMsg("Wrong current PIN", "orange");
                } else {
                    showAuthNotice("Wrong PIN - " + json.message);
                }
            } else if (DEVICE_ERRORS[json.error_code]) {
                showDeviceNotice(DEVICE_ERRORS[json.error_code], "orange");
            } else if (json.error_code === "INVALID_SECRET") {
                showMsg("Invalid TOTP secret.", "orange");
            } else if (json.error_code === "PIN_CHANGE_REQ") {
                showMsg("PIN change required. Change your PIN first.", "orange");
            } else {
                showMsg("Error: " + json.error_code, "orange");
            }
        }
    }
});

setInterval(checkStatus, 1000);
checkStatus();