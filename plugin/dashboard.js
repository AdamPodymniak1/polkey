let link = null;
let connecting = false;
let tunnel = null;
let pendingPairing = null;
let localKeyPair = null;
let sendQueue = Promise.resolve();
const TUNNEL_LABEL = "polkey-tunnel-v2";
const PENDING_FILL_MS = 30000;
const KEY_VENDOR_ID = 0x303a;
let isConnected = false;
let authState = "UNKNOWN";
let pendingAutoGenerate = null;
let pendingGetPassword = null;
let storageTampered = false;
let returnTabId = null;
const ctapLink = PolkeyCtapLink.create(
    (command) => sendSecure(command),
    (owner, status) => chrome.runtime.sendMessage({ target: "passkey", type: "CTAP_KEEPALIVE", requestId: owner, status }).catch(() => {})
);

const terminal = document.getElementById('terminal');
const connectBtn = document.getElementById('connectBtn');
const bluetoothBtn = document.getElementById('bluetoothBtn');
const inputField = document.getElementById('input');
const sendBtn = document.getElementById('sendBtn');

function setAuthState(newState) {
    if (authState !== newState) {
        authState = newState;
        chrome.runtime.sendMessage({
            target: "background",
            type: "STATE_CHANGED",
            authState: authState
        }).catch(() => {});
    }
}

function bufferToHex(buffer) {
    return Array.from(new Uint8Array(buffer)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function hexToBuffer(hex) {
    const cleanHex = hex.replace(/[^0-9a-fA-F]/g, '');
    const bytes = new Uint8Array(Math.ceil(cleanHex.length / 2));
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(cleanHex.substring(i * 2, i * 2 + 2), 16);
    }
    return bytes;
}

async function takeRequestedLink() {
    const { requestedLink } = await chrome.storage.session.get("requestedLink");
    if (requestedLink) await chrome.storage.session.remove("requestedLink");
    return requestedLink || null;
}

window.addEventListener('DOMContentLoaded', async () => {
    if (!(await takeRequestedLink()) && (await keyPorts()).length > 0) await connect();

    navigator.serial.addEventListener('connect', async () => { if (!isConnected) await connect(); });
    navigator.serial.addEventListener('disconnect', async () => {
        if (link && link.kind === "usb") await disconnect();
    });
});

connectBtn.onclick = async () => {
    returnTabId = null;
    if (link && link.kind === "usb") return disconnect();
    if (link) await disconnect(false);
    await connect();
};

bluetoothBtn.onclick = async () => {
    returnTabId = null;
    if (link && link.kind === "bluetooth") return disconnect(false);
    await connectBluetooth();
};

function showConnected(kind) {
    connectBtn.innerText = kind === "usb" ? "Disconnect" : "Connect over USB";
    bluetoothBtn.innerText = kind === "bluetooth" ? "Disconnect Bluetooth" : "Connect over Bluetooth";
    inputField.disabled = !kind;
    sendBtn.disabled = !kind;
    if (kind) showChooser(null);
    const state = document.getElementById('linkState');
    state.textContent = kind ? `Link: ${kind === "usb" ? "USB" : "Bluetooth"}` : "Not connected";
    state.dataset.tone = kind ? "ok" : "";
}

function showChooser(kind) {
    const panel = document.getElementById('chooserPanel');
    panel.style.display = kind ? 'block' : 'none';
    panel.dataset.link = kind || "";
    document.getElementById('chooserText').textContent = kind === "bluetooth"
        ? "The browser opens its Bluetooth device list only after a click on this page."
        : "The browser asks once for access to the USB port, and only after a click on this page.";
}

async function keyPorts() {
    const ports = await navigator.serial.getPorts();
    return ports.filter(port => port.getInfo().usbVendorId === KEY_VENDOR_ID);
}

async function openSerialLink() {
    const ports = await keyPorts();
    const port = ports.length > 0 ? ports[0]
        : await navigator.serial.requestPort({ filters: [{ usbVendorId: KEY_VENDOR_ID }] });
    await port.open({ baudRate: 115200 });

    const reader = port.readable.getReader();
    let keepReading = true;
    const readLoop = async () => {
        let rxBuffer = "";
        const decoder = new TextDecoder();
        while (keepReading) {
            try {
                const { value, done } = await reader.read();
                if (done) break;

                rxBuffer += decoder.decode(value, { stream: true });
                const lines = rxBuffer.split('\n');
                rxBuffer = lines.pop();

                for (let line of lines) {
                    line = line.trim();
                    if (line && keepReading) await handleSerialLine(line);
                }
            } catch (e) { break; }
        }
    };

    return {
        kind: "usb",
        start: readLoop,
        write: async (text) => {
            if (!port.writable) return;
            const writer = port.writable.getWriter();
            try {
                await writer.write(new TextEncoder().encode(text));
            } finally {
                writer.releaseLock();
            }
        },
        close: async () => {
            keepReading = false;
            try {
                await reader.cancel();
                reader.releaseLock();
            } catch (e) {}
            try { await port.close(); } catch (e) {}
        }
    };
}

async function startLink(opened) {
    link = opened;
    isConnected = true;
    showConnected(opened.kind);
    if (opened.start) opened.start();
    await startHandshake();
}

async function connect() {
    if (connecting || link) return;
    connecting = true;
    try {
        await startLink(await openSerialLink());
    } catch (err) {
        terminal.innerText += `[System Error] Initialization failed\n`;
    } finally {
        connecting = false;
    }
}

async function connectBluetooth(known) {
    if (connecting) return;
    if (!navigator.bluetooth) {
        terminal.innerText += "[System Error] This browser has no Web Bluetooth support.\n";
        return;
    }
    connecting = true;
    let opened = null;
    try {
        if (link) await disconnect(false);
        opened = await PolkeyBluetooth.open(
            (line) => (link === opened ? handleSerialLine(line) : undefined),
            () => {
                if (!opened || link !== opened) return;
                terminal.innerText += "[System] Bluetooth connection lost.\n";
                disconnect(false);
            },
            known
        );
        await startLink(opened);
    } catch (err) {
        terminal.innerText += `[System Error] Bluetooth connection failed: ${err.message}\n` +
            "Pair the key in the system Bluetooth settings first.\n";
        if (link) await disconnect(false);
    } finally {
        connecting = false;
    }
}

async function disconnect(closeWindow = true) {
    const current = link;
    if (current) {
        try {
            if (tunnel) {
                await Promise.race([
                    sendSecure({ cmd: "DISCONNECT" }),
                    new Promise(resolve => setTimeout(resolve, 2000))
                ]);
            }
            await new Promise(resolve => setTimeout(resolve, 100));
        } catch (err) {}
    }
    if (link !== current) return;
    link = null;
    isConnected = false;
    tunnel = null;
    pendingPairing = null;
    storageTampered = false;
    showPairingPanel(false);
    setAuthState("UNKNOWN");
    pendingAutoGenerate = null;
    pendingGetPassword = null;
    ctapLink.reset();
    showConnected(null);

    if (current) await current.close();
    if (closeWindow) window.close();
}

function processIncomingLine(text) {
    let jsonMsg = null;
    try {
        jsonMsg = JSON.parse(text);
    } catch (e) {
        // Fallback for non-JSON or raw system lines
    }

    if (ctapLink.handle(jsonMsg)) return;

    if (jsonMsg) {
        if (jsonMsg.type === "event") {
            if (jsonMsg.module === "SYS" && jsonMsg.event === "BOOT") {
                storageTampered = !!(jsonMsg.data && jsonMsg.data.storage_tampered);
                if (storageTampered) {
                    terminal.innerText += "[System] Storage was modified outside the device. Only a factory reset is possible.\n";
                }
                setAuthState(jsonMsg.data && jsonMsg.data.pin_set ? "PIN_REQ" : "NEW_PIN_REQ");
            } else if (jsonMsg.module === "SECURITY" && jsonMsg.event === "SESSION_EXPIRED") {
                pendingAutoGenerate = null;
                pendingGetPassword = null;
                setAuthState("PIN_REQ");
            } else if (jsonMsg.module === "AUTH" && jsonMsg.event === "TOUCH_REQUIRED") {
                if (authState === "READY") setAuthState("AWAITING_FINGERPRINT");
            } else if (jsonMsg.module === "AUTH" && jsonMsg.event === "TOUCH_ACCEPTED") {
                if (authState === "AWAITING_FINGERPRINT") setAuthState("READY");
            } else if (jsonMsg.module === "AUTH" && jsonMsg.event === "PIN_CREATED") {
                setAuthState("PIN_REQ");
            } else if (jsonMsg.module === "SECURITY" && jsonMsg.event === "PIN_OK") {
                setAuthState("READY");
            } else if (jsonMsg.module === "PASS" && jsonMsg.event === "AWAITING_HARDWARE_APPROVAL") {
                setAuthState("AWAITING_FINGERPRINT");
            } else if (jsonMsg.module === "PASS" && jsonMsg.event === "TRANSMITTED") {
                setAuthState("READY");
                const passwordValue = jsonMsg.data ? jsonMsg.data.password : null;
                if (passwordValue && pendingGetPassword) {
                    const targetObj = pendingGetPassword;
                    pendingGetPassword = null;
                    fillCredentialsInTab(targetObj, passwordValue);
                }
            } else if (jsonMsg.module === "PASS" && jsonMsg.event === "SAVED") {
                setAuthState("READY");
                const passwordValue = jsonMsg.data ? jsonMsg.data.generated_password : null;
                if (passwordValue && pendingAutoGenerate) {
                    const targetObj = pendingAutoGenerate;
                    pendingAutoGenerate = null;
                    fillCredentialsInTab(targetObj, passwordValue);
                }
            } else if (jsonMsg.module === "PASS" && (jsonMsg.event === "UPDATED" || jsonMsg.event === "DISPLAYED")) {
                setAuthState("READY");
            } else if (jsonMsg.module === "BACKUP") {
                if (jsonMsg.event === "EXPORT_START" && jsonMsg.data) {
                    backupExportBuffer = {
                        chunks: new Array(jsonMsg.data.total_chunks).fill(""),
                        totalChunks: jsonMsg.data.total_chunks,
                        totalLen: jsonMsg.data.total_len,
                        sha256: jsonMsg.data.sha256,
                        received: 0
                    };
                    notifyBackupProgress("export", 5, "Receiving encrypted archive...");
                } else if (jsonMsg.event === "EXPORT_CHUNK" && jsonMsg.data && backupExportBuffer) {
                    backupExportBuffer.chunks[jsonMsg.data.seq] = jsonMsg.data.data;
                    backupExportBuffer.received++;
                    const pct = 5 + Math.round((backupExportBuffer.received / backupExportBuffer.totalChunks) * 90);
                    notifyBackupProgress("export", pct, "Receiving encrypted archive...");
                } else {
                    dispatchBackupEvent(jsonMsg);
                }
            }
        } else if (jsonMsg.type === "error") {
            if (jsonMsg.module === "PASS") pendingAutoGenerate = null;
            if (jsonMsg.error_code === "TOUCH_TIMEOUT" || jsonMsg.error_code === "TOUCH_CANCELLED") {
                pendingGetPassword = null;
                if (authState === "AWAITING_FINGERPRINT") setAuthState("READY");
            }
            if (jsonMsg.error_code === "PIN_REQ") setAuthState("PIN_REQ");
            else if (jsonMsg.error_code === "NEW_PIN_REQ") setAuthState("NEW_PIN_REQ");
            else if (jsonMsg.error_code === "BAD_PIN_ATTEMPT") terminal.innerText += "Wrong PIN\n";
            else if (jsonMsg.module === "BACKUP") {
                dispatchBackupEvent(jsonMsg);
            }
            else if (jsonMsg.module === "AUTH") {
                dispatchBackupEvent(jsonMsg);
            }
            else if (jsonMsg.error_code === "NOT_FOUND") {
                pendingAutoGenerate = null;
                if (pendingGetPassword) {
                    terminal.innerText += `[System] Password not found.\n`;
                    pendingGetPassword = null;
                    setAuthState("READY");
                }
            }
        }
    }

    let safeText = text;
    if (jsonMsg && jsonMsg.type === "event" && jsonMsg.event === "TRANSMITTED" && jsonMsg.data && jsonMsg.data.password) {
        const maskedMsg = JSON.parse(JSON.stringify(jsonMsg));
        maskedMsg.data.password = "********";
        safeText = JSON.stringify(maskedMsg);
    } else if (jsonMsg && jsonMsg.type === "event" && jsonMsg.event === "DISPLAYED" && jsonMsg.data && jsonMsg.data.password) {
        const maskedMsg = JSON.parse(JSON.stringify(jsonMsg));
        maskedMsg.data.password = "********";
        safeText = JSON.stringify(maskedMsg);
    } else if (jsonMsg && jsonMsg.type === "event" && jsonMsg.event === "SAVED" && jsonMsg.data && jsonMsg.data.generated_password) {
        const maskedMsg = JSON.parse(JSON.stringify(jsonMsg));
        maskedMsg.data.generated_password = "********";
        safeText = JSON.stringify(maskedMsg);
    }

    terminal.innerText += safeText + "\n";
    terminal.scrollTop = terminal.scrollHeight;

    chrome.runtime.sendMessage({ target: "popup", type: "SERIAL_OUTPUT", text: safeText, json: jsonMsg }).catch(() => {});
}

let backupBusy = false;
let backupExportBuffer = null;
let backupEventListeners = [];

function waitForBackupEvent(matchFn, timeoutMs = 30000) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            backupEventListeners = backupEventListeners.filter(l => l !== listener);
            reject(new Error("Timed out waiting for the device."));
        }, timeoutMs);
        const listener = (msg) => {
            if (matchFn(msg)) {
                clearTimeout(timer);
                backupEventListeners = backupEventListeners.filter(l => l !== listener);
                resolve(msg);
            }
        };
        backupEventListeners.push(listener);
    });
}

function dispatchBackupEvent(msg) {
    backupEventListeners.slice().forEach(l => l(msg));
}

function notifyBackupProgress(phase, percent, message) {
    chrome.runtime.sendMessage({ target: "popup", type: "BACKUP_PROGRESS", phase, percent, message }).catch(() => {});
}

function notifyBackupResult(phase, success, message) {
    chrome.runtime.sendMessage({ target: "popup", type: "BACKUP_RESULT", phase, success, message }).catch(() => {});
}

async function runBackupExport(passphrase) {
    if (backupBusy) { notifyBackupResult("export", false, "Another backup operation is already running."); return; }
    backupBusy = true;
    backupExportBuffer = null;

    try {
        notifyBackupProgress("export", 0, "Requesting export...");
        await sendSecure({ cmd: "BACKUP_EXPORT", passphrase: passphrase });

        const doneMsg = await waitForBackupEvent((m) =>
            (m.type === "event" && m.module === "BACKUP" && m.event === "EXPORT_DONE") ||
            (m.type === "error" && (m.module === "BACKUP" || m.module === "AUTH")),
        60000);
        if (doneMsg.type === "error") throw new Error(doneMsg.message || doneMsg.error_code);

        const buf = backupExportBuffer;
        if (!buf) throw new Error("No archive data received.");

        const hexBlob = buf.chunks.join("");
        if (hexBlob.length !== buf.totalLen) throw new Error("Incomplete transfer from device.");

        const digestBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(hexBlob));
        const actualSha256 = bufferToHex(digestBuf);
        if (actualSha256 !== buf.sha256) throw new Error("Checksum mismatch -- transfer may have been corrupted, try again.");

        const blob = new Blob([hexBlob], { type: "text/plain" });
        const url = URL.createObjectURL(blob);
        const stamp = new Date().toISOString().replace(/[:.]/g, "-");

        await chrome.downloads.download({
            url: url,
            filename: `vault-backup-${stamp}.vbk`,
            saveAs: true
        });
        setTimeout(() => URL.revokeObjectURL(url), 60000);

        notifyBackupResult("export", true, "Backup saved.");
    } catch (err) {
        notifyBackupResult("export", false, err.message || String(err));
    } finally {
        backupExportBuffer = null;
        backupBusy = false;
    }
}

async function runBackupImport(hexBlob, sha256, passphrase, overwrite) {
    if (backupBusy) { notifyBackupResult("import", false, "Another backup operation is already running."); return; }
    backupBusy = true;

    try {
        notifyBackupProgress("import", 0, "Starting restore...");
        await sendSecure({ cmd: "BACKUP_IMPORT_BEGIN", total_len: hexBlob.length, sha256: sha256 });

        const readyMsg = await waitForBackupEvent((m) =>
            (m.type === "event" && m.module === "BACKUP" && m.event === "IMPORT_READY") ||
            (m.type === "error" && m.module === "BACKUP"),
        15000);
        if (readyMsg.type === "error") throw new Error(readyMsg.message || readyMsg.error_code);

        const CHUNK = 2048;
        const totalChunks = Math.max(1, Math.ceil(hexBlob.length / CHUNK));
        for (let i = 0; i < totalChunks; i++) {
            const slice = hexBlob.substring(i * CHUNK, (i + 1) * CHUNK);
            await sendSecure({ cmd: "BACKUP_IMPORT_CHUNK", data: slice });
            notifyBackupProgress("import", 5 + Math.round(((i + 1) / totalChunks) * 70), "Uploading archive...");
        }

        notifyBackupProgress("import", 80, "Decrypting and restoring...");
        await sendSecure({ cmd: "BACKUP_IMPORT_COMMIT", passphrase: passphrase, overwrite: !!overwrite });

        const doneMsg = await waitForBackupEvent((m) =>
            (m.type === "event" && m.module === "BACKUP" && m.event === "IMPORT_DONE") ||
            (m.type === "error" && (m.module === "BACKUP" || m.module === "AUTH")),
        60000);
        if (doneMsg.type === "error") throw new Error(doneMsg.message || doneMsg.error_code);

        const data = doneMsg.data || {};
        notifyBackupResult("import", true, `Restored ${data.imported || 0} item(s), skipped ${data.skipped || 0}.`);
    } catch (err) {
        try { await sendSecure({ cmd: "BACKUP_IMPORT_ABORT" }); } catch (e) {}
        notifyBackupResult("import", false, err.message || String(err));
    } finally {
        backupBusy = false;
    }
}

async function fillCredentialsInTab(target, passwordValue) {
    if (!target || !target.tabId) return;
    try {
        const tab = await chrome.tabs.get(target.tabId);
        const page = tab ? VaultSecurity.describePage(tab.url) : null;
        if (!page || page.key !== target.pageKey) {
            terminal.innerText += "[System] Page changed, password was not filled.\n";
            return;
        }
        await chrome.tabs.sendMessage(target.tabId, {
            type: "FILL_CREDENTIALS",
            password: passwordValue,
            login: target.login,
            pageKey: target.pageKey
        });
    } catch (e) {}
}

function concatBytes(...parts) {
    const total = parts.reduce((sum, part) => sum + part.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

async function startHandshake() {
    tunnel = null;
    pendingPairing = null;
    showPairingPanel(false);
    localKeyPair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const pubKeyRaw = await crypto.subtle.exportKey("raw", localKeyPair.publicKey);
    terminal.innerText += "[System] Initiating Handshake...\n";
    await sendRaw(`DH_INIT:${bufferToHex(pubKeyRaw)}\n`);
}

async function pairingCode(identity) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", identity));
    const hex = bufferToHex(digest.slice(0, 4)).toUpperCase();
    return `${hex.slice(0, 4)}-${hex.slice(4)}`;
}

async function deriveDirectionKey(base, direction, transcript) {
    const macKey = await crypto.subtle.importKey("raw", base, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const raw = await crypto.subtle.sign("HMAC", macKey, concatBytes(new TextEncoder().encode(direction), transcript));
    return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function establishTunnel(ack) {
    const parts = ack.split(":");
    if (parts.length !== 3 || !localKeyPair) throw new Error("Malformed handshake reply");
    const [devicePub, identityPub, signature] = parts.map(hexToBuffer);
    if (devicePub.length !== 65 || identityPub.length !== 65 || signature.length !== 64) throw new Error("Malformed handshake reply");

    const hostPub = new Uint8Array(await crypto.subtle.exportKey("raw", localKeyPair.publicKey));
    const transcript = concatBytes(new TextEncoder().encode(TUNNEL_LABEL), hostPub, devicePub);
    const identityKey = await crypto.subtle.importKey("raw", identityPub, { name: 'ECDSA', namedCurve: 'P-256' }, false, ["verify"]);
    const genuine = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, identityKey, signature, transcript);
    if (!genuine) throw new Error("Device signature is not valid");

    const peer = await crypto.subtle.importKey("raw", devicePub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, localKeyPair.privateKey, 256);
    const base = await crypto.subtle.digest("SHA-256", shared);
    localKeyPair = null;

    const candidate = {
        sendKey: await deriveDirectionKey(base, "h2d", transcript),
        receiveKey: await deriveDirectionKey(base, "d2h", transcript),
        sendCounter: 0,
        receiveCounter: -1,
        identity: bufferToHex(identityPub)
    };

    const stored = (await chrome.storage.local.get("pinnedDevice")).pinnedDevice;
    if (stored === candidate.identity) {
        await activateTunnel(candidate);
    } else {
        await requestPairing(candidate, await pairingCode(identityPub), !!stored);
    }
}

function showPairingPanel(visible) {
    const panel = document.getElementById('pairingPanel');
    if (panel) panel.style.display = visible ? 'block' : 'none';
}

async function requestPairing(candidate, code, identityChanged) {
    pendingPairing = candidate;
    document.getElementById('pairingMessage').innerText = identityChanged
        ? "WARNING: this is not the device paired before. This is expected only after a factory reset or with a different device. Compare the code with the one on the device screen."
        : "New device. Compare this code with the one on the device screen before pairing.";
    document.getElementById('pairingCode').innerText = code;
    showPairingPanel(true);
    setAuthState("PAIRING_REQ");
    if (chrome.extension && chrome.extension.getViews({ type: "popup" }).length > 0) return;
    try {
        const tab = await chrome.tabs.getCurrent();
        if (tab) await chrome.tabs.update(tab.id, { active: true });
    } catch (e) {}
}

async function confirmPairing() {
    if (!pendingPairing) return;
    const candidate = pendingPairing;
    pendingPairing = null;
    await chrome.storage.local.set({ pinnedDevice: candidate.identity });
    showPairingPanel(false);
    await activateTunnel(candidate);
}

async function rejectPairing() {
    pendingPairing = null;
    showPairingPanel(false);
    terminal.innerText += "[System] Pairing cancelled.\n";
    await disconnect();
}

async function activateTunnel(candidate) {
    ctapLink.reset();
    tunnel = candidate;
    terminal.innerText += "[System] Secure Tunnel Established.\n";
    await sendSecure({ cmd: "RESTART_SYSTEM" });
    if (returnTabId !== null) {
        const target = returnTabId;
        returnTabId = null;
        try { await chrome.tabs.update(target, { active: true }); } catch (e) {}
    }
}

async function handleSerialLine(line) {
    if (line.startsWith("DH_ACK:")) {
        try {
            await establishTunnel(line.slice(7).trim());
        } catch (error) {
            terminal.innerText += `[System Error] Handshake rejected: ${error.message}\n`;
        }
        return;
    }
    if (line.startsWith("ENC:")) {
        const current = tunnel;
        if (!current) return;
        const parts = line.slice(4).split(":");
        if (parts.length !== 2 || parts[0].length !== 24) return;
        const iv = hexToBuffer(parts[0]);
        const counter = Number(BigInt("0x" + bufferToHex(iv.slice(4))));
        if (iv[0] || iv[1] || iv[2] || iv[3] || counter <= current.receiveCounter) return;
        try {
            const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, current.receiveKey, hexToBuffer(parts[1]));
            current.receiveCounter = counter;
            processIncomingLine(new TextDecoder().decode(decrypted).trim());
        } catch (e) {}
        return;
    }
    terminal.innerText += `[unencrypted] ${line}\n`;
    const refusal = sessionRefusal(line);
    if (refusal) {
        chrome.runtime.sendMessage({ target: "popup", type: "SERIAL_OUTPUT", text: line, json: refusal }).catch(() => {});
        await disconnect(false);
    }
}

function sessionRefusal(line) {
    try {
        const message = JSON.parse(line);
        const refused = message && message.type === "error" &&
            (message.error_code === "SESSION_BUSY" || message.error_code === "SESSION_TAKEN");
        return refused ? { type: "error", module: "SYS", error_code: message.error_code } : null;
    } catch (e) {
        return null;
    }
}

async function sendRaw(text) {
    if (!link) return;
    await link.write(text);
}

function sendSecure(payload) {
    const text = (typeof payload === "object") ? JSON.stringify(payload) : payload;
    sendQueue = sendQueue.then(async () => {
        const current = tunnel;
        if (!current) {
            terminal.innerText += "[System] No secure tunnel, command was not sent.\n";
            return;
        }
        const iv = new Uint8Array(12);
        new DataView(iv.buffer).setBigUint64(4, BigInt(current.sendCounter++));
        const cipherBuffer = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, current.sendKey, new TextEncoder().encode(text));
        await sendRaw(`ENC:${bufferToHex(iv)}:${bufferToHex(cipherBuffer)}\n`);
    }).catch(() => {
        terminal.innerText += "[System] The command could not be sent.\n";
    });
    return sendQueue;
}

const handleSendAction = async () => {
    if (inputField.value.trim() === "") return;
    let payload = inputField.value.trim();
    if (payload.startsWith("{") && payload.endsWith("}")) {
        try { payload = JSON.parse(payload); } catch (e) {}
    }
    await sendSecure(payload); 
    inputField.value = "";
};

document.getElementById('sendBtn').onclick = handleSendAction;
document.getElementById('pairingConfirm').onclick = confirmPairing;
document.getElementById('pairingReject').onclick = rejectPairing;
inputField.addEventListener("keyup", async (event) => { if (event.key === "Enter") await handleSendAction(); });

const CONTENT_SCRIPT_ACTIONS = new Set(["GET_PASSWORD", "AUTO_GENERATE"]);

function isPasskeyPage(sender) {
    return VaultSecurity.isExtensionPage(sender) && sender.url.startsWith(chrome.runtime.getURL("passkey.html"));
}

function describeRequester(sender) {
    if (!sender || sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0) return null;
    const page = VaultSecurity.describePage(sender.url);
    return page ? { site: page.site, pageKey: page.key, tabId: sender.tab.id } : null;
}

function handleContentRequest(message, sender) {
    return startFill(message.type, describeRequester(sender), message.login);
}

function startFill(type, requester, rawLogin) {
    const login = typeof rawLogin === "string" ? rawLogin.trim() : "";
    if (!requester || !login || !isConnected || authState !== "READY") return "ignored";

    const stale = (pending) => !pending || Date.now() - pending.requestedAt > PENDING_FILL_MS;
    requester.requestedAt = Date.now();

    if (type === "GET_PASSWORD") {
        if (!stale(pendingGetPassword)) return "busy";
        pendingGetPassword = { ...requester, login };
        sendSecure({ cmd: "GET_PASS", site: requester.site, login });
    } else {
        if (!stale(pendingAutoGenerate)) return "busy";
        pendingAutoGenerate = { ...requester, login };
        sendSecure({ cmd: "SAVE_PASS", site: requester.site, login, autogen: true });
    }
    return "ok";
}

const POPUP_FILL_ACTIONS = { FILL_PASS: "GET_PASSWORD", GENERATE_PASS: "AUTO_GENERATE" };
const POPUP_ACTIONS = new Set(["CONNECT", "SHOW_CHOOSER", "CONFIRM_PAIRING", "REJECT_PAIRING", ...Object.keys(POPUP_FILL_ACTIONS)]);

function isPopupPage(sender) {
    return VaultSecurity.isExtensionPage(sender) && sender.url.startsWith(chrome.runtime.getURL("popup.html"));
}

async function connectRemembered() {
    let device = null;
    connecting = true;
    try {
        const devices = await PolkeyBluetooth.remembered();
        if (devices.length === 0) return "permission";
        device = await PolkeyBluetooth.nearby(devices);
    } finally {
        connecting = false;
    }
    if (!device) return "absent";
    await connectBluetooth(device);
    return link && link.kind === "bluetooth" ? "connected" : "failed";
}

async function connectFromPopup(kind) {
    for (let attempt = 0; connecting && attempt < 50; attempt++) {
        await new Promise(resolve => setTimeout(resolve, 100));
    }
    if (link && link.kind === kind) return "connected";
    if (connecting) return "pending";
    if (kind === "bluetooth") return connectRemembered();
    if (kind !== "usb" || (await keyPorts()).length === 0) return "permission";
    if (link) await disconnect(false);
    await connect();
    return link ? "connected" : "failed";
}

async function handlePopupRequest(message) {
    if (message.type === "CONNECT") return connectFromPopup(message.link);
    if (message.type === "SHOW_CHOOSER") {
        showChooser(message.link === "bluetooth" ? "bluetooth" : "usb");
        returnTabId = Number.isInteger(message.returnTabId) ? message.returnTabId : null;
        return "ok";
    }
    if (message.type === "CONFIRM_PAIRING") {
        if (!pendingPairing || message.code !== document.getElementById('pairingCode').innerText) return "stale";
        await confirmPairing();
        return "ok";
    }
    if (message.type === "REJECT_PAIRING") {
        if (!pendingPairing) return "stale";
        setTimeout(rejectPairing, 0);
        return "ok";
    }
    const tab = await chrome.tabs.get(message.tabId);
    const page = VaultSecurity.describePage(tab.url);
    if (!page || page.key !== message.pageKey) return "page-changed";
    return startFill(POPUP_FILL_ACTIONS[message.type],
        { site: page.site, pageKey: page.key, tabId: tab.id }, message.login);
}

document.getElementById('chooserBtn').onclick = async () => {
    const kind = document.getElementById('chooserPanel').dataset.link;
    if (kind === "bluetooth") {
        await connectBluetooth();
    } else {
        if (link) await disconnect(false);
        await connect();
    }
};

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!VaultSecurity.isExtensionPage(sender)) {
        if (message.target === "dashboard" && CONTENT_SCRIPT_ACTIONS.has(message.type)) {
            sendResponse({ status: handleContentRequest(message, sender) });
        }
        return;
    }

    if (message.type === "CTAP_STATUS" || message.type === "CTAP" || message.type === "CTAP_CANCEL") {
        if (message.target !== "dashboard" || !isPasskeyPage(sender)) return;
        if (message.type === "CTAP_STATUS") {
            sendResponse({ ready: !!tunnel });
        } else if (message.type === "CTAP_CANCEL") {
            ctapLink.cancel(message.requestId);
            sendResponse({ ok: true });
        } else if (!tunnel || typeof message.data !== "string") {
            sendResponse({ ok: false, error: "The key is not connected." });
        } else {
            ctapLink.run(message.requestId, message.data).then(
                (data) => sendResponse({ ok: true, data }),
                (error) => sendResponse({ ok: false, error: error.message }));
        }
        return true;
    }

    if (message.target === "dashboard" && POPUP_ACTIONS.has(message.type)) {
        if (!isPopupPage(sender)) return;
        handlePopupRequest(message).then(
            (status) => sendResponse({ status }),
            () => sendResponse({ status: "failed" }));
        return true;
    }

    if (message.type === "PING") {
        sendResponse({
            connected: isConnected,
            authState: authState,
            transport: link ? link.kind : null,
            tampered: storageTampered,
            pairing: pendingPairing ? {
                code: document.getElementById('pairingCode').innerText,
                message: document.getElementById('pairingMessage').innerText
            } : null
        });
    } else if (message.type === "ACTIVE_SITE") {
        sendResponse({ status: "ok" });
    } else if (message.type === "CMD_LIST_PASS") {
        sendSecure({ cmd: "LIST_PASS" });
        sendResponse({ status: "ok" });
    } else if (message.type === "CMD_SHOW_PASS") {
        sendSecure({ cmd: "SHOW_PASS", site: message.site || message.name, login: message.login });
        sendResponse({ status: "ok" });
    } else if (message.type === "CMD_LIST_FIDO") {
        sendSecure({ cmd: "LIST_FIDO" });
        sendResponse({ status: "ok" });
    } else if (message.type === "CMD_DELETE_PASS") {
        sendSecure({ cmd: "DELETE_PASS", site: message.name, login: message.login });
        sendResponse({ status: "ok" });
    } else if (message.type === "CMD_DELETE_FIDO") {
        sendSecure({ cmd: "DELETE_FIDO", site: message.domain });
        sendResponse({ status: "ok" });
    } else if (message.type === "CMD_UPDATE_SETTINGS") {
        const algId = (message.algId !== undefined) ? parseInt(message.algId, 10) : -7;
        sendSecure({ cmd: "UPDATE_SETTINGS", algId: algId });
        sendResponse({ status: "ok" });
    } else if (message.type === "SEND") {
        sendSecure(message.payload);
        sendResponse({ status: "ok" });
    } else if (message.type === "DISCONNECT") {
        disconnect();
        sendResponse({ status: "ok" });
    } else if (message.type === "CMD_GET_ALL_TOTP") {
        const epochNow = Math.floor(Date.now() / 1000);
        sendSecure({ cmd: "GET_TOTP", epoch: epochNow });
        sendResponse({ status: "ok" });
    } else if (message.type === "CMD_DELETE_TOTP") {
        sendSecure({ cmd: "DELETE_TOTP", name: message.name });
        sendResponse({ status: "ok" });
    } else if (message.type === "BACKUP_EXPORT") {
        runBackupExport(message.passphrase);
        sendResponse({ status: "ok" });
    } else if (message.type === "BACKUP_IMPORT") {
        runBackupImport(message.hex, message.sha256, message.passphrase, message.overwrite);
        sendResponse({ status: "ok" });
    }
    return true;
});