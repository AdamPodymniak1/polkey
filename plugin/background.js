importScripts("security.js", "webauthn/rp.js", "passkey-broker.js");

PolkeyBroker.start();

chrome.runtime.onInstalled.addListener(async () => {
    chrome.contextMenus.create({
        id: "get-esp32-password",
        title: "Autofill Saved Password",
        contexts: ["editable", "page"]
    });
    chrome.contextMenus.create({
        id: "generate-esp32-password",
        title: "Generate Polkey Password & Save",
        contexts: ["editable", "page"]
    });

    try {
        const tabs = await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] });
        for (const tab of tabs) {
            chrome.scripting.executeScript({
                target: { tabId: tab.id },
                files: ["security.js", "content.js"]
            }).catch(() => {});
        }
    } catch(e) {}
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
    if (!tab || !tab.id) return;
    let messageType = null;
    if (info.menuItemId === "get-esp32-password") {
        messageType = "GET_PASSWORD";
    } else if (info.menuItemId === "generate-esp32-password") {
        messageType = "AUTO_GENERATE";
    }

    if (messageType) {
        chrome.tabs.sendMessage(tab.id, {
            type: "ASK_LOGIN_THEN_ACTION",
            action: messageType
        }).catch(() => {
            if (chrome.action.openPopup) chrome.action.openPopup().catch(() => {});
        });
    }
});

chrome.runtime.onMessage.addListener((message, sender) => {
    if (!VaultSecurity.isExtensionPage(sender)) return;
    if (message.target === "background" && message.type === "STATE_CHANGED") {
        if (message.authState === "AWAITING_FINGERPRINT") {
            chrome.action.setBadgeText({ text: "TOUCH" });
            chrome.action.setBadgeBackgroundColor({ color: "#FF4D1C" });

            if (chrome.action.openPopup) {
                chrome.action.openPopup().catch(() => {});
            }
        } else {
            chrome.action.setBadgeText({ text: "" });
        }
    }
});

function notifyActiveTab() {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs.length > 0 && tabs[0].url) {
            try {
                let url = new URL(tabs[0].url);
                let domain = url.hostname || (url.protocol === "file:" ? "localfile" : null);
                if (domain) {
                    chrome.runtime.sendMessage({
                        target: "dashboard",
                        type: "ACTIVE_SITE",
                        hostname: domain
                    }).catch(() => {});
                }
            } catch(e) {}
        }
    });
}

chrome.tabs.onActivated.addListener(notifyActiveTab);
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.active) {
        notifyActiveTab();
    }
});