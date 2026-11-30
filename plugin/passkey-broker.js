var PolkeyBroker = (() => {
    const SETTING = "passkeyProvider";
    const KEY = "passkeyRequest";
    const SCRIPTS = [
        { id: "polkey-passkey-page", js: ["passkey-page.js"], world: "MAIN" },
        { id: "polkey-passkey-bridge", js: ["passkey-bridge.js"], world: "ISOLATED" }
    ];
    let chain = Promise.resolve();

    function serialised(task) {
        const next = chain.then(task);
        chain = next.catch(() => {});
        return next;
    }

    async function enabled() {
        return (await chrome.storage.local.get(SETTING))[SETTING] === true;
    }

    function synchronise() {
        return serialised(async () => {
            const wanted = await enabled();
            const ids = SCRIPTS.map((script) => script.id);
            const registered = await chrome.scripting.getRegisteredContentScripts({ ids });
            if (registered.length) await chrome.scripting.unregisterContentScripts({ ids: registered.map((script) => script.id) });
            if (!wanted) return;
            await chrome.scripting.registerContentScripts(SCRIPTS.map((script) => Object.assign({
                matches: ["https://*/*", "http://localhost/*", "http://*.localhost/*"],
                runAt: "document_start",
                persistAcrossSessions: true
            }, script)));
        });
    }

    function requester(sender) {
        if (!sender || sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0) return null;
        let origin;
        try {
            origin = new URL(sender.url).origin;
        } catch (error) {
            return null;
        }
        return PolkeyRp.parseOrigin(origin) ? { origin, tabId: sender.tab.id } : null;
    }

    async function current() {
        return (await chrome.storage.session.get(KEY))[KEY] || null;
    }

    async function reply(request, message) {
        try {
            const tab = await chrome.tabs.get(request.tabId);
            if (new URL(tab.url).origin !== request.origin) return;
            await chrome.tabs.sendMessage(request.tabId,
                { type: "PASSKEY_REPLY", requestId: request.requestId, reply: message }, { frameId: 0 });
        } catch (error) {}
    }

    function cancelled(text) {
        return { error: { name: "NotAllowedError", message: text } };
    }

    async function open(message, sender) {
        const from = requester(sender);
        if (!from || !(await enabled()) || typeof message.requestId !== "string" ||
            (message.kind !== "create" && message.kind !== "get")) {
            return { action: "fallback" };
        }
        if (sender.tab.active === false) return cancelled("The page must be visible to use a passkey");
        const previous = await current();
        if (previous) {
            const windows = await chrome.windows.getAll();
            if (windows.some((window) => window.id === previous.windowId)) {
                return cancelled("Another passkey request is already open");
            }
        }
        const request = {
            requestId: message.requestId,
            kind: message.kind,
            options: message.options,
            origin: from.origin,
            tabId: from.tabId
        };
        await chrome.storage.session.set({ [KEY]: request });
        const created = await chrome.windows.create({
            url: chrome.runtime.getURL(`passkey.html?request=${encodeURIComponent(request.requestId)}`),
            type: "popup",
            width: 440,
            height: 600,
            focused: true
        });
        await chrome.storage.session.set({ [KEY]: Object.assign(request, { windowId: created.id }) });
        return { action: "pending" };
    }

    async function abort(message, sender) {
        const from = requester(sender);
        const request = await current();
        if (!from || !request || request.requestId !== message.requestId || request.tabId !== from.tabId) return;
        await chrome.storage.session.remove(KEY);
        await chrome.windows.remove(request.windowId).catch(() => {});
    }

    async function closed(windowId) {
        const request = await current();
        if (!request || request.windowId !== windowId) return;
        await chrome.storage.session.remove(KEY);
        await reply(request, cancelled("The passkey window was closed"));
    }

    function start() {
        chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
            if (!message || message.target !== "background") return;
            if (message.type === "PASSKEY_REQUEST") {
                serialised(() => open(message, sender)).then(sendResponse, () => sendResponse({ action: "fallback" }));
                return true;
            }
            if (message.type === "PASSKEY_ABORT") serialised(() => abort(message, sender));
        });
        chrome.windows.onRemoved.addListener((windowId) => serialised(() => closed(windowId)));
        chrome.storage.onChanged.addListener((changes, area) => {
            if (area === "local" && changes[SETTING]) synchronise();
        });
        chrome.runtime.onInstalled.addListener(() => synchronise());
        chrome.runtime.onStartup.addListener(() => synchronise());
    }

    return { start, synchronise, requester };
})();
