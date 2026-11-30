(() => {
    if (window.top !== window || window.__polkeyBridge) return;
    window.__polkeyBridge = true;
    const known = new Set();

    function deliver(id, reply) {
        known.delete(id);
        window.postMessage({ polkey: "reply", id, reply }, window.location.origin);
    }

    window.addEventListener("message", (event) => {
        if (event.source !== window || event.origin !== window.location.origin) return;
        const message = event.data;
        if (!message || typeof message.id !== "string" || message.id.length > 64) return;
        if (message.polkey === "request" && (message.kind === "create" || message.kind === "get") && !known.has(message.id)) {
            known.add(message.id);
            chrome.runtime.sendMessage({
                target: "background",
                type: "PASSKEY_REQUEST",
                requestId: message.id,
                kind: message.kind,
                options: message.options
            }).then((reply) => {
                if (reply && reply.action === "pending") return;
                deliver(message.id, reply && reply.error ? reply : { action: "fallback" });
            }).catch(() => deliver(message.id, { action: "fallback" }));
        } else if (message.polkey === "abort" && known.has(message.id)) {
            known.delete(message.id);
            chrome.runtime.sendMessage({ target: "background", type: "PASSKEY_ABORT", requestId: message.id }).catch(() => {});
        }
    });

    chrome.runtime.onMessage.addListener((message, sender) => {
        if (!sender || sender.id !== chrome.runtime.id || sender.tab) return;
        if (message.type === "PASSKEY_REPLY" && known.has(message.requestId)) deliver(message.requestId, message.reply);
    });
})();
