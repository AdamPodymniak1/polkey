var VaultSecurity = {
    isExtensionPage(sender) {
        return !!sender && sender.id === chrome.runtime.id &&
            typeof sender.url === "string" && sender.url.startsWith(chrome.runtime.getURL(""));
    },
    describePage(rawUrl) {
        let url;
        try { url = new URL(rawUrl); } catch (e) { return null; }
        if (url.protocol === "file:") return { site: "localfile", key: "file://" + url.pathname };
        const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
        if (url.protocol === "https:" || (url.protocol === "http:" && loopback)) {
            return { site: url.hostname, key: url.origin };
        }
        return null;
    }
};
