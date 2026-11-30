var PolkeyRp = (() => {
    function toAscii(name) {
        try {
            return new URL("http://" + name).hostname;
        } catch (error) {
            return null;
        }
    }

    function parseList(text) {
        const list = { rules: new Set(), wildcards: new Set(), exceptions: new Set() };
        for (const raw of text.split("\n")) {
            const line = raw.trim().split(/\s/)[0];
            if (!line || line.startsWith("//")) continue;
            let target = list.rules;
            let name = line;
            if (name.startsWith("!")) {
                target = list.exceptions;
                name = name.slice(1);
            } else if (name.startsWith("*.")) {
                target = list.wildcards;
                name = name.slice(2);
            }
            const ascii = toAscii(name);
            if (ascii) target.add(ascii);
        }
        if (list.rules.size < 1000) throw new Error("The public suffix list is incomplete");
        return list;
    }

    function publicSuffix(domain, list) {
        const labels = domain.split(".");
        for (let start = 0; start < labels.length; start++) {
            const candidate = labels.slice(start).join(".");
            const parent = labels.slice(start + 1).join(".");
            if (list.exceptions.has(candidate)) return parent;
            if (list.rules.has(candidate)) return candidate;
            if (parent && list.wildcards.has(parent)) return candidate;
        }
        return labels[labels.length - 1];
    }

    function isAddress(host) {
        return host.includes(":") || host.startsWith("[") || /^\d+(\.\d+){3}$/.test(host);
    }

    function parseOrigin(origin) {
        let url;
        try {
            url = new URL(origin);
        } catch (error) {
            return null;
        }
        const host = url.hostname;
        if (!host || url.origin !== origin || isAddress(host) || host.endsWith(".")) return null;
        if (url.protocol === "https:") return url;
        return url.protocol === "http:" && (host === "localhost" || host.endsWith(".localhost")) ? url : null;
    }

    function resolveRpId(requested, origin, list) {
        const url = parseOrigin(origin);
        if (!url) return null;
        const host = url.hostname;
        if (requested === undefined || requested === null) return host;
        if (typeof requested !== "string" || !requested || /[/:?#@\\\s%]/.test(requested)) return null;
        const rpId = toAscii(requested);
        if (rpId !== requested) return null;
        if (rpId.startsWith(".") || rpId.endsWith(".") || isAddress(rpId)) return null;
        if (rpId === host) return rpId;
        if (!host.endsWith("." + rpId)) return null;
        const suffix = publicSuffix(host, list);
        if (rpId === suffix || !rpId.endsWith("." + suffix)) return null;
        if (publicSuffix(rpId, list) !== suffix) return null;
        return rpId;
    }

    return { parseList, publicSuffix, parseOrigin, resolveRpId };
})();
