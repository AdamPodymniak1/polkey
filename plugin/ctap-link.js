var PolkeyCtapLink = (() => {
    const TIMEOUT_MS = 120000;
    const FAILURES = {
        BUSY: "The key is busy with another operation.",
        NOT_ALLOWED: "The key does not allow this command over this connection.",
        TOO_LARGE: "The request is too large for this connection.",
        BAD_REQUEST: "The key rejected the request.",
        UNAVAILABLE: "Passkeys are not available on this key."
    };

    function create(send, notify) {
        let counter = 0;
        let pending = null;

        function settle(error, data) {
            const request = pending;
            if (!request) return;
            pending = null;
            clearTimeout(request.timer);
            if (error) request.reject(new Error(error));
            else request.resolve(data);
        }

        function run(owner, data) {
            if (pending) return Promise.reject(new Error("Another passkey operation is running."));
            return new Promise((resolve, reject) => {
                const id = ++counter;
                pending = { id, owner, resolve, reject, chunks: [], timer: setTimeout(() => settle("The key did not answer."), TIMEOUT_MS) };
                send({ cmd: "CTAP", id, data });
            });
        }

        function cancel(owner) {
            if (pending && pending.owner === owner) send({ cmd: "CTAP_CANCEL", id: pending.id });
        }

        function handle(message) {
            if (!message) return false;
            if (pending && message.type === "error" && ["PIN_REQ", "NEW_PIN_REQ", "UNKNOWN_CMD"].includes(message.error_code)) {
                settle("The firmware of the key does not support passkeys over this connection.");
                return true;
            }
            if (message.module !== "CTAP") return false;
            const data = message.data || {};
            if (message.type === "error") {
                settle(FAILURES[message.error_code] || message.error_code);
                return true;
            }
            if (!pending || data.id !== pending.id) return true;
            if (message.event === "KEEPALIVE") {
                notify(pending.owner, data.status);
            } else if (message.event === "RESPONSE") {
                if (data.seq !== pending.chunks.length || typeof data.data !== "string") {
                    settle("The answer of the key arrived damaged.");
                } else {
                    try {
                        pending.chunks.push(atob(data.data));
                    } catch (error) {
                        settle("The answer of the key arrived damaged.");
                        return true;
                    }
                    if (data.last) settle(null, btoa(pending.chunks.join("")));
                }
            } else {
                settle(FAILURES[message.event] || message.event);
            }
            return true;
        }

        function reset() {
            settle("The connection to the key was closed.");
        }

        return { run, cancel, handle, reset };
    }

    return { create };
})();
