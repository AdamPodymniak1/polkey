var PolkeyBluetooth = {
    SERVICE: "1f58e6d8-7ced-4bae-9a84-469113d44da4",
    INPUT: "1f58e6d9-7ced-4bae-9a84-469113d44da4",
    OUTPUT: "1f58e6da-7ced-4bae-9a84-469113d44da4",
    CHUNK: 180,
    ATTEMPTS: 6,
    CONNECT_ATTEMPTS: 6,
    CONNECT_PAUSE: 1000,
    MAX_LINE: 1048576,
    SEARCH_MS: 8000,

    remembers() {
        return !!(navigator.bluetooth && navigator.bluetooth.getDevices);
    },

    async remembered() {
        return this.remembers() ? navigator.bluetooth.getDevices() : [];
    },

    async nearby(devices) {
        const search = new AbortController();
        let timer = null;
        try {
            return await new Promise((resolve) => {
                timer = setTimeout(() => resolve(null), this.SEARCH_MS);
                for (const device of devices) {
                    device.addEventListener("advertisementreceived", () => resolve(device), { once: true, signal: search.signal });
                    device.watchAdvertisements({ signal: search.signal }).catch(() => {});
                }
            });
        } finally {
            clearTimeout(timer);
            search.abort();
        }
    },

    lineReader(onLine) {
        const decoder = new TextDecoder();
        let buffered = "";
        let overflow = false;
        let queue = Promise.resolve();
        return (bytes) => {
            const parts = (buffered + decoder.decode(bytes, { stream: true })).split("\n");
            buffered = parts.pop();
            for (const part of parts) {
                const line = part.trim();
                if (overflow) overflow = false;
                else if (line && line.length <= this.MAX_LINE) {
                    queue = queue.then(() => onLine(line)).catch(() => {});
                }
            }
            if (buffered.length > this.MAX_LINE) {
                buffered = "";
                overflow = true;
            }
            return queue;
        };
    },

    async open(onLine, onClose, known) {
        const device = known || await navigator.bluetooth.requestDevice({ filters: [{ services: [this.SERVICE] }] });
        let closed = false;
        let established = false;
        let writing = Promise.resolve();
        const lost = () => {
            if (closed || !established) return;
            closed = true;
            onClose();
        };
        device.addEventListener("gattserverdisconnected", lost);

        const subscribe = async () => {
            const server = await device.gatt.connect();
            const service = await server.getPrimaryService(this.SERVICE);
            const input = await service.getCharacteristic(this.INPUT);
            const output = await service.getCharacteristic(this.OUTPUT);
            const feed = this.lineReader(onLine);
            const received = (event) => {
                if (!closed) feed(event.target.value);
            };
            output.addEventListener("characteristicvaluechanged", received);
            try {
                await output.startNotifications();
            } catch (error) {
                output.removeEventListener("characteristicvaluechanged", received);
                throw error;
            }
            return input;
        };

        try {
            let input;
            for (let attempt = 1; !input; attempt++) {
                try {
                    input = await subscribe();
                } catch (error) {
                    if (device.gatt.connected) device.gatt.disconnect();
                    if (attempt >= this.CONNECT_ATTEMPTS) throw error;
                    await new Promise((resolve) => setTimeout(resolve, this.CONNECT_PAUSE));
                }
            }
            established = true;

            const writeChunk = async (chunk) => {
                for (let attempt = 1; ; attempt++) {
                    if (closed) throw new Error("Bluetooth connection closed");
                    try {
                        await input.writeValueWithResponse(chunk);
                        return;
                    } catch (error) {
                        if (attempt >= this.ATTEMPTS) throw error;
                        await new Promise((resolve) => setTimeout(resolve, 100 * attempt));
                    }
                }
            };

            return {
                kind: "bluetooth",
                write: (text) => {
                    const data = new TextEncoder().encode(text);
                    const result = writing.then(async () => {
                        for (let offset = 0; offset < data.length; offset += this.CHUNK) {
                            await writeChunk(data.slice(offset, offset + this.CHUNK));
                        }
                    });
                    writing = result.catch(() => {});
                    return result;
                },
                close: async () => {
                    closed = true;
                    if (device.gatt.connected) device.gatt.disconnect();
                }
            };
        } catch (error) {
            closed = true;
            if (device.gatt.connected) device.gatt.disconnect();
            throw error;
        }
    }
};
