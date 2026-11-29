var PolkeyBluetooth = {
    SERVICE: "1f58e6d8-7ced-4bae-9a84-469113d44da4",
    INPUT: "1f58e6d9-7ced-4bae-9a84-469113d44da4",
    OUTPUT: "1f58e6da-7ced-4bae-9a84-469113d44da4",
    CHUNK: 180,
    ATTEMPTS: 6,
    MAX_LINE: 1048576,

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

    async open(onLine, onClose) {
        const device = await navigator.bluetooth.requestDevice({ filters: [{ services: [this.SERVICE] }] });
        let closed = false;
        let writing = Promise.resolve();
        const lost = () => {
            if (closed) return;
            closed = true;
            onClose();
        };
        device.addEventListener("gattserverdisconnected", lost);

        try {
            const server = await device.gatt.connect();
            const service = await server.getPrimaryService(this.SERVICE);
            const input = await service.getCharacteristic(this.INPUT);
            const output = await service.getCharacteristic(this.OUTPUT);
            const feed = this.lineReader(onLine);
            output.addEventListener("characteristicvaluechanged", (event) => {
                if (!closed) feed(event.target.value);
            });
            await output.startNotifications();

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
