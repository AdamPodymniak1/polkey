const nodeCrypto = require("crypto");
const { SoftAuthenticator } = require("../extension/soft_authenticator");

const SERVICE_INPUT = "1f58e6d9";
const { subtle } = nodeCrypto.webcrypto;
const ECDH = { name: "ECDH", namedCurve: "P-256" };
const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
const hex = (data) => Buffer.from(data).toString("hex");

class SimulatedKey {
    constructor(pin) {
        this.authenticator = new SoftAuthenticator({ pin, transports: ["ble", "usb"] });
        this.identity = null;
        this.buffer = "";
        this.queue = Promise.resolve();
        this.cancelled = new Set();
        this.notify = async () => {};
        this.commands = [];
    }

    async handshake(hostHex) {
        if (!this.identity) this.identity = await subtle.generateKey(ECDSA, true, ["sign", "verify"]);
        const host = Buffer.from(hostHex, "hex");
        const ephemeral = await subtle.generateKey(ECDH, true, ["deriveBits"]);
        const own = Buffer.from(await subtle.exportKey("raw", ephemeral.publicKey));
        const identity = Buffer.from(await subtle.exportKey("raw", this.identity.publicKey));
        const transcript = Buffer.concat([Buffer.from("polkey-tunnel-v2"), host, own]);
        const signature = Buffer.from(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.identity.privateKey, transcript));
        const peer = await subtle.importKey("raw", host, ECDH, false, []);
        const base = nodeCrypto.createHash("sha256")
            .update(Buffer.from(await subtle.deriveBits({ name: "ECDH", public: peer }, ephemeral.privateKey, 256))).digest();
        const derive = (label) => nodeCrypto.createHmac("sha256", base).update(Buffer.concat([Buffer.from(label), transcript])).digest();
        this.tunnel = { receive: derive("h2d"), send: derive("d2h"), counter: 0 };
        await this.notify(`DH_ACK:${hex(own)}:${hex(identity)}:${hex(signature)}\n`);
    }

    async send(message) {
        const iv = Buffer.alloc(12);
        iv.writeBigUInt64BE(BigInt(this.tunnel.counter++), 4);
        const cipher = nodeCrypto.createCipheriv("aes-256-gcm", this.tunnel.send, iv);
        const body = Buffer.concat([cipher.update(JSON.stringify(message)), cipher.final(), cipher.getAuthTag()]);
        await this.notify(`ENC:${hex(iv)}:${hex(body)}\n`);
    }

    async line(text) {
        if (text.startsWith("DH_INIT:")) return this.handshake(text.slice(8));
        const [, iv, body] = text.split(":");
        const data = Buffer.from(body, "hex");
        const decipher = nodeCrypto.createDecipheriv("aes-256-gcm", this.tunnel.receive, Buffer.from(iv, "hex"));
        decipher.setAuthTag(data.subarray(data.length - 16));
        const message = JSON.parse(Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]));
        this.commands.push(message.cmd);
        if (message.cmd === "RESTART_SYSTEM") {
            return this.send({ type: "event", module: "SYS", event: "BOOT", data: { pin_set: true } });
        }
        if (message.cmd === "CTAP_CANCEL") this.cancelled.add(message.id);
        if (message.cmd === "CTAP") this.ctap(message.id, Buffer.from(message.data, "base64"));
        return undefined;
    }

    async ctap(id, request) {
        if (request[0] === 1 || request[0] === 2) {
            await this.send({ type: "event", module: "CTAP", event: "KEEPALIVE", data: { id, status: 2 } });
            await new Promise((resolve) => setTimeout(resolve, 150));
        }
        const response = this.cancelled.has(id)
            ? Buffer.from([0x2d])
            : Buffer.from(this.authenticator.handle(new Uint8Array(request)));
        for (let offset = 0, seq = 0; offset < response.length; offset += 768, seq++) {
            await this.send({
                type: "event", module: "CTAP", event: "RESPONSE",
                data: { id, seq, last: offset + 768 >= response.length, data: response.subarray(offset, offset + 768).toString("base64") }
            });
        }
    }

    write(chunk) {
        this.buffer += chunk;
        const lines = this.buffer.split("\n");
        this.buffer = lines.pop();
        for (const line of lines) this.queue = this.queue.then(() => this.line(line.trim()));
        return this.queue;
    }
}

function fakeBluetooth(inputPrefix) {
    let lost = null;
    let listener = null;
    window.polkeyNotify = (text) => {
        const bytes = new TextEncoder().encode(text);
        for (let offset = 0; offset < bytes.length; offset += 180) {
            if (listener) listener({ target: { value: bytes.slice(offset, offset + 180) } });
        }
    };
    const input = {
        writeValueWithResponse: (chunk) => window.polkeyWrite(new TextDecoder().decode(chunk))
    };
    const output = {
        addEventListener: (name, handler) => { listener = handler; },
        startNotifications: async () => {}
    };
    const gatt = {
        connected: false,
        async connect() {
            this.connected = true;
            return { getPrimaryService: async () => ({ getCharacteristic: async (uuid) => (uuid.startsWith(inputPrefix) ? input : output) }) };
        },
        disconnect() {
            this.connected = false;
            if (lost) lost();
        }
    };
    Object.defineProperty(navigator, "bluetooth", {
        configurable: true,
        value: { requestDevice: async () => ({ gatt, addEventListener: (name, handler) => { lost = handler; } }) }
    });
}

async function attach(page, pin) {
    const key = new SimulatedKey(pin);
    key.notify = (text) => page.evaluate((value) => window.polkeyNotify(value), text);
    await page.exposeFunction("polkeyWrite", (chunk) => { key.write(chunk); });
    await page.addInitScript(fakeBluetooth, SERVICE_INPUT);
    return key;
}

module.exports = { attach, SimulatedKey };
