const nodeCrypto = require("crypto");
const readline = require("readline");
const { SoftAuthenticator } = require("./soft_authenticator");

const key = new SoftAuthenticator(JSON.parse(process.argv[2] || "{}"));
const lines = readline.createInterface({ input: process.stdin });

lines.on("line", (line) => {
    const message = JSON.parse(line);
    let reply = { done: true };
    if (message.data !== undefined) {
        reply = { data: Buffer.from(key.handle(new Uint8Array(Buffer.from(message.data, "base64")))).toString("base64") };
    } else if (message.fingerprintError !== undefined) {
        key.fingerprintError = message.fingerprintError;
    } else if (message.verify !== undefined) {
        const { spki, data, signature, algorithm } = message.verify;
        const publicKey = nodeCrypto.createPublicKey({ key: Buffer.from(spki, "base64url"), format: "der", type: "spki" });
        const digest = algorithm === -7 || algorithm === -257 ? "sha256" : null;
        reply = { valid: nodeCrypto.verify(digest, Buffer.from(data, "base64"), publicKey, Buffer.from(signature, "base64url")) };
    }
    process.stdout.write(JSON.stringify(reply) + "\n");
});
