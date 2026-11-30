const fs = require("fs");
const nodeCrypto = require("crypto");

const records = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const decode = (text) => Buffer.from(text, "base64url");
let failed = 0;
for (const record of records) {
    const key = nodeCrypto.createPublicKey({ key: decode(record.publicKey), format: "der", type: "spki" });
    const data = Buffer.concat([decode(record.authenticatorData),
        nodeCrypto.createHash("sha256").update(decode(record.clientDataJSON)).digest()]);
    const digest = record.algorithm === -7 || record.algorithm === -257 ? "sha256" : null;
    const ok = nodeCrypto.verify(digest, data, key, decode(record.signature));
    if (!ok) failed++;
    console.log(`${ok ? "OK    " : "BLAD  "}podpis ${record.algorithm} (${key.asymmetricKeyType})`);
}
console.log(`\nZALICZONE: ${records.length - failed}  NIEUDANE: ${failed}`);
process.exit(failed || records.length === 0 ? 1 : 0);
