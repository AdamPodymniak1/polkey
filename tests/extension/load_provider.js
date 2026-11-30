const fs = require("fs");
const path = require("path");
const vm = require("vm");

const plugin = path.join(__dirname, "..", "..", "plugin");

for (const name of ["cbor", "rp", "ctap", "webauthn", "provider"]) {
    vm.runInThisContext(fs.readFileSync(path.join(plugin, "webauthn", `${name}.js`), "utf8"), { filename: `${name}.js` });
}

module.exports = {
    plugin,
    PolkeyCbor, PolkeyRp, PolkeyCtap, PolkeyWebAuthn, PolkeyProvider
};
