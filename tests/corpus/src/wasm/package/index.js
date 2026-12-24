const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const packed = require("./packed.js");

const load = (bytes) => new WebAssembly.Instance(new WebAssembly.Module(bytes), {}).exports;

exports.digests = load(readFileSync(join(__dirname, "digests.wasm")));
exports.sponge = load(Buffer.from(packed, "base64"));
