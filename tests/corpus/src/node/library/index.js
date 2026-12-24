// A dependency that uses cryptography by itself.
const { createHash } = require("crypto");

exports.label = (data) => createHash("sha3-256").update(data).digest("hex");
