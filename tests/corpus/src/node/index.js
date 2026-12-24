// Cryptography in JavaScript, which is not read yet.
const crypto = require("node:crypto");

exports.digest = (data) => crypto.createHash("md5").update(data).digest("hex");
