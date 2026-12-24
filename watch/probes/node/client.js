// A client that chooses nothing.
const tls = require("tls");

tls.connect({ host: "127.0.0.1", port: Number(process.argv[2]) }).on("error", () => process.exit(1));
