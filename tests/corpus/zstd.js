// Compresses what it is given, because not every machine has the zstd command.
const zlib = require("node:zlib");
const level = zlib.constants.ZSTD_c_compressionLevel;
const input = require("node:fs").readFileSync(0);
process.stdout.write(zlib.zstdCompressSync(input, { params: { [level]: 19 } }));
