// Every function of the module, and every name that they take.
const crypto = require("crypto");
const tls = require("tls");

const functions = (of) =>
  Object.getOwnPropertyNames(of).filter((name) => {
    try {
      return name !== "constructor" && typeof of[name] === "function";
    } catch {
      return false;
    }
  });
// The kinds of keys are listed nowhere but in its own source.
const source = process.binding("natives")["internal/crypto/keygen"];
const keys = [...source.matchAll(/case '([\w-]+)':/g)].map((found) => found[1]);
if (keys.length < 5) throw new Error("the kinds of keys were not found");

console.log(
  JSON.stringify({
    crypto: functions(crypto),
    subtle: functions(Object.getPrototypeOf(crypto.webcrypto.subtle)),
    tls: functions(tls),
    hashes: crypto.getHashes(),
    ciphers: crypto.getCiphers(),
    curves: crypto.getCurves(),
    keys: [...new Set(keys)],
  }),
);
