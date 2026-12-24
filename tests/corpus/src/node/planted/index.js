// Cryptography in JavaScript, asked for in the ways that people write it.
"use strict";

const crypto = require("node:crypto");
const { createHash: digestOf, scryptSync, hkdfSync } = require("crypto");
const https = require("https");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { label } = require("planted-library");

const CIPHERS = { modern: "aes-256-gcm", old: "des-ede3-cbc" };

class Vault {
  constructor(key) {
    this.key = key;
    this.algorithm = CIPHERS.modern;
  }

  seal(iv, data) {
    const cipher = crypto.createCipheriv(this.algorithm, this.key, iv);
    return Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  }

  open(iv, data) {
    return crypto.createDecipheriv(CIPHERS["old"], this.key, iv).update(data);
  }

  pages(bits, iv) {
    return crypto.createCipheriv(`aes-${bits}-ctr`, this.key, iv);
  }
}

// The name goes through a function.
function hashed(name, data) {
  return crypto.createHash(name).update(data).digest("hex");
}

function digests(data, strong) {
  return [
    digestOf("md5").update(data).digest("hex"),
    hashed("sha1", data),
    hashed(strong ? "sha512" : "sha256", data),
    crypto.createHmac("sha" + 384, "key").update(data).digest("hex"),
  ];
}

function keys() {
  return [
    crypto.generateKeyPairSync("rsa", { modulusLength: 3072 }),
    crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }),
    crypto.generateKeyPairSync("ed25519"),
    crypto.generateKeyPairSync("ml-dsa-65"),
  ];
}

function exchange() {
  return [crypto.createECDH("secp384r1").generateKeys(), crypto.getDiffieHellman("modp14")];
}

function derive(password, salt) {
  return [
    crypto.pbkdf2Sync(password, salt, 600000, 32, "sha256"),
    scryptSync(password, salt, 32),
    hkdfSync("sha256", password, salt, "", 32),
    bcrypt.hashSync(password, 12),
  ];
}

const encrypt = (key, data) => crypto.publicEncrypt({ key, oaepHash: "sha256" }, data);

const token = (payload, key) => jwt.sign(payload, key, { algorithm: "PS256" });

const ask = (host) => https.request({ host, minVersion: "TLSv1.2" });

module.exports = { Vault, digests, keys, exchange, derive, encrypt, token, ask, label };
