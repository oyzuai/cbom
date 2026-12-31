// Zig 0.17.1, built with zig build-exe choices.zig -O Debug -fno-strip
const std = @import("std");
const crypto = std.crypto;
const Gcm = crypto.aead.aes_gcm.Aes256Gcm;
const Sha = crypto.hash.sha2.Sha256;
const Ed = crypto.sign.Ed25519;
const Kem = crypto.kem.ml_kem.MLKem768;
const argon = crypto.pwhash.argon2;

pub fn main(init: std.process.Init) !void {
    const signer = Ed.KeyPair.generate(init.io);
    const recipient = Kem.KeyPair.generate(init.io);
    const message = "sample";
    var digest: [Sha.digest_length]u8 = undefined;
    Sha.hash(message, &digest, .{});
    var key: [Gcm.key_length]u8 = undefined;
    try argon.kdf(init.gpa, &key, message, &digest, .interactive_2id, .argon2id, init.io);
    var encrypted: [message.len]u8 = undefined;
    var tag: [Gcm.tag_length]u8 = undefined;
    var nonce: [Gcm.nonce_length]u8 = undefined;
    init.io.random(&nonce);
    Gcm.encrypt(&encrypted, &tag, message, &digest, nonce, key);
    std.mem.doNotOptimizeAway(.{ signer, recipient, encrypted, tag });
}
