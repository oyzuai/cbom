import CryptoKit
import Foundation

/// Keeps things safe.
class Keys {
    private let key = SymmetricKey(size: .bits256)
    private let text = Data("text".utf8)

    private func ready() {}

    func seal() throws {
        ready()
        _ = try AES.GCM.seal(text, using: key) // ships: yes
        _ = try ChaChaPoly.seal(text, using: key) // ships: yes
    }

    func sign() throws {
        _ = try P384.Signing.PrivateKey().signature(for: text) // ships: yes
        _ = try Curve25519.Signing.PrivateKey().signature(for: text) // ships: yes
    }

    func agree() throws {
        let own = Curve25519.KeyAgreement.PrivateKey() // ships: yes
        let shared = try own.sharedSecretFromKeyAgreement(with: own.publicKey)
        let secret = shared.withUnsafeBytes { SymmetricKey(data: $0) }
        _ = HKDF<SHA512>.deriveKey(inputKeyMaterial: secret, outputByteCount: 32) // ships: yes
    }

    func digest() {
        _ = Insecure.MD5.hash(data: text) // ships: yes
        _ = SHA256.hash(data: text) // ships: yes
        _ = HMAC<SHA256>.authenticationCode(for: text, using: key) // ships: yes
    }
}
