using System.Security.Cryptography;

namespace Shop;

/// <summary>What .NET has had for a short time, or names by a text.</summary>
static class Newer
{
    public static ECDsa ByName() =>
        ECDsa.Create(ECCurve.CreateFromFriendlyName("nistP384")); // ships: yes

    public static ECDsa ByNumber() =>
        ECDsa.Create(ECCurve.CreateFromValue("1.3.132.0.35")); // ships: yes

    public static ECDsa Older() =>
        ECDsa.Create(ECCurve.NamedCurves.brainpoolP320r1); // ships: yes

    public static byte[] Wrap(byte[] key, byte[] other)
    {
        using var aes = Aes.Create(); // ships: yes
        aes.SetKey(key);
        return aes.EncryptKeyWrapPadded(other); // ships: yes
    }

    public static CngAlgorithm Named() => new("ECDH_P256"); // ships: yes

    public static byte[] Locked(RSA key) => key.ExportEncryptedPkcs8PrivateKey(
        "example",
        new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000)); // ships: yes

    public static byte[] Hash(byte[] text) =>
        CryptographicOperations.HashData(HashAlgorithmName.SHA3_256, text); // ships: yes

    public static X25519DiffieHellman Agree() => X25519DiffieHellman.GenerateKey(); // ships: yes

    public static Hpke Sealed(HpkeSuite suite) => Hpke.GenerateKey(suite); // ships: yes
}
