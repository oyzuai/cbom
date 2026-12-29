// Ways to write C# that decide what a call is, each with a use that the program
// has as well.
using Curve = System.Security.Cryptography.ECCurve.NamedCurves;
namespace Shop.Keys;

public interface ISigner { byte[] Sign(byte[] data); }

public sealed class Signer(RSA key, HashAlgorithmName digest = default) : ISigner, IDisposable
{
    private readonly RSA _key = key ?? RSA.Create(3072); // ships: yes
    private readonly Lazy<ECDsa> _curve = new(() => ECDsa.Create(Curve.nistP384)); // ships: yes
    private static readonly SHA256 Digest = SHA256.Create(); // ships: yes
    private const int Size = 1 << 11;
    private const string Name = "SHA" + "512";
    public Aes Cipher { get; init; } = Aes.Create(); // ships: yes
    public ECDsa Small => ECDsa.Create(Curve.nistP256); // ships: yes
    public DSA? Old { get; set; }
    byte[] ISigner.Sign(byte[] data) => _key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); // ships: yes
    public byte[] Sign(byte[] data) => _curve.Value.SignData(data, HashAlgorithmName.SHA384); // ships: yes
    public byte[] Hash(byte[] data) { lock (Digest) { return Digest.ComputeHash(data); } }
    public RSA New() => RSA.Create(Size); // ships: yes
    public HashAlgorithm Named() => HashAlgorithm.Create(Name)!; // ships: yes
    public byte[] Wrap(byte[] data) => _key is { KeySize: >= 2048 } big
        ? big.Encrypt(data, RSAEncryptionPadding.OaepSHA256) : key!.Encrypt(data, RSAEncryptionPadding.Pkcs1); // ships: yes
    public byte[] Seal(byte[] data)
    {
        Cipher.Mode = CipherMode.CBC; // ships: yes
        using var stream = new MemoryStream();
        using (var encryptor = Cipher.CreateEncryptor())
        using (var crypto = new CryptoStream(stream, encryptor, CryptoStreamMode.Write)) crypto.Write(data);
        return stream.ToArray();
    }
    public void Dispose() => _key.Dispose();

    private sealed class Inner
    {
        internal ECDiffieHellman Agree { get; } = ECDiffieHellman.Create(Curve.nistP521); // ships: yes
        internal byte[] With(ECDiffieHellmanPublicKey other) => Agree.DeriveKeyFromHash(other, HashAlgorithmName.SHA512); // ships: yes
        internal byte[] Outer() => Digest.ComputeHash(new byte[Size]);
        static Inner() { MD5.HashData([1, 2, 3]); } // ships: yes
    }
}

public abstract class Box<TKey> where TKey : SymmetricAlgorithm, new()
{
    protected TKey Key { get; } = new();
    public abstract ICryptoTransform Open();
    protected virtual SymmetricAlgorithm Make() { var made = TripleDES.Create(); made.Mode = CipherMode.ECB; return made; } // ships: yes
}
public class OldBox : Box<DESCryptoServiceProvider> // ships: yes
{
    public override ICryptoTransform Open() { using var made = Make(); return Key.CreateDecryptor(); }
}
public class MyMac : HMACSHA256 { public MyMac(byte[] key) : base(key) { } public int Bits => HashSize; } // ships: yes
public record Pair(ECDsa One, RSA Two) { public byte[] Both(byte[] data) => [.. One.SignData(data, HashAlgorithmName.SHA256), .. Two.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pss)]; } // ships: yes
public readonly struct Password { public Password() { } public byte[] Of(string text, byte[] salt) => Rfc2898DeriveBytes.Pbkdf2(text, salt, iterations: 100_000, hashAlgorithm: HashAlgorithmName.SHA512, outputLength: 32); } // ships: yes
