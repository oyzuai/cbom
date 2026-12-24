using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Shop
{
    namespace Flow
    {
        public delegate HashAlgorithm Maker(string name);

        public static class Extend
        {
            public static byte[] Md(this byte[] data) => MD5.HashData(data); // ships: yes
            public static Aes Fresh(this byte[] key) { var aes = Aes.Create(); aes.Key = key; return aes; } // ships: yes
        }

        public class Work
        {
            private readonly Dictionary<string, RSA> _keys = new();
            private readonly Func<HashAlgorithm> _make = SHA1.Create; // ships: yes
            private Maker maker = name => name switch { "a" => SHA256.Create(), "b" when name.Length > 1 => SHA512.Create(), _ => MD5.Create() }; // ships: yes

            public async Task<byte[]> SignAsync(X509Certificate2 cert, byte[] data, CancellationToken stop = default)
            {
                await Task.Delay(1, stop).ConfigureAwait(false);
                using RSA? key = cert.GetRSAPrivateKey();
                if (key == null) throw new InvalidOperationException($"no key {MD5.HashData(data).Length:x} for {cert.Subject}"); // ships: yes
                var signed = await Task.Run(() => key.SignHash(SHA256.HashData(data), HashAlgorithmName.SHA256, RSASignaturePadding.Pss), stop); // ships: yes
                return signed;
            }

            public IEnumerable<byte[]> All(IEnumerable<ECDsa> keys, byte[] data)
            {
                foreach (var key in keys) yield return key.SignData(data, HashAlgorithmName.SHA256); // ships: yes
                foreach (var (name, rsa) in _keys) yield return rsa.SignHash(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pss); // ships: yes
                foreach (var pair in _keys) yield return pair.Value.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1); // ships: yes
                for (int i = 0, n = 3; i < n; i++) { using var h = _make(); yield return h.ComputeHash(data); }
            }

            public unsafe int Unsafe(byte[] data) { fixed (byte* p = data) { return *p + p[1]; } }

            public byte[] Local(byte[] data)
            {
                byte[] first = Twice(data);
                return first.Md();
                byte[] Twice(byte[] d) { return SHA3_256.HashData(HMACSHA1.HashData(d, d)); } // ships: yes
                static RSA Never() => RSA.Create(4096); // ships: yes
            }

            public object Tls(bool old)
            {
                var protocols = SslProtocols.Tls12;
                if (old) protocols |= SslProtocols.Tls11;
                var options = new SslClientAuthenticationOptions
                {
                    EnabledSslProtocols = protocols, // ships: yes
                    TargetHost = "example.com",
                    RemoteCertificateValidationCallback = (_, _, _, errors) => errors == SslPolicyErrors.None,
                };
                var other = new SslServerAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12 }; // ships: yes
                return (options, other);
            }

            public byte[] Misc(object key, byte[] data, string text)
            {
                if (key is RSA rsa && rsa.KeySize > 1024) return rsa.Decrypt(data, RSAEncryptionPadding.OaepSHA1); // ships: yes
                if (key is not ECDsa ec) return ((Aes)key).EncryptCbc(data, new byte[16]);
                switch (key)
                {
                    case DSA { KeySize: 1024 } dsa: return dsa.CreateSignature(data); // ships: yes
                    case ECDsa e when e.KeySize == 256: return e.SignHash(data); // ships: yes
                    default: break;
                }
                Span<byte> tag = stackalloc byte[16];
                using var gcm = new AesGcm(data, tag.Length); // ships: yes
                gcm.Encrypt(data.AsSpan(0, 12), data, data, tag); // ships: yes
                (key as ChaCha20Poly1305)?.Encrypt(data, data, data, tag); // ships: yes
                var results = from k in _keys where k.Key == text select k.Value.ExportRSAPublicKey(); // ships: yes
                var hashed = _keys.Values.Select(k => k.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)).ToList(); // ships: yes
                _ = Array.ConvertAll([data], SHA512.HashData); // ships: yes
                Func<byte[], byte[]> f = d => HMACSHA256.HashData(d, d); // ships: yes
                var x = data.Length < 3 && data.Length > (2) ? HashData(data) : Mac.HashData(data, data); // ships: yes
                checked { x[0]++; }
                return ec?.SignHash(x) ?? HKDF.Extract(HashAlgorithmName.SHA256, data); // ships: yes
            }

            public byte[] Fresh(byte[] key)
            {
                using var aes = key.Fresh();
                aes.Mode = CipherMode.ECB; // ships: yes
                using var set = new AesManaged { Mode = CipherMode.CFB, KeySize = 256 }; // ships: yes
                SymmetricAlgorithm other = new TripleDESCryptoServiceProvider() { Mode = CipherMode.CBC }; // ships: yes
                RSACryptoServiceProvider[] list = { new(2048), new RSACryptoServiceProvider(1024) }; // ships: yes
                var old = new Rfc2898DeriveBytes("a", key, 1000); // ships: yes
                var newer = new Rfc2898DeriveBytes("a", key, 1000, HashAlgorithmName.SHA256); // ships: yes
                using IncrementalHash inc = IncrementalHash.CreateHash(HashAlgorithmName.SHA384); // ships: yes
                inc.AppendData(Encoding.UTF8.GetBytes(@"C:\""path"));
                using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // ships: yes
                var dsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65); // ships: yes
                const string digest = "SHA1";
                using var kmac = new Kmac256(key); // ships: yes
                return list[0].SignData(key, digest); // ships: yes
            }
        }
    }
}
