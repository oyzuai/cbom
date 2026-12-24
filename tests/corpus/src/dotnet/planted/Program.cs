// Each kind of cryptography the .NET reader should find, used once.
using System;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;

var key = new byte[32];
using var gcm = new AesGcm(key, 16);
using var aes = Aes.Create();
aes.Mode = CipherMode.CBC;
using var triple = TripleDES.Create();
using var chacha = new ChaCha20Poly1305(key);
using var rsa = RSA.Create(2048);
var signature = rsa.SignData(key, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
var hidden = rsa.Encrypt(key, RSAEncryptionPadding.OaepSHA256);
using var one = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var two = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
var md5 = MD5.HashData(key);
var sha1 = SHA1.HashData(key);
var mac = HMACSHA512.HashData(key, key);
var derived = Rfc2898DeriveBytes.Pbkdf2("password", key, 600000, HashAlgorithmName.SHA256, 32);
var hkdf = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32);
var tls = new SslServerAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 };
using var ecb = Ciphers.New();
ecb.Mode = CipherMode.ECB;
#pragma warning disable SYSLIB0014
var old = System.Net.SecurityProtocolType.Tls11;
if (key[0] == 1) old |= System.Net.SecurityProtocolType.Tls12;
System.Net.ServicePointManager.SecurityProtocol = old;
if (OperatingSystem.IsWindows()) key = ProtectedData.Protect(key, null, DataProtectionScope.CurrentUser);
Console.WriteLine(signature.Length + hidden.Length + md5.Length + sha1.Length + mac.Length
    + derived.Length + hkdf.Length + tls.ToString());

static class Ciphers
{
    // The mode is set by who asks for the cipher.
    internal static SymmetricAlgorithm New() => Aes.Create();
}
