// How programs for the .NET Framework use cryptography: by older types, and by
// algorithms that are named in a text. Each use is there once.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Web.Security;

static class Program
{
    static void Main()
    {
        byte[] key = new byte[32];
        RijndaelManaged aes = new RijndaelManaged();
        aes.Mode = CipherMode.CBC;
        TripleDESCryptoServiceProvider triple = new TripleDESCryptoServiceProvider();
        triple.Mode = CipherMode.ECB;
        SymmetricAlgorithm des = SymmetricAlgorithm.Create("DES");
        RC2CryptoServiceProvider rc2 = new RC2CryptoServiceProvider();
        byte[] md5 = new MD5CryptoServiceProvider().ComputeHash(key);
        byte[] sha512 = HashAlgorithm.Create("SHA512").ComputeHash(key);
        byte[] ripemd = new RIPEMD160Managed().ComputeHash(key);
        byte[] mac = new HMACSHA1(key).ComputeHash(key);
        byte[] older = new MACTripleDES(new byte[24]).ComputeHash(key);
        RSACryptoServiceProvider rsa = new RSACryptoServiceProvider(1024);
        byte[] signature = rsa.SignData(key, "SHA256");
        byte[] oaep = rsa.Encrypt(key, true);
        byte[] pkcs1 = rsa.Encrypt(key, false);
        DSACryptoServiceProvider dsa = new DSACryptoServiceProvider();
        byte[] first = new PasswordDeriveBytes("password", key).GetBytes(16);
        byte[] second = new Rfc2898DeriveBytes("password", key, 1000).GetBytes(16);
        string stored = FormsAuthentication.HashPasswordForStoringInConfigFile("password", "SHA1");
#if NET48
        CngKey curve = CngKey.Create(CngAlgorithm.ECDsaP256);
        byte[] sha384 = new SHA384Cng().ComputeHash(key);
#endif
        Console.WriteLine(stored.Length + md5.Length + sha512.Length + ripemd.Length + mac.Length
            + older.Length + signature.Length + oaep.Length + pkcs1.Length + first.Length
            + second.Length + des.KeySize + rc2.KeySize + dsa.KeySize);
    }
}
