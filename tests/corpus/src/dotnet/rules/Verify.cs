using System;
using System.Security.Cryptography;

public static class Verify
{
    public static bool Check(RSA key, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        return key.VerifyData(data, signature, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
    }
}
