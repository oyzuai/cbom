using System;
using System.Security.Cryptography;

public static class Sign
{
    public static bool TryWrite(RSA key, ReadOnlySpan<byte> data, Span<byte> destination)
    {
        return key.TrySignData(data, destination, HashAlgorithmName.SHA1,
                               RSASignaturePadding.Pkcs1, out _);
    }
}
