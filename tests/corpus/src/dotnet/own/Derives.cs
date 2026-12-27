using System;
using System.Security.Cryptography;

namespace Planted;

/// <summary>Keys from a secret, made with nothing but a hash.</summary>
public static class Derives
{
    /// <summary>Named by its method.</summary>
    public static byte[] HkdfExpand(byte[] secret, byte[] info)
    {
        using var mac = new HMACSHA256(secret);
        return mac.ComputeHash(info);
    }

    /// <summary>Named by its type.</summary>
    public static class ConcatKdf
    {
        public static byte[] Derive(byte[] secret, byte[] info)
        {
            using var digest = SHA256.Create();
            digest.TransformBlock(secret, 0, secret.Length, null, 0);
            return digest.ComputeHash(info);
        }
    }

    /// <summary>Only says how one is made.</summary>
    public static class Pbkdf2Settings
    {
        public static int Rounds => Environment.ProcessorCount * 100_000;
    }
}
