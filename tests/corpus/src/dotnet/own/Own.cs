using System;
using System.Numerics;

namespace Planted;

/// <summary>Algorithms that a program has its own code for, by the numbers they need.</summary>
public static class Own
{
    // The compiler puts it into the file as it is.
    private static ReadOnlySpan<byte> Box =>
    [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    ];

    public static int Aes(int at) => Box[at];

    /// <summary>As others write them: decimal, with a sign.</summary>
    public static class Md5
    {
        public static readonly int[] Rounds = { -680876936, -389564586, 606105819, -1044525330 };
    }

    /// <summary>The numbers are within the code of the rounds.</summary>
    public class Digest
    {
        public uint[] State = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };

        public uint Round(int at, uint b, uint c, uint d)
        {
            if (at < 20) return ((b & c) | (~b & d)) + 0x5A82_7999;
            if (at < 40) return (b ^ c ^ d) + 0x6ED9_EBA1;
            if (at < 60) return ((b & c) | (b & d) | (c & d)) + 0x8F1B_BCDC;
            return (b ^ c ^ d) + 0xCA62_C1D6;
        }
    }

    public static class Sha512
    {
        public static readonly ulong[] Rounds =
        {
            0x428a2f98d728ae22UL, 0x7137449123ef65cdUL, 0xb5c0fbcfec4d3b2fUL, 0xe9b5dba58189dbbcUL,
        };
    }

    public class Zip
    {
        private uint first = 305419896, second = 591751049, third = 878082192;

        public void Update(byte value)
        {
            first = (first >> 8) ^ value;
            second = (second + (first & 0xff)) * 134775813 + 1;
            third = (third >> 8) ^ (second >> 24);
        }
    }

    public static BigInteger Agree(BigInteger secret)
    {
        var prime = BigInteger.Parse(
            "0FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
                + "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
                + "4FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF",
            System.Globalization.NumberStyles.HexNumber);
        return BigInteger.ModPow(2, secret, prime);
    }

    /// <summary>Divides by the order of the group.</summary>
    public static void Ed25519(long high, long[] low)
    {
        low[0] += high * 666643;
        low[1] += high * 470296;
        low[2] += high * 654183;
        low[3] -= high * 997805;
        low[4] += high * 136657;
        low[5] -= high * 683901;
    }

    /// <summary>What is encrypted again and again to hash a password.</summary>
    public static class Password
    {
        public static readonly uint[] Text =
        {
            0x4f727068, 0x65616e42, 0x65686f6c, 0x64657253, 0x63727944, 0x6f756274,
        };
    }
}

/// <summary>Not one of them: a hash for tables and a checksum.</summary>
public static class Fast
{
    public static uint Fnv(byte[] of)
    {
        uint hash = 2166136261;
        foreach (var one in of) hash = (hash ^ one) * 16777619;
        return hash;
    }

    public static uint Crc(uint value) => (value >> 1) ^ (0xEDB88320 & (0 - (value & 1)));

    public static readonly int[] Sizes = { 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024 };
}
