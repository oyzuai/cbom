package ex;

import java.math.BigInteger;

/** Algorithms that a program has its own code for, by the numbers they need. */
public class Own {
    private static final byte[] BOX = {
        0x63, 0x7c, 0x77, 0x7b, (byte) 0xf2, 0x6b, 0x6f, (byte) 0xc5, 0x30, 0x01, 0x67, 0x2b,
    };

    static int aes(int at) {
        return BOX[at] & 0xff;
    }

    /** As others write them: decimal, with a sign. */
    static class Md5 {
        static final int[] ROUNDS = {-680876936, -389564586, 606105819, -1044525330, -176418897};
    }

    /** The numbers are within the code of the rounds. */
    static class Sha1 {
        int[] state = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};

        /** The compiler takes away what is negative here. */
        int round(int at, int a, int b, int c, int d) {
            if (at < 20) {
                a += (b & c | ~b & d) + 0x5A82_7999;
            } else if (at < 40) {
                a += (b ^ c ^ d) + 0x6ED9_EBA1;
            } else if (at < 60) {
                a += b & c | b & d | c & d;
                a += 0x8F1B_BCDC;
            } else {
                a += b ^ c ^ d;
                a += 0xCA62_C1D6;
            }
            return a;
        }
    }

    static class Sha512 {
        static final long[] ROUNDS = {
            0x428a2f98d728ae22L, 0x7137449123ef65cdL, 0xb5c0fbcfec4d3b2fL, 0xe9b5dba58189dbbcL,
        };
    }

    static class Zip {
        private int first = 305419896;
        private int second = 591751049;
        private int third = 878082192;

        void update(byte value) {
            first = first >>> 8 ^ value;
            second = (second + (first & 0xff)) * 134775813 + 1;
            third = third >>> 8 ^ second >>> 24;
        }
    }

    static BigInteger agree(BigInteger secret) {
        BigInteger prime = new BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
                + "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
                + "4FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF", 16);
        return BigInteger.TWO.modPow(secret, prime);
    }

    /** Divides by the order of the group. */
    static long[] ed25519(long high, long[] low) {
        low[0] += high * 666643;
        low[1] += high * 470296;
        low[2] += high * 654183;
        low[3] -= high * 997805;
        low[4] += high * 136657;
        low[5] -= high * 683901;
        return low;
    }

    /** What is encrypted again and again to hash a password. */
    static final int[] BCRYPT = {
        0x4f727068, 0x65616e42, 0x65686f6c, 0x64657253, 0x63727944, 0x6f756274,
    };
}
