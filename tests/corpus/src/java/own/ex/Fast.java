package ex;

/** Hashes for tables, and numbers that look like more than they are. */
class Fast {
    /** The digits of pi, which Blowfish starts with too. */
    static final int[] SEEDS = {0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344};
    static final byte[] COUNT = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    static final String LINE = "00000000000000000000000000000000";

    static int murmur(int value) {
        value *= 0xcc9e2d51;
        value = value << 15 | value >>> 17;
        return (value * 0x1b873593 ^ 0x12345678) * 5 + 0xe6546b64;
    }

    static long mix(long value) {
        return (value ^ 0x6a09e667f3bcc908L) * 0x9e3779b97f4a7c15L;
    }
}
