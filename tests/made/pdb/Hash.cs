using System.Security.Cryptography;
public static class Digests {
    public static byte[] Sum(byte[] bytes) {
        return SHA256.HashData(bytes);
    }
}
