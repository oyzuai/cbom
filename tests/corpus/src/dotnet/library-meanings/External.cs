namespace Samples;

public static class External
{
    public static void Unlisted(byte[] data) => Example.Vendor.Cryptography.Tool.Run(data);
    public static string Unmapped(byte[] data) => Sodium.Utilities.BinaryToHex(data);
}
