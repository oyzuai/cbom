using Example.Vendor.Cryptography;
using ToolAlias = global::Example.Vendor.Cryptography.Tool;

namespace Samples;

public static class External
{
    public static void Unlisted(byte[] data) => Example.Vendor.Cryptography.Tool.Run(data);
    public static void Aliased(byte[] data) => ToolAlias.Run(data);
    public static string Unmapped(byte[] data) => Sodium.Utilities.BinaryToHex(data);
}
