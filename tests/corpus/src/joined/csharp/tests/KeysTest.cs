using System.Security.Cryptography;

namespace Shop.Tests;

public class KeysTest
{
    public void Opens()
    {
        using var old = RC2.Create(); // ships: unknown
        old.Mode = CipherMode.CBC; // ships: unknown
    }
}
