using System;
using System.Security.Cryptography;

Console.WriteLine(Convert.ToHexString(SHA256.HashData("planted"u8)));
