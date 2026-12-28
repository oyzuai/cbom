// Programs that are started, written in the ways that .NET has. The comments say
// what each line uses.
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;

namespace Planted;

public class Commands
{
    private const string Tool = "openssl";
    private static readonly string[] Always = { "dgst", "-sha384", "a" };

    public Process Constant() => Process.Start(Tool, Always); // uses: SHA-384

    public void Line(string file)
    {
        Process.Start("openssl", "dgst -sha256 " + file); // uses: SHA-256
    }

    public void Words(FileInfo file)
    {
        Process.Start("openssl", new[] { "dgst", "-md5", file.FullName }); // uses: MD5
    }

    public Process Filled(string from, string to)
    {
        var info = new ProcessStartInfo
        {
            FileName = @"C:\Program Files\OpenSSL\bin\openssl.exe",
            Arguments = $"enc -aes-256-cbc -pbkdf2 -in \"{from}\" -out \"{to}\"",
            RedirectStandardError = true,
        };
        return Process.Start(info); // uses: AES-CBC-256 PBKDF2
    }

    public void List(string file, bool isLoud)
    {
        var info = new ProcessStartInfo("openssl") { ArgumentList = { "dgst", "-sha512" } };
        if (isLoud)
        {
            info.ArgumentList.Add("-d");
        }
        info.ArgumentList.Add(file);
        using var process = new Process { StartInfo = info };
        process.Start(); // uses: SHA-512
    }

    public void Own(bool isOld)
    {
        using var process = new Process();
        process.StartInfo.FileName = "openssl";
        process.StartInfo.Arguments = "dgst " + (isOld ? "-sha1" : "-sha224");
        process.StartInfo.UseShellExecute = false;
        process.Start(); // uses: SHA-1 SHA-224
    }

    public void Built(string file)
    {
        var line = new StringBuilder("dgst ");
        line.Append("-sha3-256").Append(' ').Append(file);
        Process.Start(Tool, line.ToString()); // uses: SHA3-256
        var other = "dgst";
        other += " -sha3-512";
        Process.Start(Tool, string.Format("{0} \"{1}\"", other, file)); // uses: SHA3-512
    }

    public void Joined(string file)
    {
        var words = new List<string> { "dgst", "-blake2b512" };
        words.Add(file);
        Process.Start(Tool, string.Join(" ", words)); // uses: BLAKE2b-512
    }

    private static void Run(string tool, params string[] words)
    {
        var info = new ProcessStartInfo(tool);
        foreach (var word in words)
        {
            info.ArgumentList.Add(word);
        }
        Process.Start(info)?.WaitForExit(); // uses: Ed25519
    }

    public void Shell()
    {
        Run("ssh-keygen", "-t", "ed25519", "-f", "key");
        Process.Start("bash", "-c \"sha256sum a | openssl dgst -sha512-256\""); // uses: SHA-256 SHA-512/256
        Process.Start("cmd.exe", "/c openssl dgst -ripemd160 a"); // uses: RIPEMD-160
    }

    public void Other()
    {
        Process.Start("git", "commit -m a");
        Process.Start(new ProcessStartInfo("https://example.com") { UseShellExecute = true });
    }
}
