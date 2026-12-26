// Other ways to say that a program is started. The comments say what each line
// uses, or that what it starts can't be known there.
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using static System.Diagnostics.Process;
using Runs = System.Diagnostics.Process;

namespace Planted;

public class Starts
{
    public void Whole() => System.Diagnostics.Process.Start("openssl", "dgst -md5 a"); // uses: MD5

    public void Global()
    {
        var info = new global::System.Diagnostics.ProcessStartInfo("openssl", "dgst -sha1 a");
        global::System.Diagnostics.Process.Start(info); // uses: SHA-1
    }

    public void Alias() => Runs.Start("openssl", "dgst -sha256 a"); // uses: SHA-256

    public void Static() => Start("openssl", "dgst -sha384 a"); // uses: SHA-384

    public Func<string, string, Runs> Handed()
    {
        return Runs.Start; // open
    }

    public void Filled(List<string> more)
    {
        var words = new List<string>();
        more.ForEach(words.Add);
        Start("openssl", words); // open
    }

    public void Other()
    {
        GetCurrentProcess().Refresh();
        var names = new List<string>();
        new List<string> { "openssl" }.ForEach(names.Add);
        Task.Run(new Clock().Start);
        Start("git", "status");
    }
}

public class Program : Runs
{
    public void Go()
    {
        StartInfo.FileName = "openssl";
        Start(); // open
    }
}

public class Clock : System.Diagnostics.Stopwatch
{
}
