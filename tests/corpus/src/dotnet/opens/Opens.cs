// Each part becomes an assembly of its own. In all but those that start with
// "Plain", an address with TLS can reach the client in a way that nothing says.
using System.Text;

namespace Opens;

#if Interface
public interface IOpens { void Open(string address); }
public class Page(HttpClient client) : IOpens
{
    public void Open(string address) => client.GetAsync(address);
    public void Start(IOpens other) { Open("http://a.example/"); other.Open("https://b.example/"); }
}
#elif Virtual
public class Page(HttpClient client)
{
    protected virtual string Address => "http://a.example/";
    public void Start() => client.GetAsync(Address);
}
public class Safe(HttpClient client) : Page(client) { protected override string Address => "https://b.example/"; }
#elif Delegate
public class Page(HttpClient client)
{
    private void Open(string address) => client.GetAsync(address);
    public void Start() { Open("http://a.example/"); Action<string> open = Open; open("https://b.example/"); }
}
#elif Replaced
public class Page(HttpClient client)
{
    public void Start() => client.GetAsync("http://a.example/".Replace("http:", "https:"));
}
#elif Pieces
public class Page(HttpClient client)
{
    public void Start()
    {
        var text = new StringBuilder("");
        text.Append("https://a.example/");
        client.GetAsync(text.ToString());
    }
}
#elif Front
public class Page(HttpClient client)
{
    public void Start()
    {
        var text = new StringBuilder("http://a.example/");
        text.Insert(0, "https://b.example/?");
        client.GetAsync(text.ToString());
    }
}
#elif Word
public class Page(HttpClient client)
{
    public void Start()
    {
        var text = "http";
        text += "s://a.example/";
        client.GetAsync(text);
    }
}
#elif Format
public class Page(HttpClient client)
{
    public void Start(string scheme) => client.GetAsync(string.Format("{0}://a.example/", scheme));
}
#elif LocalByReference
public class Page(HttpClient client)
{
    private static void Set(ref string address) => address = "https://b.example/";
    public void Start() { var text = "http://a.example/"; Set(ref text); client.GetAsync(text); }
}
#elif FieldByReference
public class Page(HttpClient client)
{
    private string text = "http://a.example/";
    private static void Set(ref string address) => address = "https://b.example/";
    public void Start() { Set(ref text); client.GetAsync(text); }
}
#elif Setting
public class Page(HttpClient client)
{
    public string Address { get; set; } = "http://localhost/";
    public void Start() => client.GetAsync(Address);
}
#elif Relative
public class Page(HttpClient client)
{
    public void Start() => client.GetAsync("/items");
}
#elif Handed
public class Page(HttpClient client)
{
    public object Start() => new System.Net.Sockets.TcpClient("https://a.example/", 443);
    public void Plain() => client.GetAsync("http://a.example/");
}
#elif PlainAddresses
public class Page(HttpClient client) : IDisposable
{
    private string Address { get; set; } = "http://a.example/";
    public string Shown { get; private set; } = "http://b.example/";
    public void Dispose() => client.Dispose();
    private void Open(string address) => client.GetAsync(address);
    public void Start(string end)
    {
        client.BaseAddress = new Uri("http://base.example/");
        client.GetAsync("/items");
        client.GetAsync(Address);
        client.GetAsync(Shown + end);
        Open("http://c.example/");
        var text = new StringBuilder("http://d.example/");
        text.Append(end);
        client.GetAsync(text.ToString());
        client.GetAsync(string.Format("http://e.example/{0}", end));
        client.GetAsync(new UriBuilder("http://f.example/") { Port = 81 }.Uri);
    }
}
#endif
