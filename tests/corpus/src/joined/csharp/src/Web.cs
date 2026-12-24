// Addresses that are opened. Only how they start says whether TLS is used.
using System.Net;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Text;

namespace Shop.Web;

public interface IHttpClientFactory { HttpClient CreateClient(string name); }

public class Pages(IHttpClientFactory factory)
{
    private const string Base = "https://shop.example";
    private static readonly HttpClient Client = new();
    private static readonly Uri Status = new("https://status.example/");
    private static readonly string Old = "http://old.example/";
    private string Address { get; } = "https://property.example";

    public Task<string> Written() => Client.GetStringAsync("https://one.example/"); // ships: yes
    public Task Interpolated(int id) => Client.GetAsync($"https://two.example/{id}"); // ships: yes
    public Task Joined(string path) => Client.DeleteAsync(Base + "/" + path); // ships: yes
    public Task Formatted(int id) => Client.GetAsync(string.Format("https://four.example/{0}", id)); // ships: yes
    public Task Either(bool test) => Client.GetAsync(test ? "https://a.example/" : "http://localhost/"); // ships: yes
    public Task Field() => Client.GetAsync(Status); // ships: yes
    public Task Property(string path) => Client.GetStreamAsync(Address + path); // ships: yes
    public Task Returned() => Client.GetAsync(Home()); // ships: yes
    private static string Home() => "https://home.example/";
    public Task Passed() => Open("https://passed.example/");
    private static async Task Open(string address) => await Client.GetAsync(address); // ships: yes
    public Task Json() => Client.GetFromJsonAsync<Dictionary<string, string>>("https://json.example/"); // ships: yes
    public Task Built() => Client.GetAsync(new UriBuilder("https", "built.example").Uri); // ships: yes
    public async Task Request()
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://request.example/"); // ships: yes
        await Client.SendAsync(request);
    }
    public async Task Named(string query)
    {
        var client = factory.CreateClient("shop");
        client.BaseAddress = new Uri("https://named.example/"); // ships: yes
        var text = new StringBuilder("https://pieces.example/?q=");
        text.Append(query);
        await client.GetAsync(text.ToString()); // ships: yes
    }
    public async Task Socket()
    {
        using var socket = new ClientWebSocket();
        await socket.ConnectAsync(new Uri("wss://socket.example/"), default); // ships: yes
    }
    public void Tried()
    {
        if (Uri.TryCreate("https://tried.example/", UriKind.Absolute, out var uri))
            Client.Send(new HttpRequestMessage(HttpMethod.Get, uri)); // ships: yes
    }
#pragma warning disable SYSLIB0014
    public string Older() { using var web = new WebClient(); return web.DownloadString("https://older.example/"); } // ships: yes
    public WebRequest Oldest() => WebRequest.Create("https://oldest.example/"); // ships: yes

    // None of these uses TLS.
    public Task Plain() => Client.GetStringAsync("http://plain.example/");
    public Task PlainField(string path) => Client.GetAsync(Old + path);
    public Task PlainPassed() => OpenPlain("http://passed.example/");
    private static Task OpenPlain(string address) => Client.GetAsync(address);
    public Task PlainInterpolated(int id) => Client.GetAsync($"http://two.example/{id}");
    public Task Relative() => Client.GetAsync("/items");
}
