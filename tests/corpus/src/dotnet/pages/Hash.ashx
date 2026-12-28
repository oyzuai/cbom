<%@ WebHandler Language="C#" Class="HashHandler" %>
using System.Web;
using System.Security.Cryptography;
public sealed class HashHandler : IHttpHandler {
    public bool IsReusable { get { return false; } }
    public void ProcessRequest(HttpContext context) {
        using (var hash = SHA1.Create()) { }
    }
}
