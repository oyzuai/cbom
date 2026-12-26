// Every way to turn the check of certificates off, and some that look like it.
// The comments say what has to be told about the method.
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.ServiceModel.Security;
using Microsoft.Data.SqlClient;
using MongoDB.Driver;
using RabbitMQ.Client;

namespace Planted;

public class Always : ICertificatePolicy
{
    public bool CheckValidationResult(ServicePoint point, X509Certificate certificate, WebRequest request, int problem)
    {
        return true; // check: off
    }
}

public class Strict : ICertificatePolicy
{
    public bool CheckValidationResult(ServicePoint point, X509Certificate certificate, WebRequest request, int problem)
    {
        return problem == 0;
    }
}

public enum Mode
{
    Strict,
    Preferred,
}

public class Checks
{
    static readonly RemoteCertificateValidationCallback Kept = (sender, certificate, chain, errors) => true; // check: off

    const string Pin = "00";

    readonly bool _all;

    public bool All { get; set; }

    public Mode Mode { get; set; }

    public Checks(bool all) => _all = all;

    public void Lambda(HttpClientHandler handler)
    {
        handler.ServerCertificateCustomValidationCallback = (request, certificate, chain, errors) => true; // check: off
    }

    public void Offered(HttpClientHandler handler)
    {
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; // check: off
    }

    public void Everywhere()
    {
        ServicePointManager.ServerCertificateValidationCallback += delegate { return true; }; // check: off
    }

    public SslStream Stream(Stream inner)
    {
        return new SslStream(inner, false, (sender, certificate, chain, errors) => { return true; }); // check: off
    }

    public SocketsHttpHandler Options()
    {
        return new SocketsHttpHandler
        {
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, _, _, _) => true, // check: off
            },
        };
    }

    public static bool Named(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        Console.WriteLine(errors); // check: off
        var answer = true;
        return answer;
    }

    public static bool Arrow(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) => true; // check: off

    public void Inner(HttpClientHandler handler)
    {
        bool Yes(HttpRequestMessage request, X509Certificate2 certificate, X509Chain chain, SslPolicyErrors errors)
        {
            return true; // check: off
        }
        handler.ServerCertificateCustomValidationCallback = Yes;
    }

    public void Variable(HttpClientHandler handler)
    {
        Func<HttpRequestMessage, X509Certificate2, X509Chain, SslPolicyErrors, bool> yes = (a, b, c, d) => true; // check: off
        handler.ServerCertificateCustomValidationCallback = yes;
    }

    public SqlConnectionStringBuilder Database()
    {
        return new SqlConnectionStringBuilder { DataSource = "db", TrustServerCertificate = true }; // check: off
    }

    public void Documents(MongoClientSettings settings)
    {
        settings.AllowInsecureTls = true; // check: off
    }

    public void Queue(SslOption option)
    {
        option.AcceptablePolicyErrors = SslPolicyErrors.RemoteCertificateNameMismatch; // check: hostname-off
    }

    public void QueueAll(SslOption option)
    {
        option.AcceptablePolicyErrors = SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateChainErrors; // check: off
    }

    public void Service(X509ServiceCertificateAuthentication authentication)
    {
        authentication.CertificateValidationMode = X509CertificateValidationMode.None; // check: off
    }

    public static bool AnyName(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.RemoteCertificateNameMismatch) // check: hostname-off
        {
            return true;
        }
        return errors == SslPolicyErrors.None;
    }

    public static bool AnyNameToo(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        return errors == SslPolicyErrors.None || errors == SslPolicyErrors.RemoteCertificateNameMismatch; // check: hostname-off
    }

    public static bool Choice(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        return errors switch { SslPolicyErrors.None => (true), _ => true }; // check: off
    }

    public SqlConnectionStringBuilder Text()
    {
        return new SqlConnectionStringBuilder("Server=db;Database=shop;TrustServerCertificate=True"); // check: off
    }

    // Only known when it runs.

    public void Flags(X509Chain chain)
    {
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags; // check: maybe
    }

    public static bool OneName(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.RemoteCertificateNameMismatch && certificate.Subject == Pin) // check: maybe
        {
            return true;
        }
        return errors == SslPolicyErrors.None;
    }

    public bool ByField(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        return errors == SslPolicyErrors.None || _all; // check: maybe
    }

    public bool ByProperty(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        if (All) // check: maybe
        {
            return true;
        }
        return errors == SslPolicyErrors.None;
    }

    public bool ByMode(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None)
        {
            return true;
        }
        if (Mode == Mode.Preferred) // check: maybe
        {
            return true;
        }
        return false;
    }

    public bool ByBoth(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        if (errors != SslPolicyErrors.None && !_all) // check: maybe
        {
            throw new InvalidOperationException();
        }
        return true;
    }

    public void ByArgument(SqlConnectionStringBuilder builder, bool trust)
    {
        builder.TrustServerCertificate = trust; // check: maybe
    }

    // These still check.

    public static bool Told(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.RemoteCertificateNameMismatch)
        {
            Console.WriteLine("the name is another");
        }
        return errors == SslPolicyErrors.None;
    }

    public void Plain(HttpClientHandler handler)
    {
        handler.ServerCertificateCustomValidationCallback = (request, certificate, chain, errors) => errors == SslPolicyErrors.None;
    }

    public void Pinned(HttpClientHandler handler)
    {
        handler.ServerCertificateCustomValidationCallback = (request, certificate, chain, errors) =>
        {
            if (errors == SslPolicyErrors.None)
            {
                return true;
            }
            return certificate!.GetCertHashString() == Pin;
        };
    }

    public static bool Own(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        using var other = new X509Chain();
        other.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        return other.Build(new X509Certificate2(certificate));
    }

    public static bool Changed(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
    {
        var answer = true;
        if (certificate == null || errors != SslPolicyErrors.None)
        {
            answer = false;
        }
        return answer;
    }

    public static bool Never(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) => false;

    public void Trusting(SqlConnectionStringBuilder builder, SslOption option, MongoClientSettings settings)
    {
        builder.TrustServerCertificate = false;
        option.AcceptablePolicyErrors = SslPolicyErrors.None;
        settings.AllowInsecureTls = false;
    }
}
