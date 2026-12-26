// Only what checks/Checks.cs uses of these libraries, and of .NET Framework.
namespace Microsoft.Data.SqlClient
{
    public class SqlConnectionStringBuilder
    {
        public SqlConnectionStringBuilder() { }
        public SqlConnectionStringBuilder(string text) { }
        public string DataSource { get; set; }
        public bool TrustServerCertificate { get; set; }
    }
}

namespace MongoDB.Driver
{
    public class MongoClientSettings
    {
        public bool AllowInsecureTls { get; set; }
    }
}

namespace RabbitMQ.Client
{
    public class SslOption
    {
        public System.Net.Security.SslPolicyErrors AcceptablePolicyErrors { get; set; }
    }
}

namespace System.Net
{
    public interface ICertificatePolicy
    {
        bool CheckValidationResult(ServicePoint point, System.Security.Cryptography.X509Certificates.X509Certificate certificate, WebRequest request, int problem);
    }
}

namespace System.ServiceModel.Security
{
    public enum X509CertificateValidationMode
    {
        None,
        PeerTrust,
        ChainTrust,
        PeerOrChainTrust,
        Custom,
    }

    public class X509ServiceCertificateAuthentication
    {
        public X509CertificateValidationMode CertificateValidationMode { get; set; }
    }
}
