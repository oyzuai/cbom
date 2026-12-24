// Writes src/crypto/dotnet/api.txt: what .NET and Bouncy Castle offer for
// cryptography, which a compiler knows and the source doesn't say. Run it with
// where to write that, and a file with the names of Bouncy Castle's classes that
// the reader knows, in small letters. `~` is `System.Security.Cryptography.`,
// and `*` says that a type like `HashAlgorithmName` is in the signature.
using System.Reflection;

string[] whole = ["System.Security.Cryptography"];
string[] single =
[
    "System.Net.SecurityProtocolType", "System.Net.ServicePointManager",
    "System.Net.Security.SslClientAuthenticationOptions",
    "System.Net.Security.SslServerAuthenticationOptions", "System.Net.Security.SslStream",
    "System.Security.Authentication.SslProtocols",
    "System.Security.Cryptography.Pkcs.EnvelopedCms", "System.Security.Cryptography.Pkcs.SignedCms",
    "System.Security.Cryptography.X509Certificates.DSACertificateExtensions",
    "System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions",
    "System.Security.Cryptography.X509Certificates.PublicKey",
    "System.Security.Cryptography.X509Certificates.RSACertificateExtensions",
    "System.Security.Cryptography.X509Certificates.X509Certificate",
    "System.Security.Cryptography.X509Certificates.X509Certificate2",
    "System.Security.Cryptography.Xml.EncryptedXml", "System.Security.Cryptography.Xml.SignedXml",
    "System.Web.Security.FormsAuthentication", "System.Web.Security.MachineKey",
];
// Of Bouncy Castle only what src/crypto/algorithms.rs knows.
var known = File.ReadAllLines(args[1]).ToHashSet();

var framework = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "framework.txt")).Trim();
var runtime = Path.GetDirectoryName(typeof(object).Assembly.Location)!;
string[] packages = ["BouncyCastle.Cryptography", "System.Security.Cryptography.Pkcs",
    "System.Security.Cryptography.ProtectedData", "System.Security.Cryptography.Xml"];
var types = new SortedDictionary<string, (string Base, SortedSet<string> Members)>(StringComparer.Ordinal);
Read(Directory.GetFiles(runtime, "*.dll").Concat(packages.Select(name =>
    Path.Combine(AppContext.BaseDirectory, name + ".dll")).Where(File.Exists)), "System.Private.CoreLib");
Read(Directory.GetFiles(framework, "*.dll"), "mscorlib");

using var output = new StreamWriter(args[0]) { NewLine = "\n" };
output.WriteLine("# Made by tests/corpus/src/dotnet/api. Do not edit.");
foreach (var (name, (parent, members)) in types)
{
    output.WriteLine(Shorter($"{name} {parent}".TrimEnd()));
    foreach (var member in members) output.WriteLine(Shorter($" {member}"));
}

string Shorter(string line) => line.Replace("System.Security.Cryptography.", "~");

void Read(IEnumerable<string> paths, string core)
{
    using var context = new MetadataLoadContext(new PathAssemblyResolver(
        paths.GroupBy(Path.GetFileName).Select(same => same.First())), core);
    foreach (var path in paths)
    {
        Type[] all;
        try { all = context.LoadFromAssemblyPath(path).GetExportedTypes(); }
        catch (Exception e) when (e is BadImageFormatException or FileLoadException or FileNotFoundException or InvalidOperationException) { continue; }
        foreach (var type in all.Where(Wanted)) Add(type);
    }
}

bool Wanted(Type type) => whole.Contains(type.Namespace) || single.Contains(type.FullName)
    || type.Namespace?.StartsWith("Org.BouncyCastle.") == true && !type.IsNested
        && known.Contains(type.Name.ToLowerInvariant());

string Name(Type type) => type.FullName!.Replace('+', '.');

void Add(Type type)
{
    if (!types.TryGetValue(Name(type), out var entry))
    {
        var parent = type.BaseType;
        entry = (parent != null && Wanted(parent) ? Name(parent) : "", new(StringComparer.Ordinal));
        types.Add(Name(type), entry);
    }
    const BindingFlags own = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static
        | BindingFlags.Instance | BindingFlags.DeclaredOnly;
    foreach (var field in type.GetFields(own).Where(field => field.IsLiteral && field.IsPublic))
    {
        var value = field.GetRawConstantValue();
        entry.Members.Add(value is string text ? $"{field.Name}=\"{text}" : $"{field.Name}={Convert.ToInt64(value)}");
    }
    foreach (var method in type.GetMembers(own).OfType<MethodBase>())
    {
        if (!(method.IsPublic || method.IsFamily || method.IsFamilyOrAssembly) || method.Name == ".cctor") continue;
        // The compiler names the one that was there first.
        if (method is MethodInfo { IsVirtual: true } one && !one.Attributes.HasFlag(MethodAttributes.NewSlot)
            && one.DeclaringType!.BaseType is { } above && Wanted(above) && Has(above, one)) continue;
        var parameters = method.GetParameters().Select(parameter => parameter.ParameterType).ToArray();
        var returns = method is MethodInfo info ? info.ReturnType : null;
        var extends = method.CustomAttributes.Any(a => a.AttributeType.Name == "ExtensionAttribute") ? "this " : "";
        var values = parameters.Append(returns).Any(part => part != null && HasValue(part)) ? "*" : "";
        entry.Members.Add($"{method.Name}({extends}{string.Join(",", parameters.Select(Short))}){(returns == null ? "" : Short(returns))}{values}");
    }
}

bool Has(Type? above, MethodInfo method)
{
    var takes = method.GetParameters().Select(p => p.ParameterType.FullName).ToArray();
    for (; above != null; above = above.BaseType)
        if (Wanted(above) && above.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.DeclaredOnly)
            .Any(m => m.Name == method.Name && m.GetParameters().Select(p => p.ParameterType.FullName).SequenceEqual(takes)))
            return true;
    return false;
}

// As in a signature, where numbers are no value types.
bool HasValue(Type type) => type.HasElementType ? HasValue(type.GetElementType()!)
    : type.IsGenericType ? type.IsValueType || type.GetGenericArguments().Any(HasValue)
    : type.IsValueType && !type.IsPrimitive && type.Name != "Void";

string Short(Type type) => type.Name switch
{
    "Boolean" => "bool",
    "String" => "string",
    "Int32" => "int",
    "Byte[]" => "byte[]",
    "Void" => "",
    _ => Wanted(type) && type.Namespace is not null && !type.HasElementType ? Name(type) : "?",
};
