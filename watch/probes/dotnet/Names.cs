// Writes a function for every public member of .NET's cryptography that calls it. They
// are only compiled and read, and never run, so what they hand over doesn't matter.
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;

static class Names
{
    // A report names only the first 20 places that use an algorithm.
    const int Most = 20;
    const BindingFlags Declared =
        BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly;

    static readonly HashSet<string> Warnings = new();

    static void Main(string[] arguments)
    {
        var uses = new Dictionary<string, string>();
        var untried = new Dictionary<string, string>();
        var bodies = new List<string>();
        var assemblies = new[] { "System.Security.Cryptography", "System.Net.Security" };
        var types = assemblies.SelectMany(name => Assembly.Load(name).GetExportedTypes())
            .Where(type => type.Namespace!.StartsWith("System.Security.Cryptography") || type.Name == "SslStream")
            .Where(type => !type.IsInterface && !type.IsEnum && !typeof(Delegate).IsAssignableFrom(type))
            .OrderBy(type => type.FullName, StringComparer.Ordinal);
        foreach (var type in types)
        {
            foreach (var member in type.GetMembers(Declared).Where(IsCalled).GroupBy(Shown).OrderBy(one => one.Key, StringComparer.Ordinal))
            {
                // One of those that share a name is enough, if it can be called.
                string? body = null, reason = null;
                foreach (var one in member)
                {
                    try { body = Call(type, one); break; }
                    catch (NotSupportedException error) { reason = error.Message; }
                }
                var name = $"{type.FullName!.Replace('+', '.')}.{member.Key}";
                if (body == null) { untried[name] = reason!; continue; }
                uses[$"use{bodies.Count + 1}"] = name;
                bodies.Add(body);
            }
        }
        for (var first = 0; first < bodies.Count; first += Most)
        {
            var text = new StringBuilder("#nullable disable\n");
            foreach (var warning in Warnings) text.Append($"#pragma warning disable {warning}\n");
            text.Append("static class Uses\n{\n    static void Main() { }\n\n");
            for (var at = first; at < Math.Min(first + Most, bodies.Count); at++)
                text.Append($"    static void use{at + 1}()\n    {{\n{bodies[at]}    }}\n\n");
            File.WriteAllText(Path.Combine(arguments[0], $"uses{first + 1}.cs"), text.Append("}\n").ToString());
        }
        Console.WriteLine(JsonSerializer.Serialize(new { uses, untried }));
    }

    static bool IsCalled(MemberInfo member) => member switch
    {
        ConstructorInfo made => !made.IsStatic && !made.DeclaringType!.IsAbstract,
        PropertyInfo => true,
        MethodInfo method => !method.IsSpecialName,
        _ => false,
    };

    static string Shown(MemberInfo member) => member is ConstructorInfo ? "new" : member.Name;

    static void Allow(MemberInfo? member)
    {
        for (; member != null; member = member.DeclaringType)
        {
            // A type like Span says that it is obsolete to compilers from before there were any.
            if (member is not Type { IsByRefLike: true } && member.GetCustomAttribute<ObsoleteAttribute>() is { } old)
            {
                if (old.IsError) throw new NotSupportedException("can't be called any more");
                Warnings.Add(old.DiagnosticId ?? "CS0618");
                Warnings.Add("CS0612");
            }
            if (member.GetCustomAttribute<ExperimentalAttribute>() is { } early) Warnings.Add(early.DiagnosticId);
        }
    }

    static string Call(Type type, MemberInfo member)
    {
        Allow(member);
        var body = new StringBuilder();
        string Local(string name, Type of)
        {
            Allow(of.IsByRef ? of.GetElementType() : of);
            body.Append($"        {Written(of)} {name} = default;\n");
            return name;
        }
        string Arguments(ParameterInfo[] parameters) => string.Join(", ", parameters.Select((one, at) =>
        {
            var word = !one.ParameterType.IsByRef ? "" : one.IsOut ? "out " : one.IsIn ? "in " : "ref ";
            return word + Local($"a{at}", one.ParameterType);
        }));
        if (type.ContainsGenericParameters) throw new NotSupportedException("takes types");
        if (member is ConstructorInfo made)
        {
            var parts = Arguments(made.GetParameters());
            return body.Append($"        var made = new {Written(type)}({parts});\n").ToString();
        }
        var accessor = member as MethodInfo;
        if (member is PropertyInfo property)
        {
            accessor = property.GetMethod is { IsPublic: true } get ? get : property.SetMethod!;
            var on = accessor.IsStatic ? Written(type) : Local("on", type);
            var index = property.GetIndexParameters();
            var path = index.Length > 0 ? $"{on}[{Arguments(index)}]" : $"{on}.{property.Name}";
            if (accessor == property.GetMethod) body.Append($"        var got = {path};\n");
            else
            {
                Local("value", property.PropertyType);
                body.Append($"        {path} = value;\n");
            }
            return body.ToString();
        }
        if (accessor!.IsGenericMethodDefinition) throw new NotSupportedException("takes types");
        var called = accessor.IsStatic ? Written(type) : Local("on", type);
        var given = Arguments(accessor.GetParameters());
        return body.Append($"        {called}.{accessor.Name}({given});\n").ToString();
    }

    static string Written(Type type)
    {
        if (type.IsByRef) return Written(type.GetElementType()!);
        if (type.IsPointer) throw new NotSupportedException("takes a pointer");
        if (type.IsArray) return $"{Written(type.GetElementType()!)}[{new string(',', type.GetArrayRank() - 1)}]";
        if (type.IsGenericParameter) throw new NotSupportedException("takes types");
        var given = new Queue<Type>(type.GetGenericArguments());
        var name = new StringBuilder("global::");
        foreach (var part in type.FullName!.Split('[')[0].Split('+'))
        {
            var cut = part.Split('`');
            if (name.Length > 8) name.Append('.');
            name.Append(cut[0]);
            if (cut.Length > 1)
                name.Append('<').AppendJoin(", ", Enumerable.Range(0, int.Parse(cut[1])).Select(_ => Written(given.Dequeue()))).Append('>');
        }
        return name.ToString();
    }
}
