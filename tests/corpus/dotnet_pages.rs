use oyzu_cbom::{
    crypto::Cryptography,
    join,
    walk::{self, Limits},
};
use serde_json::Value;
use std::path::Path;

fn read(name: &str, code: &str) -> Value {
    let mut detector = Cryptography::of_source([]).naming_all();
    walk::bytes(
        code.as_bytes(),
        name,
        &mut [&mut detector],
        Limits::default(),
    )
}

fn findings(answer: &Value) -> &[Value] {
    answer["findings"]["cryptography"].as_array().unwrap()
}

#[test]
fn pages_keep_the_line_of_each_call() {
    for (name, code, index) in [
        (
            "hash.aspx",
            include_str!("src/dotnet/pages/Default.aspx"),
            5,
        ),
        (
            "hash.cshtml",
            include_str!("src/dotnet/pages/Hash.cshtml"),
            4,
        ),
    ] {
        let answer = read(name, code);
        let hash = findings(&answer)
            .iter()
            .find(|row| row["name"] == "SHA-512")
            .unwrap();
        assert_eq!(hash["occurrences"][0]["line"], index, "{answer}");
    }
}

#[test]
fn dotnet_source_names_the_parts_it_cannot_read() {
    for (name, code, gap, state) in [
        (
            "unknown.aspx",
            r#"<%@ Page Language="Unknown" %><%= Example() %>"#,
            "language",
            "not-covered",
        ),
        (
            "default.ascx",
            "<% Example(); %>",
            "language",
            "not-covered",
        ),
        ("broken.razor", "@(Example(", "Razor", "not-covered"),
        (
            "runtime.vb",
            "Option Strict Off\nModule M\nSub F(x As Object)\nx.Run()\nEnd Sub\nEnd Module",
            "late-bound",
            "partial",
        ),
        (
            "conditional.vb",
            "Module M\n#If TRACE Then\nSub F()\n#End If\nEnd Sub\nSub Readable()\nEnd Sub\nEnd Module",
            "conditional compilation",
            "partial",
        ),
        (
            "default-member.vb",
            "Option Strict Off\nModule M\nSub F(x As Object)\nCall x()\nEnd Sub\nEnd Module",
            "late-bound",
            "partial",
        ),
        (
            "later.fs",
            "module Later\nlet value = 1",
            "F#",
            "not-covered",
        ),
    ] {
        let answer = read(name, code);
        assert_eq!(answer["detectors"][0]["state"], state, "{answer}");
        assert!(
            answer["detectors"][0]["parts"].to_string().contains(gap),
            "{answer}"
        );
    }
}

fn read_basic(code: &str, state: &str, wanted: &[u64]) {
    let answer = read("Sample.vb", code);
    assert_eq!(answer["detectors"][0]["state"], state, "{answer}");
    let mut lines: Vec<_> = findings(&answer)
        .iter()
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .map(|place| place["line"].as_u64().unwrap())
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, wanted, "{answer}");
}

#[test]
fn visual_basic_reads_a_balanced_trace_block() {
    read_basic(
        "Module M\n#If TRACE Then\nSub F()\nCall Test()\nEnd Sub\n#End If\nEnd Module",
        "covered",
        &[],
    );
}

#[test]
fn visual_basic_reads_continued_attributes() {
    read_basic(
        "Imports System.Security.Cryptography\n<Serializable()> _\nPartial Class C\nSub F()\nMD5.Create()\nEnd Sub\nEnd Class",
        "covered",
        &[5],
    );
}

#[test]
fn visual_basic_reads_a_designer_shaped_file() {
    read_basic(
        include_str!("src/dotnet/basic-forms/Resources.Designer.vb"),
        "covered",
        &[],
    );
}

#[test]
fn visual_basic_reads_type_characters_on_numbers() {
    read_basic(
        r#"Imports System.Security.Cryptography
Module Sample
    Sub Read()
        Dim values As Object() = {9.75!, 1.5#, 10@, 10%, 10&, 10S, 10I, 10L, 10F, 10R, 10D, 10US, 10UI, 10UL, &H10UI}
        MD5.Create()
    End Sub
End Module"#,
        "covered",
        &[5],
    );
    read_basic(
        r#"Imports System.Security.Cryptography
Module Sample
    Sub Read(a As Object)
        Dim b = a!member
        Dim c = $"{a}"
        MD5.Create()
    End Sub
End Module"#,
        "partial",
        &[6],
    );
}

#[test]
fn visual_basic_keeps_the_value_of_suffixed_integers() {
    let answer = read(
        "Sample.vb",
        r#"Imports System.Security.Cryptography
Module Sample
    Sub Read(salt As Byte())
        Dim first = New Rfc2898DeriveBytes("example", salt, iterations:=10000%)
        Dim second = New Rfc2898DeriveBytes("example", salt, iterations:=&H2710I)
    End Sub
End Module"#,
    );
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    let iterations: Vec<_> = findings(&answer)
        .iter()
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .filter_map(|place| place["password_stretching"]["iterations"].as_u64())
        .collect();
    assert_eq!(iterations, [10000, 10000], "{answer}");
}

#[test]
fn visual_basic_reads_each_conditional_branch_in_context() {
    read_basic(
        r#"Imports System.Security.Cryptography
Module Sample
#If TRACE Then
    Sub Read()
        MD5.Create()
#ElseIf DEBUG Then
    Sub Read()
        SHA256.Create()
#Else
    Sub Read()
        SHA384.Create()
#End If
        SHA512.Create()
    End Sub
End Module"#,
        "covered",
        &[5, 8, 11, 13],
    );
}

#[test]
fn visual_basic_resolves_conditional_imports_in_their_own_branch() {
    read_basic(
        r#"#If TRACE Then
Imports Hash = System.Security.Cryptography.MD5
#Else
Imports Hash = App.MD5
#End If
Namespace App
    Class MD5
        Shared Sub Create()
        End Sub
    End Class
End Namespace
Module Sample
    Sub Read()
        Hash.Create()
    End Sub
End Module"#,
        "covered",
        &[14],
    );
}

#[test]
fn visual_basic_uses_the_same_condition_in_imports_and_methods() {
    read_basic(
        r#"#If DEBUG Then
Imports Hash = Example.Hash
#Else
Imports Hash = System.Security.Cryptography.MD5
#End If
Namespace Example
    Class Hash
        Shared Sub Create()
        End Sub
    End Class
End Namespace
Module Sample
#If debug Then
    Sub Read()
        Hash.Create()
    End Sub
#End If
End Module"#,
        "covered",
        &[],
    );
}

#[test]
fn visual_basic_reads_array_declarations_and_bounds() {
    read_basic(
        r#"Imports System.Security.Cryptography
Class Sample
    Private rows() As String
    Private storage(4096) As Byte
    Sub Read()
        Dim bytes(MD5.Create().HashSize) As Byte
        ReDim bytes(0 To SHA256.Create().HashSize)
        ReDim Preserve bytes(SHA384.Create().HashSize)
        Erase bytes, rows
        SHA512.Create()
    End Sub
End Class"#,
        "partial",
        &[6, 7, 8, 10],
    );
    read_basic(
        "Imports System.Security.Cryptography\nClass C\nSub F()\nReDim values()\nMD5.Create()\nEnd Sub\nEnd Class",
        "partial",
        &[5],
    );
}

#[test]
fn visual_basic_reads_block_lambdas_inside_calls() {
    read_basic(
        r#"Imports System
Imports System.Linq
Imports System.Security.Cryptography
Class Sample
    Sub Run(action As Action)
        action()
    End Sub
    Sub Read()
        Run(Sub()
                MD5.Create()
            End Sub)
        Dim values = Enumerable.Range(0, 1).Select(Function(i)
                                                       Return SHA256.Create()
                                                   End Function).ToList()
        SHA384.Create()
    End Sub
End Class"#,
        "covered",
        &[10, 13, 15],
    );
}

#[test]
fn visual_basic_reads_a_lambda_after_a_continued_argument_list() {
    for continuation in ["", " _"] {
        let source = format!(
            "Imports System\nImports System.Security.Cryptography\n\
             Module Sample\nSub Run(action As Action)\naction()\nEnd Sub\n\
             Sub Read()\nRun({continuation}\nSub()\nMD5.Create()\nEnd Sub)\n\
             SHA256.Create()\nEnd Sub\nEnd Module"
        );
        read_basic(&source, "covered", &[10, 12]);
    }
}

#[test]
fn visual_basic_keeps_the_prefix_of_a_single_line_if() {
    read_basic(
        r#"Imports System.Security.Cryptography
Module Sample
    Sub Read(first As Boolean, second As Boolean)
        If first Then MD5.Create() : If second Then Return
        SHA256.Create()
    End Sub
End Module"#,
        "partial",
        &[4, 5],
    );
}

#[test]
fn visual_basic_reports_an_integer_outside_its_range() {
    let answer = read(
        "Sample.vb",
        r#"Imports System.Security.Cryptography
Module Sample
    Sub Read()
        Dim count = 18446744073709551615UL
        MD5.Create()
    End Sub
End Module"#,
    );
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    assert!(
        answer["detectors"][0]["parts"]
            .to_string()
            .contains("integer"),
        "{answer}"
    );
    assert_eq!(findings(&answer)[0]["name"], "MD5", "{answer}");
}

#[test]
fn visual_basic_follows_commands_across_array_statements() {
    let answer = read(
        "Sample.vb",
        r#"Imports Microsoft.VisualBasic
Module Sample
    Sub Read()
        Dim args As String() = {"openssl", "dgst", "-sha256", "input"}
        Shell(String.Join(" ", args))
        ReDim Preserve args(0 To 2)
        Shell(String.Join(" ", args))
        ReDim Preserve args(0 To 1)
        Shell(String.Join(" ", args))
        ReDim args(0)
        Shell(String.Join(" ", args))
    End Sub
End Module"#,
    );
    let lines: Vec<_> = findings(&answer)
        .iter()
        .filter(|finding| finding["name"] == "SHA-256")
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .map(|place| place["line"].as_u64().unwrap())
        .collect();
    assert_eq!(lines, [5, 7], "{answer}");
}

#[test]
fn visual_basic_preserves_array_values_with_a_named_bound() {
    read_basic(
        r#"Imports Microsoft.VisualBasic
Module Sample
    Sub Read()
        Const Last As Integer = 1 + 1
        Dim args As String() = {"openssl", "dgst", "-sha256", "input"}
        ReDim Preserve args(0 To Last)
        Shell(String.Join(" ", args))
    End Sub
End Module"#,
        "covered",
        &[7],
    );
}

#[test]
fn visual_basic_reads_generic_construction_and_object_members() {
    read_basic(
        r#"Imports System.Collections.Generic
Class Sample(Of T)
    Sub Read(value As T)
        Dim items As New List(Of T)()
        value.ToString()
        value.Equals(Nothing)
        value.GetHashCode()
        value.GetType()
    End Sub
End Class"#,
        "covered",
        &[],
    );
    read_basic(
        "Class Sample(Of T As New)\nSub Read()\nDim value = New T()\nEnd Sub\nEnd Class",
        "partial",
        &[],
    );
}

#[test]
fn visual_basic_reads_typed_block_lambdas() {
    read_basic(
        r#"Imports System
Imports System.Security.Cryptography
Imports System.Threading.Tasks
Module Sample
    Sub Run(f As Func(Of Integer, Object))
    End Sub
    Sub Read()
        Dim f = Function(value As Integer) As Object
                    Return MD5.Create()
                End Function
        Run(Function(value As Integer) As Object
                Return SHA256.Create()
            End Function)
        Dim g = Async Function() As Task(Of Object)
                    Return SHA384.Create()
                End Function
        SHA512.Create()
    End Sub
End Module"#,
        "covered",
        &[9, 12, 15, 17],
    );
}

#[test]
fn visual_basic_reads_targets_in_the_sdk_attribute_list() {
    read_basic(
        r#"Imports System.Reflection
<Assembly: AssemblyCompanyAttribute("BasicForms"), _
 Assembly: AssemblyConfigurationAttribute("Release")>
<Module: System.CLSCompliant(True)>
"#,
        "covered",
        &[],
    );
}

#[test]
fn visual_basic_reads_jagged_and_nullable_declarations() {
    read_basic(
        r#"Imports System.Security.Cryptography
Module Sample
    Sub Read()
        Dim empty()() As Byte
        Dim initialized()() As Byte = New Byte(3)() {}
        Dim flag? As Boolean = Nothing
        MD5.Create()
    End Sub
End Module"#,
        "covered",
        &[7],
    );
}

#[test]
fn visual_basic_reads_multiple_parameter_attributes() {
    read_basic(
        r#"Imports System.Runtime.InteropServices
Imports System.Security.Cryptography
Class Sample
    Sub Read(<[In], Out> ByRef value As Integer)
        MD5.Create()
    End Sub
End Class"#,
        "covered",
        &[5],
    );
}

#[test]
fn visual_basic_reads_constraints_enums_and_single_line_if() {
    read_basic(
        r#"Imports System.Security.Cryptography
Class Sample(Of T As {Class, New})
    Enum Color As Byte
        Red = 1
        Blue
    End Enum
    Sub Read(Of U As T)(flag As Boolean)
        If flag Then MD5.Create() : SHA256.Create() Else SHA384.Create()
    End Sub
End Class"#,
        "covered",
        &[8, 8, 8],
    );
}

#[test]
fn visual_basic_reads_the_companion_source_for_the_sdk_build() {
    read_basic(
        include_str!("src/dotnet/basic-forms/Forms.vb"),
        "covered",
        &[20, 23, 25, 30, 32, 32],
    );
}

#[test]
fn visual_basic_names_forms_it_cannot_resolve() {
    for line in [
        "Dim run = Function() As Object\n    Return $\"{1}\"\nEnd Function",
        "If flag Then If flag Then MD5.Create() Else SHA256.Create()",
        "Dim xs = From x In {1, 2} Select x",
        "Dim xs = New System.Collections.Generic.List(Of Integer) From {1, 2}",
    ] {
        let source = format!(
            "Imports System.Security.Cryptography\nClass C\nSub F(flag As Boolean)\n{line}\nEnd Sub\nSub G()\nSHA512.Create()\nEnd Sub\nEnd Class"
        );
        let answer = read("Sample.vb", &source);
        assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
        assert!(
            findings(&answer).iter().any(|row| row["name"] == "SHA-512"),
            "{answer}"
        );
    }
}

#[test]
fn visual_basic_joins_its_compiled_assembly() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut source_detector = Cryptography::of_source([]).naming_all();
    let mut source = walk::artifact(
        &corpus.join("src/dotnet/basic"),
        "basic",
        &mut [&mut source_detector],
        Limits::default(),
    );
    let mut assembly_detector = Cryptography::new([]).naming_all();
    let mut assembly = walk::artifact(
        &corpus.join("built/Basic.dll"),
        "Basic.dll",
        &mut [&mut assembly_detector],
        Limits::default(),
    );
    join::join(&mut source, &mut [("Basic.dll".to_owned(), &mut assembly)]);
    let hmac = findings(&source)
        .iter()
        .find(|one| one["name"] == "HMAC-SHA-256")
        .unwrap();
    assert!(
        hmac["occurrences"]
            .as_array()
            .unwrap()
            .iter()
            .any(|one| one["caller"] == "Basic.Login.Check" && one["ships"] == "yes"),
        "{source}"
    );
}

#[test]
fn visual_basic_resumes_at_a_member_with_its_own_location() {
    let source = concat!(
        "Imports System.Security.Cryptography\n",
        "Class Sample\n",
        "Sub Broken()\n",
        "Dim text = \"documentation\n",
        "Sub InTheText()\n",
        "SHA1.Create()\n",
        "End Sub\"\n",
        "Open(\n",
        "Public Sub Readable()\n",
        "    SHA256.Create()\n",
        "End Sub\n",
        "End Class\n",
    );
    let answer = read("Sample.vb", source);
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    let findings = findings(&answer);
    assert_eq!(findings.len(), 1, "{answer}");
    assert_eq!(findings[0]["name"], "SHA-256", "{answer}");
    assert_eq!(findings[0]["occurrences"][0]["line"], 10, "{answer}");
    assert_eq!(
        findings[0]["occurrences"][0]["caller"], "Sample.Readable",
        "{answer}"
    );
}

#[test]
fn visual_basic_recovers_across_many_members() {
    let mut source = String::from("Imports System.Security.Cryptography\nClass Sample\n");
    for index in 0..4000 {
        use std::fmt::Write as _;
        writeln!(source, "Sub Member{index}()\nOpen(\nEnd Sub").unwrap();
    }
    source.push_str("Sub Last()\nSHA384.Create()\nEnd Sub\nEnd Class\n");
    let answer = read("Sample.vb", &source);
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    assert_eq!(findings(&answer)[0]["name"], "SHA-384", "{answer}");
    assert_eq!(
        findings(&answer)[0]["occurrences"][0]["caller"],
        "Sample.Last",
        "{answer}"
    );
}

#[test]
fn visual_basic_keeps_a_completed_initializer_during_recovery() {
    let source = concat!(
        "Imports System.Security.Cryptography\n",
        "Class Sample\n",
        "Private ReadOnly Hash As New SHA256Managed()\n",
        "Sub Broken()\n",
        "Open(\n",
        "End Class\n",
    );
    let answer = read("Sample.vb", source);
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    assert_eq!(findings(&answer)[0]["name"], "SHA-256", "{answer}");
    assert_eq!(
        findings(&answer)[0]["occurrences"][0]["line"],
        3,
        "{answer}"
    );
}

#[test]
fn visual_basic_reads_accessors_attributes_and_inheritance() {
    let source = r#"Imports System
Imports System.Security.Cryptography
Interface ICounter
    Function Count() As Integer
End Interface
Class Base
End Class
Class Child
    Inherits Base
    Implements ICounter
    <Obsolete()> Public Function Count() As Integer Implements ICounter.Count
        Return 0
    End Function
    Public ReadOnly Property Hash As SHA256
        Get
            Return SHA256.Create()
        End Get
    End Property
    Public Sub Update(<System.Runtime.InteropServices.Out> ByRef value As Integer)
        value = 0
    End Sub
End Class
"#;
    let answer = read("Child.vb", source);
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    let found = &findings(&answer)[0];
    assert_eq!(found["name"], "SHA-256", "{answer}");
    assert_eq!(
        found["occurrences"][0]["caller"], "Child.get_Hash",
        "{answer}"
    );
}

#[test]
fn visual_basic_reads_calls_in_expressions_and_block_heads() {
    let source = r#"Imports System.Security.Cryptography
Class Sample
    Sub F()
        Dim h = DirectCast(If(True, SHA256.Create(), SHA384.Create()), HashAlgorithm)
        Dim factory = Function() SHA512.Create()
        For i = SHA256.Create().HashSize To 1
        Next i
        Select Case SHA384.Create().HashSize
            Case SHA512.Create().HashSize
                Do While SHA256.Create() IsNot Nothing
                Loop Until SHA384.Create() Is Nothing
        End Select
        SyncLock SHA256.Create()
        End SyncLock
        Try
        Catch ex As System.Exception When SHA512.Create() Is Nothing
        End Try
    End Sub
End Class
"#;
    let answer = read("Sample.vb", source);
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    let known_lines = findings(&answer)
        .iter()
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .filter_map(|place| place["line"].as_u64())
        .collect::<std::collections::BTreeSet<_>>();
    for line in [4, 5, 6, 8, 9, 10, 11, 13, 16] {
        assert!(known_lines.contains(&line), "line {line}: {answer}");
    }
}

#[test]
fn razor_reads_expressions_in_markup_inside_a_code_block() {
    let source = r#"@using System.Security.Cryptography
@{
    var heading = "Example";
    <p>@heading @SHA256.Create().HashSize</p>
    <text>@(SHA384.Create().HashSize)</text>
    @:Value: @SHA512.Create().HashSize
}
"#;
    let answer = read("Example.cshtml", source);
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    assert_eq!(findings(&answer).len(), 3, "{answer}");
}

#[test]
fn visual_basic_keeps_xml_text_out_of_source_members() {
    let source = r#"Imports System.Security.Cryptography
Class Sample
    Sub Markup()
        Dim value = <example>
Sub InTheText()
SHA1.Create()
End Sub
</example>
    End Sub
    Sub Readable()
        SHA256.Create()
    End Sub
End Class"#;
    let answer = read("Sample.vb", source);
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    assert_eq!(findings(&answer).len(), 1, "{answer}");
    assert_eq!(
        findings(&answer)[0]["occurrences"][0]["caller"],
        "Sample.Readable",
        "{answer}"
    );
}

#[test]
fn visual_basic_reads_iterators_operators_events_and_block_lambdas() {
    let source = r#"Imports System
Imports System.Collections.Generic
Imports System.Security.Cryptography
Class Sample
    Public Iterator Function Items() As IEnumerable(Of SHA256)
        Yield SHA256.Create()
    End Function
    Public Shared Operator +(a As Sample, b As Sample) As Sample
        SHA384.Create()
        Return a
    End Operator
    Public Custom Event Changed As EventHandler
        AddHandler(value As EventHandler)
            SHA512.Create()
        End AddHandler
        RemoveHandler(value As EventHandler)
        End RemoveHandler
        RaiseEvent(sender As Object, args As EventArgs)
        End RaiseEvent
    End Event
    Public Sub Read()
        Dim make = Function()
                       Return SHA384.Create()
                   End Function
    End Sub
End Class"#;
    let answer = read("Sample.vb", source);
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    let actual = findings(&answer)
        .iter()
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .filter_map(|place| place["line"].as_u64())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(actual, [6, 9, 14, 23].into(), "{answer}");
}
