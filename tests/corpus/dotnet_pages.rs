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
            "Module M\n#If TRACE Then\nSub F()\nCall Test()\nEnd Sub\n#End If\nEnd Module",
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
