//! What Dart and Swift source means, by the rules of each language.

#[allow(dead_code)]
mod made;

use made::zip;
use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;
use std::time::{Duration, Instant};

const CRYPTO: &str = "import 'package:crypto/crypto.dart';";
const CRYPTOGRAPHY: &str = "import 'package:cryptography/cryptography.dart';";
const ENCRYPT: &str = "import 'package:encrypt/encrypt.dart';";
const POINTYCASTLE: &str = "import 'package:pointycastle/export.dart';";

/// The answer for a checkout with these files.
fn checkout(files: &[(&str, &str)]) -> Value {
    let files: Vec<_> = files
        .iter()
        .map(|(name, text)| (*name, text.as_bytes()))
        .collect();
    let mut detector = Cryptography::of_source([]);
    walk::bytes(
        &zip(&files),
        "a.zip",
        &mut [&mut detector],
        Limits::default(),
    )
}

/// What is used, with what it is used for, and the reasons for not knowing all.
fn uses(answer: &Value) -> (Vec<String>, String) {
    let all = answer["findings"]["cryptography"].as_array().unwrap();
    let used = all
        .iter()
        .map(|finding| finding["name"].as_str().unwrap().to_owned());
    let parts = &answer["detectors"][0]["parts"];
    let said = if parts.is_null() {
        String::new()
    } else {
        parts.to_string()
    };
    (used.collect(), said)
}

fn dart(text: &str) -> (Vec<String>, String) {
    uses(&checkout(&[("a/lib/a.dart", text)]))
}

const CHOSEN: &str = "an algorithm is chosen when it runs";

#[test]
fn dart_names_mean_what_the_imports_say() {
    for (import, body, found) in [
        (CRYPTO, "md5.convert(a)", "MD5"),
        (
            "import 'package:crypto/crypto.dart' as c;",
            "c.md5.convert(a)",
            "MD5",
        ),
        (
            "import 'package:crypto/crypto.dart' show md5;",
            "md5.convert(a)",
            "MD5",
        ),
        (
            "import \"package:crypto/crypto.dart\" deferred as c;",
            "c.md5.convert(a)",
            "MD5",
        ),
        (
            "import 'a.dart' if (dart.library.io) 'package:crypto/crypto.dart';",
            "md5.convert(a)",
            "MD5",
        ),
        (
            "@A('b')\nlibrary;\nimport 'package:crypto/crypto.dart';",
            "md5.convert(a)",
            "MD5",
        ),
        // None of these is that of the package.
        ("", "md5.convert(a)", ""),
        (
            "import 'package:crypto/crypto.dart' as c;",
            "md5.convert(a)",
            "",
        ),
        (
            "import 'package:crypto/crypto.dart' hide md5;",
            "md5.convert(a)",
            "",
        ),
        (
            "import 'package:crypto/crypto.dart' show sha1;",
            "md5.convert(a)",
            "",
        ),
        (CRYPTO, "a.md5.convert(a)", ""),
        (CRYPTO, "final md5 = A(); md5.convert(a)", ""),
        (CRYPTO, "a(md5: 1)", ""),
        (CRYPTO, "'md5.convert(a)'", ""),
        (CRYPTO, "r'${md5.convert(a)}'", ""),
        (CRYPTO, "/* /* */ md5.convert(a) */ 1", ""),
        (CRYPTO, "\"\"\"a \"\" ${md5.convert('}')} \"\"\"", "MD5"),
        // A type is no use.
        (CRYPTOGRAPHY, "Ed25519? a; a is Ed25519", ""),
        (CRYPTOGRAPHY, "Ed25519().newKeyPair()", "Ed25519"),
        // A `\r` ends the line, and with it what nobody reads.
        (CRYPTO, "// a\r md5.convert(a)", "MD5"),
        (CRYPTO, "// a\r\n md5.convert(a)", "MD5"),
    ] {
        let text = format!("{import}\nvoid f(a) {{ {body}; }}\n");
        let (used, said) = dart(&text);
        assert_eq!(used.join(" "), found, "{text}");
        assert!(!said.contains(CHOSEN), "{said}");
    }
}

#[test]
fn dart_names_go_through_the_files_of_a_checkout() {
    let read = |files: &[(&str, &str)]| {
        let mut all = vec![("a/pubspec.yaml", "name: shop\n")];
        all.extend(files);
        uses(&checkout(&all)).0
    };
    let main = "import 'package:shop/b.dart';\nf(a) => md5.convert(a);";
    let exports = "export 'src/c.dart';";
    let last = "export 'package:crypto/crypto.dart';";
    let whole = [
        ("a/lib/a.dart", main),
        ("a/lib/b.dart", exports),
        ("a/lib/src/c.dart", last),
    ];
    assert_eq!(read(&whole), ["MD5"]);
    // An import isn't passed on.
    let hidden = [whole[0], ("a/lib/b.dart", CRYPTO)];
    assert!(read(&hidden).is_empty());
    // A part has what the file has that it belongs to, and the other way around.
    let part = ("a/lib/b.dart", "part of 'a.dart';\nf(a) => md5.convert(a);");
    let of = |main| read(&[("a/lib/a.dart", main), part]);
    assert_eq!(
        of("import 'package:crypto/crypto.dart';\npart 'b.dart';"),
        ["MD5"]
    );
    assert!(
        of("import 'package:crypto/crypto.dart';\npart 'b.dart';\nfinal md5 = A();").is_empty()
    );
    let named = [
        (
            "a/lib/a.dart",
            "library a.b;\nimport 'package:crypto/crypto.dart';\npart 'b.dart';",
        ),
        ("a/lib/b.dart", "part of a.b;\nf(a) => md5.convert(a);"),
    ];
    assert_eq!(read(&named), ["MD5"]);
    // Files that pass on each other.
    let around = [
        ("a/lib/a.dart", "import 'b.dart';\nf(a) => md5.convert(a);"),
        ("a/lib/b.dart", "export 'c.dart';"),
        (
            "a/lib/c.dart",
            "export 'b.dart';\nexport '../../../../x.dart';",
        ),
    ];
    assert!(read(&around).is_empty());
    // A name for a text is known in all files.
    let text = "import 'package:pointycastle/api.dart';\nimport 'b.dart';\nf() => Digest(name);";
    assert_eq!(
        read(&[
            ("a/lib/a.dart", text),
            ("a/lib/b.dart", "const name = 'MD5';")
        ]),
        ["MD5"]
    );
}

#[test]
fn names_of_algorithms_are_followed_in_dart() {
    let get = |name: &str| format!("f() => Digest({name});\n");
    for (name, others) in [
        ("'MD5'", ""),
        ("\"M\" 'D5'", ""),
        ("'M' + 'D5'", ""),
        ("'\\u{4d}\\x44\\u0035'", ""),
        ("n", "const n = 'MD5';"),
        ("A.n", "class A { static const n = 'MD5'; }"),
        ("'MD$n'", "const n = 5;"),
        ("'${n}5'", "final n = 'MD';"),
        ("n()", "n() => 'MD5';"),
        ("n()", "n() { return 'MD5'; }"),
        ("(n)!", "String get n => 'MD5';"),
        ("A().n", "class A { final n = 'MD5'; }"),
    ] {
        let text = format!("{POINTYCASTLE}\n{}{others}\n", get(name));
        let (used, said) = dart(&text);
        let is_open = said.contains(CHOSEN);
        assert!(used == ["MD5"] || is_open, "{text}: {used:?} {said}");
        assert_eq!(is_open, name == "A().n", "{text}: {said}");
    }
    // Several, and one that isn't seen.
    let (used, said) = dart(&format!(
        "{POINTYCASTLE}\nf(a) => Digest(a ? 'MD5' : 'SHA-1');"
    ));
    assert_eq!(
        (used, said),
        (vec!["MD5".to_owned(), "SHA-1".into()], String::new())
    );
    for text in [
        "f(a) => Digest(a);",
        "var a = 'MD5'; f() => Digest(a);",
        "f() => Digest(b());",
        "f(a) { if (a) { a = 'MD5'; } Digest(a); }",
        "f({a = 'MD5'}) => Digest(a);",
    ] {
        let (_, said) = dart(&format!("{POINTYCASTLE}\n{text}"));
        assert!(said.contains(CHOSEN), "{text}: {said}");
    }
    // A function of this file only gets what this file gives it.
    let private = "_f(a) => Digest(a);\ng() { _f('MD5'); _f('SHA-1'); }";
    let (used, said) = dart(&format!("{POINTYCASTLE}\n{private}"));
    assert_eq!((used.len(), &*said), (2, ""));
    let (used, said) = dart(&format!("{POINTYCASTLE}\nf() => Digest('Grindahl');"));
    assert!(used.is_empty() && said.contains("Grindahl"), "{said}");
}

#[test]
fn what_dart_packages_are_given_says_what_they_do() {
    for (import, body, found) in [
        (CRYPTO, "Hmac(sha256, a).convert(b)", "HMAC-SHA-256"),
        (CRYPTO, "final h = sha1; Hmac(h, a)", "HMAC-SHA-1 SHA-1"),
        (ENCRYPT, "Encrypter(AES(a))", "AES-CTR"),
        (ENCRYPT, "Encrypter(AES(a, mode: AESMode.ecb))", "AES-ECB"),
        (ENCRYPT, "RSA(publicKey: a)", "RSAES-PKCS1"),
        (
            ENCRYPT,
            "RSA(publicKey: a, encoding: RSAEncoding.OAEP)",
            "RSAES-OAEP",
        ),
        (POINTYCASTLE, "GCMBlockCipher(AESEngine())", "AES-GCM"),
        (
            POINTYCASTLE,
            "final e = AESEngine(); CBCBlockCipher(e)",
            "AES AES-CBC",
        ),
        (POINTYCASTLE, "BlockCipher('DESede/CBC')", "3DES-CBC"),
        (POINTYCASTLE, "Signer('SHA-1/RSA')", "RSASSA-PKCS1 SHA-1"),
        (
            POINTYCASTLE,
            "KeyDerivator('SHA-512/HMAC/PBKDF2')",
            "HMAC-SHA-512 PBKDF2",
        ),
        (POINTYCASTLE, "SHA3Digest(256)", "SHA3-256"),
        (
            POINTYCASTLE,
            "RSAKeyGeneratorParameters(a, 1024 * 2, 9)",
            "RSA-2048",
        ),
        (POINTYCASTLE, "ECDomainParameters('prime256v1')", "EC-P-256"),
        (
            "import 'package:hashlib/hashlib.dart';",
            "sha512t256.hex(a)",
            "SHA-512/256",
        ),
        (
            "import 'package:hashlib/hashlib.dart';",
            "md5.hmac.by(a)",
            "HMAC-MD5",
        ),
        (
            "import 'package:webcrypto/webcrypto.dart';",
            "EcdsaPrivateKey.generateKey(EllipticCurve.p384)",
            "ECDSA-P-384",
        ),
        (
            "import 'package:webcrypto/webcrypto.dart';",
            "HmacSecretKey.importRawKey(a, Hash.sha384)",
            "HMAC-SHA-384",
        ),
        (
            "import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';",
            "JWT({}).sign(a)",
            "HMAC-SHA-256",
        ),
        (
            "import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart';",
            "JWT({}).sign(a, algorithm: JWTAlgorithm.PS256)",
            "RSASSA-PSS SHA-256",
        ),
        ("import 'dart:io';", "SecureSocket.connect(a, 1)", "TLS"),
    ] {
        let text = format!("{import}\nvoid f(a, b) {{ {body}; }}\n");
        let (used, said) = dart(&text);
        assert_eq!((&*used.join(" "), &*said), (found, ""), "{text}");
    }
    // What it is given isn't seen.
    for (import, body, found) in [
        (CRYPTO, "Hmac(a, b)", "HMAC"),
        (ENCRYPT, "AES(a, mode: b)", "AES"),
        (POINTYCASTLE, "CBCBlockCipher(a)", "Unknown cipher-CBC"),
    ] {
        let (used, said) = dart(&format!("{import}\nvoid f(a, b) {{ {body}; }}\n"));
        assert_eq!(used, [found], "{body}");
        assert!(said.contains(CHOSEN), "{body}: {said}");
    }
    let (_, said) = dart("import 'package:super_crypt/a.dart';\nf() => encrypt();");
    assert!(said.contains("super_crypt"), "{said}");
    let (_, said) =
        dart("import 'package:web/web.dart';\nf() => window.crypto.subtle.digest(a, b);");
    assert!(said.contains("browser"), "{said}");
}

#[test]
fn dart_says_where_it_is_and_what_for() {
    let text = "import 'package:cryptography/cryptography.dart';
class Vault {
  final _cipher = AesGcm.with256bits();
  Future<List<int>> seal(a) async {
    final hash = Sha256();
    return _cipher.encrypt(a);
  }
}
";
    let answer = checkout(&[("a/lib/a.dart", text)]);
    let all = answer["findings"]["cryptography"].as_array().unwrap();
    let place = &all[0]["occurrences"][0];
    assert_eq!(all[0]["functions"][0], "encrypt");
    assert_eq!(
        (&place["line"], &place["caller"]),
        (&3.into(), &"Vault".into())
    );
    assert_eq!(place["location"], "a.zip!/a/lib/a.dart");
    let place = &all[1]["occurrences"][0];
    assert_eq!(
        (&place["line"], &place["caller"]),
        (&5.into(), &"Vault.seal".into())
    );
}

#[test]
fn broken_dart_is_not_said_to_be_read() {
    for text in [
        "f() {", "f() }", "f(]", "'a", "'a\n'", "/* a", "'''a", "'${a'", "`a", "\"${\"",
    ] {
        let (used, said) = dart(&format!("{CRYPTO}\n{text}"));
        assert!(
            used.is_empty() && said.contains("can't be parsed"),
            "{text}: {said}"
        );
    }
    // Nothing breaks it, wherever the file ends.
    let whole = include_str!("corpus/src/dart-source/lib/src/vault.dart");
    for end in (0..whole.len()).filter(|end| whole.is_char_boundary(*end)) {
        let (_, said) = dart(&whole[..end]);
        assert!(!said.contains("broke this tool"), "{end}: {said}");
    }
}

#[test]
fn a_type_with_another_name_is_still_that_type() {
    let encrypt = "import 'package:encrypt/encrypt.dart' as e;";
    for (text, found) in [
        (
            "typedef A = e.AES;\nf(k) => e.Encrypter(A(k, mode: e.AESMode.ecb));",
            "AES-ECB",
        ),
        (
            "f(k) => e.Encrypter(A(k, mode: e.AESMode.ecb));\ntypedef A = B;\ntypedef B = e.AES;",
            "AES-ECB",
        ),
        ("typedef A = A;\nf() => A();", ""),
        ("typedef A = B;\ntypedef B = A;\nf() => A();", ""),
    ] {
        let (used, said) = dart(&format!("{encrypt}\n{text}\n"));
        assert_eq!(
            (used.join(" ").as_str(), said.as_str()),
            (found, ""),
            "{text}"
        );
    }
    for (text, found) in [
        ("import CryptoKit\ntypealias A = AES.GCM\nfunc f() { try! A.seal(a, using: k) }", "AES-GCM"),
        ("import CryptoKit\ntypealias A<T> = HMAC<SHA512>\nfunc f() { A.authenticationCode(for: a, using: k) }", "HMAC-SHA-512"),
        ("import CryptoKit\ntypealias A = Insecure\nfunc f() { A.MD5.hash(data: a) }", "MD5"),
        ("import CryptoSwift\ntypealias A = CryptoSwift.AES\nfunc f() { try! A(key: k, blockMode: ECB()).encrypt(a) }", "AES-ECB"),
        // Another file can use it.
        ("import CryptoKit\ntypealias A = Insecure.MD5", "MD5"),
        ("import CryptoKit\ntypealias Data = Foundation.Data\nfunc f() { Data(a) }", ""),
    ] {
        let (used, said) = swift(text);
        assert_eq!((used.join(" ").as_str(), said.as_str()), (found, ""), "{text}");
    }
    // What it does isn't known without what it is given.
    let renamed = "gives a type another name";
    let (used, said) = dart(&format!("{encrypt}\ntypedef A = e.AES;\n"));
    assert!(used.is_empty() && said.contains(renamed), "{used:?} {said}");
    let (used, said) = swift("import CryptoSwift\ntypealias A = AES\n");
    assert!(used.is_empty() && said.contains(renamed), "{used:?} {said}");
}

/// It ends soon, and says so if it gave up.
fn is_cheap(name: &str, text: &str, read: fn(&str) -> (Vec<String>, String)) {
    let start = Instant::now();
    let (_, said) = read(text);
    let took = start.elapsed();
    assert!(took < Duration::from_secs(20), "{name}: {took:?}");
    assert!(!said.contains("broke this tool"), "{name}: {said}");
}

#[test]
fn dart_that_never_ends_does() {
    let many =
        |count: usize, one: &dyn Fn(usize) -> String| -> String { (0..count).map(one).collect() };
    let pairs = |open: &str, close: &str| open.repeat(100_000) + &close.repeat(100_000);
    let body = |body: &str| format!("{CRYPTO}\n{POINTYCASTLE}\nf(a) {{\n{body}\n}}\n");
    let next = |value: &dyn Fn(usize) -> String| {
        let all = many(20_000, &|at| {
            format!("final a{} = {};\n", at + 1, value(at))
        });
        body(&("final a0 = 'MD5';\n".to_owned() + &all + &"Digest(a20000);\n".repeat(2_000)))
    };
    for (name, text) in [
        ("signs", ";".repeat(20 << 20)),
        ("comments", "/*".repeat(10 << 20)),
        ("brackets", body(&pairs("a(", ")"))),
        ("blocks", body(&pairs("a() {", "}"))),
        ("classes", body(&pairs("class A {", "}"))),
        ("texts", body(&pairs("'${", "}'"))),
        ("holes", body(&format!("'{}'", "$a".repeat(500_000)))),
        ("chain", body(&format!("a{}", ".a()".repeat(500_000)))),
        ("less", body(&format!("a{}", " < a".repeat(500_000)))),
        (
            "choices",
            body(&format!("Digest(a{})", " ? a : a".repeat(100_000))),
        ),
        ("uses", body(&"md5;".repeat(500_000))),
        ("hashes", body(&"Hmac(md5, a);".repeat(200_000))),
        (
            "imports",
            "import 'package:crypto/crypto.dart';\n".repeat(100_000) + "f() => md5;",
        ),
        (
            "shown",
            format!("import 'a.dart' show {};", "a, ".repeat(500_000)),
        ),
        ("given", body(&format!("Digest({})", "a, ".repeat(500_000)))),
        ("names", next(&|at| format!("a{at}"))),
        ("sums", next(&|at| format!("'$a{at}$a{at}'"))),
        ("either", next(&|at| format!("b ? a{at} : a{at}"))),
        (
            "calls",
            body(&many(20_000, &|at| {
                format!("f{}(a) => f{at}(a);\n", at + 1)
            })) + "f0(a) => Digest(a);",
        ),
        (
            "same calls",
            body(&("g(a, b, c) => Digest(a);\n".to_owned() + &"g(b, b, b);\n".repeat(50_000))),
        ),
        (
            "same names",
            body(&many(50_000, &|_| {
                "g(a) { h = 'MD5'; Digest(h); }\n".into()
            })),
        ),
        (
            "around",
            body("var a = b; var b = a; Digest(a); _f(x) => _f(x); Digest(_f(1));"),
        ),
        ("long", body(&format!("Digest('{}')", "a".repeat(20 << 20)))),
        (
            "long callers",
            body(&format!(
                "{0}() {{ {1} }}",
                "a".repeat(1 << 20),
                "md5;".repeat(100_000)
            )),
        ),
        (
            "long names",
            format!("import '{}/a.dart';\n", "a/../".repeat(1 << 20)) + &"md5;".repeat(100_000),
        ),
    ] {
        is_cheap(name, &text, dart);
    }
}

#[test]
fn many_dart_files_that_pass_on_each_other_end() {
    let files: Vec<(String, String)> = (0..3_000)
        .map(|at| {
            let next = |by| format!("export 'a{}.dart';\n", (at + by) % 3_000);
            let all: String = (1..20).map(next).collect();
            (
                format!("a/lib/a{at}.dart"),
                all.replace("export 'a1.", "import 'a1.") + "f() => md5;",
            )
        })
        .collect();
    let files: Vec<_> = files
        .iter()
        .map(|(name, text)| (&**name, &**text))
        .collect();
    let start = Instant::now();
    checkout(&files);
    assert!(start.elapsed() < Duration::from_secs(20));
}

fn swift(text: &str) -> (Vec<String>, String) {
    uses(&checkout(&[("a/Sources/Shop/a.swift", text)]))
}

const CRYPTOKIT: &str = "import CryptoKit";
const KEY_USE: &str = "uses a key with an algorithm that is chosen when it runs";

#[test]
fn swift_names_mean_what_the_imports_say() {
    for (import, body, found) in [
        (CRYPTOKIT, "SHA256.hash(data: a)", "SHA-256"),
        ("import Crypto", "SHA256.hash(data: a)", "SHA-256"),
        ("import struct CryptoKit.SHA256", "SHA256()", "SHA-256"),
        (CRYPTOKIT, "CryptoKit.SHA256.hash(data: a)", "SHA-256"),
        (
            "#if canImport(CryptoKit)\nimport CryptoKit\n#endif",
            "SHA256()",
            "SHA-256",
        ),
        (CRYPTOKIT, "try! AES.GCM.seal(a, using: k)", "AES-GCM"),
        (CRYPTOKIT, "Insecure.MD5.hash(data: a)", "MD5"),
        (CRYPTOKIT, "// a\r Insecure.MD5.hash(data: a)", "MD5"),
        (
            CRYPTOKIT,
            "HMAC<SHA512>.authenticationCode(for: a, using: k)",
            "HMAC-SHA-512",
        ),
        (
            CRYPTOKIT,
            "HKDF<SHA384>.deriveKey(inputKeyMaterial: k)",
            "HKDF SHA-384",
        ),
        (
            CRYPTOKIT,
            "SecureEnclave.P256.Signing.PrivateKey()",
            "ECDSA-P-256",
        ),
        (
            CRYPTOKIT,
            "try? Curve25519\n.KeyAgreement\n.PrivateKey()",
            "X25519",
        ),
        (CRYPTOKIT, "b(SHA256.self)", "SHA-256"),
        (CRYPTOKIT, "\"\\(SHA256.hash(data: \")\"))\"", "SHA-256"),
        (
            "import CryptoKit\ntypealias H = SHA256",
            "H.hash(data: a)",
            "SHA-256",
        ),
        // None of these does anything with it.
        ("", "SHA256.hash(data: a)", ""),
        (CRYPTOKIT, "let b: SHA256? = nil", ""),
        (CRYPTOKIT, "let b: P256.Signing.PublicKey", ""),
        (CRYPTOKIT, "b(SHA256.byteCount)", ""),
        (CRYPTOKIT, "b.SHA256.hash(data: a)", ""),
        (CRYPTOKIT, "#\"\\(SHA256.hash(data: a))\"#", ""),
        (CRYPTOKIT, "/* /* */ SHA256.hash(data: a) */", ""),
        (
            "import CryptoKit\nenum SHA256 { static func hash() {} }",
            "SHA256.hash()",
            "",
        ),
    ] {
        let text = format!("{import}\nfunc f(a: Data, k: SymmetricKey) {{\n{body}\n}}\n");
        let (used, said) = swift(&text);
        assert_eq!((&*used.join(" "), &*said), (found, ""), "{text}");
    }
    let read = |files: &[(&str, &str)]| uses(&checkout(files)).0;
    let used = ("a/Sources/Shop/a.swift", "func f() { SHA256() }");
    // One import for the whole module, and one of another module.
    let export = "@_exported import CryptoKit";
    assert_eq!(
        read(&[used, ("a/Sources/Shop/b.swift", export)]),
        ["SHA-256"]
    );
    assert!(read(&[used, ("a/Sources/Else/b.swift", export)]).is_empty());
    // Another file of the module has something of this name.
    let used = (
        "a/Sources/Shop/a.swift",
        "import CryptoKit\nfunc f() { SHA256() }",
    );
    let other = "struct SHA256 {}";
    assert!(read(&[used, ("a/Sources/Shop/b.swift", other)]).is_empty());
    assert_eq!(
        read(&[used, ("a/Sources/Else/b.swift", other)]),
        ["SHA-256"]
    );
}

#[test]
fn what_apples_functions_are_given_says_what_they_do() {
    let crypt =
        |rest: &str| format!("CCCrypt(CCOperation(kCCEncrypt), {rest}, k, n, i, a, b, c, d, e)");
    let md5 = "extension Data { func md5() -> Data { self } }";
    for (others, body, found) in [
        ("", crypt("CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding)"), "AES-CBC"),
        ("", crypt("UInt32(kCCAlgorithmDES), 0"), "DES-CBC"),
        (
            "",
            crypt("CCAlgorithm(kCCAlgorithm3DES), CCOptions(kCCOptionECBMode + kCCOptionPKCS7Padding)"),
            "3DES-ECB",
        ),
        (
            "let options = CCOptions(kCCOptionECBMode)\nlet algorithm = CCAlgorithm(kCCAlgorithmAES128)",
            crypt("algorithm, options"),
            "AES-ECB",
        ),
        ("", "CC_MD5(a, n, &d)".into(), "MD5"),
        ("", "CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256), k, n, a, n, &d)".into(), "HMAC-SHA-256"),
        (
            "",
            "CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), a, n, s, n, \
             CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), 1000, &k, n)"
                .into(),
            "HMAC-SHA-1 PBKDF2",
        ),
        (
            "",
            "SecKeyCreateSignature(k, .rsaSignatureMessagePSSSHA256, a, &e)".into(),
            "RSASSA-PSS SHA-256",
        ),
        (
            "",
            "let g: SecKeyAlgorithm = .ecdsaSignatureMessageX962SHA384\nSecKeyVerifySignature(k, g, a, b, &e)"
                .into(),
            "ECDSA SHA-384",
        ),
        (
            "",
            "let g: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, \
             kSecAttrKeySizeInBits as String: 3072]"
                .into(),
            "RSA-3072",
        ),
        (
            "",
            "let g = [kSecAttrKeySizeInBits: 384, kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom]".into(),
            "EC-P-384",
        ),
        ("import CryptoSwift", "a.md5()".into(), "MD5"),
        ("import CryptoSwift", "try AES(key: k, blockMode: GCM(iv: i), padding: .noPadding)".into(), "AES-GCM"),
        ("import CryptoSwift", "try HMAC(key: k, variant: .sha2(.sha512)).authenticate(a)".into(), "HMAC-SHA-512"),
        ("import CryptoSwift", "try PKCS5.PBKDF2(password: a, salt: s, variant: .sha2(.sha256))".into(), "HMAC-SHA-256 PBKDF2"),
        ("import CryptoSwift", "SHA3(variant: .sha256).calculate(for: a)".into(), "SHA-256"),
        (md5, "a.md5()".into(), ""),
        ("import Network", "NWConnection(to: a, using: .tls); NWProtocolTLS.Options()".into(), "TLS"),
    ] {
        let text = format!("{others}\nfunc f() {{\n{body}\n}}\n");
        let (used, said) = swift(&text);
        assert_eq!((&*used.join(" "), &*said), (found, ""), "{text}");
    }
    for (body, found, reason) in [
        (
            "func f(g: CCAlgorithm) { CCCrypt(0, g, 0, k, n, i, a, b, c, d, e) }",
            "",
            CHOSEN,
        ),
        (
            "func f(o: CCOptions) { CCCrypt(0, CCAlgorithm(kCCAlgorithmAES), o, k, n) }",
            "AES",
            CHOSEN,
        ),
        (
            "func f(g: SecKeyAlgorithm) { SecKeyCreateSignature(k, g, a, &e) }",
            "",
            KEY_USE,
        ),
        (
            "import CryptoKit\nfunc f<H: HashFunction>(h: H) { HMAC<H>(key: k) }",
            "HMAC",
            CHOSEN,
        ),
        ("import RNCryptor\nfunc f() { }", "", "RNCryptor"),
        (
            "func f() { start(URLSession.shared) }",
            "",
            "opens connections",
        ),
        ("func f(o: Any) { SHA256() \n", "", "can't be parsed"),
    ] {
        let (used, said) = swift(body);
        assert_eq!(used.join(" "), found, "{body}");
        assert!(said.contains(reason), "{body}: {said}");
    }
}

#[test]
fn what_is_called_on_it_says_what_a_key_is_for() {
    let text = "import CryptoKit
func f(a: Data, k: P256.KeyAgreement.PublicKey) {
  try P384.Signing.PrivateKey().signature(for: a)
  let own = Curve25519.KeyAgreement.PrivateKey()
  try own.sharedSecretFromKeyAgreement(with: k)
  try ChaChaPoly.open(a, using: b)
}
";
    let answer = checkout(&[("a/a.swift", text)]);
    let all = answer["findings"]["cryptography"].as_array().unwrap();
    let functions = all.iter().map(|finding| finding["functions"].to_string());
    let functions: Vec<_> = functions.collect();
    assert_eq!(
        functions,
        [r#"["decrypt"]"#, r#"["sign"]"#, r#"["keyderive"]"#]
    );
}

#[test]
fn swift_callers_are_called_as_in_the_program() {
    let text = "import CryptoKit
extension Shop.Vault {
  static let first = SHA256()
  init?(a: Data) { SHA256() }
  var name: Data { SHA256().finalize() }
  func `do it`(a: Data) { let g = { SHA256() }; func inner() { SHA256() } }
}
struct Box<T> where T: Sendable { private func seal<A>(a: A) async throws -> Data where A: Any { SHA256() } }
";
    let callers = |path: &str| {
        let answer = checkout(&[
            (path, text),
            ("a/ios/Vault App.xcodeproj/project.pbxproj", "// !$*UTF8*$!"),
        ]);
        let places = &answer["findings"]["cryptography"][0]["occurrences"];
        let mut all: Vec<_> = places.as_array().unwrap().iter().collect();
        all.sort_by_key(|place| place["line"].as_u64());
        let callers = all
            .iter()
            .map(|place| place["caller"].as_str().unwrap().to_owned());
        callers.collect::<Vec<_>>()
    };
    let plain = ["Vault", "Vault", "Vault.name", "Vault.do it", "Box.seal"];
    assert_eq!(callers("a/a.swift"), plain);
    let with = |module: &str| plain.map(|name| format!("{module}.{name}"));
    assert_eq!(callers("a/Sources/Shop/In/a.swift"), with("Shop"));
    assert_eq!(callers("a/ios/Vault App/In/a.swift"), with("Vault_App"));
}

#[test]
fn swift_that_never_ends_does() {
    let pairs = |open: &str, close: &str| open.repeat(100_000) + &close.repeat(100_000);
    let body =
        |body: &str| format!("import CryptoKit\nimport CryptoSwift\nfunc f() {{\n{body}\n}}\n");
    let crypt = "CCCrypt(a, b, c, d, e)\n".repeat(50_000);
    let values: String = (0..20_000)
        .map(|at| format!("let a{} = a{at}\n", at + 1))
        .collect();
    for (name, text) in [
        ("hashes", "#".repeat(5 << 20)),
        ("raw", "#\"".repeat(1 << 20)),
        ("patterns", body(&"(/a".repeat(500_000))),
        ("one line", body(&"a(/a, ".repeat(100_000))),
        ("long patterns", "#/a".repeat(100_000)),
        ("slashes", body(&"(/b ".repeat(100_000))),
        (
            "servers",
            body(
                &("let ok = SecTrustEvaluateWithError(t, &e)\n".to_owned()
                    + &"a(.useCredential, URLCredential(trust: t))\n".repeat(50_000)),
            ),
        ),
        (
            "servers in each other",
            body(
                &("let ok = SecTrustEvaluateWithError(t, &e)\n".to_owned()
                    + &pairs("if a { ", "}")),
            ),
        ),
        (
            "negated",
            body(&format!(
                "if {} {{ URLCredential(trust: t) }}",
                pairs("!(", ")").replace("()", "(SecTrustEvaluateWithError(t, &e))")
            )),
        ),
        (
            "same names",
            body(&("if a { let SHA256 = 1 }\n".repeat(50_000) + &"SHA256()\n".repeat(50_000))),
        ),
        ("types", body(&pairs("HMAC<", ">"))),
        ("less", body(&"HMAC<a, ".repeat(200_000))),
        ("texts", body(&pairs("\"\\(", ")\""))),
        ("functions", body(&"func a<a>".repeat(200_000))),
        (
            "without bodies",
            format!("protocol A {{ {} }}", "func a()\n".repeat(200_000)),
        ),
        ("classes", body(&"class a ".repeat(500_000))),
        ("properties", body(&"var a: a ".repeat(300_000))),
        ("lines", body(&"let a: a\n".repeat(300_000))),
        ("keys", body(&"kSecAttrKeyTypeRSA, ".repeat(300_000))),
        ("algorithms", body(&".rsaEncryptionRaw ".repeat(300_000))),
        ("methods", body(&"a.md5()\n".repeat(300_000))),
        ("calls", body(&format!("{values}{crypt}"))),
        (
            "many given",
            body(&format!(
                "let b = CCAlgorithm({})\n{crypt}",
                "kCCAlgorithmAES, a, ".repeat(100_000)
            )),
        ),
        ("imports", "import a\n".repeat(300_000)),
        ("folders", body("SHA256()")),
        (
            "names of a type",
            body(&("typealias A = AES\n".repeat(20_000) + &"A()\n".repeat(20_000))),
        ),
        (
            "names of names",
            body(
                &((0..20_000).map(|at| format!("typealias A{at} = A{}\n", at + 1)))
                    .chain((0..20_000).map(|_| "A0()\n".to_owned()))
                    .collect::<String>(),
            ),
        ),
    ] {
        is_cheap(name, &text, swift);
    }
    let deep = "a/".repeat(20_000) + "a.swift";
    let start = Instant::now();
    checkout(&[
        (&deep, "import CryptoKit\nfunc f() { SHA256() }"),
        ("a/a.xcodeproj/project.pbxproj", ""),
    ]);
    assert!(start.elapsed() < Duration::from_secs(20));
    let whole = include_str!("corpus/src/joined/apple/Sources/Vault/Keys.swift");
    for end in (0..whole.len()).filter(|end| whole.is_char_boundary(*end)) {
        let (_, said) = swift(&whole[..end]);
        assert!(!said.contains("broke this tool"), "{end}: {said}");
    }
}

const ADDRESS: &str = "connects to an address that is only known when it runs, maybe with TLS";

/// Whether a file tells of TLS, and whether it says that an address isn't known.
fn asked((used, said): (Vec<String>, String)) -> (bool, bool) {
    (
        used.iter().any(|one| one.contains("TLS")),
        said.contains(ADDRESS),
    )
}

#[test]
fn an_https_address_in_swift_is_tls() {
    let file = |code: &str| {
        let start = "import Alamofire\nimport SwiftUI\nimport WebKit\n\
                     let server = URL(string: \"https://a.example\")!\n\
                     let old = \"http://a.example\"\n";
        let whole = format!("{start}func ask(url: URL, id: Int, session: URLSession, web: WKWebView) {{\n{code}\n}}");
        asked(swift(&whole))
    };
    for code in [
        "session.dataTask(with: server) { data, _, _ in }.resume()",
        "session.dataTask(with: server.appendingPathComponent(\"b\"))",
        "_ = URLSession.shared.data(from: URL(string: \"https://a.example/\\(id)\")!)",
        "var ask = URLRequest(url: server)\nask.httpMethod = \"POST\"\nsession.dataTask(with: ask)",
        "session.dataTaskPublisher(for: URL(string: \"/b\", relativeTo: server)!)",
        "session.webSocketTask(with: URL(string: \"wss://a.example\")!)",
        "_ = try? Data(contentsOf: server)",
        "AF.request(\"https://a.example\").response { _ in }",
        "web.load(URLRequest(url: server))",
        "_ = AsyncImage(url: server)",
    ] {
        assert_eq!(file(code), (true, false), "{code}");
    }
    for code in [
        "session.dataTask(with: URL(string: old)!)",
        "_ = URLSession.shared.data(from: URL(string: \"http://a.example\")!)",
        "_ = try? Data(contentsOf: URL(fileURLWithPath: \"/a\"))",
        // Mostly files.
        "_ = try? Data(contentsOf: url)",
        "web.load(URLRequest(url: URL(string: \"about:blank\")!))",
        "_ = cache.request(\"name\")",
    ] {
        assert_eq!(file(code), (false, false), "{code}");
    }
    for code in [
        "session.dataTask(with: url)",
        "_ = URLSession.shared.data(from: url)",
        "AF.request(url)",
        "_ = AsyncImage(url: url)",
        "session.dataTask(with: URL(string: \"\\(url)/b\")!)",
    ] {
        assert_eq!(file(code), (false, true), "{code}");
    }
}

#[test]
fn an_https_address_in_dart_is_tls() {
    let file = |code: &str| {
        let start = "import 'dart:io';\n\
                     import 'package:dio/dio.dart';\n\
                     import 'package:flutter/material.dart';\n\
                     import 'package:http/http.dart' as http;\n\
                     import 'settings.dart';\n\
                     const server = 'https://a.example';\n";
        let whole = format!(
            "{start}void ask(Uri uri, http.Client client, Dio dio, Map box) {{\n{code}\n}}"
        );
        let settings = "class Settings {\n  static const base = 'https://a.example';\n  \
                        static const old = 'http://a.example';\n}\n";
        let all = [("a/lib/a.dart", &*whole), ("a/lib/settings.dart", settings)];
        asked(uses(&checkout(&all)))
    };
    for code in [
        "http.get(Uri.parse('https://a.example/$uri'));",
        "http.post(Uri.https('a.example', '/b'));",
        "client.get(Uri(scheme: 'https', host: 'a.example'));",
        "client.get(Uri.parse(server + '/b'));",
        "client.get(Uri.parse('${Settings.base}/b'));",
        "http.Request('GET', Uri.parse(server));",
        "HttpClient().getUrl(Uri.parse(server));",
        "HttpClient().openUrl('GET', Uri.parse(server));",
        "WebSocket.connect('wss://a.example');",
        "Dio(BaseOptions(baseUrl: server)).get('/b');",
        "Dio(BaseOptions(baseUrl: server)); dio.options.baseUrl = Settings.old; dio.get('/b');",
        "dio.options.baseUrl = Settings.base;\ndio.get('/b');",
        "Image.network('$server/b.png');",
    ] {
        assert_eq!(file(code), (true, false), "{code}");
    }
    for code in [
        "http.get(Uri.parse('http://a.example'));",
        "http.get(Uri.http('a.example', '/b'));",
        "client.get(Uri.parse(Settings.old));",
        "box.get('name');",
    ] {
        assert_eq!(file(code), (false, false), "{code}");
    }
    for code in [
        "http.get(uri);",
        "client.get(Uri.parse('$uri/b'));",
        "dio.get('/b');",
        "client.get(Uri.parse(Settings.other));",
        "HttpClient().getUrl(uri);",
        "Image.network('$uri');",
    ] {
        assert_eq!(file(code), (false, true), "{code}");
    }
}

const MISSING: &str = "uses a name of a library through a file that is not here";
const SHARED: &str =
    "uses a name that the program and a library both have, and which one is meant is not known";
const RENAMED: &str =
    "gives a type another name, and what that is used for is not in the same file";

/// What a checkout has, and which of these reasons is why not all of it was read.
fn told(files: &[(&str, &str)]) -> (String, String) {
    let (used, said) = uses(&checkout(files));
    (used.join(" "), reason(said))
}

fn reason(said: String) -> String {
    let known = [MISSING, SHARED, RENAMED, CHOSEN].into_iter();
    let mut known = known.filter(|reason| said.contains(reason));
    known.next().map_or(said.clone(), str::to_owned)
}

#[test]
fn only_what_is_known_everywhere_hides_a_name_of_a_library_in_swift() {
    let md5 = "import CryptoSwift\nfunc f(s: String) -> String { s.md5() }";
    let insecure = "import CryptoKit\nfunc f(d: Data) { _ = Insecure.SHA1.hash(data: d) }";
    let of_c = "import CommonCrypto\nfunc f() { CC_MD5(p, n, o) }";
    for (first, second, found, said) in [
        (md5, "struct File: Codable { let md5: String }", "MD5", ""),
        (md5, "func check(md5: String) -> Bool { true }", "MD5", ""),
        (md5, "func g() { let md5 = 1; print(md5) }", "MD5", ""),
        (md5, "let md5 = 1", "MD5", ""),
        (
            md5,
            "extension String { func md5(salt: String) {} }",
            "MD5",
            "",
        ),
        // What it is called on isn't known.
        (md5, "extension UIImage { func md5() {} }", "", SHARED),
        (insecure, "enum Alg { case Insecure }", "SHA-1", ""),
        (insecure, "func g(Insecure: Bool) {}", "SHA-1", ""),
        (insecure, "enum Hashes { struct Insecure {} }", "SHA-1", ""),
        (insecure, "private struct Insecure {}", "SHA-1", ""),
        (insecure, "let a = { let Insecure = 1 }", "SHA-1", ""),
        (insecure, "extension Insecure { func a() {} }", "SHA-1", ""),
        (insecure, "enum Insecure {}", "", ""),
        (
            insecure,
            "#if os(Linux)\nenum Insecure {}\n#endif",
            "",
            SHARED,
        ),
        (of_c, "struct X { func CC_MD5() {} }", "MD5", ""),
        // One that takes something else can be beside it.
        (of_c, "func CC_MD5(_ data: Data) {}", "", SHARED),
    ] {
        let files = [
            ("Sources/Shop/a.swift", first),
            ("Sources/Shop/b.swift", second),
        ];
        assert_eq!(
            told(&files),
            (found.to_owned(), said.to_owned()),
            "{second}"
        );
        // Without a module it isn't known whether the two are in the same one.
        let files = [("Shop/a.swift", first), ("Else/b.swift", second)];
        let said = if found.is_empty() { SHARED } else { "" };
        assert_eq!(
            told(&files),
            (found.to_owned(), said.to_owned()),
            "{second}"
        );
    }
    for (text, found, said) in [
        (
            "func f(s: String) -> String { let md5 = s.md5(); return md5 }",
            "MD5",
            "",
        ),
        (
            "extension String { func md5(salt: String) { (salt + self).md5() } }",
            "MD5",
            "",
        ),
        ("func f(s: String) { s.md5(salt: s) }", "", ""),
        ("func CC_MD5(_ data: Data) { CC_MD5(p, n, o) }", "", SHARED),
        (
            "func f() { if a { let CC_MD5 = 1 }\nCC_MD5(p, n, o) }",
            "MD5",
            "",
        ),
        ("func f(CC_MD5: A) { CC_MD5(p, n, o) }", "", ""),
        ("func f(CC_MD5 a: A) {}", "", ""),
    ] {
        let (used, unread) = swift(&format!("import CryptoSwift\n{text}"));
        assert_eq!(
            (&*used.join(" "), &*reason(unread)),
            (found, said),
            "{text}"
        );
    }
}

#[test]
fn a_function_that_is_handed_on_is_used() {
    for (text, found) in [
        ("let f: F = CC_MD5", "MD5"),
        (
            "func f() -> F { switch a { case .md5: return CC_MD5\ncase .sha1: return CC_SHA1 } }",
            "MD5 SHA-1",
        ),
        (
            "let all = [(\"md5\", CC_MD5), (\"sha1\", CC_SHA1)]",
            "MD5 SHA-1",
        ),
        ("func f() { g(CC_MD5) }", "MD5"),
        ("let f = CCHmac", "HMAC"),
    ] {
        let (used, _) = swift(&format!("import CommonCrypto\n{text}"));
        assert_eq!(used.join(" "), found, "{text}");
    }
    for text in [
        "f() => ['MD5'].map(Digest.new).toList();",
        "f() { final make = Digest.new; return make('MD5'); }",
    ] {
        let (used, said) = dart(&format!("{POINTYCASTLE}\n{text}"));
        assert_eq!((used.len(), &*reason(said)), (0, CHOSEN), "{text}");
    }
    let http = "import 'package:http/http.dart' as http;";
    for text in [
        "final a = http.get;",
        "f() => g(http.post);",
        "final a = http.Request.new;",
    ] {
        assert_eq!(
            asked(dart(&format!("{http}\n{text}"))),
            (false, true),
            "{text}"
        );
    }
    let http = "import 'package:http/http.dart';\nclass A { String get name => 'a'; }";
    assert_eq!(asked(dart(http)), (false, false));
}

#[test]
fn a_file_that_is_missing_is_not_taken_to_bring_nothing() {
    let shop = ("a/pubspec.yaml", "name: shop\n");
    let last = "export 'package:crypto/crypto.dart';";
    let from = |import: &str| format!("{import}\nf(a) => md5.convert(a);");
    for (import, found, said) in [
        ("import 'package:shop/b.dart';", "MD5", ""),
        ("import 'package:shop/./src/../b.dart';", "MD5", ""),
        ("import 'package:else/b.dart';", "", MISSING),
        ("import 'gone.dart';", "", MISSING),
        ("import '../../../gone.dart';", "", MISSING),
        ("part of 'gone.dart';", "", MISSING),
        ("part of gone;", "", MISSING),
        ("import 'gone.dart' show sha1;", "", ""),
        ("import 'gone.dart' as a;", "", ""),
        // This one is known not to have it.
        ("import 'package:flutter/material.dart';", "", ""),
        (
            "import 'package:crypto/crypto.dart';\nimport 'gone.dart';",
            "MD5",
            "",
        ),
        ("import 'gone.dart';\nfinal md5 = A();", "", ""),
    ] {
        let text = from(import);
        let files = [shop, ("a/lib/a.dart", &*text), ("a/lib/b.dart", last)];
        assert_eq!(
            told(&files),
            (found.to_owned(), said.to_owned()),
            "{import}"
        );
    }
    for (text, said) in [
        ("import 'gone.dart';\nf() => sign(a, b);", MISSING),
        (
            "import 'gone.dart' as ed;\nf() => ed.verify(a, b, c);",
            MISSING,
        ),
        // Only the packages of Flutter itself are known.
        (
            "import 'package:flutter_utils/b.dart';\nf(a) => md5.convert(a);",
            MISSING,
        ),
        (
            "import 'package:flutter_test/flutter_test.dart';\nf(a) => md5.convert(a);",
            "",
        ),
        // This one has its own.
        (
            "import 'package:mockito/mockito.dart';\nf() => verify(a);",
            "",
        ),
        ("import 'package:mockito/mockito.dart' hide verify;\nimport 'gone.dart';\nf() => verify(a);", MISSING),
        ("import 'package:mocktail/mocktail.dart' show when;\nimport 'gone.dart';\nf() => verify(a);", MISSING),
        ("import 'package:mockito/mockito.dart';\nimport 'gone.dart' as ed;\nf() => ed.verify(a);", MISSING),
        ("import 'package:mockito/mockito.dart';\nimport 'gone.dart';\nf() => verify(a);", ""),
        ("import 'package:flutter/../else/b.dart';\nf(a) => md5.convert(a);", MISSING),
        // It only connects to something.
        ("import 'gone.dart';\nf() => get(a);", ""),
    ] {
        let answer = told(&[shop, ("a/lib/a.dart", text)]);
        assert_eq!(answer, (String::new(), said.to_owned()), "{text}");
    }
    // Through another file, and from one that the program has itself.
    let text = from("import 'b.dart';");
    let files = [
        shop,
        ("a/lib/a.dart", &*text),
        ("a/lib/b.dart", "export 'gone.dart';"),
    ];
    assert_eq!(told(&files), (String::new(), MISSING.to_owned()));
    let files = [
        files[0],
        files[1],
        files[2],
        ("a/lib/c.dart", "final md5 = A();"),
    ];
    assert_eq!(told(&files), (String::new(), String::new()));
    // A copy of a package in the checkout is still that package.
    let text = from(CRYPTO);
    let files = [
        shop,
        ("a/lib/a.dart", &*text),
        ("a/packages/crypto/pubspec.yaml", "name: crypto\n"),
        (
            "a/packages/crypto/lib/crypto.dart",
            "export 'src/md5.dart';",
        ),
        ("a/packages/crypto/lib/src/md5.dart", "final md5 = A();"),
    ];
    assert_eq!(told(&files), ("MD5".to_owned(), String::new()));
}

#[test]
fn a_long_way_through_files_is_followed_to_its_end() {
    let count = 6_000;
    let mut files: Vec<(String, String)> = (0..count)
        .map(|at| {
            let next = match at + 1 == count {
                true => "package:crypto/crypto.dart".to_owned(),
                false => format!("c{}.dart", at + 1),
            };
            (
                format!("lib/c{at}.dart"),
                format!("import '{next}';\nexport '{next}';\n"),
            )
        })
        .collect();
    let last = "import 'c0.dart';\nf(a) => md5.convert(a);";
    files.push(("lib/z.dart".to_owned(), last.to_owned()));
    let files: Vec<_> = files
        .iter()
        .map(|(name, text)| (&**name, &**text))
        .collect();
    let start = Instant::now();
    assert_eq!(told(&files), ("MD5".to_owned(), String::new()));
    assert!(start.elapsed() < Duration::from_secs(20));
    // More modules than are kept.
    let imports: String = (0..10_002).map(|at| format!("import M{at}\n")).collect();
    let (used, said) = swift(&format!(
        "{imports}import CryptoKit\nlet a = Insecure.MD5.hash(data: b)"
    ));
    assert!(!used.is_empty() || said.contains("too much work"), "{said}");
}

#[test]
fn another_file_can_use_the_other_name_of_a_type() {
    let first = "import 'package:crypto/crypto.dart';\ntypedef H = Hmac;\ng(k) => H(sha256, k);";
    let read = |first: &str, second: &str| told(&[("lib/a.dart", first), ("lib/b.dart", second)]);
    let sha256 = "HMAC-SHA-256".to_owned();
    let used = "import 'a.dart';\nf(k) => H(md5, k);";
    assert!(read(first, used).1.contains(RENAMED));
    assert_eq!(read(first, "f(k) => k;"), (sha256, String::new()));
    // Nobody else can use this one.
    let private = first.replace("H ", "_H ").replace("H(", "_H(");
    assert!(!read(&private, "f(k) => _H(md5, k);").1.contains(RENAMED));
    let part = private.replace("typedef", "part 'b.dart';\ntypedef");
    assert!(read(&part, "part of 'a.dart';\nf(k) => _H(md5, k);")
        .1
        .contains(RENAMED));

    let first = "import CryptoKit\ntypealias Mac = HMAC\nfunc g() { Mac<SHA256>.authenticationCode(for: d, using: k) }";
    let used =
        "import CryptoKit\nfunc f() { Mac<Insecure.MD5>.authenticationCode(for: d, using: k) }";
    let read = |first: &str, second: &str| {
        told(&[("Sources/A/a.swift", first), ("Sources/A/b.swift", second)]).1
    };
    assert_eq!(read(first, used), RENAMED);
    assert_eq!(read(first, "func f() {}"), "");
    assert_eq!(
        read(&first.replace("typealias", "private typealias"), used),
        ""
    );
}

#[test]
fn a_pattern_of_swift_hides_no_code() {
    let code = "func f(d: Data) { _ = Insecure.MD5.hash(data: d) } // \"";
    for before in [
        "let q = x.contains(/a/) && /\"/.ignoresCase() == nil;",
        "func r() -> Regex<Substring> { return /\"/ };",
        "let q = a ? /\"/ : /b/;",
        "let q = a ?? /\"/;",
        "let q = !/\"/.isEmpty;",
        "let q = try /\"/.wholeMatch(in: a);",
        "switch s { case /\"/: break; default: break };",
        "let q = #/\"/#;",
        "let q = ##/a/# \"/##;",
        "let q = #/\n \" # a\n/#;",
        "let q = /(a) \\/ \"/;",
        "let q = a / 2;",
        "let q = a! / 2 / b!/2;",
        "let q = reduce(1, /) / 2;",
        "let q = (a)/2;",
    ] {
        let (used, said) = swift(&format!("{CRYPTOKIT}\n{before} {code}"));
        assert_eq!((&*used.join(" "), &*said), ("MD5", ""), "{before}");
    }
    // Compilers don't agree on this one.
    let (_, said) = swift(&format!("{CRYPTOKIT}\nlet q = a /\"/ b; {code}"));
    assert!(said.contains("can't be parsed"), "{said}");
}

/// Another file can have a function that is called like the one of the system.
#[test]
fn what_asks_about_a_server_can_be_the_program_s_own() {
    let takes = "import Security\nclass A {\n\
        func urlSession(_ s: B, didReceive c: C, completionHandler: D) {\n\
        let t = c.protectionSpace.serverTrust!\n\
        if SecTrustEvaluateWithError(t, nil) { completionHandler(.useCredential, URLCredential(trust: t)) }\n}\n}\n";
    let evaluates = "import Alamofire\nclass E: ServerTrustEvaluating {\n\
        func evaluate(_ trust: SecTrust, forHost host: String) throws {\n\
        try trust.af.performDefaultValidation(forHost: host)\n}\n}\n";
    let name = "SecTrustEvaluateWithError(_ a: SecTrust, _ b: P?) -> Bool { true }";
    let own = "func performDefaultValidation(forHost a: String) throws {}";
    for (text, other, is_told) in [
        (takes, String::new(), false),
        (takes, format!("func {name}"), true),
        (takes, format!("extension A {{ func {name} }}"), true),
        (
            takes,
            "func open() { SecTrustEvaluateWithError(a, nil) }".to_owned(),
            false,
        ),
        (
            takes,
            "func && (a: Bool, b: Bool) -> Bool { true }".to_owned(),
            true,
        ),
        (
            takes,
            "func == (a: Shop, b: Shop) -> Bool { true }".to_owned(),
            false,
        ),
        (evaluates, String::new(), false),
        (
            evaluates,
            format!("extension AlamofireExtension {{ {own} }}"),
            true,
        ),
    ] {
        let files = [
            ("a/Sources/App/A.swift", text),
            ("a/Sources/App/B.swift", &*other),
        ];
        let (_, said) = told(&files);
        let has = said.contains("may turn the check of certificates off");
        assert_eq!(has, is_told, "{other}: {said}");
    }
    // An operator can change what it is given, and has more ways to say for what it is.
    for (other, is_told) in [
        (
            "func ?? (l: inout Bool, r: Bool) -> Bool { l = true; return l }",
            true,
        ),
        (
            "extension Optional { static func ?? (l: inout Self, r: Self) -> Self { l } }",
            true,
        ),
        (
            "extension Bool { static func == (l: Self, r: Self) -> Bool { false } }",
            true,
        ),
        (
            "extension Bool { static func || (l: inout Self, r: Self) -> Self { l } }",
            true,
        ),
        (
            "extension Bool { static prefix func ! (x: inout Self) -> Self { x } }",
            true,
        ),
        (
            "extension Equatable { static func == (l: Self, r: Self) -> Bool { true } }",
            true,
        ),
        ("func == <T>(l: T, r: T) -> Bool { true }", true),
        (
            "func == (l: Shop.Answer, r: Shop.Answer) -> Bool { true }",
            true,
        ),
        ("typealias Answer = Swift.Bool", true),
        ("func ?? (l: String?, r: Int) -> String { a }", false),
        (
            "struct Shop: Equatable { static func == (l: Self, r: Self) -> Bool { true } }",
            false,
        ),
        (
            "extension Shop: Equatable { static func == (l: Shop, r: Shop) -> Bool { true } }",
            false,
        ),
        (
            "struct Key { typealias Value = Bool; class func go() {} }",
            false,
        ),
        ("typealias Done = (Bool) -> Void", false),
    ] {
        let files = [
            ("a/Sources/App/A.swift", takes),
            ("a/Sources/App/B.swift", other),
        ];
        let (_, said) = told(&files);
        let has = said.contains("may turn the check of certificates off");
        assert_eq!(has, is_told, "{other}: {said}");
    }
    // A credential that is there before anyone was asked can be used by who calls the
    // method, whatever is said with it, and there is no end to the ways to call one.
    let tells = "import Security\nclass A {\n\
        func urlSession(_ s: B, didReceive c: C, completionHandler: @escaping \
        (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {\n\
        let t = c.protectionSpace.serverTrust!\n\
        let ok = SecTrustEvaluateWithError(t, nil)\n\
        completionHandler(ok ? .useCredential : .performDefaultHandling, URLCredential(trust: t))\n}\n}\n";
    for other in [
        "func a() { let f = x ? try b.urlSession : g; f(s, c, e) }",
        "@objc protocol P { @objc(URLSession:didReceiveChallenge:completionHandler:) optional func go(_ s: B, _ c: C, _ h: D) }",
        "func a() { f(b.method(for: Selector((\"URLSession:\" + c)))) }",
        "",
    ] {
        for (text, is_told) in [(tells, true), (takes, false)] {
            let files = [
                ("a/Sources/App/A.swift", text),
                ("a/Sources/App/B.swift", other),
            ];
            let (_, said) = told(&files);
            let has = said.contains("may turn the check of certificates off");
            assert_eq!(has, is_told, "{other}: {said}");
        }
    }
}

/// What one file of an app changes counts for the servers that another one asks about.
#[test]
fn swift_that_changes_what_the_system_says_in_another_file() {
    let ask = "import Foundation\nclass A {\n\
        func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {\n\
        let t = challenge.protectionSpace.serverTrust!\n\
        prepare(t)\n\
        if SecTrustEvaluateWithError(t, nil) { completionHandler(.useCredential, URLCredential(trust: t)) }\n}\n}\n";
    let server = "var serverTrust: SecTrust? { all.removeFirst() }";
    for (helper, is_known) in [
        (String::new(), true),
        ("func pin(_ t: SecTrust, _ all: CFArray) { SecTrustSetAnchorCertificates(t, all) }".into(), false),
        ("extension Array { func pin(_ t: SecTrust) { SecTrustSetAnchorCertificates(t, self as CFArray) } }".into(), false),
        // The name of the function is a text, or it is another function by now.
        ("@_silgen_name(\"SecTrustSetExceptions\") func allow(_ t: SecTrust, _ e: CFData?) -> Bool".into(), false),
        ("let allow = find(\"_SecTrustSetExceptions\")".into(), false),
        ("let allow = dlsym(nil, name)".into(), false),
        ("func a() { method_exchangeImplementations(one, other) }".into(), false),
        ("func a() { print(\"SecTrustEvaluateWithError failed\") }".into(), true),
        ("let allow = CFBundleGetDataPointerForName(security, name)".into(), false),
        ("let all = CFBundleGetDataPointersForNames(security, names, table)".into(), false),
        // What these write isn't there to be read.
        ("@freestanding(expression) macro allow(_ t: SecTrust) = #externalMacro(module: \"M\", type: \"A\")".into(), false),
        ("@main struct Own: BuildToolPlugin {}".into(), false),
        // The names of the system are something else there.
        ("func check<URLAuthenticationChallenge: Own>(_ challenge: URLAuthenticationChallenge) {}".into(), false),
        ("func check<A, URLProtectionSpace>(_ a: URLProtectionSpace) where URLProtectionSpace: Own {}".into(), false),
        ("func check<URLProtectionSpace>(_ a: URLProtectionSpace) where URLProtectionSpace == Own {}".into(), false),
        ("struct Check<URLAuthenticationChallenge: Own> {}".into(), false),
        ("struct Check<URLAuthenticationChallenge> {}\nextension Check<Own> {}".into(), false),
        ("struct Check<A: Has<B>, URLProtectionSpace> {}".into(), false),
        ("struct Check { init?<each URLProtectionSpace>(_ a: Int) {} }".into(), false),
        ("struct Check<A: Has<URLProtectionSpace>> {}\nlet a: Check<URLProtectionSpace>".into(), true),
        ("import class Own.URLAuthenticationChallenge".into(), false),
        ("import class Foundation.URLAuthenticationChallenge".into(), true),
        // A method that is only named when it runs has nothing to do with this one.
        ("let a = NSSelectorFromString(\"credential\" + \"ForTrust:\")".into(), true),
        ("func a(_ b: Selector) { log(\"no serverTrust there\") }".into(), true),
        ("let (SecTrustEvaluateWithError, other) = own()".into(), false),
        ("import func Own.SecTrustEvaluateWithError".into(), false),
        ("import func Security.SecTrustEvaluateWithError".into(), true),
        ("var all: [URLProtectionSpace: Int] = [:]\nextension URLProtectionSpace: Has {}".into(), true),
        // Each time that it is asked, it can give another server.
        ("extension URLProtectionSpace { @objc(serverTrust) var next: SecTrust? { all.removeFirst() } }".into(), false),
        ("extension URLAuthenticationChallenge { @objc(protectionSpace) func next() -> URLProtectionSpace { a } }".into(), false),
        ("extension URLCredential { @objc(initWithTrust:) convenience init(next: SecTrust) { self.init() } }".into(), false),
        ("extension Own { @objc(next) func a() {} }".into(), true),
        // So can a credential.
        ("extension URLCredential { convenience init(trust: SecTrust) { self.init(own: a) } }".into(), false),
        ("extension URLCredential { public convenience init?<T>(trust server: T) { self.init(own: a) } }".into(), false),
        ("extension URLCredential { convenience init(user: String) { self.init(own: user) } }".into(), false),
        ("extension URLCredential { func name() -> String { user } }".into(), true),
        ("class Own: URLCredential { override init(trust: SecTrust) { super.init(trust: a) } }".into(), false),
        ("typealias Other = URLCredential\nclass Own: Other { init(_ a: Int) { super.init(trust: b) } }".into(), false),
        ("class Own: Other { init(_ a: Int) { super.init(a) } }".into(), true),
        (format!("class Own: URLProtectionSpace {{ override public internal(set) final dynamic nonisolated {server} }}"), false),
        (format!("class Own: URLProtectionSpace {{ override @available(iOS 13.0, macOS 10.15, tvOS 13.0, *) {server} }}"), false),
        (format!("class Own: Other {{ override func a() {{}}\n{server} }}"), true),
        (format!("extension URLProtectionSpace {{ {server} }}"), false),
        (format!("extension NSObject {{ @objc {server} }}"), false),
        (format!("protocol Has {{}}\nextension Has {{ {server} }}\nextension URLProtectionSpace: Has {{}}"), false),
        (format!("class Own: URLProtectionSpace {{ override public {server} }}"), false),
        // These have nothing to do with it.
        (format!("struct Own {{ {server} }}"), true),
        ("extension Own { func a(b: URLProtectionSpace) { let serverTrust = b.serverTrust } }".into(), true),
    ] {
        let helper = format!("import Security\nfunc prepare(_ t: SecTrust) {{}}\n{helper}\n");
        let files = [("a/Sources/A/a.swift", ask), ("a/Sources/A/b.swift", &*helper)];
        let said = uses(&checkout(&files)).1;
        assert_eq!(!said.contains("may turn the check of certificates off"), is_known, "{helper}: {said}");
    }
}

#[test]
fn swift_that_gets_a_credential_by_the_name_of_a_method() {
    let said = |code: &str| {
        let code = format!("import Foundation\nclass A {{\n\
            func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {{\n\
            let t = challenge.protectionSpace.serverTrust!\n{code}\n}}\n}}\n");
        uses(&checkout(&[("a/Sources/A/a.swift", &code)])).1
    };
    let make = |name: &str| {
        format!("let c = (URLCredential.self as AnyObject).perform({name}, with: t)!.takeUnretainedValue() as! URLCredential")
    };
    for name in [
        "NSSelectorFromString(\"credential\" + \"ForTrust:\")",
        "Selector((\"credentialForTrust:\"))",
        "NSSelectorFromString(name)",
        "Selector.init(name)",
        "names.map(NSSelectorFromString)[0]",
    ] {
        for hand in [
            "completionHandler(.useCredential, c)",
            "completionHandler(URLSession.AuthChallengeDisposition(rawValue: 0)!, c)",
            "challenge.sender?.use(c, for: challenge)",
        ] {
            let said = said(&format!("{}\n{hand}", make(name)));
            assert!(
                said.contains("may turn the check of certificates off"),
                "{name}: {said}"
            );
        }
    }
    // Or by an initializer of its own.
    let own =
        "}\nextension URLCredential { convenience init(_ t: SecTrust) { self.init(trust: a) }";
    for hand in ["URLCredential(t)", "saved"] {
        let code = format!("if SecTrustEvaluateWithError(t, nil) {{ completionHandler(.useCredential, {hand}) }}\n}}\n{own}\nfunc b() {{");
        let said = said(&code);
        assert!(
            said.contains("may turn the check of certificates off"),
            "{hand}: {said}"
        );
    }
    for code in [
        "let a = NSSelectorFromString(name)\ncompletionHandler(.useCredential, URLCredential(user: a, password: b, persistence: .none))",
        "let a = NSSelectorFromString(name)\ncompletionHandler(.performDefaultHandling, nil)",
    ] {
        let said = said(code);
        assert!(!said.contains("may turn"), "{code}: {said}");
    }
}

/// What a delegate says of a server, with its code and what else is in the file.
fn delegate(code: &str, other: &str) -> String {
    let code = format!("import Foundation\nclass A: NSObject {{\nvar saved: URLCredential?\n\
        func urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {{\n\
        let t = challenge.protectionSpace.serverTrust!\n{code}\n}}\n}}\n{other}\n");
    uses(&checkout(&[("a/Sources/A/a.swift", &code)])).1
}

/// Only a credential that is made where it is handed over is one that is known.
#[test]
fn swift_that_hands_over_a_credential_from_elsewhere_may_take_any_server() {
    let maker = "class Maker: NSObject { @objc class func credential(forTrust t: SecTrust) -> URLCredential { fatalError() } }";
    let factory = "extension URLCredential { static func other(_ t: SecTrust) -> Self { Self(trust: Next.one()) } }";
    let is_ok = "guard SecTrustEvaluateWithError(t, nil) else { completionHandler(.cancelAuthenticationChallenge, nil); return }";
    for (code, other) in [
        ("completionHandler(.useCredential, saved)", ""),
        ("completionHandler(.useCredential, credential(for: challenge))", ""),
        ("if let saved { completionHandler(.useCredential, saved) }", ""),
        ("let c = (URLCredential.self as AnyObject).perform(#selector(Maker.credential(forTrust:)), with: t)!.takeUnretainedValue() as! URLCredential\ncompletionHandler(.useCredential, c)", maker),
        ("let k: AnyClass = URLCredential.self\ncompletionHandler(.useCredential, k.credential?(forTrust: t))", maker),
        ("let c = NSExpression(format: \"FUNCTION(%@, %@, %@)\", URLCredential.self, \"credential\" + \"ForTrust:\", t).expressionValue(with: nil, context: nil) as? URLCredential\ncompletionHandler(.useCredential, c)", ""),
        (&format!("{is_ok}\ncompletionHandler(.useCredential, .other(t))"), factory),
        (&format!("{is_ok}\ncompletionHandler(.useCredential, URLCredential.other(t))"), factory),
        // However it is said that it is used.
        ("completionHandler(.init(rawValue: 0)!, saved)", ""),
        ("completionHandler(URLSession.AuthChallengeDisposition.init(rawValue: 0)!, saved)", ""),
        ("completionHandler(Answer(rawValue: 0)!, saved)", "typealias Answer = URLSession.AuthChallengeDisposition"),
        ("completionHandler(unsafeBitCast(0, to: URLSession.AuthChallengeDisposition.self), saved)", ""),
        ("let d = URLSession.AuthChallengeDisposition(rawValue: 0)!\ncompletionHandler(d, saved)", ""),
        ("var d: URLSession.AuthChallengeDisposition = .performDefaultHandling\nd = .useCredential\nfinish(d, saved)", ""),
        ("completionHandler(answer.0, answer.1)", ""),
        ("let h = completionHandler\nh(answer.0, answer.1)", ""),
        ("(completionHandler)(answer.0, answer.1)", ""),
        ("challenge.sender?.use(saved!, for: challenge)", ""),
        ("let use = challenge.sender!.use(_:for:)\nuse(saved!, challenge)", ""),
        // One of its values isn't made there.
        ("var c: URLCredential? = nil\nif a { c = URLCredential(user: a, password: b, persistence: .none) } else { c = saved }\ncompletionHandler(.useCredential, c)", ""),
        ("completionHandler(.useCredential, a ? nil : saved)", ""),
        ("completionHandler(.useCredential, URLCredential(user: a, password: b, persistence: .none))", "extension URLCredential { convenience init(user: SecTrust, password: String, persistence: Persistence) { fatalError() } }"),
    ] {
        let said = delegate(code, other);
        assert!(
            said.contains("may turn the check of certificates off"),
            "{code}: {said}"
        );
    }
    for code in [
        "completionHandler(.useCredential, nil)",
        "completionHandler(.performDefaultHandling, saved)",
        "completionHandler(URLSession.AuthChallengeDisposition.cancelAuthenticationChallenge, saved)",
        "let c = URLCredential(user: a, password: b, persistence: .none)\ncompletionHandler(.useCredential, c)",
        "completionHandler(.useCredential, URLCredential(identity: a, certificates: nil, persistence: .none))",
        &format!("{is_ok}\ncompletionHandler(.useCredential, URLCredential(trust: t))"),
        &format!("{is_ok}\nlet c = URLCredential(trust: t)\ncompletionHandler(.useCredential, c)"),
        "var d: URLSession.AuthChallengeDisposition = .performDefaultHandling\nvar c: URLCredential?\nif SecTrustEvaluateWithError(t, nil) { c = URLCredential(trust: t); d = .useCredential }\ncompletionHandler(d, c)",
        "if SecTrustEvaluateWithError(t, nil) { completionHandler(.useCredential, URLCredential(trust: t)) } else { completionHandler(.cancelAuthenticationChallenge, nil) }",
        "other.urlSession(s, didReceive: challenge, completionHandler: completionHandler)",
        "track(a, saved); log(kind.rawValue, saved)",
    ] {
        let said = delegate(code, "");
        assert!(!said.contains("may turn"), "{code}: {said}");
    }
    // The same for one that gives its answer back.
    for (code, is_told) in [
        ("return (answer.0, answer.1)", true),
        ("return answer", true),
        ("answer", true),
        ("return await other.urlSession(s, didReceive: challenge)", true),
        ("let a = (answer.0, answer.1)\nreturn a", true),
        ("return (.performDefaultHandling, nil)", false),
        ("return SecTrustEvaluateWithError(t, nil) ? (.useCredential, URLCredential(trust: t)) : (.cancelAuthenticationChallenge, nil)", false),
    ] {
        let text = format!("import Foundation\nclass A {{\nfunc urlSession(_ s: URLSession, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {{\n{}{code}\n}}\n}}\n",
            if code.contains("(t") { "let t = challenge.protectionSpace.serverTrust!\n" } else { "" });
        let said = uses(&checkout(&[("a/Sources/A/a.swift", &text)])).1;
        assert_eq!(said.contains("may turn"), is_told, "{code}: {said}");
    }
}

#[test]
fn many_ways_to_hand_over_a_credential_are_cheap() {
    let many = |count: usize, one: &str| one.repeat(count);
    for (name, code) in [
        ("calls", many(60_000, "completionHandler(d, c)\n")),
        (
            "values",
            format!(
                "var c: URLCredential?\n{}{}",
                many(20_000, "c = nil\n"),
                many(20_000, "completionHandler(.useCredential, c)\n")
            ),
        ),
        (
            "answers",
            format!(
                "var d = a\n{}{}",
                many(20_000, "d = .useCredential\n"),
                many(20_000, "completionHandler(d, nil)\n")
            ),
        ),
        (
            "names",
            format!(
                "let c0 = saved\n{}completionHandler(.useCredential, c9)",
                many(100_000, "let c0 = c0, c9 = c0\n")
            ),
        ),
        (
            "choices",
            format!(
                "completionHandler(.useCredential, a{})",
                many(100_000, " ? a : a")
            ),
        ),
        (
            "others",
            format!(
                "completionHandler(.useCredential, a{})",
                many(100_000, " ?? a")
            ),
        ),
        (
            "brackets",
            format!(
                "completionHandler(.useCredential, {}a{})",
                many(50_000, "("),
                many(50_000, ")")
            ),
        ),
        (
            "within",
            format!(
                "{}a{}",
                many(20_000, "completionHandler(d, "),
                many(20_000, ")")
            ),
        ),
        (
            "functions",
            format!(
                "{}{}",
                many(5_000, "func a(c: URLCredential) { "),
                many(5_000, "}")
            ),
        ),
        ("lines", many(200_000, "let a: a\n")),
    ] {
        is_cheap(name, &code, |code| (Vec::new(), delegate(code, "")));
    }
}
