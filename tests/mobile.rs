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
