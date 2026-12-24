//! Short Python programs, each with what has to be said of it. What is packed
//! in the shapes that Python is shipped in is in `corpus`.

#[allow(dead_code)] // Most of it is for other kinds of files.
mod made;

use made::zip;
use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path};

fn scan(name: &str, bytes: &[u8]) -> Value {
    let mut detector = Cryptography::new([]);
    walk::bytes(bytes, name, &mut [&mut detector], Limits::default())
}

fn findings(answer: &Value) -> &Vec<Value> {
    answer["findings"]["cryptography"].as_array().unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

/// Everything that is said to be used.
fn used(answer: &Value) -> BTreeSet<&str> {
    let all = findings(answer).iter().filter(|finding| {
        let places = finding["occurrences"].as_array().unwrap();
        places
            .iter()
            .any(|place| place["evidence"] != "library-name")
    });
    all.map(|finding| text(&finding["name"])).collect()
}

fn unread(answer: &Value) -> String {
    answer["detectors"][0]["parts"].to_string()
}

/// `names` is all that the program uses, and nothing is left open.
#[track_caller]
fn is(program: &str, names: &[&str]) {
    let answer = scan("a.py", program.as_bytes());
    assert_eq!(
        used(&answer),
        names.iter().copied().collect(),
        "{program}\n{answer}"
    );
    assert_eq!(
        answer["detectors"][0]["state"], "covered",
        "{program}\n{answer}"
    );
}

/// It is said that something isn't known, whatever else is found.
#[track_caller]
fn is_open(program: &str, reason: &str) {
    let answer = scan("a.py", program.as_bytes());
    assert!(unread(&answer).contains(reason), "{program}\n{answer}");
}

#[test]
fn names_are_followed_to_the_call() {
    is("import hashlib as h\nh.md5()", &["MD5"]);
    is("from hashlib import sha1 as f\nf()", &["SHA-1"]);
    is("from hashlib import *\nsha1()", &["SHA-1"]);
    is("import hashlib\nf = hashlib.md5\nf()", &["MD5"]);
    is("import hashlib\nN = 'md5'\nhashlib.new(N)", &["MD5"]);
    is("import hashlib\nhashlib.new('MD5'.lower())", &["MD5"]);
    is("import hashlib\nhashlib.new(f'sha{256}')", &["SHA-256"]);
    is(
        "import hashlib\nhashlib.new('sha' + str(256))",
        &["SHA-256"],
    );
    is("import hashlib\nhashlib.new('sha' 'ke_128')", &["SHAKE128"]);
    is("import hashlib\ngetattr(hashlib, 'md5')()", &["MD5"]);
    is("__import__('hashlib').md5()", &["MD5"]);
    is(
        "import importlib\nimportlib.import_module('hashlib').md5()",
        &["MD5"],
    );
    is(
        "import hashlib\nhashlib.new(name='md5', data=b'')",
        &["MD5"],
    );
    is(
        "import hashlib\nif (h := hashlib.md5()): h.update(b'')",
        &["MD5"],
    );
    is(
        "import hashlib\nx = [hashlib.new(n) for n in ('md5', 'sha1')]",
        &["MD5", "SHA-1"],
    );
    is(
        "import hashlib\nD = {'a': 'md5', 'b': 'sha1'}\nhashlib.new(D['a'])",
        &["MD5"],
    );
    is(
        "import hashlib\nD = {'a': 'md5'}\nhashlib.new(D.get(x, 'sha1'))",
        &["MD5", "SHA-1"],
    );
    is(
        "import hashlib\nfor k, v in {'a': 'md5'}.items(): hashlib.new(v)",
        &["MD5"],
    );
    is(
        "import hashlib\nfor n, k in ((1, 'md5'), (2, 'sha1')): hashlib.new(k)",
        &["MD5", "SHA-1"],
    );
    is(
        "import hashlib\nL = []\nL.append('md5')\nfor n in L: hashlib.new(n)",
        &["MD5"],
    );
    is(
        "import hashlib\nD = {}\nD['a'] = 'md5'\nhashlib.new(D['a'])",
        &["MD5"],
    );
    is(
        "import hashlib\ndef f(n): hashlib.new(n)\nf('md5')\nf('sha1')",
        &["MD5", "SHA-1"],
    );
    is(
        "import hashlib\ndef f(n='md5'): hashlib.new(n)\nf()",
        &["MD5"],
    );
    is(
        "import hashlib\ndef f(): return 'md5'\nhashlib.new(f())",
        &["MD5"],
    );
    is(
        "from functools import partial\nimport hashlib\nf = partial(hashlib.new, 'md5')\nf()",
        &["MD5"],
    );
    is("import hashlib\nx = map(hashlib.md5, y)", &["MD5"]);
    is(
        "import hashlib\nclass A:\n  n = 'md5'\n  def f(self): hashlib.new(self.n)\nclass B(A):\n  n = 'sha1'",
        &["MD5", "SHA-1"],
    );
    is(
        "import hashlib\nclass A:\n  def __init__(self, n): self.n = n\n  def f(self): hashlib.new(self.n)\nA('md5')",
        &["MD5"],
    );
    is(
        "import hashlib\nmatch x:\n  case 1: hashlib.md5()\n  case _: hashlib.sha1()",
        &["MD5", "SHA-1"],
    );
    is(
        "import hashlib\ntry:\n  hashlib.md5()\nexcept* E:\n  pass",
        &["MD5"],
    );
    is(
        "import hashlib\nasync def f():\n  async with a: await g(hashlib.md5())",
        &["MD5"],
    );
    is(
        "import hashlib\nx = f'{hashlib.md5(b\"\").hexdigest()!r:>{10}}'",
        &["MD5"],
    );
    is(
        "import hashlib\ntype A = int\ndef f[T](x: T) -> T: hashlib.md5()",
        &["MD5"],
    );
    is(
        "# coding: latin-1\nimport hashlib\nhashlib.md5(); x = 'ab'",
        &["MD5"],
    );
}

#[test]
fn libraries_are_known_by_what_they_do() {
    let primitives = "from cryptography.hazmat.primitives";
    is(
        &format!("{primitives}.ciphers import Cipher, algorithms as a, modes\nCipher(a.AES(k), modes.GCM(n))"),
        &["AES", "AES-GCM"],
    );
    is(
        &format!("{primitives}.asymmetric import rsa\nrsa.generate_private_key(65537, 1024)"),
        &["RSA-1024"],
    );
    is("from cryptography.hazmat.primitives.asymmetric import mlkem\nmlkem.MLKEM768PrivateKey.generate()", &["ML-KEM-768"]);
    is(
        "from Cryptodome.Cipher import AES\nAES.new(k, AES.MODE_ECB)",
        &["AES-ECB"],
    );
    is("from Crypto.Hash import SHA256\nSHA256.new()", &["SHA-256"]);
    is(
        "from Crypto.PublicKey import RSA\nRSA.generate(2048)",
        &["RSA-2048"],
    );
    is("from Crypto.Signature import DSS\nfrom Crypto.PublicKey import ECC\nDSS.new(ECC.generate(curve='P-256'), 'fips-186-3')", &["EC-P-256", "ECDSA"]);
    is("import jwt\njwt.encode(p, k)", &["HMAC-SHA-256"]);
    is(
        "import jwt\njwt.decode(t, k, algorithms=['RS256', 'HS512'])",
        &["RSASSA-PKCS1", "SHA-256", "HMAC-SHA-512"],
    );
    is(
        "from jose import jwt\njwt.encode(c, k, algorithm='HS384')",
        &["HMAC-SHA-384"],
    );
    is(
        "from passlib.context import CryptContext\nCryptContext(schemes=['bcrypt', 'md5_crypt'])",
        &["bcrypt", "MD5"],
    );
    is(
        "from passlib.hash import pbkdf2_sha256\npbkdf2_sha256.hash('x')",
        &["PBKDF2", "HMAC-SHA-256"],
    );
    is(
        "from nacl.public import Box\nBox(a, b)",
        &["X25519", "XSalsa20-Poly1305"],
    );
    is(
        "from nacl.signing import SigningKey\nSigningKey.generate()",
        &["Ed25519"],
    );
    is("import paramiko\nparamiko.SSHClient()", &["SSH"]);
    is(
        "import uuid\nuuid.uuid5(uuid.NAMESPACE_DNS, 'a')",
        &["SHA-1"],
    );
    is("import ssl\nssl.create_default_context()", &["TLS"]);
}

#[test]
fn what_cannot_be_told_is_said() {
    let chosen = "an algorithm is chosen when it runs";
    is_open("import hashlib, os\nhashlib.new(os.environ['H'])", chosen);
    is_open("import hashlib, sys\nhashlib.new(sys.argv[1])", chosen);
    is_open("import hashlib\ndef f(n): hashlib.new(n)", chosen);
    is_open("import hashlib\ndef f(n='md5'): hashlib.new(n)", chosen);
    is_open(
        "import hashlib\n@a.command()\ndef f(n='md5'): hashlib.new(n)\nf()",
        chosen,
    );
    is_open(
        "import hashlib\ndef f(n='md5'): hashlib.new(n)\nf()\ng(f)",
        chosen,
    );
    is_open(
        "import hashlib\nclass A:\n  def f(self, n): hashlib.new(n)\nA().f('md5')\nb().f(c)",
        chosen,
    );
    is_open("import hashlib\ngetattr(hashlib, x)()", chosen);
    is_open("import hashlib\nD = {}\nhashlib.new(D[x])", chosen);
    is_open("import hashlib\nf(hashlib.new)", chosen);
    is_open(
        "from Crypto.Cipher import AES\nAES.new(k, m)",
        "mode is chosen when it runs",
    );
    is_open(
        "import jwt\njwt.decode(t, k, algorithms=settings.X)",
        chosen,
    );
    is_open("import hashlib\nhashlib.new('sha9')", "not known: sha9");
    is_open("import hashlib\nhashlib.sha9()", "not known yet: sha9");
    is_open(
        "import oqs\noqs.KeyEncapsulation('ML-KEM-768')",
        "asks oqs for things",
    );
    is_open(
        "from mycompany_crypto import seal",
        "about cryptography by its name",
    );
    is_open("exec(x)", "code that it puts together");
    is_open(
        "eval('__import__(\"hashlib\").md5()')",
        "code that it puts together",
    );
    is_open(
        "import importlib\nimportlib.import_module(x)",
        "modules that it chooses",
    );
    is_open(
        "import ssl\nc = ssl.create_default_context()\nc.set_ciphers('RC4')",
        "which ciphers TLS may use",
    );
    is_open("import hashlib\nprint 'a'", "is not Python 3");
    is_open("import hashlib\n  x", "is not Python 3");
    is_open(
        "# coding: utf-7\nimport hashlib",
        "encoding that is not read",
    );
    is_open(
        "# coding: rot13\nvzcbeg unfuyvo",
        "encoding that is not read",
    );
    is_open(
        "import hashlib\nhashlib.\u{ff4d}d5()",
        "letters that Python takes for others",
    );
    is_open(
        "import \u{1d5c1}ashlib\n\u{1d5c1}ashlib.md5()",
        "letters that Python takes for others",
    );
}

#[test]
fn what_only_looks_like_it_is_not_reported() {
    for program in [
        "# hashlib.md5()",
        "'''import hashlib\nhashlib.md5()'''",
        "x = 'hashlib.md5()'",
        "def md5(x): return x\nmd5(1)",
        "class hashlib:\n  def md5(): pass\nhashlib.md5()",
        "import random\nrandom.random()",
        "import hashlib",
        "import hashlib\nhashlib.algorithms_available",
        "import secrets\nsecrets.token_hex()",
        "import hmac\nhmac.compare_digest(a, b)",
        "DES = 1\nprint(DES)",
        "",
    ] {
        is(program, &[]);
    }
}

#[test]
fn a_file_beside_it_is_taken_before_a_library() {
    let own = zip(&[
        ("app/main.py", b"import hashlib\nhashlib.md5()\n"),
        ("app/hashlib.py", b"def md5(): pass\n"),
    ]);
    assert_eq!(used(&scan("a.zip", &own)), BTreeSet::new());
    // This one is somewhere else, so it isn't what `import` finds.
    let other = zip(&[
        ("app/main.py", b"import hashlib\nhashlib.md5()\n"),
        ("other/deep/hashlib.py", b"def md5(): pass\n"),
    ]);
    assert_eq!(used(&scan("a.zip", &other)), BTreeSet::from(["MD5"]));
}

#[test]
fn a_compiled_file_is_only_known_by_its_source() {
    let source = b"import hashlib\nhashlib.md5()\n";
    let compiled = |kind: u32, field: &[u8; 8]| {
        let head = [&[0xf3, 0x0d, 0x0d, 0x0a][..], &kind.to_le_bytes(), field].concat();
        [&head[..], b"\xe3 and so on"].concat()
    };
    let state = |source: &[u8], compiled: &[u8]| {
        let bytes = zip(&[
            ("a.py", source),
            ("__pycache__/a.cpython-313.pyc", compiled),
        ]);
        let answer = scan("a.zip", &bytes);
        text(&answer["detectors"][0]["state"]).to_owned()
    };
    let mut length = [0; 8];
    length[4..].copy_from_slice(&(source.len() as u32).to_le_bytes());
    assert_eq!(state(source, &compiled(0, &length)), "covered");
    assert_eq!(state(b"x = 1\n", &compiled(0, &length)), "partial");
    // What Python 3.13 says is the digest of this source.
    let digest = DIGEST.to_le_bytes();
    assert_eq!(state(source, &compiled(3, &digest)), "covered");
    assert_eq!(state(source, &compiled(1, &digest)), "covered");
    assert_eq!(
        state(b"import hashlib\nhashlib.md4()\n", &compiled(3, &digest)),
        "partial"
    );
    assert_eq!(state(source, &compiled(7, &digest)), "partial");
    assert_eq!(state(source, b"\xf3\x0d\x0d\x0a"), "partial");
    assert_eq!(state(source, b""), "covered");
}

/// `importlib.util.source_hash(b"import hashlib\nhashlib.md5()\n")`
const DIGEST: u64 = 4504200828751505102;

#[test]
fn a_library_that_is_needed_and_not_there_is_named() {
    let metadata = "Metadata-Version: 2.1\nName: a\nRequires-Dist: PyJWT[crypto]>=2\n\
                    Requires-Dist: bcrypt; extra == 'x'\nRequires-Dist: requests\n\nRequires-Dist: rsa\n";
    let answer = scan(
        "a.whl",
        &zip(&[
            ("a.py", b"x = 1"),
            ("a-1.dist-info/METADATA", metadata.as_bytes()),
        ]),
    );
    let said = unread(&answer);
    assert!(
        said.contains("needs the cryptography library jwt"),
        "{said}"
    );
    for other in ["bcrypt", "requests", "rsa"] {
        assert!(!said.contains(other), "{said}");
    }
}

#[test]
fn a_secret_in_a_program_is_not_repeated() {
    let secret = "hunter2-correct-horse";
    for program in [
        format!("import hashlib\nhashlib.new('{secret}')"),
        format!("import hmac\nhmac.new(b'{secret}', b'', '{secret}')"),
        format!("import jwt\njwt.encode(p, '{secret}', algorithm='{secret}')"),
        format!("from passlib.context import CryptContext\nCryptContext(['{secret}'])"),
        format!("import hashlib\ngetattr(hashlib, '{secret}')()"),
        format!("import importlib\nimportlib.import_module('{secret}')"),
        format!("from cryptography.fernet import Fernet\nFernet('{secret}')"),
    ] {
        let answer = scan("a.py", program.as_bytes()).to_string();
        assert!(!answer.contains("hunter2"), "{program}\n{answer}");
    }
}

/// Each use by the names that source and wheel are matched by.
fn places(answer: &Value) -> BTreeSet<(String, String, u64)> {
    let mut all = BTreeSet::new();
    for finding in findings(answer) {
        for place in finding["occurrences"].as_array().unwrap() {
            let name = text(&finding["name"]).to_owned();
            let caller = text(&place["caller"]).to_owned();
            all.insert((name, caller, place["line"].as_u64().unwrap()));
        }
    }
    all
}

#[test]
fn a_wheel_is_matched_to_its_checkout() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let checkout = corpus.join("src/python/project");
    let mut detector = Cryptography::of_source([]);
    let source = walk::artifact(
        &checkout,
        "project",
        &mut [&mut detector],
        Limits::default(),
    );
    let wheel = std::fs::read(corpus.join("built/planted-1.0.0-py3-none-any.whl")).unwrap();
    let wheel = scan("planted.whl", &wheel);
    assert!(
        source.to_string().contains(r#""evidence":"source""#),
        "{source}"
    );
    let (source, wheel) = (places(&source), places(&wheel));
    let missing: Vec<_> = wheel.difference(&source).collect();
    assert!(missing.is_empty(), "{missing:?}");
    let left: Vec<_> = source.difference(&wheel).collect();
    assert!(!left.is_empty());
    for (name, caller, _) in left {
        assert_eq!(
            (&name[..], &caller[..]),
            ("SHA3-384", "test_planted.test_never")
        );
    }
}

#[test]
fn a_function_has_the_name_that_others_import_it_by() {
    let text: &[u8] = b"import hashlib\nclass A:\n  def f(self): hashlib.md5()\n";
    let caller = |files: &[(&str, &[u8])]| {
        let answer = scan("a.zip", &zip(files));
        text_of(&answer)
    };
    fn text_of(answer: &Value) -> String {
        places(answer).into_iter().next().unwrap().1
    }
    assert_eq!(caller(&[("a/b.py", text)]), "b.A.f");
    assert_eq!(
        caller(&[("src/a/__init__.py", b""), ("src/a/b.py", text)]),
        "a.b.A.f"
    );
    assert_eq!(caller(&[("src/a/__init__.py", text)]), "a.A.f");
    // A package without `__init__.py` is known by who imports it.
    let main: &[u8] = b"from a.b import A\n";
    assert_eq!(
        caller(&[("src/a/b.py", text), ("src/main.py", main)]),
        "a.b.A.f"
    );
}
