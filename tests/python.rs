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

#[test]
fn only_explicit_false_marks_a_hash_as_declared_non_security() {
    let answer = scan(
        "a.py",
        b"import hashlib
flag = False
hashlib.md5(b'', usedforsecurity=False)
hashlib.md5(b'', usedforsecurity=True)
hashlib.md5(b'', usedforsecurity=flag)
hashlib.md5()
hashlib.new('md5', **{'usedforsecurity': False})
hashlib.md5(usedforsecurity=False); hashlib.md5()
opts = {'name': 'md5', 'usedforsecurity': False}
hashlib.new(**opts)
hashlib.md5(**{'usedforsecurity': flag})
hashlib.md5(*{'usedforsecurity': False})
hashlib.md5(**{'usedforsecurity': False, 'usedforsecurity': True})
hashlib.md5(usedforsecurity=False).digest()
",
    );
    let md5 = findings(&answer)
        .iter()
        .find(|f| f["name"] == "MD5")
        .unwrap();
    let calls: Vec<_> = md5["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["evidence"] == "own-call")
        .collect();
    assert_eq!(calls.len(), 12, "{answer}");
    let mut marked = Vec::new();
    for place in calls {
        if let Some(flag) = place.get("usedforsecurity") {
            assert_eq!(flag, false);
            marked.push(place["line"].as_u64().unwrap());
        }
    }
    marked.sort_unstable();
    assert_eq!(marked, [3, 7, 8, 10, 14], "{answer}");
}

#[test]
fn hashlib_accepts_direct_builtin_dict_keywords() {
    let answer = scan(
        "digest.py",
        b"import hashlib
hashlib.md5(**dict(usedforsecurity=False))
hashlib.new(**dict(name='md5', usedforsecurity=False))
hashlib.new('md5', **dict(usedforsecurity=True))
hashlib.md5(**dict(usedforsecurity=flag))
hashlib.md5(**dict())
hashlib.new(**dict(name='md5'), **dict(usedforsecurity=False))
",
    );
    let md5 = findings(&answer)
        .iter()
        .find(|f| f["name"] == "MD5")
        .unwrap();
    let calls = md5["occurrences"].as_array().unwrap();
    let mut marked: Vec<_> = calls
        .iter()
        .filter(|p| p["usedforsecurity"] == false)
        .map(|p| p["line"].as_u64().unwrap())
        .collect();
    marked.sort_unstable();
    assert_eq!(marked, [2, 3, 7], "{answer}");
    assert_eq!(calls.len(), 6, "{answer}");
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
}

#[test]
fn hashlib_preserves_known_dict_results_of_other_calls() {
    let answer = scan(
        "digest.py",
        b"import hashlib
def d(): return {'name': 'sha256'}
def dict(**kwargs): return {}
hashlib.new(**d())
hashlib.md5(**dict(usedforsecurity=False))
",
    );
    assert_eq!(
        used(&answer),
        BTreeSet::from(["MD5", "SHA-256"]),
        "{answer}"
    );
    assert!(
        !findings(&answer)
            .iter()
            .any(|f| f.to_string().contains("usedforsecurity")),
        "{answer}"
    );
}

#[test]
fn hashlib_unknown_keyword_mappings_do_not_declare_intent() {
    for source in [
        "def dict(**kwargs): return runtime\nhashlib.md5(**dict(usedforsecurity=False))",
        "hashlib.md5(**dict(runtime, usedforsecurity=False))",
        "hashlib.md5(**options)",
        "hashlib.md5(**dict(**options))",
    ] {
        let code = format!("import hashlib\n{source}");
        let answer = scan("digest.py", code.as_bytes());
        assert!(used(&answer).contains("MD5"), "{answer}");
        assert!(
            !findings(&answer)
                .iter()
                .any(|f| f.to_string().contains("usedforsecurity")),
            "{answer}"
        );
        assert!(unread(&answer).contains("hashlib keyword"), "{answer}");
    }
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
    is(
        "from typing import cast\nfrom nacl import signing\nK = {b'a': signing.SigningKey}\n\
         def f(name):\n    kind = cast('Kind', K[name])\n    kind.generate()",
        &["Ed25519"],
    );
    // A stream cipher has no mode, also where another one could be chosen.
    is(
        "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\
         for a in (algorithms.ARC4, algorithms.SEED):\n    Cipher(a(k), modes.CBC(iv))",
        &["RC4", "SEED", "SEED-CBC"],
    );
}

#[test]
fn code_of_an_algorithm_is_known_by_its_numbers() {
    let prime = "0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74";
    for (program, name) in [
        (&*format!("P = {prime}\npow(2, x, P)"), "DH"),
        (
            "L = 2**252 + 27742317777372353535851937790883648493",
            "Ed25519",
        ),
        ("a = (a * 134775813 + 1) & 0xffffffff", "ZipCrypto"),
        ("a = 'OrpheanBeholderScryDoubt'", "bcrypt"),
        ("K = [0xd76aa478, 0xe8c7b756]", "MD5"),
    ] {
        let answer = scan("a.py", program.as_bytes());
        let names: Vec<_> = findings(&answer)
            .iter()
            .map(|one| text(&one["name"]))
            .collect();
        assert_eq!(names, [name], "{program}");
        // Nothing shows that anything uses it.
        assert!(used(&answer).is_empty(), "{answer}");
    }
}

#[test]
fn functions_of_c_libraries_mean_what_they_do_in_c() {
    let load = "import ctypes, ctypes.util\nl = ctypes.CDLL('libcrypto.so.3')\n";
    for (code, names) in [
        ("l.MD5(d, len(d), None)", &["MD5"][..]),
        ("l.EVP_EncryptInit_ex(c, l.EVP_aes_256_gcm(), None, k, i)", &["AES-GCM-256"]),
        ("l.SHA256.argtypes = [ctypes.c_char_p]\nl.SHA256.restype = None", &[]),
        ("run(l.SHA256)", &["SHA-256"]),
        ("getattr(l, 'SHA' + '1')(d)", &["SHA-1"]),
        ("ctypes.cdll.LoadLibrary(ctypes.util.find_library('crypto')).SHA1(d)", &["SHA-1"]),
        ("l.EVP_get_digestbyname('sha512')", &["SHA-512"]),
        ("l.EC_KEY_new_by_curve_name(415)", &["EC-P-256"]),
        ("l.RSA_generate_key_ex(r, ctypes.c_int(1024), e, None)", &["RSA-1024"]),
        ("ctypes.windll.bcrypt.BCryptOpenAlgorithmProvider(h, 'SHA256', None, 0)", &["SHA-256"]),
        ("import cffi\ncffi.FFI().dlopen('libsodium.so').crypto_generichash(o, 1, d)", &["BLAKE2b"]),
        ("l.OPENSSL_free(p)", &[]),
        (
            "N = {1: 'KEM_ntruprime_sntrup761'}\ndef f(n): getattr(l, 'OQS_' + N[n] + '_keypair')(p, s)",
            &["sntrup761"],
        ),
        (
            "def f(n):\n  p = f'nettle_umac{n}_'\n  set_key = getattr(l, p + 'set_key')\n  set_key(c, k)",
            &["UMAC"],
        ),
        ("l['MD5'](d)", &["MD5"]),
        ("f = l['SHA' + '1']\nf(d)", &["SHA-1"]),
        ("l.__getattr__('MD5')(d)", &["MD5"]),
        ("ctypes.cdll['libcrypto.so'].MD5(d)", &["MD5"]),
        ("from ctypes import *\nCDLL('libcrypto.so').MD5(d)", &["MD5"]),
        ("from ctypes import *\nm = cdll.LoadLibrary('a.so')\nm.EC_KEY_new_by_curve_name(c_int(415))", &["EC-P-256"]),
        ("from ctypes import *\nwindll.bcrypt.BCryptOpenAlgorithmProvider(h, c_wchar_p('MD5'), None, 0)", &["MD5"]),
        ("p = ctypes.CFUNCTYPE(ctypes.c_int)\nf = p(('MD5', l))\nf(d)", &["MD5"]),
        ("class A(ctypes.CDLL): pass\nA('libcrypto.so').MD5(d)", &["MD5"]),
        ("class A(ctypes.CDLL):\n  def MD5(self): pass\nA('a.so').MD5()", &[]),
        ("ctypes.LibraryLoader(ctypes.CDLL).LoadLibrary('libcrypto.so').MD5(d)", &["MD5"]),
        ("ctypes.LibraryLoader(ctypes.CDLL).crypto.MD5(d)", &["MD5"]),
        ("l.EVP_get_digestbyname(b'sha512')", &["SHA-512"]),
        // Of a project's own class, and of a library that has nothing to do with it.
        ("class A:\n  def MD5(self): pass\nA().MD5()", &[]),
        ("def f(n): getattr(ctypes.CDLL('libpng.so'), n)()", &[]),
    ] {
        is(&format!("{load}{code}"), names);
    }
    for (code, reason) in [
        ("l.EVP_get_digestbyname(n)", "chooses an algorithm when it runs"),
        ("l.EVP_PKEY_sign(c, s, n, d, m)", "chooses an algorithm when it runs"),
        ("def f(n): getattr(l, n)(d)", "whose names are only known when it runs"),
        ("def f(n): l[n](d)", "whose names are only known when it runs"),
        ("def f(n): ctypes.CFUNCTYPE(None)((n, l))(d)", "whose names are only known when it runs"),
        ("import cffi\nm = cffi.FFI().verify('#include <openssl/md5.h>')", "compiled by cffi"),
        ("import cffi\nf = cffi.FFI()\nf.set_source('_x', '#include <openssl/md5.h>')", "compiled by cffi"),
        ("l.EVP_get_digestbyname(b'something')", "chooses an algorithm when it runs"),
        (
            "def f(n):\n  for x in ('nettle', 'libnettle'):\n    m = ctypes.CDLL(ctypes.util.find_library(x))\n  getattr(m, n)()",
            "whose names are only known when it runs",
        ),
    ] {
        is_open(&format!("{load}{code}"), reason);
    }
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
    is(
        "import oqs\noqs.KeyEncapsulation('ML-KEM-768')",
        &["ML-KEM-768"],
    );
    is_open("import oqs\noqs.KeyEncapsulation('ML-KEM-999')", chosen);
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
        "# coding coding: utf-7\nx = 1 #+AAo-import hashlib+AAo-hashlib.md5()",
        "encoding that is not read",
    );
}

#[test]
fn names_are_found_however_they_are_written_or_made() {
    is("import hashlib\nhashlib.\u{ff4d}d5()", &["MD5"]);
    is("import \u{1d5c1}ashlib\n\u{1d5c1}ashlib.md5()", &["MD5"]);
    is("import ha\u{2e2}hlib as h\nh.md5()", &["MD5"]);
    is(
        "import hashlib\nglobals()['h'] = hashlib\nh.md5()",
        &["MD5"],
    );
    is("import hashlib as h\nglobals()['h'].md5()", &["MD5"]);
    is("import hashlib as h\nglobals().get('h').md5()", &["MD5"]);
    is("import hashlib\nvars(hashlib)['md5']()", &["MD5"]);
    is("import sys\nsys.modules['hashlib'].md5()", &["MD5"]);
    is(
        "import hashlib\nclass A:\n  @classmethod\n  def f(cls, n): return hashlib.new(n)\nA.f('md5')",
        &["MD5"],
    );
    // Who else gets the dictionary can't be told.
    let program = "import hashlib\nhashlib.__dict__['md5']()";
    is_open(program, "not known yet: __dict__");
    assert!(used(&scan("a.py", program.as_bytes())).contains("MD5"));
    let names = "names that it puts together";
    is_open("import hashlib\nglobals()[x].md5()", names);
    is_open("import hashlib\nf = globals()[x]\nf()", names);
    is_open("import sys\nsys.modules[x].md5()", names);
    is_open("import hashlib\nglobals()[x] = hashlib\nh.md5()", names);
    let runs = "code that it puts together";
    is_open("e = exec\ne(x)", runs);
    is_open("import builtins as b\nb.exec(x)", runs);
    is_open("from builtins import eval as e\ne(x)", runs);
    is_open("__builtins__.exec(x)", runs);
    is_open("map(exec, x)", runs);
    // These are no such functions.
    is("def exec(x): pass\nexec(x)", &[]);
    is("a.eval(x)", &[]);
}

#[test]
fn a_program_that_a_shell_starts_is_read() {
    let after = "import hashlib\nhashlib.md5()\n";
    for start in [
        "#!/usr/bin/env python3\n",
        "#!/bin/sh\n'''exec' /a/bin/python3 \"$0\" \"$@\"\n' '''\n",
        "#!/bin/sh\n\"\"\":\"\nexec python3 \"$0\"\n\"\"\"\n",
    ] {
        for name in ["tool", "tool.py", "dockerfile.py"] {
            let answer = scan(name, format!("{start}{after}").as_bytes());
            assert_eq!(used(&answer), BTreeSet::from(["MD5"]), "{name} {answer}");
            assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
        }
    }
}

#[test]
fn commands_are_read_as_in_a_script() {
    let run = "import subprocess, os, shlex, sys\n";
    for md5 in [
        "subprocess.run(['openssl', 'md5', 'x'])",
        "subprocess.run(['openssl', 'md5', x], check=True)",
        "subprocess.run(args=['/usr/bin/openssl', 'md5'])",
        "subprocess.run('openssl md5 x', shell=True)",
        "subprocess.run(['sh', '-c', 'cat x | openssl md5'])",
        "subprocess.run(['sudo', 'md5sum', x])",
        "subprocess.run(f'openssl md5 {x}', shell=True)",
        "subprocess.run('openssl md5 {}'.format(x), shell=True)",
        "subprocess.run('openssl md5 x'.split())",
        "subprocess.run(shlex.split('openssl md5 x'))",
        "subprocess.run(shlex.split(f'openssl md5 {x}'))",
        "c = ['openssl']\nc.append('md5')\nc.append(x)\nsubprocess.run(c)",
        "c = ['openssl']\nc += ['md5']\nsubprocess.run(c)",
        "c = ['openssl', 'md5']\nsubprocess.run(c + [x])",
        "c = ['openssl', *['md5', x]]\nsubprocess.run(c)",
        "c = ['openssl', 'md5']\nsubprocess.run(' '.join(c), shell=True)",
        "c = f'openssl md5 {x}'\nos.system(c)",
        "def f(c): subprocess.run(c)\nf(['openssl', 'md5'])",
        "def f():\n  c = 'md5sum ' + x\n  return subprocess.check_output(c, shell=True)",
        "TOOL = 'openssl'\nsubprocess.Popen([TOOL, 'md5'])",
        "from subprocess import check_output as c\nc('md5sum x', shell=True)",
        "run = os.system\nrun('md5sum x')",
        "os.popen('md5sum x').read()",
        "os.execvp('openssl', ['openssl', 'md5'])",
        "os.execlp('openssl', 'openssl', 'md5', x)",
        "os.execle('/bin/openssl', 'openssl', 'md5', os.environ)",
        "os.spawnlp(os.P_WAIT, 'md5sum', 'md5sum', x)",
        "os.spawnv(os.P_WAIT, '/bin/openssl', ['openssl', 'md5'])",
        "os.posix_spawn('/bin/openssl', ['openssl', 'md5'], os.environ)",
        "import asyncio\nasyncio.create_subprocess_exec('openssl', 'md5', x)",
        "import asyncio.subprocess as p\np.create_subprocess_shell('openssl md5')",
        "import pty\npty.spawn(['openssl', 'md5'])",
    ] {
        is(&format!("{run}{md5}"), &["MD5"]);
    }
    for md5 in [
        "c = ['openssl', 'md5'] if x else ['openssl', 'sha256']\nsubprocess.run(c)",
        "if x: c = 'openssl md5'\nelse: c = 'openssl sha256'\nos.system(c)",
        "for h in ['md5', 'sha256']: subprocess.run(['openssl', h])",
        "def f(h): subprocess.run(['openssl', 'dgst', '-' + h])\nf('md5')\nf('sha256')",
    ] {
        is(&format!("{run}{md5}"), &["MD5", "SHA-256"]);
    }
    is(
        &format!("{run}subprocess.run(['openssl', 'genrsa', '-out', x, '2048'])"),
        &["RSA-2048"],
    );
    for nothing in [
        "subprocess.run(['ls', '-l', x])",
        "subprocess.run(['ls', *x])",
        "os.system('ls')",
        "subprocess.PIPE",
        "os.path.join(a, b)\nself.system(x)",
        "import platform\nplatform.system()",
    ] {
        is(&format!("{run}{nothing}"), &[]);
    }
}

#[test]
fn commands_that_cannot_be_told_are_said() {
    let run = "import subprocess, os, shlex, sys\n";
    for program in [
        "subprocess.run(x)",
        "subprocess.run(*x)",
        "subprocess.run(**x)",
        "subprocess.run()",
        "subprocess.run([x, 'md5'])",
        "subprocess.run([])",
        "subprocess.run(['tool' + x])",
        "subprocess.run(['openssl', *x])",
        "subprocess.run(['openssl', 'md5'] + x)",
        "subprocess.run(x + ['md5'])",
        "c = ['openssl', 'md5']\nfrom tool import t\nt(c)\nsubprocess.run(c)",
        "c = ['openssl']\nc.extend(x)\nsubprocess.run(c)",
        "subprocess.run([sys.executable, '-m', x])",
        "subprocess.run(['sh'], input=x)",
        "subprocess.run(['sh', '-c', x])",
        "subprocess.run(['ls'], executable=x)",
        "subprocess.run('openssl %s' % x, shell=True)",
        "subprocess.run(shlex.split(x))",
        "def f(c): subprocess.run(c)",
        "class A(subprocess.Popen): pass\nA('x')",
        "map(os.system, x)",
        "os.popen(x)",
        "os.execvp(x, ['a'])",
        "os.execvp('openssl', x)",
        "os.execlp('openssl', *x)",
        "os.spawnlp(os.P_WAIT, x)",
    ] {
        is_open(&format!("{run}{program}"), "runs ");
    }
    // What is chosen for `openssl` is said by what reads its commands.
    for program in [
        "subprocess.run(['openssl', x])",
        "subprocess.run(['openssl', 'dgst', '-' + x])",
        "subprocess.run(f'openssl dgst -{x}', shell=True)",
        "subprocess.run(['openssl', 'dgst', md5_option])",
    ] {
        is_open(&format!("{run}{program}"), "cryptography");
    }
}

#[test]
fn a_connection_to_an_https_address_uses_tls() {
    let import = "import requests, httpx, aiohttp, urllib.request, urllib3, http.client\n";
    for program in [
        "requests.get('https://a.b/c')",
        "requests.post(url='https://a.b', data=x)",
        "requests.request('GET', 'https://a.b')",
        "requests.Session().get('https://a.b')",
        "s = requests.Session()\ns.put('https://a.b')",
        "with requests.Session() as s:\n  s.get('https://a.b')",
        "class A:\n  def __init__(self): self.s = requests.Session()\n  def f(self): self.s.get('https://a.b')",
        "def f(s: requests.Session): s.get('https://a.b')",
        "from requests import get as g\ng('HTTPS://a.b')",
        "requests.get(f'https://{x}/a')",
        "requests.get('https://a.b/' + x)",
        "requests.get('https://{}/a'.format(x))",
        "BASE = 'https://a.b'\nrequests.get(f'{BASE}/{x}')",
        "BASE = 'https://a.b'\nrequests.get(BASE + '/' + x)",
        "for u in ['https://a', 'https://b']: requests.get(u)",
        "def f(u): return requests.get(u)\nf('https://a.b')",
        "httpx.get('https://a.b')",
        "httpx.stream('GET', 'https://a.b')",
        "httpx.Client(base_url='https://a.b').get('/c')",
        "httpx.get(httpx.URL('https://a.b'))",
        "async def f():\n  async with httpx.AsyncClient() as c:\n    await c.get('https://a.b')",
        "async def f():\n  async with aiohttp.ClientSession() as c:\n    async with c.get('https://a.b') as r: pass",
        "aiohttp.ClientSession('https://a.b')",
        "urllib.request.urlopen('https://a.b').read()",
        "r = urllib.request.Request('https://a.b')\nurllib.request.urlopen(r)",
        "urllib.request.urlretrieve('https://a.b', x)",
        "urllib.request.build_opener().open('https://a.b')",
        "urllib3.PoolManager().request('GET', 'https://a.b')",
        "urllib3.HTTPSConnectionPool('a.b')",
        "http.client.HTTPSConnection('a.b')",
        "import websockets\nwebsockets.connect('wss://a.b')",
        "import xmlrpc.client\nxmlrpc.client.ServerProxy('https://a.b')",
    ] {
        is(&format!("{import}{program}"), &["TLS"]);
    }
    for program in [
        "requests.get('http://a.b/c')",
        "requests.get('http://a.b/' + x)",
        "httpx.Client().get('/c')",
        "aiohttp.ClientSession()",
        "requests.get('http://a.b').headers.get('x')",
        "requests.get('http://a.b').json()",
        "urllib.parse.urljoin(x, y)",
        "requests.Session()",
        "{}.get('https://a.b')",
        "import os\nos.environ.get('https://a.b')",
    ] {
        is(&format!("{import}{program}"), &[]);
    }
    for program in [
        "requests.get(x)",
        "requests.get(*x)",
        "requests.get(x + '/a')",
        "requests.get(f'{x}://a.b')",
        "requests.request('GET', x)",
        "requests.Session().get(x)",
        "map(requests.get, x)",
        "def f(u): requests.get(u)",
        "import os\nrequests.get(os.environ['U'])",
        "httpx.Client(base_url=x)",
        "urllib.request.urlopen(x)",
        "with aiohttp.ClientSession() as s: s.get(x)",
        "urllib3.PoolManager().request('GET', x)",
        "import treq\ntreq.get('https://a.b')",
        "import httplib2\nhttplib2.Http().request('https://a.b')",
        "def f(session): session.get('https://a.b')",
        "def f(s): s.post('https://a.b', json=x)",
    ] {
        is_open(&format!("{import}{program}"), "TLS");
    }
    // The library can be in the artifact too, and has its own calls then.
    let files = [
        (
            "app/main.py",
            "import requests\nrequests.get('https://a.b')",
        ),
        (
            "lib/python3.13/site-packages/requests/__init__.py",
            "from .api import get",
        ),
        (
            "lib/python3.13/site-packages/requests/api.py",
            "def get(url): pass",
        ),
    ];
    let files = files.map(|(name, text)| (name, text.as_bytes()));
    let answer = scan("a.zip", &zip(&files));
    let place = &findings(&answer)[0]["occurrences"][0];
    assert_eq!(place["location"], "a.zip!/app/main.py", "{answer}");
    assert_eq!(place["evidence"], "own-call", "{answer}");
}

#[test]
fn settings_for_other_programs_are_read() {
    let import = "import subprocess, os\n";
    for program in [
        "subprocess.run(['x'], env={'SSL_CIPHER_SUITE': 'TLS_AES_256_GCM_SHA384'})",
        "subprocess.run(['x'], env={**os.environ, 'SSL_CIPHER_SUITE': 'TLS_AES_256_GCM_SHA384'})",
        "subprocess.run('x', shell=True, env=dict(os.environ, SSL_CIPHER_SUITE='TLS_AES_256_GCM_SHA384'))",
        "e = os.environ.copy()\ne['SSL_CIPHER_SUITE'] = 'TLS_AES_256_GCM_SHA384'\nsubprocess.run(['x'], env=e)",
        "e = dict(os.environ)\ne.update(SSL_CIPHER_SUITE='TLS_AES_256_GCM_SHA384')\nsubprocess.run(['x'], env=e)",
        "e = {}\ne['SSL_CIPHER_SUITE'] = 'TLS_AES_256_GCM_SHA384'\nsubprocess.run(['x'], env=e)",
        "os.environ['SSL_CIPHER_SUITE'] = 'TLS_AES_256_GCM_SHA384'",
        "os.environ.update({'SSL_CIPHER_SUITE': 'TLS_AES_256_GCM_SHA384'})",
        "os.environ.setdefault('SSL_CIPHER_SUITE', 'TLS_AES_256_GCM_SHA384')",
        "os.putenv('SSL_CIPHER_SUITE', 'TLS_AES_256_GCM_SHA384')",
        "os.execve('/bin/x', ['x'], {'SSL_CIPHER_SUITE': 'TLS_AES_256_GCM_SHA384'})",
        "os.execle('/bin/x', 'x', {'SSL_CIPHER_SUITE': 'TLS_AES_256_GCM_SHA384'})",
        "os.spawnve(os.P_WAIT, '/bin/x', ['x'], {'SSL_CIPHER_SUITE': 'TLS_AES_256_GCM_SHA384'})",
        "os.posix_spawn('/bin/x', ['x'], {'SSL_CIPHER_SUITE': 'TLS_AES_256_GCM_SHA384'})",
    ] {
        let answer = scan("a.py", format!("{import}{program}").as_bytes());
        let used = used(&answer);
        assert!(used.contains("AES-GCM-256"), "{program} {answer}");
    }
    for nothing in [
        "subprocess.run(['x'], env=os.environ)",
        "subprocess.run(['x'], env=None)",
        "subprocess.run(['x'], env={'LANG': 'C', 'HOME': x})",
        "subprocess.run(['x'], env=dict(os.environ, LANG='C'))",
        "os.environ['LANG'] = 'C'",
        "os.environ['A'] = x",
    ] {
        is(&format!("{import}{nothing}"), &[]);
    }
    for program in [
        "subprocess.run(['x'], env=x)",
        "subprocess.run(['x'], env={**x})",
        "subprocess.run(['x'], env={x: 'a'})",
        "subprocess.run(['x'], env=dict(x))",
        "subprocess.run(['x'], env=os.environ | x)",
        "e = os.environ.copy()\ne.update(x)\nsubprocess.run(['x'], env=e)",
        "os.environ.update(x)",
        "os.environ[x] = 'a'",
        "os.execve('/bin/x', ['x'], x)",
        "def f(env): subprocess.run(['x'], env=env)",
    ] {
        is_open(&format!("{import}{program}"), "settings to other programs");
    }
}

#[test]
fn python_itself_can_be_in_the_artifact() {
    let own = "def run(*a, **k): pass\ndef system(a): pass\ndef split(a): pass\nclass partial: pass\ndef import_module(a): pass\n";
    let names = [
        "subprocess",
        "os",
        "shlex",
        "functools",
        "importlib/__init__",
    ];
    let names = names.map(|name| format!("usr/lib/python3.13/{name}.py"));
    let answer = |program: &str| {
        let mut files: Vec<_> = names
            .iter()
            .map(|name| (&name[..], own.as_bytes()))
            .collect();
        files.push(("app/main.py", program.as_bytes()));
        scan("a.zip", &zip(&files))
    };
    for program in [
        "import subprocess\nsubprocess.run(['openssl', 'md5'])",
        "import subprocess, shlex\nsubprocess.run(shlex.split('openssl md5'))",
        "import os\nos.system('openssl md5')",
        "import functools, hashlib\nfunctools.partial(hashlib.new, 'md5')()",
    ] {
        let answer = answer(program);
        assert_eq!(used(&answer), BTreeSet::from(["MD5"]), "{program} {answer}");
        assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    }
    let answer = answer("import importlib\nimportlib.import_module(x)");
    assert!(
        unread(&answer).contains("modules that it chooses"),
        "{answer}"
    );
    // One of the program's own is no part of Python.
    let files = [
        ("app/main.py", "import shlex\nshlex.run(x)"),
        ("app/shlex.py", "import hashlib\ndef run(a): hashlib.md5(a)"),
    ];
    let files = files.map(|(name, text)| (name, text.as_bytes()));
    assert_eq!(used(&scan("a.zip", &zip(&files))), BTreeSet::from(["MD5"]));
}

#[test]
fn a_command_has_the_place_of_its_call() {
    let program = "import os\n\ndef f():\n  os.system('''\n  ls\n  md5sum x\n  ''')\n";
    let answer = scan("a.py", program.as_bytes());
    let place = &findings(&answer)[0]["occurrences"][0];
    assert_eq!(place["line"], 4, "{answer}");
    assert_eq!(place["caller"], "a.f", "{answer}");
    let installed = scan("a.zip", &zip(&[("site-packages/a.py", program.as_bytes())]));
    let place = &findings(&installed)[0]["occurrences"][0];
    assert_eq!(place["evidence"], "dependency-call", "{installed}");
}

#[test]
fn what_is_changed_from_elsewhere_counts() {
    let class = "import hashlib\nclass C:\n  n = 'sha256'\n  def f(s): return hashlib.new(s.n)\n";
    let both = ["SHA-256", "MD5"];
    is(&format!("{class}c = C()\nc.n = 'md5'\nc.f()"), &both);
    is(&format!("{class}C.n = 'md5'\nC().f()"), &both);
    is(&format!("{class}setattr(C, 'n', 'md5')"), &both);
    is(&format!("{class}C().__dict__.update(n='md5')"), &both);
    is(&format!("{class}def g(c): c.n = 'md5'\ng(C())"), &both);
    is(&format!("{class}def g(c): c.n = 'md5'"), &both);
    is(
        &format!("{class}for a in 'nm': setattr(C(), a, 'md5')"),
        &both,
    );
    // Another class has nothing to do with it.
    is(
        &format!("{class}class D: pass\nD().n = 'md5'"),
        &["SHA-256"],
    );
    is(
        "import hashlib\nclass A: pass\na = A()\na.f = hashlib\na.f.md5()",
        &["MD5"],
    );
    is(
        "import hashlib\ndef g(a):\n  a.f = hashlib\n  a.f.md5()",
        &["MD5"],
    );
    let list = "import hashlib\nd = ['sha256']\n";
    let ask = "hashlib.new(d[0])";
    is(&format!("{list}def m(x): x[0] = 'md5'\nm(d)\n{ask}"), &both);
    is(&format!("{list}e = d\ne.append('md5')\n{ask}"), &both);
    is(&format!("{list}d[:] = ['md5']\n{ask}"), &both);
    is(
        &format!("{list}print(d, ', '.join(d))\n{ask}"),
        &["SHA-256"],
    );
    let table = "import hashlib\nd = {'a': 'sha256'}\n";
    is(
        &format!("{table}d.update(a='md5')\nhashlib.new(d['a'])"),
        &both,
    );
    let chosen = "chosen when it runs";
    is_open(&format!("{list}from os import mix\nmix(d)\n{ask}"), chosen);
    is_open(
        &format!("{list}from os import mix\nmix({{'d': d}})\n{ask}"),
        chosen,
    );
    is_open(&format!("{list}d.append(x)\n{ask}"), chosen);
}

#[test]
fn every_way_to_set_a_name_counts() {
    let name = "import hashlib\nn = 'sha256'\n";
    let chosen = "chosen when it runs";
    for pattern in [
        "n",
        "{'k': n}",
        "{**n}",
        "[1, *n]",
        "A(k=n)",
        "A(n) | n",
        "str() as n",
        "(1, (2, n))",
    ] {
        let program = format!("{name}match x:\n  case {pattern}: hashlib.new(n)");
        is_open(&program, chosen);
    }
    // A name with a dot is only compared with.
    is(
        &format!("{name}match x:\n  case a.n: hashlib.new(n)"),
        &["SHA-256"],
    );
    is_open(
        &format!("{name}try: pass\nexcept E as n: hashlib.new(n)"),
        chosen,
    );
    is(
        "import hashlib\ndef f():\n  n = 'sha256'\n  def g():\n    nonlocal n\n    n = 'md5'\n  g()\n  return hashlib.new(n)",
        &["SHA-256", "MD5"],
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
    let word = "hunter2-correct-horse";
    for program in [
        format!("import hashlib\nhashlib.new('{word}')"),
        format!("import hmac\nhmac.new(b'{word}', b'', '{word}')"),
        format!("import jwt\njwt.encode(p, '{word}', algorithm='{word}')"),
        format!("from passlib.context import CryptContext\nCryptContext(['{word}'])"),
        format!("import hashlib\ngetattr(hashlib, '{word}')()"),
        format!("import importlib\nimportlib.import_module('{word}')"),
        format!("from cryptography.fernet import Fernet\nFernet('{word}')"),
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

#[test]
fn a_key_derivation_of_its_own_is_known_by_its_name() {
    let start = "import hashlib, hmac\nfrom hashlib import sha256, pbkdf2_hmac\n\
         from cryptography.hazmat.primitives.kdf.hkdf import HKDF as Known\n\
         def mac(k, d): return hmac.new(k, d, sha256).digest()\n";
    for (program, expected) in [
        ("def hkdf(k): return mac(k, b'')", "hkdf 5 HKDF"),
        ("def hkdf_expand(k): return hmac.new(k, b'', sha256)", "hkdf_expand 5 HKDF"),
        // The hash is only known by who calls it.
        ("def hkdf_expand(k, h): return hmac.new(k, b'', h)", "hkdf_expand 5 HKDF"),
        ("def hkdf(k, h): return hashlib.new(h, k)", "hkdf 5 HKDF"),
        ("async def pbkdf2(k): return sha256(k)", "pbkdf2 5 PBKDF2"),
        // Once for all that is in it, and at the one that does it.
        (
            "class Hkdf:\n def hkdf_extract(self, k): return mac(k, b'')\n def b(self): pass",
            "Hkdf 5 HKDF",
        ),
        (
            "def hkdf(k): return hkdf_a(k)\ndef hkdf_a(k): return mac(k, b'')",
            "hkdf_a 6 HKDF",
        ),
        (
            "class HKDF:\n def a(self, k): return mac(k, b'')\nclass HkdfMore(HKDF):\n h = sha256()",
            "HKDF 5 HKDF",
        ),
        (
            "class Steps:\n def extract(self, k): return mac(k, b'')\n def expand(self): pass",
            "Steps 5 HKDF",
        ),
        (
            "def extract(k): return mac(k, b'')\ndef expand(k): return mac(k, b'')",
            "expand 6 HKDF",
        ),
        (
            "def scrypt(k): return pbkdf2_hmac('sha256', k, k, 1)",
            "scrypt 5 scrypt",
        ),
        (
            "def a(k): return mac(k, b'')\ndef b(k): return a(k)\ndef hkdf(k): return b(k)",
            "hkdf 7 HKDF",
        ),
        // A library does it.
        ("def pbkdf2(k): return pbkdf2_hmac('sha256', k, k, 1)", ""),
        ("def scrypt(k): return hashlib.scrypt(k, salt=sha256(k).digest())", ""),
        ("def hkdf(k): return Known(sha256(k), 32, None, None)", ""),
        ("class MyHkdf(Known):\n def a(self, k): return sha256(k)", ""),
        (
            "def ask(k): return pbkdf2_hmac('sha256', k, k, 1)\n\
             def check_a_pbkdf2(k): return ask(k) == sha256(k)",
            "",
        ),
        // Nothing takes a hash, or it isn't about doing it.
        ("def hkdf(k): return k", ""),
        ("def test_hkdf(k): return mac(k, b'')", ""),
        ("def extract(k): return sha256(k)\ndef expand(k): return sha256(k)", ""),
        ("def extract(k): return mac(k, b'')", ""),
        ("def aescrypt(k): return mac(k, b'')", ""),
    ] {
        let program = format!("{start}{program}\n");
        let answer = scan("a.py", program.as_bytes());
        let mut found = Vec::new();
        for finding in findings(&answer) {
            for place in finding["occurrences"].as_array().unwrap() {
                if text(&place["symbol"]).starts_with("the code of ") {
                    assert_eq!(place["evidence"], "library-name", "{program}");
                    let caller = text(&place["caller"]).trim_start_matches("a.");
                    let name = text(&finding["name"]);
                    found.push(format!("{caller} {} {name}", place["line"]));
                }
            }
        }
        assert_eq!(found.join(", "), expected, "{program}\n{answer}");
    }
}

#[test]
fn more_than_is_followed_is_cut_at_the_same_place_each_time() {
    let mut program = String::from("import hashlib\nclass A:\n def a(self): hashlib.new(self.b)\n");
    let names = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"];
    for number in 0..60 {
        program += &format!("class A{number}(A): pass\n");
        program += &format!("setattr(A{number}, k, '{}')\n", names[number / 10]);
        for value in 0..15 {
            program += &format!("setattr(A{number}, k, '{number} {value}')\n");
        }
    }
    let answer = scan("a.py", program.as_bytes());
    for _ in 0..20 {
        assert_eq!(scan("a.py", program.as_bytes()), answer);
    }
}

/// Modules that Python has under the same name.
const OWN: &str = "def md5(b=None):\n    return None\ndef new(*a):\n    return None\n\
    def create_default_context():\n    return None\ndef uuid3(*a):\n    return None\n\
    def run(*a):\n    return None\ndef system(a):\n    return None\n";

fn packed(name: &str, files: &[(&str, &str)]) -> Value {
    let files: Vec<_> = files
        .iter()
        .map(|(name, text)| (*name, text.as_bytes()))
        .collect();
    scan(name, &zip(&files))
}

const USES: [(&str, &str, &str); 7] = [
    ("hashlib", "import hashlib\nhashlib.md5(b'')", "MD5"),
    ("hashlib", "from hashlib import md5 as x\nx(b'')", "MD5"),
    ("hashlib", "__import__('hashlib').md5(b'')", "MD5"),
    (
        "hmac",
        "import hmac\nhmac.new(b'k', b'm', 'md5')",
        "HMAC-MD5",
    ),
    ("ssl", "import ssl\nssl.create_default_context()", "TLS"),
    (
        "uuid",
        "import uuid\nuuid.uuid3(uuid.NAMESPACE_DNS, 'a')",
        "MD5",
    ),
    (
        "subprocess",
        "import subprocess\nsubprocess.run(['openssl', 'dgst', '-md5', 'x'])",
        "MD5",
    ),
];

#[test]
fn what_is_installed_uses_the_modules_of_python() {
    for (module, program, name) in USES {
        let (file, folder) = (format!("{module}.py"), format!("{module}/__init__.py"));
        for own in [&file, &folder] {
            let inside = format!("{module}/m.py");
            for user in ["p/m.py", "m.py", &inside] {
                let answer = packed("p-1-py3-none-any.whl", &[(own, OWN), (user, program)]);
                assert!(
                    used(&answer).contains(name),
                    "{own} {user} {program}\n{answer}"
                );
                let site = "usr/lib/python3.12/site-packages/";
                let files = [
                    (format!("{site}{own}"), OWN),
                    (format!("{site}{user}"), program),
                ];
                let files = files.each_ref().map(|(name, text)| (name.as_str(), *text));
                let answer = packed("p.zip", &files);
                assert!(
                    used(&answer).contains(name),
                    "{own} {user} {program}\n{answer}"
                );
            }
        }
    }
    // Python has it before any program runs, and a folder without a file comes last.
    let os = "import os\nos.system('openssl dgst -md5 x')";
    let answer = packed("p.zip", &[("os.py", OWN), ("m.py", os)]);
    assert!(used(&answer).contains("MD5"), "{answer}");
    let answer = packed("p.zip", &[("hashlib/md5.py", OWN), ("m.py", USES[0].1)]);
    assert!(used(&answer).contains("MD5"), "{answer}");
}

#[test]
fn a_file_beside_the_program_can_be_meant() {
    for (module, program, _) in USES {
        for own in [format!("{module}.py"), format!("{module}/__init__.py")] {
            for (own, user) in [
                (own.clone(), "m.py"),
                (own.clone(), "src/p/m.py"),
                (format!("src/{own}"), "src/p/m.py"),
            ] {
                let answer = packed("p.zip", &[(&own, OWN), (user, program)]);
                let reason = format!("imports {module}, and whether");
                assert!(
                    unread(&answer).contains(&reason),
                    "{own} {user} {program}\n{answer}"
                );
                assert!(used(&answer).is_empty(), "{own} {user} {program}\n{answer}");
            }
        }
    }
}

#[test]
fn a_module_of_the_package_itself_is_its_own() {
    for name in ["p.whl", "p.zip"] {
        for (own, program) in [
            ("p/hashlib.py", "from . import hashlib\nhashlib.md5(b'')"),
            ("p/hashlib.py", "from .hashlib import md5\nmd5(b'')"),
            (
                "p/hmac/__init__.py",
                "from p.hmac import new\nnew(b'k', b'm', 'md5')",
            ),
        ] {
            let answer = packed(
                name,
                &[("p/__init__.py", ""), (own, OWN), ("p/m.py", program)],
            );
            assert!(used(&answer).is_empty(), "{own} {program}\n{answer}");
            assert_eq!(
                answer["detectors"][0]["state"], "covered",
                "{own} {program}\n{answer}"
            );
        }
    }
}

#[test]
fn python_wrapper_arguments_follow_callers() {
    for depth in [1, 2, 4, 8] {
        for (setup, select, first, second) in [
            ("", "hashlib.new(x)", "'sha1'", "'sha256'"),
            ("A = 'sha1'\nB = 'sha256'", "hashlib.new(x)", "A", "B"),
            ("from enum import Enum as Base\nclass Kind(Base):\n A = 'sha1'\n B = 'sha256'", "hashlib.new(x.value)", "Kind.A", "Kind.B"),
            ("import enum\nclass Kind(enum.StrEnum):\n A = 'sha1'\n B = 'sha256'", "hashlib.new(x)", "Kind.A", "Kind.B"),
            ("class Box:\n def __init__(self, n): self.kind = n", "hashlib.new(x.kind)", "Box('sha1')", "Box('sha256')"),
            ("from dataclasses import dataclass\n@dataclass\nclass Box:\n label: str\n kind: str", "hashlib.new(x.kind)", "Box('md5', 'sha1')", "Box(kind='sha256', label='md5')"),
            ("", "x()", "hashlib.sha1", "hashlib.sha256"),
        ] {
            let mut source = format!("import hashlib\n{setup}\ndef wrap0(x): return {select}\n");
            for n in 1..depth {
                source += &format!("def wrap{n}(x): return wrap{}(x)\n", n-1);
            }
            let n = depth-1;
            source += &format!("wrap{n}({first})\nwrap{n}({second})\n");
            is(&source, &["SHA-1", "SHA-256"]);
        }
    }
}

#[test]
fn python_wrapper_arguments_need_known_values() {
    for source in [
        "from enum import Enum\nclass Kind(Enum):\n A = 'sha1'\ndigest(Kind.A)",
        "from dataclasses import dataclass\n@dataclass\nclass Box:\n kind: str\n label: str\ndigest(Box('sha1', wrong='x').kind)",
        "class Kind:\n A = 'sha1'\ndigest(Kind.A.value)",
        "from enum import Enum\nclass Kind(Enum):\n A = setting()\ndigest(Kind.A.value)",
        "def dataclass(x): return x\n@dataclass\nclass Box:\n kind: str\ndigest(Box('sha1').kind)",
        "from dataclasses import dataclass\n@dataclass\nclass Box:\n kind: str\ndigest(Box(*args).kind)",
        "def relay(*args): return hashlib.new(*args)\nrelay('sha1')",
    ] {
        let source = format!("import hashlib\ndef digest(n): return hashlib.new(n)\n{source}");
        is_open(&source, "an algorithm is chosen when it runs");
        assert!(used(&scan("a.py", source.as_bytes())).is_empty(), "{source}");
    }
}

#[test]
fn python_wrapper_arguments_cross_modules() {
    let answer = packed("project.zip", &[
        ("types_here.py", "from enum import Enum\nfrom dataclasses import dataclass\nclass Kind(Enum):\n A = 'sha256'\n@dataclass\nclass Box:\n kind: str\n"),
        ("helper.py", "import hashlib\ndef digest(box): return hashlib.new(box.kind)\n"),
        ("main.py", "from types_here import Box, Kind\nfrom helper import digest as choose\nchoose(Box(kind=Kind.A.value))\n"),
    ]);
    assert_eq!(used(&answer), BTreeSet::from(["SHA-256"]), "{answer}");
}

#[test]
fn python_wrapper_string_enums_keep_string_operations() {
    for base in ["enum.StrEnum", "str, enum.Enum"] {
        for (value, expr) in [
            ("SHA256", "kind.lower()"),
            ("sha256", "kind.upper()"),
            (" sha256 ", "kind.strip()"),
            ("sha", "kind + '256'"),
            ("SHA256", "kind.value.lower()"),
        ] {
            let program=format!("import enum\nimport hashlib\nclass Kind({base}):\n A = '{value}'\ndef digest(kind):\n return hashlib.new({expr})\ndigest(Kind.A)\n");
            is(&program, &["SHA-256"]);
        }
    }
    is_open("import enum\nimport hashlib\nclass Kind(enum.Enum):\n A = 'sha256'\nhashlib.new(Kind.A.lower())", "an algorithm is chosen when it runs");
}
