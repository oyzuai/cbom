//! PHP, Ruby, Perl and Lua: how names are followed, and files that are made to
//! fool this tool or to take up its time.

#[cfg(unix)]
mod limit;

use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;
use std::io::Write;
#[cfg(unix)]
use std::{fs, path::Path, process::Command, time::Instant};

fn scan(name: &str, bytes: &[u8]) -> Value {
    let mut detector = Cryptography::new([]);
    walk::bytes(bytes, name, &mut [&mut detector], Limits::default())
}

fn names(answer: &Value) -> Vec<&str> {
    let all = answer["findings"]["cryptography"].as_array().unwrap();
    all.iter()
        .map(|finding| finding["name"].as_str().unwrap())
        .collect()
}

fn state(answer: &Value) -> &str {
    answer["detectors"][0]["state"].as_str().unwrap()
}

fn unread(answer: &Value) -> String {
    answer["detectors"][0]["parts"].to_string()
}

/// Read to its end, with only these in it.
fn has(name: &str, text: &str, expected: &[&str]) {
    let answer = scan(name, text.as_bytes());
    assert_eq!(names(&answer), expected, "{text}: {}", unread(&answer));
    assert_eq!(state(&answer), "covered", "{text}: {}", unread(&answer));
}

/// This wasn't read or isn't known, and the answer says so.
fn says(name: &str, text: &str, reason: &str) {
    let answer = scan(name, text.as_bytes());
    assert_ne!(state(&answer), "covered", "{text}");
    assert!(
        unread(&answer).contains(reason),
        "{text}: {}",
        unread(&answer)
    );
}

const CHOSEN: &str = "an algorithm is chosen when it runs";

#[test]
fn php_is_read_as_php_reads_it() {
    let has = |text: &str, expected: &[&str]| has("a.php", &format!("<?php\n{text}"), expected);
    has("echo md5($a);", &["MD5"]);
    has("echo MD5($a);", &["MD5"]);
    has("namespace A; echo \\md5($a);", &["MD5"]);
    has("$h = 'sha' . '256'; hash($h, $a);", &["SHA-256"]);
    has("hash($b ? 'md5' : 'sha1', $a);", &["MD5", "SHA-1"]);
    has("$f = 'md5'; $f($a);", &["MD5"]);
    has("array_map('md5', $a);", &["MD5"]);
    has(
        "class A { const H = 'sha1'; function a($x) { return hash(self::H, $x); } }",
        &["SHA-1"],
    );
    has("$f = $b ? 'md5' : 'sha1'; $f($a);", &["MD5", "SHA-1"]);
    has(
        "class A { private function a($h) { return hash($h, 1); }
         function b() { $this->a('sha384'); $this->a('md5'); } }",
        &["MD5", "SHA-384"],
    );
    // None of these calls it.
    for text in [
        "// md5($a);",
        "# md5($a);",
        "/* md5($a); */",
        "$a = 'md5($a);';",
        "$a = <<<A\nmd5(1);\nA;",
        "$a = <<<'A'\n{$b->md5(1)}\nA;",
        "$a->md5($b);",
        "A::md5($b);",
        "?>\nmd5($a);",
        "namespace A; function md5($a) { return $a; } md5(1);",
        "class A { function md5($a) {} }",
    ] {
        has(text, &[]);
    }
    has("$a = <<<A\n{$b->c(md5(1))}\nA;", &["MD5"]);
    has("$a = \"{$b[md5(1)]}\";", &["MD5"]);
}

fn php_identity_report(case: &str, code: &str) -> Vec<Value> {
    use std::{fs, path::Path, process::Command};

    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("php-identity-{case}-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("choices.php"), code).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .current_dir(&folder)
        .args(["scan", "--format", "json", "--source", "choices.php"])
        .output()
        .unwrap();
    fs::remove_dir_all(folder).unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut report: Value = serde_json::from_slice(&result.stdout).unwrap();
    std::mem::take(report["records"].as_array_mut().unwrap())
}

#[test]
fn php_source_identity_resolves_openssl_within_one_namespace_block() {
    let answer = php_identity_report(
        "scope",
        r#"<?php
namespace One {
    UsE FuNcTiOn openssl_pkey_new AS make;
    use CoNsT OPENSSL_KEYTYPE_X25519 AS KEY_KIND;
    use Vendor\{CoNsT CBC as MODE, Clazz aS KEY_KIND, FuNcTiOn action As md5};
    function first() {
        make(['private_key_type' => KEY_KIND]);
        $type = OPENSSL_KEYTYPE_X25519;
        make(['private_key_type' => $type]);
        md5('different function');
    }
}
namespace Two {
    function make($options) {}
    function second() { make(['private_key_type' => OPENSSL_KEYTYPE_X25519]); }
    function control() { \openssl_pkey_new(['private_key_bits' => 2048]); }
}
"#,
    );
    assert_eq!(answer[0]["coverage"], "covered", "{answer:?}");
    assert_eq!(
        php_sites(&answer),
        [
            ("RSA-2048", 16, "Two\\control"),
            ("X25519", 7, "One\\first"),
            ("X25519", 9, "One\\first"),
        ]
    );
}

#[test]
fn php_source_identity_keeps_an_adjacent_literal_options_array() {
    for (case, array) in [
        (
            "adjacent",
            "['private_key_type' => OPENSSL_KEYTYPE_DSA, 'private_key_bits' => 2048]",
        ),
        (
            "array",
            "array('private_key_type' => OPENSSL_KEYTYPE_DSA, 'private_key_bits' => 2048)",
        ),
    ] {
        let code = format!("<?php\n$options = {array};\n$key = openssl_pkey_new($options);");
        let answer = php_identity_report(case, &code);
        assert_eq!(php_sites(&answer), [("DSA-2048", 3, "")], "{answer:?}");
        assert_eq!(answer[0]["coverage"], "covered");
    }
}

#[test]
fn php_source_identity_withholds_options_after_a_possible_write() {
    let answer = php_identity_report(
        "mutated-options",
        r#"<?php
$options = ['private_key_type' => OPENSSL_KEYTYPE_DSA, 'private_key_bits' => 2048];
mutate($options);
$key = openssl_pkey_new($options);
\md5('control');"#,
    );
    assert_eq!(php_sites(&answer), [("MD5", 5, "")], "{answer:?}");
    assert_eq!(answer[0]["coverage"], "partial", "{answer:?}");
    assert!(
        answer.iter().any(|record| record["unread"]
            .as_str()
            .is_some_and(|text| text.contains("its settings choose"))),
        "{answer:?}"
    );
}

#[test]
fn php_source_identity_follows_the_imported_define_function() {
    for (case, owner, function) in [
        ("define-alias", "define", "register"),
        ("define-direct", "define", "\\define"),
        ("define-foreign", "Foreign\\define", "register"),
    ] {
        let code = format!(
            r#"<?php
namespace Example;
use function {owner} as register;
{function}('Example\OPENSSL_KEYTYPE_X25519', 0);
openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_X25519]);
\md5('control');"#
        );
        let answer = php_identity_report(case, &code);
        if case == "define-foreign" {
            assert_eq!(
                php_sites(&answer),
                [("MD5", 6, ""), ("X25519", 5, "")],
                "{answer:?}"
            );
            assert_eq!(answer[0]["coverage"], "covered", "{answer:?}");
        } else {
            assert_eq!(php_sites(&answer), [("MD5", 6, "")], "{answer:?}");
            assert_eq!(answer[0]["coverage"], "partial", "{answer:?}");
            assert!(
                answer.iter().any(|record| record["unread"]
                    .as_str()
                    .is_some_and(|text| text.contains(CHOSEN))),
                "{answer:?}"
            );
        }
    }
}

#[test]
fn php_source_identity_withholds_unproven_openssl_key_options() {
    for (case, setup, options) in [
        ("define", r#"\define('OPENSSL_KEYTYPE_X25519', 0);"#, "['private_key_type' => OPENSSL_KEYTYPE_X25519]"),
        ("define-named", r#"\define(value: 0, constant_name: 'OPENSSL_KEYTYPE_X25519');"#, "['private_key_type' => OPENSSL_KEYTYPE_X25519]"),
        ("duplicate", "", "['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_type' => OPENSSL_KEYTYPE_X25519]"),
        ("mutation", "$type = OPENSSL_KEYTYPE_X25519;", "['private_key_type' => $type, 'digest_alg' => mutate($type)]"),
        ("unpacked", "", "[...$options]"),
        ("computed-key", "", "[$option => OPENSSL_KEYTYPE_X25519]"),
        ("computed", "", "$options"),
    ] {
        let code = format!("<?php\n{setup}\nopenssl_pkey_new({options});\n\\md5('unchanged');");
        let answer = php_identity_report(case, &code);
        assert_eq!(php_sites(&answer), [("MD5", 4, "")], "{case}: {answer:?}");
        assert_eq!(answer[0]["coverage"], "partial", "{case}: {answer:?}");
        let reason = if case == "computed" { "its settings choose" } else { CHOSEN };
        assert!(answer.iter().any(|record| record["unread"].as_str().is_some_and(|text| text.contains(reason))), "{case}: {answer:?}");
    }
}

#[test]
fn php_source_identity_keeps_grouped_constant_imports_separate() {
    let answer = php_identity_report(
        "group-constant",
        r#"<?php
namespace Grouped {
    uSe Vendor\{CoNsT ForeignType aS OPENSSL_KEYTYPE_X25519, Service AS choice, FuNcTiOn action as choice};
    function first() {
        \openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_X25519]);
    }
}
namespace Next {
    function second() {
        \openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_X25519]);
    }
}
"#,
    );
    assert_eq!(answer[0]["coverage"], "partial", "{answer:?}");
    assert!(
        answer.iter().any(|record| record["unread"]
            .as_str()
            .is_some_and(|text| text.contains(CHOSEN))),
        "{answer:?}"
    );
    assert_eq!(
        php_sites(&answer),
        [("X25519", 10, "Next\\second")],
        "{answer:?}"
    );
}

fn php_sites(records: &[Value]) -> Vec<(&str, u64, &str)> {
    let mut sites = Vec::new();
    for record in records {
        let Some(name) = record["name"].as_str() else {
            continue;
        };
        assert_eq!(record["evidence"], "source", "{records:?}");
        assert_eq!(record["location"], "choices.php", "{records:?}");
        sites.push((
            name,
            record["line"].as_u64().unwrap(),
            record["caller"].as_str().unwrap(),
        ));
    }
    sites.sort_unstable();
    sites
}

#[test]
fn ruby_is_read_as_ruby_reads_it() {
    let has = |text: &str, expected: &[&str]| has("a.rb", text, expected);
    has("Digest::MD5.hexdigest(a)", &["MD5"]);
    has("Digest::MD5.hexdigest a", &["MD5"]);
    has("::Digest::MD5.new", &["MD5"]);
    has("OpenSSL::Digest.new('SHA' + '256')", &["SHA-256"]);
    has("NAME = 'sha1'\nOpenSSL::Digest.new(NAME)", &["SHA-1"]);
    has("\"a #{Digest::MD5.hexdigest(b)}\"", &["MD5"]);
    has("a = <<~A\n  #{Digest::MD5.new}\nA\n", &["MD5"]);
    for text in [
        "# Digest::MD5.new",
        "=begin\nDigest::MD5.new\n=end",
        "a = 'Digest::MD5.new'",
        "a = 'x #{Digest::MD5.new}'",
        "a = <<~'A'\n  #{Digest::MD5.new}\nA\n",
        "a = %q(Digest::MD5.new)",
        "a = /Digest::MD5.new/",
        "a = b\n__END__\nDigest::MD5.new",
        "module A\n module Digest\n  class MD5\n  end\n end\n Digest::MD5.new\nend",
    ] {
        has(text, &[]);
    }
}

#[test]
fn ruby_tls_groups_belong_to_the_local_context() {
    let new = "ctx = OpenSSL::SSL::SSLContext.new";
    for unrelated in [
        "",
        "class Other; def self.new; super; end; end",
        "class << Other; def new; super; end; end",
        "class Other; def ecdh_curves=(choices); end; end",
    ] {
        let text =
            format!("require 'openssl'\n{unrelated}\n{new}\nctx.ecdh_curves = 'X448:X25519'\n");
        let answer = scan("tls.rb", text.as_bytes());
        assert_eq!(
            names(&answer),
            ["TLS", "X25519", "X448"],
            "{text}: {answer}"
        );
        assert_eq!(state(&answer), "covered");
        for group in &answer["findings"]["cryptography"].as_array().unwrap()[1..] {
            let places = group["occurrences"].as_array().unwrap();
            assert_eq!(places.len(), 1);
            assert_eq!(places[0]["line"], 4);
            assert_eq!(places[0]["symbol"], "OpenSSL::SSL::SSLContext.ecdh_curves=");
        }
    }
    has(
        "listener.rb",
        "def listener\nctx = ::OpenSSL::SSL::SSLContext.new(); ctx.ecdh_curves = \"X448\"\nend",
        &["TLS", "X448"],
    );
    has(
        "listener.rb",
        "prefs = Preferences.new\nprefs.ecdh_curves = 'X448'\n",
        &[],
    );
    for value in [
        "env",
        "'X448:unknown'",
        "'X448:'",
        r"'X448\:X25519'",
        "'X448' + more",
        "settings()",
    ] {
        let text = format!("{new}\nctx.ecdh_curves = {value}\n");
        says("tls.rb", &text, "TLS groups");
        assert_eq!(names(&scan("tls.rb", text.as_bytes())), ["TLS"]);
    }
}

#[test]
fn ruby_tls_groups_require_the_same_receiver_after_a_branch() {
    let before = "ctx = Preferences.new\nif enabled\nctx = OpenSSL::SSL::SSLContext.new";
    for end in ["end", "else", "elsif other"] {
        let suffix = if end == "end" { "" } else { "\nend" };
        let code = format!("{before}\n{end}\nctx.ecdh_curves = 'X448'{suffix}\n");
        let answer = scan("tls.rb", code.as_bytes());
        assert_eq!(names(&answer), ["TLS"], "{code}: {answer}");
    }
    has(
        "tls.rb",
        &format!("{before}\nctx.ecdh_curves = 'X448'\nend"),
        &["TLS", "X448"],
    );
}

#[test]
fn ruby_tls_groups_stop_when_the_constructor_or_setter_changes() {
    for before in [
        "class << OpenSSL::SSL::SSLContext; def new; Preferences.new; end; end",
        "def (OpenSSL::SSL::SSLContext).new; Preferences.new; end",
        "def (::OpenSSL::SSL::SSLContext)::new; Preferences.new; end",
        "OpenSSL::SSL::SSLContext = Preferences",
        "class OpenSSL::SSL::SSLContext; def ecdh_curves=(groups); end; end",
    ] {
        let text=format!("require 'openssl'\n{before}\nctx = OpenSSL::SSL::SSLContext.new\nctx.ecdh_curves = 'X448'\n");
        assert!(
            !names(&scan("tls.rb", text.as_bytes())).contains(&"X448"),
            "{text}"
        );
    }
    for between in [
        "ctx = Preferences.new",
        "ctx, other = users",
        "prepare(ctx)",
        "def ctx.ecdh_curves=(groups); end",
        "class << ctx; attr_writer :ecdh_curves; end",
    ] {
        let text =
            format!("ctx = OpenSSL::SSL::SSLContext.new\n{between}\nctx.ecdh_curves = 'X448'\n");
        assert!(
            !names(&scan("tls.rb", text.as_bytes())).contains(&"X448"),
            "{text}"
        );
    }
}

#[test]
fn perl_is_read_as_perl_reads_it() {
    let has = |text: &str, expected: &[&str]| {
        has("a.pl", &format!("use strict;\n{text}"), expected);
    };
    has("use Digest::MD5 qw(md5_hex); print md5_hex($a);", &["MD5"]);
    has("use Digest::MD5; Digest::MD5->new;", &["MD5"]);
    has("use Digest::MD5; new Digest::MD5;", &["MD5"]);
    has(
        "use Digest::SHA; my $bits = 256; Digest::SHA->new($bits);",
        &["SHA-256"],
    );
    has("use Digest::MD5 'md5'; s/(a)/md5($1)/e;", &["MD5"]);
    for text in [
        "# Digest::MD5->new",
        "=pod\n\nDigest::MD5->new\n\n=cut\n",
        "my $a = 'Digest::MD5->new';",
        "my $a = q{Digest::MD5->new};",
        "my $a = <<'A';\nDigest::MD5->new\nA\n",
        "$a =~ m{Digest::MD5->new};",
        "1;\n__END__\nDigest::MD5->new",
        "sub md5 { 1 } md5($a);",
    ] {
        has(text, &[]);
    }
}

#[test]
fn lua_is_read_as_lua_reads_it() {
    let has = |text: &str, expected: &[&str]| has("a.lua", text, expected);
    has("return ngx.md5(a)", &["MD5"]);
    has("local n = ngx\nreturn n.md5(a)", &["MD5"]);
    has("local f = ngx.md5\nreturn f(a)", &["MD5"]);
    has(
        "local x = require 'resty.sha1'\nlocal new = x.new\nnew()",
        &["SHA-1"],
    );
    has(
        "local d = require 'resty.openssl.digest'\nd.new('sha' .. '256')",
        &["SHA-256"],
    );
    for text in [
        "-- ngx.md5(a)",
        "--[==[ ngx.md5(a) ]] ]==]",
        "local a = [[ ngx.md5(a) ]]",
        "local a = 'ngx.md5(a)'",
        "local ngx = {}\nngx.md5 = function(a) return a end\nngx.md5(1)",
    ] {
        has(text, &[]);
    }
}

/// The JavaScript of a page is read too, with a value where other code is.
#[test]
fn a_page_with_scripts_has_two_languages() {
    let digest = "crypto.subtle.digest('SHA-1', n);";
    for (name, text) in [
        (
            "a.php",
            format!("<script>var n = <?= md5($a) ?>; {digest}</script>"),
        ),
        (
            "a.html.erb",
            format!("<script>var n = '<%= Digest::MD5.new(a) %>'; {digest}</script>"),
        ),
        (
            "a.blade.php",
            format!("<script>var n = {{{{ md5($a) }}}}; {digest}</script>"),
        ),
    ] {
        has(name, &text, &["MD5", "SHA-1"]);
    }
    let text = "<?php $a = '<script>crypto.subtle.digest(\"SHA-1\", n)</script>';";
    has("a.php", text, &[]);
}

#[test]
fn what_is_not_known_is_said() {
    for (name, text) in [
        ("a.php", "<?php hash($a, $b);"),
        ("a.php", "<?php hash(getenv('HASH'), $b);"),
        ("a.php", "<?php hash($argv[1] ?: 'md5', $b);"),
        ("a.php", "<?php function a($h) { return hash($h, 1); }"),
        ("a.rb", "OpenSSL::Digest.new(ENV['HASH'])"),
        ("a.rb", "OpenSSL::Cipher.new(name)"),
        ("a.pl", "use Digest::SHA; Digest::SHA->new($ENV{BITS});"),
        ("a.lua", "require('resty.openssl.digest').new(arg[1])"),
    ] {
        says(name, text, CHOSEN);
    }
    for (name, text, reason) in [
        ("a.php", "<?php eval($a);", "runs"),
        ("a.rb", "eval(a)", "runs"),
        ("a.pl", "my $a = shift; eval $a;", "runs"),
        ("a.php", "<?php a(", "could not be read"),
        ("a.php", "<?php \"a", "could not be read"),
        ("a.php", "<?php a(]", "could not be read"),
        ("a.rb", "a(", "could not be read"),
        ("a.pl", "my $a = a(", "could not be read"),
        ("a.lua", "--[[ a", "could not be read"),
        ("a.luac", "\u{1b}Lua", ""),
        (
            "a.php",
            "<?php a(); __halt_compiler(); and more",
            "has data behind its code",
        ),
    ] {
        says(name, text, reason);
    }
}

const PLANTED: [(&str, &str); 4] = [
    ("a.php", include_str!("corpus/src/php/planted/Planted.php")),
    ("a.rb", include_str!("corpus/src/ruby/planted/planted.rb")),
    ("a.pm", include_str!("corpus/src/perl/planted/Planted.pm")),
    ("a.lua", include_str!("corpus/src/lua/planted/planted.lua")),
];

/// Nothing breaks it, wherever the file ends and whatever is missing from it.
#[test]
fn damaged_scripts() {
    for (name, whole) in PLANTED {
        for at in (0..whole.len()).step_by(5) {
            let without = [&whole[..at], &whole[at + 1..]].concat();
            for text in [&whole[..at], &whole[at..], &without] {
                let said = unread(&scan(name, text.as_bytes()));
                assert!(!said.contains("broke this tool"), "{name} at {at}: {said}");
            }
        }
    }
}

/// One in PHP's own layout.
fn phar(files: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let number = |number: usize| (number as u32).to_le_bytes();
    let mut list = number(files.len()).to_vec();
    list.extend([0x11, 0, 0, 0, 0, 0]);
    list.extend([0; 8]);
    for (name, flags, bytes) in files {
        list.extend(number(name.len()));
        list.extend(name.as_bytes());
        for value in [bytes.len(), 0, bytes.len(), 0, *flags as usize, 0] {
            list.extend(number(value));
        }
    }
    let mut out = b"<?php echo 1; __HALT_COMPILER(); ?>\r\n".to_vec();
    out.extend(number(list.len()));
    out.extend(list);
    for (_, _, bytes) in files {
        out.extend(*bytes);
    }
    out
}

const MD5: &[u8] = b"<?php md5($a);";

#[test]
fn a_phar_is_opened_whatever_it_is_called() {
    let whole = phar(&[("a.txt", 0, b"hello"), ("b.php", 0, MD5)]);
    for name in ["a.phar", "a", "a.php", "a.png"] {
        let answer = scan(name, &whole);
        assert_eq!(names(&answer), ["MD5"], "{name}: {answer}");
        assert_eq!(state(&answer), "covered", "{name}: {answer}");
    }
    // Behind the program that runs PHP.
    let program = [&b"\x7fELF\0\0__HALT_COMPILER();\0"[..], &whole].concat();
    assert_eq!(names(&scan("a", &program)), ["MD5"]);
    let mut packed = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
    packed.write_all(MD5).unwrap();
    let packed = packed.finish().unwrap();
    assert_eq!(
        names(&scan("a", &phar(&[("b.php", 0x1000, &packed)]))),
        ["MD5"]
    );
    // What can't be opened is named.
    let answer = scan("a", &phar(&[("b.php", 0x2000, b"BZh9")]));
    assert!(unread(&answer).contains("b.php: is packed with bzip2"));
    for end in 45..whole.len() {
        let answer = scan("a.phar", &whole[..end]);
        assert_ne!(state(&answer), "covered", "{end}: {answer}");
    }
}

/// The whole program reads this in little time and memory, and has an answer.
#[cfg(unix)]
fn is_cheap(name: &str, bytes: &[u8]) {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("scripts-{}-{name}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let (path, out) = (folder.join(name), folder.join(format!("{name}.json")));
    fs::write(&path, bytes).unwrap();
    // In KiB, and of addresses, of which a program has more than it uses.
    let limit = if cfg!(target_os = "linux") {
        "ulimit -v 1000000 && "
    } else {
        ""
    };
    let start = Instant::now();
    let ran = Command::new("sh")
        .args(["-c", &format!("{limit}exec \"$0\" \"$@\"")])
        .arg(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .args(["scan", "-o"])
        .args([&out, &path])
        .output()
        .unwrap();
    let took = start.elapsed();
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{name}: {said}");
    assert!(took < limit::seconds(30), "{name}: {took:?}");
    let size = fs::metadata(&out).unwrap().len();
    assert!(size < 4 << 20, "{name}: an answer of {size} bytes");
    fs::remove_dir_all(folder).unwrap();
}

/// Each of these took very long or gigabytes once, or could.
#[cfg(unix)]
#[test]
fn scripts_that_ask_for_too_much_end_somewhere() {
    let fill = |one: &str, size: usize| one.repeat(size / one.len());
    let many =
        |count: usize, one: &dyn Fn(usize) -> String| -> String { (0..count).map(one).collect() };
    let long = "A".repeat(1 << 20);
    let parts = format!("$a={}'y';", fill("'x'.", 4 << 20));
    let twice = many(20_000, &|index| {
        let next = index + 1;
        format!("function f{index}($x){{return f{next}($x).f{next}($x);}}\n")
    });
    let imports = many(50_000, &|index| format!("use A\\B{index} as C{index};"));
    let made = many(50_000, &|index| format!("new C{index}();"));
    let included = many(50_000, &|index| format!("include A{index}\n"));
    let modules = many(50_000, &|index| format!("use A{index};"));
    let nested = |open: &str, inside: &str, close: &str| {
        let inside = fill(inside, 1 << 20);
        [&open.repeat(50_000), &*inside, &close.repeat(50_000)].concat()
    };
    for (name, text) in [
        ("open.blade.php", fill("@a(", 8 << 20)),
        ("brackets.php", format!("<?php {}", fill("hash(", 8 << 20))),
        ("quotes.rb", fill("\"#{", 8 << 20)),
        ("texts.php", format!("<?php {}", fill("<<<A\n", 8 << 20))),
        ("texts.rb", fill("<<A;\n", 8 << 20)),
        ("texts.lua", fill("[=[", 8 << 20)),
        ("pages.php", fill("<?php ?>", 8 << 20)),
        (
            "parts.php",
            format!("<?php {parts}{}", fill("hash($a,1);", 1 << 20)),
        ),
        ("twice.php", format!("<?php {twice}hash(f0(1),1);")),
        ("imports.php", format!("<?php {imports}{made}")),
        ("included.rb", included + &fill("B.new\n", 1 << 20)),
        ("modules.pl", modules + &fill("b();", 2 << 20)),
        (
            "class.php",
            format!(
                "<?php class {long}{{{}}}",
                many(50_000, &|index| format!("function a{index}(){{md5(1);}}"))
            ),
        ),
        ("nested.lua", nested("function a() ", "ngx.md5(1);", "end ")),
        (
            "nested.pl",
            nested("sub a{", "Digest::MD5->new;b($x);", "}"),
        ),
        (
            "nested.rb",
            nested("class A\n", "OpenSSL::Digest.new(1)\n", "end\n"),
        ),
        (
            "ends.php",
            format!("<?php {}", fill("__HALT_COMPILER();\0\0", 8 << 20)),
        ),
    ] {
        is_cheap(name, text.as_bytes());
    }
    // Words behind each other, of which none is in another.
    for part in ["a::b", "A::A::", "end::", "Digest::MD5::"] {
        is_cheap("a.rb", part.repeat(300_000 / part.len()).as_bytes());
    }
    for part in ["()", "(", "@a()", "@a(", "<x-a :b=\"c\""] {
        is_cheap(
            "a.blade.php",
            part.repeat(4_000_000 / part.len()).as_bytes(),
        );
    }
    let long = "md5 a\n".repeat(100_000);
    let many = "eval(x)\n".repeat(200_000);
    is_cheap("a.rb", format!("x=<<'A'\n{long}A\n{many}").as_bytes());
}

/// Constants are kept until all files are read.
#[cfg(unix)]
#[test]
fn many_files_with_many_constants_end_somewhere() {
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let long = "x".repeat(900);
    for file in 0..300 {
        let options = zip::write::SimpleFileOptions::default();
        archive.start_file(format!("{file}.php"), options).unwrap();
        let constants: String = (0..300)
            .map(|index| {
                format!(
                    "const A{file}_{index} = '{long}'; hash(B{index}, 1); hash(A{index}_1, 1);\n"
                )
            })
            .collect();
        archive
            .write_all(format!("<?php\n{constants}").as_bytes())
            .unwrap();
    }
    is_cheap("constants.zip", &archive.finish().unwrap().into_inner());
}

#[test]
fn commands_that_a_program_runs_are_read() {
    for (name, text) in [
        ("a.php", "<?php exec('openssl md5 x');"),
        ("a.php", "<?php $a = 'openssl'; echo `$a dgst -md5 x`;"),
        ("a.php", "<?php proc_open(['openssl', 'md5', 'x'], $b, $c);"),
        ("a.rb", "system 'openssl', 'md5', 'x'"),
        ("a.rb", "a = `openssl md5 #{b}`"),
        ("a.rb", "x = %x(openssl md5 x)"),
        (
            "a.rb",
            "Open3.capture2e({ 'A' => 'b' }, 'openssl', 'md5', chdir: a)",
        ),
        ("a.rb", "system(<<~A)\n  openssl md5 x\nA\n"),
        ("a.pl", "my $a = qx{openssl md5 x};"),
        ("a.pl", "my $a; system('openssl', 'md5', $a);"),
        ("a.pl", "my $a; open($a, '-|', 'openssl', 'md5', 'x');"),
        ("a.pl", "my $a; open(F, 'openssl md5 x|');"),
        ("a.lua", "os.execute('openssl md5 x')"),
        ("a.lua", "local a = io.popen('openssl md5 ' .. b)"),
    ] {
        has(name, text, &["MD5"]);
    }
    let runs = "runs a command that is only known when it runs";
    for (name, text) in [
        ("a.php", "<?php shell_exec($a);"),
        ("a.php", "<?php echo `$a`;"),
        ("a.rb", "system(a)"),
        ("a.rb", "Open3.pipeline(['openssl', 'md5'], ['b'])"),
        ("a.pl", "my $a = shift; my $b = `$a`;"),
        ("a.lua", "os.execute(a)"),
    ] {
        says(name, text, runs);
    }
    // What has nothing to do with it is no reason to look further.
    has("a.php", "<?php exec('git ' . $a);", &[]);
}

#[test]
fn templates_have_php_in_many_places() {
    for text in [
        "@php md5($a); @endphp",
        "@php(md5($a))",
        "@foreach (md5($a) as $b) x @endforeach",
        "<?= md5($a) ?>",
        "<x-a c=\"d\" :b=\"md5($a)\"/>",
        "(a) @if ((b) && md5($a)) (c",
    ] {
        has("a.blade.php", text, &["MD5"]);
    }
    // This is JavaScript, and a remark.
    has("a.blade.php", "<a :b=\"md5($a)\"> {{-- md5($a) --}}", &[]);
}

#[test]
fn names_that_stand_for_others() {
    for (name, text) in [
        ("a.php", "<?php use function md5 as h; h($a);"),
        (
            "a.php",
            "<?php use A\\{function b, C}; ('md5')($a); b(new C);",
        ),
        (
            "a.php",
            "<?php $a = new ReflectionFunction('md5'); $a->invoke(1);",
        ),
        (
            "a.php",
            "<?php ini_set('session.hash_function', 'md5'); ini_set('a', $b);",
        ),
        ("a.rb", "include OpenSSL\nDigest.new('md5')"),
        ("a.rb", "Object.const_get('Digest::MD5').new"),
        ("a.rb", "'Digest::MD5'.constantize.new"),
        ("a.rb", "Digest::MD5.send(:hexdigest, a)"),
        ("a.rb", "config.hash_digest_class = Digest::MD5"),
        (
            "a.pl",
            "use Net::SSLeay; $a = Net::SSLeay::EVP_get_digestbyname('md5');",
        ),
        ("a.lua", "ngx[\"md5\"](1)"),
        ("a.lua", "local a = _G[\"ngx\"][\"md5\"](1)"),
        ("a.lua", "_G.ngx.md5(1)"),
    ] {
        has(name, text, &["MD5"]);
    }
    has(
        "a.rb",
        "attr_encrypted :a, algorithm: 'des-ede3-cbc'",
        &["3DES-CBC"],
    );
    // One library is not another because both are used.
    has(
        "a.rb",
        "class A\n include JWT::B\n def a; OpenSSL::HMAC.digest('md5', b, c); end\nend",
        &["HMAC-MD5"],
    );
    has(
        "a.rb",
        "begin\nrescue OpenSSL::Digest::DigestError\nend",
        &[],
    );
    has("a.lua", "return redis.sha1hex(a)", &["SHA-1"]);
}

#[test]
fn what_is_somewhere_else_is_said() {
    let loads = "runs another file, and which one is only known when it runs";
    let runs = "puts code together and runs it";
    let compiled = "calls compiled code of another language";
    for (name, text, reason) in [
        ("a.php", "<?php include $a;", loads),
        ("a.php", "<?php require_once $a . '.php';", loads),
        ("a.php", "<?php $GLOBALS['f'] = 'md5';", CHOSEN),
        ("a.rb", "load a", loads),
        ("a.rb", "instance_eval(a)", runs),
        ("a.rb", "A.class_eval \"def #{a}; end\"", runs),
        ("a.rb", "x.send(:md5)", "calls md5"),
        (
            "a.rb",
            "'a'.crypt('ab')",
            "uses cryptography that its settings choose",
        ),
        ("a.pl", "my $a = shift; do $a;", loads),
        ("a.lua", "dofile(a)", loads),
        ("a.lua", "kong.md5(1)", "calls md5"),
        ("a.lua", "local ffi = require 'ffi'\nffi.C.MD5(a)", compiled),
        ("a.lua", "local a = require('ffi').load('crypto')", compiled),
    ] {
        says(name, text, reason);
    }
    for (name, text) in [
        (
            "a.php",
            "<?php require __DIR__ . '/../a.php'; include 'b.php';",
        ),
        (
            "a.rb",
            "require File.expand_path('../a', __FILE__)\nload 'a.rb'",
        ),
        (
            "a.rb",
            "instance_eval(&a)\nA.class_eval do\n b\nend\nclass_eval <<-A\n def b; end\nA\n",
        ),
        ("a.pl", "my $a = do { 1 }; require A::B; do 'a.pl';"),
        (
            "a.lua",
            "local a = require('a.b')\nlocal ffi = require 'ffi'\nffi.C.getpid()",
        ),
    ] {
        has(name, text, &[]);
    }
}

/// Ruby doesn't take this, but what else is in the file is still read.
#[test]
fn a_method_that_ends_on_its_first_line_has_nothing_in_it() {
    let text = "require 'openssl'\ndef key end\nOpenSSL::HMAC.digest('SHA256', key(), x)\n";
    has("a.rb", text, &["HMAC-SHA-256"]);
}

/// Perl has had these since 5.20.
#[test]
fn a_parameter_that_takes_the_next_argument_is_read() {
    let text =
        "use Digest::MD5;\nsub key ($text = shift) { Digest::MD5->new->add($text) }\nkey(1);\n";
    has("a.pl", text, &["MD5"]);
}

#[test]
fn a_place_that_no_table_has_is_not_known() {
    let text = "local digest = require('openssl.digest')\n\
                local all = {'md5'}\ndigest.new(all[0x8000000000000000])\ndigest.new('sha1')\n";
    let answer = scan("a.lua", text.as_bytes());
    assert!(names(&answer).contains(&"SHA-1"));
    assert!(!unread(&answer).contains("broke this tool"), "{answer}");
}

#[test]
fn a_php_constant_can_have_its_name_in_double_quotes() {
    has(
        "a.php",
        "<?php\ndefine(\"ALG\", \"md5\");\ndefine('OTHER', 'sha1');\necho hash(ALG, $a), hash(OTHER, $a);",
        &["MD5", "SHA-1"],
    );
}

#[test]
fn a_php_constant_can_have_its_name_in_a_heredoc() {
    for text in [
        "define(<<<X\nALG\nX, \"md5\");\necho hash(ALG, $a);",
        "define(<<<X\n  ALG\n  X, \"md5\");\necho hash(ALG, $a);",
        "define(<<<\"X\"\r\nALG\r\nX, \"md5\");\r\necho hash(ALG, $a);",
        "define(<<<X\nX, \"sha512\");\necho hash(\"md5\", $a);",
    ] {
        has("a.php", &format!("<?php\n{text}"), &["MD5"]);
    }
}
