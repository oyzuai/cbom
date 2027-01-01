//! Connections that a program opens with something that uses TLS by itself. Only
//! the address says so, and one that can't be told is never left out.

mod limit;

use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use std::time::Instant;

/// It is listed.
const TLS: [bool; 3] = [true, false, false];
/// The address isn't known, and that is said.
const OPEN: [bool; 3] = [false, true, false];
/// Something that isn't known is given an https address.
const HANDED: [bool; 3] = [false, false, true];
const NOTHING: [bool; 3] = [false; 3];

fn check(name: &str, before: &str, programs: &[(&str, [bool; 3])]) {
    for (program, expected) in programs {
        let text = format!("{before}{program}\n");
        let mut detector = Cryptography::new([]);
        let answer = walk::bytes(
            text.as_bytes(),
            name,
            &mut [&mut detector],
            Limits::default(),
        );
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        let unread = answer["detectors"][0]["parts"].to_string();
        let said = [
            findings.iter().any(|finding| finding["name"] == "TLS"),
            unread.contains("connects to an address that is only known when it runs"),
            unread.contains("gives an https address to something that isn't known"),
        ];
        assert_eq!(said, *expected, "{name}: {program}: {unread}");
    }
}

#[test]
fn native_client_macros_need_a_visible_header_and_call() {
    for (name, header, definition, secure) in [
        ("a.cpp", "<cpr/cpr.h>", "cpr::Get(cpr::Url{url})", "https"),
        (
            "a.cpp",
            "\"cpr/api.h\"",
            "cpr::Post(cpr::Url(url))",
            "https",
        ),
        (
            "a.c",
            "\"mongoose.h\"",
            "mg_http_connect(mgr,url,cb,NULL)",
            "https",
        ),
        ("a.c", "<mongoose.h>", "mg_ws_connect(mgr,url,cb,0)", "wss"),
    ] {
        let prelude =
            format!("#define CLIENT {header}\n#include CLIENT\n#define FETCH(url) {definition}\n");
        let call = format!("void f() {{ FETCH(\"{secure}://example.org\"); }}");
        check(
            name,
            &prelude,
            &[
                (&call, TLS),
                ("void f(){ FETCH(\"http://example.org\"); }", NOTHING),
                ("void f(){ FETCH(dynamic); }", OPEN),
                (r#"void f(){ FETCH("https://example.org", other); }"#, OPEN),
                (&format!("#undef FETCH\n{call}"), NOTHING),
                (&format!("#define FETCH(url) other(url)\n{call}"), NOTHING),
            ],
        );
        check(
            name,
            &prelude.replace("FETCH(url)", "FETCH (url)"),
            &[(&call, OPEN)],
        );
        let result = walk::bytes(
            format!("{prelude}{call}").as_bytes(),
            name,
            &mut [&mut Cryptography::new([])],
            Limits::default(),
        );
        assert_eq!(
            result["findings"]["cryptography"][0]["occurrences"][0]["line"], 4,
            "{result}"
        );
        check(
            name,
            &prelude.replace("#include CLIENT", "#undef CLIENT\n#include CLIENT"),
            &[(&call, NOTHING)],
        );
    }
    check("a.cpp", "#define CLIENT <cpr/cpr.h>\n#include CLIENT\n", &[
        ("void f(){ cpr::Get(cpr::Url{\"https://example.org\"}); }", TLS),
        ("#define FETCH(url) cpr::Get(cpr::Url{other})\nvoid f(){ FETCH(\"https://example.org\"); }", OPEN),
    ]);
}

#[test]
fn cpp_client_addresses() {
    let headers = "#include <cpr/cpr.h>\n#include <QNetworkAccessManager>\n";
    for call in [
        "cpr::Get(cpr::Url{URL})",
        "cpr::PostAsync(cpr::Body{body}, cpr::Url(URL))",
        "manager.get(QNetworkRequest(QUrl(URL)))",
        "manager.post(QNetworkRequest{QUrl{URL}}, body)",
    ] {
        for (address, expected) in [
            (r#""https://example.org""#, TLS),
            (r#""http://example.org""#, NOTHING),
            ("endpoint", OPEN),
        ] {
            let program = format!(
                "void f() {{ QNetworkAccessManager manager;\n{}; }}",
                call.replace("URL", address)
            );
            check("a.cpp", headers, &[(&program, expected)]);
            if expected == TLS {
                let result = walk::bytes(
                    format!("{headers}{program}").as_bytes(),
                    "a.cpp",
                    &mut [&mut Cryptography::new([])],
                    Limits::default(),
                );
                let places = &result["findings"]["cryptography"][0]["occurrences"];
                assert_eq!(places[0]["line"], 4, "{result}");
            }
        }
    }
    check(
        "a.cpp",
        headers,
        &[
            (
                "void f() { QNetworkAccessManager *m; m->get(request); }",
                OPEN,
            ),
            ("void f() { cache.get(key); }", NOTHING),
            (
                "void f() { QNetworkAccessManager client; } void g() { client.get(key); }",
                NOTHING,
            ),
            ("void f(QNetworkAccessManager &m) { m.get(request); }", OPEN),
            (r#"void f() { QUrl url("https://example.org"); }"#, NOTHING),
        ],
    );
}

#[test]
fn qt_manager_encrypted_connections() {
    let header = "#include <QNetworkAccessManager>\n";
    let program = "void f() {
    QNetworkAccessManager manager;
    manager.connectToHostEncrypted(
        host, 443);
}";
    let result = walk::bytes(
        format!("{header}{program}").as_bytes(),
        "client.cpp",
        &mut [&mut Cryptography::new([])],
        Limits::default(),
    );
    let findings = result["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{result}");
    assert_eq!(findings[0]["name"], "TLS", "{result}");
    let places = findings[0]["occurrences"].as_array().unwrap();
    assert_eq!(places.len(), 1, "{result}");
    assert_eq!(places[0]["line"], 4, "{result}");
    assert_eq!(places[0]["symbol"], "connectToHostEncrypted", "{result}");

    check(
        "client.cpp",
        header,
        &[
            ("void f(QNetworkAccessManager *m) { m->connectToHostEncrypted(host); }", TLS),
            ("void f(QNetworkAccessManager *m) { m->connectToHost(host, 443); }", NOTHING),
            ("void f() { QNetworkAccessManager m; m.startClientEncryption(); }", NOTHING),
            ("void f() { QNetworkAccessManager m; other.connectToHostEncrypted(host); }", NOTHING),
            ("#include <QWebSocket>\nvoid f() { QWebSocket w; w.connectToHostEncrypted(host); }", NOTHING),
            ("void f() { QNetworkAccessManager m; } void g() { m.connectToHostEncrypted(host); }", NOTHING),
        ],
    );
    check("client.cpp", "", &[(program, NOTHING)]);
    check(
        "client.cpp",
        "#include <QSslSocket>\n",
        &[(program, NOTHING)],
    );
}

#[test]
fn qt_manager_encrypted_connections_need_the_visible_receiver() {
    let header = "#include <QNetworkAccessManager>\n";
    check(
        "client.cpp",
        header,
        &[
            ("void f() { QNetworkAccessManager m; other.m.connectToHostEncrypted(host); }", NOTHING),
            ("void f() { QNetworkAccessManager *m; other->m->connectToHostEncrypted(host); }", NOTHING),
            ("void f() { QNetworkAccessManager m; other::m.connectToHostEncrypted(host); }", NOTHING),
            ("void f() { QNetworkAccessManager m; { Plain m; m.connectToHostEncrypted(host); } }", NOTHING),
            ("void f(QNetworkAccessManager *m) { { Plain *m; m->connectToHostEncrypted(host); } }", NOTHING),
            ("void f() { QNetworkAccessManager m; { Plain m; } m.connectToHostEncrypted(host); }", TLS),
        ],
    );
}

#[test]
fn qt_manager_encrypted_connections_follow_declarators() {
    qt_manager_lines(
        "void f(const QString &host) {
    QNetworkAccessManager m;
    m.connectToHostEncrypted(host);
    { Plain spare, m; m.connectToHostEncrypted(host);
      { QNetworkAccessManager m; m.connectToHostEncrypted(host); }
      m.connectToHostEncrypted(host); }
    m.connectToHostEncrypted(host);
    { Plain spare = make(a, b), *m = p; m->connectToHostEncrypted(host); }
    { Plain spare = make(a, m); use(spare, m); m.connectToHostEncrypted(host); }
}",
        &[5, 7, 9, 11],
    );
}

#[test]
fn qt_manager_encrypted_connections_report_uncertain_receiver() {
    let result = walk::bytes(
        b"#include <QNetworkAccessManager>\nvoid f(QNetworkAccessManager *m) {
            { auto *m = acquire(); m->connectToHostEncrypted(host); }
        }",
        "client.cpp",
        &mut [&mut Cryptography::new([])],
        Limits::default(),
    );
    assert!(
        result["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{result}"
    );
    assert!(
        result["detectors"][0]["parts"]
            .to_string()
            .contains("connectToHostEncrypted on a receiver whose type is unclear"),
        "{result}"
    );
}

#[test]
fn qt_manager_encrypted_connections_follow_control_scopes() {
    qt_manager_lines(
        "void f(Plain *p, const QString &host) {
    QNetworkAccessManager *m;
    m->connectToHostEncrypted(host);
    if (Plain *m = p) { m->connectToHostEncrypted(host); }
    else { m->connectToHostEncrypted(host); }
    m->connectToHostEncrypted(host);
    if (Plain *m = p) m->connectToHostEncrypted(host);
    else m->connectToHostEncrypted(host);
    m->connectToHostEncrypted(host);
    if (Plain *m = p; m) { m->connectToHostEncrypted(host); }
    else if (other) m->connectToHostEncrypted(host);
    m->connectToHostEncrypted(host);
    for (Plain *m = p; m; ++m) m->connectToHostEncrypted(host);
    m->connectToHostEncrypted(host);
}",
        &[5, 8, 11, 14, 16],
    );
    qt_manager_lines(
        "void f(Plain *m, QNetworkAccessManager *p) {
    if (QNetworkAccessManager *m = p) m->connectToHostEncrypted(host);
    m->connectToHostEncrypted(host);
}",
        &[4],
    );
}

#[test]
fn qt_manager_logical_guard() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
void f(bool ready, QNetworkAccessManager *m, const QString &host) {
    if (ready && m) m->connectToHostEncrypted(host);
    m->connectToHostEncrypted(host);
}",
        &[3, 4],
    );
}

#[test]
fn qt_manager_guard_comparison() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
void f(bool ready, QNetworkAccessManager *m, QNetworkAccessManager *expected, const QString &host) {
    if (ready && m == expected) m->connectToHostEncrypted(host);
    if (ready && m) m->connectToHostEncrypted(host);
    m->connectToHostEncrypted(host);
}
",
        &[3, 4, 5],
    );
}

#[test]
fn qt_manager_const_pointers() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
void f(QNetworkAccessManager * const param, QNetworkAccessManager *pointer, const QString &host) {
    param->connectToHostEncrypted(host);
    QNetworkAccessManager * const local = pointer;
    local->connectToHostEncrypted(host);
    pointer->connectToHostEncrypted(host);
}
",
        &[3, 5, 6],
    );
}

#[test]
fn qt_manager_declarations_and_uses() {
    qt_manager_lines(
        "void f(bool ready, QNetworkAccessManager *m, Plain *p, const QString &host) {
    bool ok = ready && m != nullptr;
    if (ok && m != nullptr) m->connectToHostEncrypted(host);
    { Plain * const m = p; m->connectToHostEncrypted(host); }
    if (Plain * const m = p; ready && m != nullptr) m->connectToHostEncrypted(host);
    if (bool same = ready && m == nullptr; !same) m->connectToHostEncrypted(host);
    m->connectToHostEncrypted(host);
}",
        &[5, 8, 9],
    );
}

#[test]
fn qt_manager_range_expression_outer_manager() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
struct Plain { void connectToHostEncrypted(const QString &); };
void check_plain(Plain *);
void check_qt(QNetworkAccessManager *);
void f(QNetworkAccessManager *m, Plain * (&items)[1], const QString &host) {
    for (Plain *m : (check_qt(m),
            m->connectToHostEncrypted(host), items)) {
        check_plain(m);
        m->connectToHostEncrypted(host);
    }
    m->connectToHostEncrypted(host);
}
",
        &[7, 11],
    );
}

#[test]
fn qt_manager_range_expression_outer_unrelated() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
struct Plain { void connectToHostEncrypted(const QString &); };
void check_plain(Plain *);
void check_qt(QNetworkAccessManager *);
void f(Plain *m, QNetworkAccessManager * (&items)[1], const QString &host) {
    for (QNetworkAccessManager *m : (check_plain(m),
            m->connectToHostEncrypted(host), items)) {
        check_qt(m);
        m->connectToHostEncrypted(host);
    }
    m->connectToHostEncrypted(host);
}
",
        &[9],
    );
}

#[test]
fn qt_manager_switch_case() {
    qt_source(
        "#include <QNetworkAccessManager>
void f(int mode, QNetworkAccessManager *manager, const QNetworkRequest &request, const QString &host) {
    switch (mode) {
    case 1:
        QNetworkAccessManager *m = manager;
        m->connectToHostEncrypted(host);
        m->get(request);
        break;
    }
}
",
        &[6],
        true,
    );
}

#[test]
fn qt_manager_elaborated_shadow() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
struct Plain { void connectToHostEncrypted(const QString &); };
void f(QNetworkAccessManager *m, Plain *p, const QString &host) {
    if (struct Plain *m = p) {
        m->connectToHostEncrypted(host);
    }
    m->connectToHostEncrypted(host);
}
",
        &[7],
    );
}

#[test]
fn qt_manager_range_after_initializer() {
    qt_manager_lines(
        "void f(class QNetworkAccessManager *m, Plain * (&items)[1], const QString &host) {
    for (int n = 0; struct Plain *m : (m->connectToHostEncrypted(host), items))
        m->connectToHostEncrypted(host);
    m->connectToHostEncrypted(host);
}",
        &[4, 6],
    );
}

#[test]
fn qt_manager_condition_scope() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
struct Plain { void connectToHostEncrypted(const QString &); };
void f(QNetworkAccessManager *m, Plain *p, const QString &host) {
    if (int n = 0; Plain *m = p) m->connectToHostEncrypted(host);
    m->connectToHostEncrypted(host);
}",
        &[5],
    );
}

#[test]
fn qt_manager_const_other_client_scope() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
#include <QWebSocket>
void f(QNetworkAccessManager *m, QWebSocket *p, const QString &host) {
    if (const QWebSocket *m = p) (void)m;
    m->connectToHostEncrypted(host);
}",
        &[5],
    );
}

#[test]
fn qt_manager_do_while_scope() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
struct Plain { void connectToHostEncrypted(const QString &); };
void f(QNetworkAccessManager *m, Plain *p, const QString &host) {
    if (Plain *m = p) do {} while ((m->connectToHostEncrypted(host), false));
    m->connectToHostEncrypted(host);
}",
        &[5],
    );
}

#[test]
fn qt_manager_unbraced_scope() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
struct Plain { void connectToHostEncrypted(const QString &); };
void f(bool ready, Plain *m, QNetworkAccessManager *p, const QString &host) {
    if (ready) QNetworkAccessManager *m = p;
    m->connectToHostEncrypted(host);
}",
        &[],
    );
}

#[test]
fn qt_manager_qualified_parameter() {
    qt_source_lines(
        "#include <QNetworkAccessManager>
namespace Custom { struct QNetworkAccessManager { void connectToHostEncrypted(const QString &); }; }
void f(Custom::QNetworkAccessManager *m, const QString &host) {
    m->connectToHostEncrypted(host);
}",
        &[],
    );
}

#[test]
fn qt_manager_array_request() {
    check(
        "client.cpp",
        "",
        &[(
            "#include <QNetworkAccessManager>
void f(const QNetworkRequest &request) {
    QNetworkAccessManager managers[1];
    managers->get(request);
}",
            OPEN,
        )],
    );
}

#[test]
fn qt_manager_global_qualified_request() {
    check(
        "client.cpp",
        "",
        &[(
            "#include <QNetworkAccessManager>
void f(const QNetworkRequest &request) {
    ::QNetworkAccessManager manager;
    manager.get(request);
}",
            OPEN,
        )],
    );
}

fn qt_manager_lines(program: &str, expected: &[u64]) {
    let code = format!(
        "#include <QNetworkAccessManager>\n\
         struct Plain {{ void connectToHostEncrypted(const QString &); }};\n{program}"
    );
    qt_source_lines(&code, expected);
}

fn qt_source_lines(code: &str, expected: &[u64]) {
    qt_source(code, expected, false);
}

fn qt_source(code: &str, expected: &[u64], unknown_address: bool) {
    let result = walk::bytes(
        code.as_bytes(),
        "client.cpp",
        &mut [&mut Cryptography::new([])],
        Limits::default(),
    );
    let lines: Vec<_> = result["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["name"] == "TLS")
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .map(|place| {
            assert_eq!(place["symbol"], "connectToHostEncrypted", "{result}");
            assert_eq!(place["evidence"], "source", "{result}");
            assert_eq!(place["caller"], "f", "{result}");
            place["line"].as_u64().unwrap()
        })
        .collect();
    assert_eq!(lines, expected, "{result}");
    let parts = result["detectors"][0]["parts"].to_string();
    assert_eq!(
        parts.contains("connects to an address"),
        unknown_address,
        "{result}"
    );
    assert!(
        !parts.contains("receiver whose type is unclear"),
        "{result}"
    );
}

#[test]
fn javascript() {
    let programs = [
        ("fetch('https://a.b/c')", TLS),
        ("await fetch('https://a.b/c', {method: 'POST'})", TLS),
        ("window.fetch('https://a.b')", TLS),
        ("globalThis.fetch(`https://${x}/a`)", TLS),
        ("const B='https://a.b'; fetch(B + '/c')", TLS),
        ("const B='https://a.b'; fetch(`${B}/c`)", TLS),
        ("fetch(new URL('/c', 'https://a.b'))", TLS),
        ("fetch(new URL('https://a.b'))", TLS),
        ("fetch(new Request('https://a.b'))", TLS),
        ("function f(u) { return fetch(u) } f('https://a.b')", TLS),
        ("new WebSocket('wss://a.b')", TLS),
        ("new EventSource('https://a.b')", TLS),
        ("navigator.sendBeacon('https://a.b', x)", TLS),
        ("const r = new XMLHttpRequest(); r.open('GET', 'https://a.b'); r.send()", TLS),
        ("var r = new XMLHttpRequest; r.open('post', 'https://a.b', true)", TLS),
        ("require('axios').get('https://a.b')", TLS),
        ("import axios from 'axios'; axios('https://a.b')", TLS),
        ("import axios from 'axios'; axios({method: 'get', url: 'https://a.b'})", TLS),
        ("import axios from 'axios'; axios.create({baseURL: 'https://a.b'})", TLS),
        ("const axios_1 = __importDefault(require('axios')); axios_1.default.post('https://a.b', x)", TLS),
        ("import {get} from 'axios'; get('https://a.b')", TLS),
        ("const f = require('node-fetch'); f('https://a.b')", TLS),
        ("import got from 'got'; got('https://a.b').json()", TLS),
        ("import got from 'got'; got.extend({prefixUrl: 'https://a.b'})", TLS),
        ("import ky from 'ky'; ky.post('https://a.b')", TLS),
        ("require('superagent').get('https://a.b').end(x)", TLS),
        ("const request = require('request'); request({uri: 'https://a.b'}, x)", TLS),
        ("const request = require('request'); request('https://a.b', x)", TLS),
        ("require('needle')('get', 'https://a.b')", TLS),
        ("import {request} from 'undici'; request('https://a.b')", TLS),
        ("import {Pool} from 'undici'; new Pool('https://a.b')", TLS),
        ("const WebSocket = require('ws'); new WebSocket('wss://a.b')", TLS),
        ("import {io} from 'socket.io-client'; io('https://a.b')", TLS),
        ("require('http2').connect('https://a.b')", TLS),
        ("$.ajax({url: 'https://a.b'})", TLS),
        ("$.get('https://a.b', f)", TLS),
        ("jQuery.getJSON('https://a.b')", TLS),
        ("fetch(x ? 'https://a.b' : 'http://c.d')", TLS),
        ("fetch(x)", OPEN),
        ("fetch(x + '/a')", OPEN),
        ("fetch(`${x}/a`)", OPEN),
        ("fetch(process.env.URL)", OPEN),
        ("function f(u) { return fetch(u) }", OPEN),
        ("window.fetch(x)", OPEN),
        ("new WebSocket(x)", OPEN),
        ("const r = new XMLHttpRequest(); r.open('GET', x)", OPEN),
        ("const r = new XMLHttpRequest(); r.open(m, x)", OPEN),
        ("require('axios').get(x)", OPEN),
        ("require('axios').create()", OPEN),
        ("require('axios')({url: x})", OPEN),
        ("require('axios')(x)", OPEN),
        ("$.ajax(x)", OPEN),
        ("$.ajax({url: x})", OPEN),
        ("const f = fetch; f(x)", OPEN),
        ("a.map(fetch)", OPEN),
        ("module.exports = {fetch}", OPEN),
        ("const f = window.fetch.bind(window); f(x)", OPEN),
        ("fetch()", OPEN),
        ("fetch(...x)", OPEN),
        ("function f({fetch}) { fetch(x) }", OPEN),
        ("const WS = window.WebSocket; new WS(x)", OPEN),
        ("client.get('https://a.b')", HANDED),
        ("this.http.get('https://a.b')", HANDED),
        ("this.http.post(`https://${x}`, y)", HANDED),
        ("const c = require('axios').create({baseURL: 'http://x'}); c.get('https://a.b')", HANDED),
        ("const f = require('some-client'); f('https://a.b')", HANDED),
        ("import c from 'some-client'; c.get('https://a.b')", HANDED),
        ("client.request('GET', 'https://a.b')", HANDED),
        ("fetch('/a')", NOTHING),
        ("fetch('http://a.b')", NOTHING),
        ("fetch(`/a/${x}`)", NOTHING),
        ("typeof fetch === 'function'", NOTHING),
        ("if (window.fetch) { x() }", NOTHING),
        ("if (!window.fetch) x()", NOTHING),
        ("new WebSocket('ws://a.b')", NOTHING),
        ("m.get('a')", NOTHING),
        ("m.get(x)", NOTHING),
        ("db.open('a', 'b')", NOTHING),
        ("const u = new URL('https://a.b')", NOTHING),
        ("console.log('https://a.b')", NOTHING),
        ("a.href = 'https://a.b'", NOTHING),
        ("function fetch(u) { return u } fetch(x)", NOTHING),
        ("class A { fetch(u) { return 1 } }", NOTHING),
        ("x.readyState === WebSocket.OPEN", NOTHING),
        ("window.open('https://a.b', '_blank')", NOTHING),
        ("$.get('/a')", NOTHING),
        ("'fetch' in window", NOTHING),
        ("import axios from 'axios'; axios.interceptors.request.use(x)", NOTHING),
        ("import axios from 'axios'; axios.isAxiosError(x)", NOTHING),
        ("import x from 'https://a.b/c.js'; x()", TLS),
        ("const x = await import('https://a.b/c.js')", TLS),
        ("importScripts('https://a.b/c.js')", TLS),
    ];
    check("a.js", "", &programs);
}

#[test]
fn php() {
    let programs = [
        ("file_get_contents('https://a.b/c');", TLS),
        ("$c = curl_init('https://a.b');", TLS),
        ("$c = curl_init(); curl_setopt($c, CURLOPT_URL, 'https://a.b'); curl_exec($c);", TLS),
        ("$c = curl_init(); curl_setopt_array($c, [CURLOPT_URL => 'https://a.b', CURLOPT_POST => 1]);", TLS),
        (r#"$c = curl_init(); curl_setopt_array($c, array(CURLOPT_URL => "https://a.b/$x"));"#, TLS),
        ("$u = 'https://a.b'; $c = curl_init($u . '/c');", TLS),
        ("file_get_contents('HTTPS://a.b');", TLS),
        ("fopen('https://a.b', 'r');", TLS),
        ("copy('https://a.b/c', 'c');", TLS),
        ("simplexml_load_file('https://a.b');", TLS),
        ("wp_remote_get('https://a.b');", TLS),
        ("new SoapClient('https://a.b?wsdl');", TLS),
        (r#"use GuzzleHttp\Client; $c = new Client(); $c->get('https://a.b');"#, TLS),
        (r#"use GuzzleHttp\Client; $c = new Client(['base_uri' => 'https://a.b']);"#, TLS),
        (r#"$c = new \GuzzleHttp\Client(); $c->request('GET', 'https://a.b');"#, TLS),
        (r#"use Illuminate\Support\Facades\Http; Http::get('https://a.b');"#, TLS),
        ("fsockopen('ssl://a.b', 443);", TLS),
        ("fsockopen('tls://a.b', 443);", TLS),
        ("curl_init($x);", OPEN),
        ("$c = curl_init(); curl_setopt($c, CURLOPT_URL, $x);", OPEN),
        ("wp_remote_get($x);", OPEN),
        ("new SoapClient($x);", OPEN),
        ("file_get_contents($url);", OPEN),
        (r#"$c = new \GuzzleHttp\Client(); $c->get($x);"#, OPEN),
        (r#"$c = new \GuzzleHttp\Client(['base_uri' => $x]);"#, OPEN),
        ("curl_init($_GET['u']);", OPEN),
        ("$c = curl_init(); curl_setopt_array($c, [CURLOPT_URL => $x]);", OPEN),
        ("$client->get('https://a.b');", HANDED),
        ("$this->http->request('POST', 'https://a.b');", HANDED),
        (r#"use Illuminate\Support\Facades\Http; Http::withToken($x)->get('https://a.b');"#, HANDED),
        (r#"$c = new Foo\Bar(); $c->get('https://a.b');"#, HANDED),
        ("file_get_contents($path);", NOTHING),
        ("fopen('a', 'r');", NOTHING),
        ("curl_init();", NOTHING),
        ("curl_init('http://a.b');", NOTHING),
        ("$a->get('b');", NOTHING),
        ("$a->get($b);", NOTHING),
        ("curl_setopt($c, CURLOPT_POST, 1);", NOTHING),
        (r#"$c = new \GuzzleHttp\Client(['timeout' => 1]);"#, NOTHING),
        ("$x = 'https://a.b';", NOTHING),
        (r#"echo '<a href="https://a.b">';"#, NOTHING),
        ("function curl_get($u) { return 1; } curl_get('https://a.b');", NOTHING),
    ];
    check("a.php", "<?php\n", &programs);
}

#[test]
fn ruby() {
    let programs = [
        (
            "require 'net/http'\nNet::HTTP.get(URI('https://a.b/c'))",
            TLS,
        ),
        (
            "require 'net/http'\nuri = URI('https://a.b')\nNet::HTTP.get_response(uri)",
            TLS,
        ),
        (
            "require 'net/http'\nuri = URI.parse(\"https://a.b/#{x}\")\nNet::HTTP.get(uri)",
            TLS,
        ),
        ("require 'open-uri'\nURI.open('https://a.b')", TLS),
        ("require 'open-uri'\nopen('https://a.b')", TLS),
        ("require 'httparty'\nHTTParty.get('https://a.b')", TLS),
        ("require 'faraday'\nFaraday.get('https://a.b')", TLS),
        (
            "require 'faraday'\nc = Faraday.new(url: 'https://a.b')",
            TLS,
        ),
        ("require 'faraday'\nc = Faraday.new('https://a.b')", TLS),
        (
            "require 'rest-client'\nRestClient.post 'https://a.b', x",
            TLS,
        ),
        (
            "require 'rest-client'\nRestClient::Request.execute(method: :get, url: 'https://a.b')",
            TLS,
        ),
        ("require 'http'\nHTTP.get('https://a.b')", TLS),
        ("require 'excon'\nExcon.new('https://a.b')", TLS),
        (
            "require 'net/http'\nh = Net::HTTP.new('a.b', 443)\nh.use_ssl = true",
            TLS,
        ),
        (
            "Net::HTTP.start(u.host, u.port, use_ssl: true) { |h| h }",
            TLS,
        ),
        ("Net::HTTP.get(URI(x))", OPEN),
        ("Net::HTTP.get(URI(ARGV[0]))", OPEN),
        ("Net::HTTP.get(x)", OPEN),
        ("HTTParty.get(x)", OPEN),
        ("Faraday.new(url: x)", OPEN),
        ("URI.open(x)", OPEN),
        ("open(url)", OPEN),
        ("client.get('https://a.b')", HANDED),
        ("@http.post('https://a.b', x)", HANDED),
        ("HTTP.headers(a: 1).get('https://a.b')", HANDED),
        ("Net::HTTP.get(URI('http://a.b'))", NOTHING),
        ("open('a')", NOTHING),
        ("open(path)", NOTHING),
        ("cache.get('a')", NOTHING),
        ("URI('https://a.b')", NOTHING),
        ("puts 'https://a.b'", NOTHING),
        ("h.delete(x)", NOTHING),
    ];
    check("a.rb", "", &programs);
}

#[test]
fn perl() {
    let programs = [
        ("use LWP::UserAgent;\nmy $u = LWP::UserAgent->new; $u->get('https://a.b');", TLS),
        ("use LWP::UserAgent;\nLWP::UserAgent->new->get('https://a.b');", TLS),
        ("use LWP::UserAgent;\nmy $u = LWP::UserAgent->new(timeout => 1); my $r = HTTP::Request->new(GET => 'https://a.b'); $u->request($r);", TLS),
        ("use LWP::Simple;\nmy $c = get('https://a.b');", TLS),
        ("use LWP::Simple;\nmy $c = get 'https://a.b';", TLS),
        ("use LWP::Simple qw(getstore);\ngetstore('https://a.b', 'c');", TLS),
        ("use HTTP::Tiny;\nHTTP::Tiny->new->get('https://a.b');", TLS),
        ("use HTTP::Tiny;\nmy $h = HTTP::Tiny->new; $h->request('POST', 'https://a.b', {});", TLS),
        ("use Mojo::UserAgent;\nMojo::UserAgent->new->get('https://a.b')->result;", TLS),
        ("use WWW::Mechanize;\nmy $m = WWW::Mechanize->new; $m->get(\"https://a.b/$x\");", TLS),
        ("use HTTP::Request::Common;\nmy $r = POST 'https://a.b', [a => 1];", TLS),
        ("use REST::Client;\nREST::Client->new(host => 'https://a.b');", TLS),
        ("my $base = 'https://a.b';\nuse LWP::UserAgent;\nmy $u = LWP::UserAgent->new; $u->get($base . '/c');", TLS),
        ("my $base = 'https://a.b';\nuse LWP::UserAgent;\nmy $u = LWP::UserAgent->new; $u->get(\"$base/c\");", TLS),
        ("use LWP::UserAgent;\nmy $u = LWP::UserAgent->new; $u->get(URI->new('https://a.b'));", TLS),
        ("use LWP::UserAgent;\nmy $u = LWP::UserAgent->new; $u->get($x);", OPEN),
        ("use LWP::Simple;\nget($ARGV[0]);", OPEN),
        ("use LWP::UserAgent;\nmy $u = LWP::UserAgent->new; $u->get(shift);", OPEN),
        ("use HTTP::Tiny;\nHTTP::Tiny->new->get($x);", OPEN),
        ("use HTTP::Request;\nHTTP::Request->new(GET => $x);", OPEN),
        ("$self->{ua}->get('https://a.b');", HANDED),
        ("my ($ua) = @_; $ua->get('https://a.b');", HANDED),
        ("$h->get('a');", NOTHING),
        ("use LWP::UserAgent;\nLWP::UserAgent->new->get('http://a.b');", NOTHING),
        ("print 'https://a.b';", NOTHING),
        ("sub get { 1 }\nget('https://a.b');", NOTHING),
        ("my %h; delete $h{a};", NOTHING),
    ];
    check("a.pl", "#!/usr/bin/perl\n", &programs);
}

#[test]
fn lua() {
    let programs = [
        ("local https = require('ssl.https')\nhttps.request('https://a.b')", TLS),
        ("local http = require('socket.http')\nhttp.request('https://a.b')", TLS),
        ("local http = require('socket.http')\nhttp.request{url = 'https://a.b'}", TLS),
        ("local r = require('resty.http').new()\nr:request_uri('https://a.b', {})", TLS),
        ("local http = require('resty.http')\nlocal h = http.new()\nh:request_uri('https://a.b')", TLS),
        ("local h = require('resty.http').new()\nh:connect({scheme = 'https', host = 'a'})", TLS),
        ("local r = require('http.request')\nr.new_from_uri('https://a.b')", TLS),
        ("local http = require('socket.http')\nhttp.request(x)", OPEN),
        ("local h = require('resty.http').new()\nh:request_uri(x)", OPEN),
        ("c:get('https://a.b')", HANDED),
        ("httpc:request_uri('https://a.b')", HANDED),
        ("t:get('a')", NOTHING),
        ("local http = require('socket.http')\nhttp.request('http://a.b')", NOTHING),
    ];
    check("a.lua", "", &programs);
}

#[test]
fn shell_scripts() {
    let programs = [
        ("curl https://a.b/c", TLS),
        ("curl -fsSL https://a.b/c -o c", TLS),
        ("wget https://a.b", TLS),
        ("wget -qO- https://a.b | tar xz", TLS),
        ("curl -X POST -H 'a: b' -d @x https://a.b", TLS),
        ("curl --url https://a.b", TLS),
        ("curl 'HTTPS://a.b'", TLS),
        (r#"curl "https://a.b/$X""#, TLS),
        ("URL=https://a.b/$V\ncurl -LO \"$URL\"", TLS),
        ("URL=https://a.b\ncurl \"${URL}/c\"", TLS),
        ("export URL=https://a.b\nwget $URL/x", TLS),
        ("f() { local u=https://a.b; curl $u; }\nf", TLS),
        ("curl --proto '=https' --tlsv1.2 -sSf https://a.b", TLS),
        ("curl --proto-default https a.b", TLS),
        ("curl --ssl-reqd smtp://a", TLS),
        ("sudo curl https://a.b", TLS),
        ("curl -x https://p.a http://a.b", TLS),
        ("if curl https://a.b; then x; fi", TLS),
        ("x=$(curl -s https://a.b)", TLS),
        ("curl $URL", OPEN),
        (r#"curl -o c "$1""#, OPEN),
        (r#"curl -fsSL "${BASE}/a""#, OPEN),
        ("URL=https://a.b\nURL=$1\ncurl $URL", OPEN),
        ("wget -i list.txt", OPEN),
        ("curl -K c.cfg", OPEN),
        ("cat l | xargs curl -O", OPEN),
        ("cat l | xargs -n 1 curl", OPEN),
        (r#"git clone "$REPO""#, OPEN),
        ("curl ${URL:-https://a.b}", OPEN),
        ("git clone https://a.b/c", TLS),
        ("git -c a=b clone --depth 1 https://a.b/c d", TLS),
        ("git submodule add https://a.b/c", TLS),
        ("git ls-remote https://a.b", TLS),
        ("pip install https://a.b/c.whl", TLS),
        ("pip install --index-url https://a.b x", TLS),
        ("helm repo add x https://a.b", TLS),
        ("kubectl apply -f https://a.b/c.yaml", TLS),
        ("rpm --import https://a.b", TLS),
        ("aria2c https://a.b", TLS),
        ("https a.b", TLS),
        ("npm config set registry https://a.b", TLS),
        ("foo https://a.b", HANDED),
        ("foo --url=https://a.b", HANDED),
        ("xdg-open https://a.b", HANDED),
        ("curl http://a.b", NOTHING),
        ("curl -e https://a.b http://c.d", NOTHING),
        ("curl -d https://a.b http://c.d", NOTHING),
        (r#"curl -H "$H" http://a.b"#, NOTHING),
        (r#"curl -o "$X" http://a.b"#, NOTHING),
        (r#"curl -u "$U" http://a.b"#, NOTHING),
        (r#"wget -nv -O "$X" http://a.b"#, NOTHING),
        ("curl --version", NOTHING),
        ("command -v curl", NOTHING),
        ("which curl", NOTHING),
        ("if ! command -v curl >/dev/null; then x; fi", NOTHING),
        ("apt-get install -y curl wget", NOTHING),
        ("echo https://a.b", NOTHING),
        ("log https://a.b", NOTHING),
        ("sed -i 's|a|b|' https://a", NOTHING),
        ("git commit -m x", NOTHING),
        (r#"git push origin "$B""#, NOTHING),
        ("git config --global url.https://a.b.insteadOf x", NOTHING),
        ("URL=https://a.b", NOTHING),
        ("curl localhost:80", NOTHING),
        (r#"[ "$X" = https://a.b ]"#, NOTHING),
        (r#"git checkout "$X""#, NOTHING),
    ];
    check("a.sh", "", &programs);
}

#[test]
fn dockerfiles() {
    let programs = [
        ("FROM a\nRUN curl https://a.b/c", TLS),
        ("FROM a\nADD https://a.b/c /c", TLS),
        ("FROM a\nADD [\"https://a.b/c\", \"/c\"]", TLS),
        ("FROM a\nRUN [\"curl\", \"https://a.b\"]", TLS),
        ("FROM a\nADD $TOOL_URL /c", OPEN),
        ("FROM a\nADD $DIR /c", NOTHING),
        ("FROM a\nADD a /c", NOTHING),
        (
            "FROM a\nHEALTHCHECK CMD curl -f http://localhost/ || exit 1",
            NOTHING,
        ),
    ];
    check("Dockerfile", "", &programs);
    check("Dockerfile_windows", "", &programs[..2]);
}

#[test]
fn commands_of_python() {
    let programs = [
        (
            "import subprocess\nsubprocess.run(['curl', 'https://a.b'])",
            TLS,
        ),
        ("import subprocess\nsubprocess.run(['curl', x])", OPEN),
        ("import os\nos.system('git clone https://a.b')", TLS),
    ];
    check("a.py", "", &programs);
}

/// Files that are made to take long.
#[test]
fn many_connections_take_no_long_time() {
    let long = "h".repeat(2_000_000);
    let keys: String = (0..50_000).map(|n| format!("k{n}: 1, ")).collect();
    let files = [
        (
            "a.js",
            format!(
                "const a = '{long}';\n{}",
                "fetch(a + b); x.get(a);\n".repeat(20_000)
            ),
        ),
        (
            "b.js",
            format!(
                "const a = {{{keys}}};\n{}",
                "axios(a); fetch(a); x.get(a); new WebSocket(a);\n".repeat(20_000)
            ),
        ),
        (
            "c.js",
            format!(
                "fetch({}'https://a.b'{})",
                "new URL(".repeat(20_000),
                ")".repeat(20_000)
            ),
        ),
        ("d.js", format!("a{}", ".get('https://a.b')".repeat(50_000))),
        (
            "e.js",
            format!(
                "let a = b;\n{}fetch(a)",
                "a = a + a; a = new URL(a, a); a = {url: a, uri: a, href: a};\n".repeat(3_000)
            ),
        ),
        (
            "a.php",
            format!(
                "<?php $a = [{}];\n{}",
                keys.replace('k', "'k").replace(':', "' =>"),
                "$c = new GuzzleHttp\\Client($a); $c->get($a); curl_setopt_array($c, $a);\n"
                    .repeat(10_000)
            ),
        ),
        (
            "a.rb",
            format!(
                "a = '{long}'\n{}",
                "Faraday.get(a + b)\nc.get(a)\nNet::HTTP.get(URI(a))\n".repeat(10_000)
            ),
        ),
        (
            "a.pl",
            format!(
                "use LWP::Simple;\nmy $a = '{long}';\n{}",
                "get($a . $b); $u->get($a);\n".repeat(10_000)
            ),
        ),
        (
            "a.lua",
            format!(
                "local a = '{long}'\nlocal h = require('socket.http')\n{}",
                "h.request(a .. b)\n".repeat(10_000)
            ),
        ),
    ];
    for (name, text) in files {
        let started = Instant::now();
        let mut detector = Cryptography::new([]);
        walk::bytes(
            text.as_bytes(),
            name,
            &mut [&mut detector],
            Limits::default(),
        );
        let took = started.elapsed();
        eprintln!("{name}: {took:?}");
        assert!(took < limit::seconds(30), "{name}: {took:?}");
    }
}

#[test]
fn cpp_allocated_tls_clients_require_the_right_type_and_operation() {
    check(
        "client.cpp",
        "#include <QSslSocket>\n",
        &[
            ("void f() { sock = new QSslSocket(this); sock->connectToHostEncrypted(host, 443); }", TLS),
            ("void f() { auto *sock = new QSslSocket(); sock->startClientEncryption(); }", TLS),
            ("C::C(int x) : field{x} { sock = new QSslSocket(this); sock->connectToHostEncrypted(host, 443); }", TLS),
            ("C::C(int x) : field{x} { obj.sock = new QSslSocket(this); sock->startClientEncryption(); }", NOTHING),
            ("void f() { sock = new QSslSocket(this); sock->connectToHost(host, 80); }", NOTHING),
            ("void f() { sock = new QSslSocket(); other->startClientEncryption(); }", NOTHING),
            ("void f() { sock = new QSslSocket(); } void g() { sock->startClientEncryption(); }", NOTHING),
        ],
    );
    check(
        "client.cpp",
        "#include <Poco/Net/HTTPSClientSession.h>\n",
        &[
            ("using Poco::Net::HTTPSClientSession; void f() { auto s = std::make_unique<HTTPSClientSession>(host); }", TLS),
            ("void f() { auto s = std::make_shared<Poco::Net::HTTPSClientSession>(host); }", TLS),
            ("void f() { auto s = std::make_unique<HTTPClientSession>(host); }", NOTHING),
            ("void f() { auto s = std::make_unique<Other::HTTPSClientSession>(host); }", NOTHING),
            ("void f() { auto s = other::make_unique<Poco::Net::HTTPSClientSession>(host); }", NOTHING),
        ],
    );
}

#[test]
fn native_client_headers_and_connections() {
    let cpprest_header = "cpprest/http_client.h";
    let cpprest_https = r#"web::http::client::http_client client(U("https://example.org"))"#;
    for (header, yes, no) in [
        (
            "QSslSocket",
            "QSslSocket sock; sock.connectToHostEncrypted(host,443)",
            "QSslSocket sock; sock.connectToHost(host,80)",
        ),
        (
            "QWebSocket",
            r#"QWebSocket socket; socket.open(QUrl("wss://example.org"))"#,
            r#"QWebSocket socket; socket.open(QUrl("ws://example.org"))"#,
        ),
        (
            "httplib.h",
            r#"httplib::Client client("https://example.org")"#,
            r#"httplib::Client client("http://example.org")"#,
        ),
        (
            "Poco/Net/HTTPSClientSession.h",
            "Poco::Net::HTTPSClientSession session(host)",
            "Poco::Net::HTTPClientSession session(host)",
        ),
        (
            "boost/beast/ssl.hpp",
            "ssl::context ctx(ssl::context::tls_client)",
            "beast::tcp_stream stream(ioc)",
        ),
        (
            cpprest_header,
            cpprest_https,
            r#"web::http::client::http_client client(U("http://example.org"))"#,
        ),
        (
            "libwebsockets.h",
            "lws_client_connect_info info; info.ssl_connection=LCCSCF_USE_SSL; lws_client_connect_via_info(&info)",
            "lws_client_connect_info info; info.ssl_connection=0; lws_client_connect_via_info(&info)",
        ),
        (
            "mongoose.h",
            r#"mg_http_connect(mgr,"https://example.org",cb,0)"#,
            r#"mg_http_connect(mgr,"http://example.org",cb,0)"#,
        ),
        (
            "grpcpp/grpcpp.h",
            "grpc::SslCredentials(opts)",
            "grpc::InsecureChannelCredentials()",
        ),
        (
            "libpq-fe.h",
            r#"PQconnectdb("host=db sslmode=require")"#,
            r#"PQconnectdb("host=db sslmode=disable")"#,
        ),
        (
            "mysql/mysql.h",
            "mysql_ssl_set(conn,key,cert,ca,path,cipher)",
            "mysql_real_connect(conn,host,user,pass,db,port,sock,0)",
        ),
        (
            "hiredis/hiredis_ssl.h",
            "redisInitiateSSLWithContext(conn,ctx)",
            "redisConnect(host,port)",
        ),
    ] {
        let include=format!("#include <{header}>\n");
        for (body,expected) in [(yes,TLS),(no,NOTHING)] {
            let program=format!("void f() {{ {body}; }}");
            check("client.cpp",&include,&[(&program,expected)]);
        }
    }
    for (header, call) in [
        ("httplib.h", "httplib::Client client(endpoint)"),
        ("mongoose.h", "mg_ws_connect(mgr, endpoint, cb, 0, nullptr)"),
        ("libpq-fe.h", "PQconnectdb(config)"),
        ("QWebSocket", "QWebSocket socket; socket.open(endpoint)"),
        (
            cpprest_header,
            "web::http::client::http_client client(endpoint)",
        ),
    ] {
        check(
            "client.cpp",
            &format!("#include <{header}>\n"),
            &[(&format!("void f() {{ {call}; }}"), OPEN)],
        );
    }

    let program = format!("#include <{cpprest_header}>\nvoid f() {{\n    {cpprest_https};\n}}\n");
    let result = walk::bytes(
        program.as_bytes(),
        "client.cpp",
        &mut [&mut Cryptography::new([])],
        Limits::default(),
    );
    let findings = result["findings"]["cryptography"].as_array().unwrap();
    let tls_lines: Vec<_> = findings
        .iter()
        .filter(|finding| finding["name"] == "TLS")
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .map(|place| place["line"].as_u64().unwrap())
        .collect();
    assert_eq!(tls_lines, [3], "{result}");
}
