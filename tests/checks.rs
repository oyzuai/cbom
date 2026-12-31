//! Whether a program checks the certificates of its connections. It is only said
//! to be off where that is written, and one that can't be told is never left out.

mod limit;

use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    sarif,
    walk::{self, Limits},
};
use serde_json::Value;
use std::time::Instant;

fn scan(name: &str, text: &str) -> Value {
    // These are only read as part of a checkout.
    let mut detector = match name {
        "a.go" | "a.java" | "a.kt" | "a.cs" | "a.dart" | "a.swift" => Cryptography::of_source([]),
        _ => Cryptography::new([]),
    };
    let all: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
    walk::bytes(text.as_bytes(), name, all, Limits::default())
}

/// What is expected are the words for all places with TLS, `tls` where nothing is
/// said of the check, and `maybe` or `open-off` for what is reported as not read.
fn check(name: &str, programs: &[(&str, &str)]) {
    for (program, expected) in programs {
        let answer = scan(name, program);
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        let tls = findings.iter().filter(|finding| finding["name"] == "TLS");
        let places = tls.flat_map(|finding| finding["occurrences"].as_array().unwrap());
        let mut said: Vec<&str> = places
            .map(|place| place["certificate_check"].as_str().unwrap_or("tls"))
            .collect();
        let unread = answer["detectors"][0]["parts"].to_string();
        if unread.contains("may turn the check of certificates off") {
            said.push("maybe");
        }
        if unread.contains("and then without a check of the certificate") {
            said.push("open-off");
        }
        said.sort_unstable();
        said.dedup();
        let mut expected: Vec<_> = expected.split(' ').filter(|word| *word != "none").collect();
        expected.sort_unstable();
        assert_eq!(said, expected, "{name}: {program}: {unread}");
    }
}

#[test]
fn ordinary_go_fields() {
    let report = scan(
        "a.go",
        r#"
package p
import "crypto/tls"
import "crypto/x509"
type ordinary struct { CipherSuites []uint16; SignatureAlgorithm int; InsecureSkipVerify bool }
func f() {
    o := ordinary{}
    o.CipherSuites = []uint16{1}
    o.SignatureAlgorithm = 2
    o.InsecureSkipVerify = true
    _, _ = tls.Config{}, x509.Certificate{}
}
"#,
    );
    assert_eq!(
        report["findings"]["cryptography"]
            .as_array()
            .map_or(0, Vec::len),
        0,
        "{report}"
    );
    assert_eq!(
        report["detectors"][0]["parts"]
            .as_array()
            .map_or(0, Vec::len),
        0,
        "{report}"
    );
}

#[test]
fn go_embedded_tls_config() {
    check(
        "a.go",
        &[(
            "package p
import \"crypto/tls\"
type config struct { *tls.Config }
func configure(c *config) {
    c.InsecureSkipVerify = true
}",
            "off",
        )],
    );
}

#[test]
fn a_check_that_is_set_on_an_object_is_at_its_own_line() {
    let program =
        "import requests\ns = requests.Session()\n\n\ns.verify = False\ns.get('https://a.b')\n";
    let answer = scan("a.py", program);
    let places = answer["findings"]["cryptography"][0]["occurrences"].as_array();
    let is_off = |place: &&Value| place["certificate_check"] == "off";
    let off: Vec<_> = places.unwrap().iter().filter(is_off).collect();
    assert_eq!(off[0]["line"], 5, "{off:?}");
}

#[test]
fn shell_scripts() {
    check(
        "a.sh",
        &[
            ("curl -k https://a.b", "off"),
            ("curl -fsSLk https://a.b", "off"),
            ("curl -sko x https://a.b", "off"),
            ("curl -o k https://a.b", "tls"),
            ("curl -ok https://a.b", "tls"),
            ("curl --insecure https://a.b", "off"),
            ("curl -k http://a.b", "none"),
            ("curl -k \"$URL\"", "open-off"),
            ("wget --no-check-certificate https://a.b", "off"),
            ("wget -k https://a.b", "tls"),
            ("curl https://a.b\ncurl -k https://a.b", "off tls"),
            ("git -c http.sslVerify=false clone https://a.b/c", "off"),
            ("git config --global http.sslVerify false", "off"),
            ("git config --global http.sslVerify true", "none"),
            ("git config http.sslVerify \"$X\"", "maybe"),
            ("export NODE_TLS_REJECT_UNAUTHORIZED=0", "off"),
            ("NODE_TLS_REJECT_UNAUTHORIZED=0 node a.js", "off"),
            ("export NODE_TLS_REJECT_UNAUTHORIZED=1", "none"),
            ("export NODE_TLS_REJECT_UNAUTHORIZED=$X", "maybe"),
            ("export GIT_SSL_NO_VERIFY=true", "off"),
            ("GIT_SSL_NO_VERIFY=1 git clone https://a.b", "off tls"),
            ("npm config set strict-ssl false", "off"),
            ("yarn config set strict-ssl false", "off"),
            ("npm config set strict-ssl=false", "off"),
            ("npm install --no-strict-ssl", "off"),
            ("pip install --trusted-host pypi.org x", "off"),
            ("pip config set global.index-url https://a.b", "tls"),
            ("kubectl --insecure-skip-tls-verify get pods", "off"),
            ("kubectl get pods --insecure-skip-tls-verify=true", "off"),
            ("kubectl get pods --insecure-skip-tls-verify=false", "none"),
            ("podman push --tls-verify=false x", "off"),
            ("podman push --tls-verify=$V x", "maybe"),
            ("aws s3 ls --no-verify-ssl", "off"),
            ("http --verify=no https://a.b", "off"),
            ("echo \"curl -k https://a.b\"", "none"),
            ("echo --insecure-skip-tls-verify", "none"),
            ("# curl -k https://a.b\nls", "none"),
            ("grep -k https://a.b x", "none"),
            ("wget --check-certificate https://a.b", "tls"),
        ],
    );
    check(
        "Dockerfile",
        &[
            ("FROM a\nENV NODE_TLS_REJECT_UNAUTHORIZED=0", "off"),
            ("FROM a\nENV NODE_TLS_REJECT_UNAUTHORIZED 0", "off"),
            ("FROM a\nRUN curl -k https://a.b", "off"),
            (
                "FROM a\nARG X\nENV NODE_TLS_REJECT_UNAUTHORIZED=$X",
                "maybe",
            ),
        ],
    );
}

#[test]
fn settings() {
    check(
        "a.yaml",
        &[
            ("scrape_configs:\n- job_name: x\n  scheme: https\n  tls_config:\n    insecure_skip_verify: true\n", "off tls"),
            ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\nspec:\n  containers:\n  - name: a\n    image: b\n    env:\n    - name: NODE_TLS_REJECT_UNAUTHORIZED\n      value: \"0\"\n", "off"),
            ("- hosts: all\n  tasks:\n  - get_url:\n      url: https://a.b\n      dest: /x\n      validate_certs: no\n", "off tls"),
            ("a:\n  tls:\n    insecureSkipVerify: false\n", "none"),
        ],
    );
}

#[test]
fn python() {
    check(
        "a.py",
        &[
            ("import requests\nrequests.get('https://a.b', verify=False)", "off"),
            ("import requests\nrequests.get('https://a.b', verify=True)", "tls"),
            ("import requests\nrequests.get('https://a.b', verify='/ca.pem')", "tls"),
            ("import requests\nV=False\nrequests.get('https://a.b', verify=V)", "off"),
            ("import requests\nimport sys\nrequests.get('https://a.b', verify=sys.argv[1])", "maybe tls"),
            ("import requests\nimport sys\nrequests.get(sys.argv[1], verify=False)", "open-off"),
            ("import requests\nrequests.get('http://a.b', verify=False)", "none"),
            ("import requests\ns=requests.Session()\ns.verify=False\ns.get('https://a.b')", "off tls"),
            ("import requests\ns=requests.Session()\ns.verify=True\ns.get('https://a.b')", "tls"),
            ("import requests\nclass A:\n def __init__(self):\n  self.s=requests.Session()\n  self.s.verify=False\n def g(self):\n  self.s.get('https://a.b')", "off tls"),
            ("import requests\ndef f(u, verify=True):\n return requests.get(u, verify=verify)\nf('https://a.b')", "tls"),
            ("import requests\ndef f(u, verify=True):\n return requests.get(u, verify=verify)\nf('https://a.b', verify=False)", "maybe tls"),
            ("import requests\ndef f(u, verify):\n return requests.get(u, verify=verify)\nf('https://a.b', verify=False)", "off"),
            ("import httpx\nhttpx.Client(verify=False)", "off"),
            ("import httpx\nhttpx.get('https://a.b', verify=False)", "off"),
            ("import httpx\nhttpx.AsyncClient(verify=False, base_url='https://a.b')", "off"),
            ("import httpx\nhttpx.Client(verify=True)", "none"),
            ("import aiohttp\nasync def f():\n async with aiohttp.ClientSession() as s:\n  await s.get('https://a.b', ssl=False)", "off"),
            ("import aiohttp\naiohttp.TCPConnector(ssl=False)", "off"),
            ("import aiohttp\naiohttp.TCPConnector(verify_ssl=False)", "off"),
            ("import ssl\nc=ssl.create_default_context()\nc.check_hostname=False\nc.verify_mode=ssl.CERT_NONE", "hostname-off off tls"),
            ("import ssl\nc=ssl.create_default_context()\nc.check_hostname=False", "hostname-off tls"),
            ("import ssl\nc=ssl.create_default_context()\nc.verify_mode=ssl.CERT_REQUIRED", "tls"),
            ("import ssl\nssl._create_default_https_context = ssl._create_unverified_context", "off"),
            ("import ssl, urllib.request\nurllib.request.urlopen('https://a.b', context=ssl._create_unverified_context())", "off tls"),
            ("import ssl\nssl.wrap_socket(s, cert_reqs=ssl.CERT_NONE)", "off"),
            ("import urllib3\nurllib3.PoolManager(cert_reqs='CERT_NONE')", "off"),
            ("import urllib3, ssl\nurllib3.PoolManager(cert_reqs=ssl.CERT_NONE)", "off"),
            ("import urllib3\nurllib3.PoolManager(cert_reqs='CERT_REQUIRED')", "none"),
            ("import urllib3\nurllib3.HTTPSConnectionPool('a', assert_hostname=False)", "hostname-off"),
            ("import websocket, ssl\nwebsocket.create_connection('wss://a.b', sslopt={'cert_reqs': ssl.CERT_NONE})", "off"),
            ("from OpenSSL import SSL\nc=SSL.Context(SSL.TLS_METHOD)\nc.set_verify(SSL.VERIFY_NONE, None)", "off tls"),
            ("import os\nos.environ['NODE_TLS_REJECT_UNAUTHORIZED']='0'", "off"),
            ("import subprocess\nsubprocess.run(['curl','-k','https://a.b'])", "off"),
            ("class A: pass\na=A()\na.verify=False\na.check_hostname=False", "none"),
            ("import requests\nrequests.get('https://a.b', **{'verify': False})", "off"),
            ("import requests\nk={'verify': False}\nrequests.get('https://a.b', **k)", "off"),
            ("import requests\ndef f(**kw):\n return requests.get('https://a.b', **kw)", "tls"),
            ("import requests\ndef f(**kw):\n return requests.get('https://a.b', **kw)\nf(verify=False)", "tls"),
            ("import requests, os\nrequests.get('https://a.b', verify=os.environ.get('V') != '0')", "maybe tls"),
            ("import requests\nv = not True\nrequests.get('https://a.b', verify=None)", "tls"),
            ("import requests\nrequests.request('GET','https://a.b', verify=0)", "off"),
        ],
    );
}

#[test]
fn javascript() {
    check(
        "a.js",
        &[
            ("fetch('https://a.b')", "tls"),
            ("new https.Agent({rejectUnauthorized: false})", "off"),
            ("const a={'rejectUnauthorized':!1}", "off"),
            ("a.rejectUnauthorized = false", "off"),
            ("a={rejectUnauthorized: true}", "none"),
            ("a={rejectUnauthorized: o.x}", "maybe"),
            ("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'", "off"),
            ("process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0", "off"),
            ("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1'", "none"),
            ("if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') x()", "none"),
            ("spawn('a',{env:{NODE_TLS_REJECT_UNAUTHORIZED:'0'}})", "off"),
            ("a={checkServerIdentity: () => undefined}", "hostname-off"),
            ("a={checkServerIdentity: () => {}}", "hostname-off"),
            ("a={checkServerIdentity: (h,c) => { return undefined; }}", "hostname-off"),
            ("a={checkServerIdentity: function(){}}", "hostname-off"),
            ("a={checkServerIdentity: (h,c) => check(h,c)}", "none"),
            ("a={checkServerIdentity: tls.checkServerIdentity}", "none"),
            ("request({url:'https://a.b', strictSSL:false})", "off"),
            ("puppeteer.launch({ignoreHTTPSErrors:true})", "off"),
            ("puppeteer.launch({ignoreHTTPSErrors:false})", "none"),
            ("// rejectUnauthorized: false\nlet a", "none"),
            ("let s='rejectUnauthorized: false'", "none"),
            ("const {rejectUnauthorized} = o", "none"),
            ("const {rejectUnauthorized: rejectUnauthorized} = o", "none"),
            ("const axios=require('axios');const https=require('https');axios.get('https://a.b',{httpsAgent:new https.Agent({rejectUnauthorized:false})})", "off tls"),
        ],
    );
    check(
        "a.ts",
        &[
            (
                "interface A { rejectUnauthorized: boolean; b: string }",
                "none",
            ),
            ("interface A { rejectUnauthorized?: boolean }", "none"),
            ("const a: A = { rejectUnauthorized: false }", "off"),
        ],
    );
}

#[test]
fn php() {
    check(
        "a.php",
        &[
            ("<?php curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);", "off"),
            ("<?php curl_setopt($c, CURLOPT_SSL_VERIFYPEER, 0);", "off"),
            ("<?php curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true);", "none"),
            ("<?php curl_setopt($c, CURLOPT_SSL_VERIFYPEER, FALSE);", "off"),
            ("<?php curl_setopt($c, CURLOPT_SSL_VERIFYPEER, $x);", "maybe"),
            ("<?php curl_setopt($c, CURLOPT_SSL_VERIFYHOST, 0);", "hostname-off"),
            ("<?php curl_setopt($c, CURLOPT_SSL_VERIFYHOST, 2);", "none"),
            ("<?php curl_setopt_array($c, [CURLOPT_SSL_VERIFYPEER => false]);", "off"),
            ("<?php curl_setopt_array($c, [\\CURLOPT_SSL_VERIFYPEER => false]);", "off"),
            ("<?php $a=['ssl'=>['verify_peer'=>false,'verify_peer_name'=>false]];", "hostname-off off"),
            ("<?php $c = new \\GuzzleHttp\\Client(['verify' => false]);", "off"),
            ("<?php $a=['verify' => false];", "none"),
            ("<?php $c = new \\GuzzleHttp\\Client(['verify' => $x]);", "none"),
            ("<?php wp_remote_get('https://a.b', ['sslverify' => false]);", "off tls"),
            ("<?php use Illuminate\\Support\\Facades\\Http; Http::withoutVerifying()->get('https://a.b');", "off"),
            ("<?php $a['verify_peer'] = false;", "off"),
            ("<?php if ($a['verify_peer'] == false) b();", "none"),
        ],
    );
}

#[test]
fn ruby() {
    check(
        "a.rb",
        &[
            ("http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "off"),
            ("http.verify_mode = OpenSSL::SSL::VERIFY_PEER", "none"),
            (
                "Net::HTTP.start(h, p, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE)",
                "off tls",
            ),
            ("a = {:verify_mode => OpenSSL::SSL::VERIFY_NONE}", "off"),
            ("http.verify_mode = x", "maybe"),
            (
                "RestClient::Request.execute(url: 'https://a.b', verify_ssl: false)",
                "off tls",
            ),
            ("HTTParty.get('https://a.b', verify: false)", "off tls"),
            ("foo(verify: false)", "none"),
            (
                "Faraday.new('https://a.b', ssl: {verify: false})",
                "off tls",
            ),
            ("http.verify_hostname = false", "hostname-off"),
            ("a.openssl_verify_mode = 'none'", "off"),
            ("x if http.verify_mode == OpenSSL::SSL::VERIFY_NONE", "none"),
            ("Excon.defaults[:ssl_verify_peer] = false", "off"),
            ("ENV['NODE_TLS_REJECT_UNAUTHORIZED']='0'", "none"),
        ],
    );
}

#[test]
fn perl() {
    check(
        "a.pl",
        &[
            (
                "use strict;\nmy $u = LWP::UserAgent->new(ssl_opts => { verify_hostname => 0 });",
                "hostname-off",
            ),
            (
                "use strict;\nmy $u = LWP::UserAgent->new(ssl_opts => { verify_hostname => 1 });",
                "none",
            ),
            (
                "use strict;\n$ENV{PERL_LWP_SSL_VERIFY_HOSTNAME} = 0;",
                "hostname-off",
            ),
            (
                "use strict;\n$ENV{'PERL_LWP_SSL_VERIFY_HOSTNAME'} = 0;",
                "hostname-off",
            ),
            ("use strict;\nHTTP::Tiny->new(verify_SSL => 0);", "off"),
            (
                "use strict;\nmy %a = (SSL_verify_mode => SSL_VERIFY_NONE);",
                "off",
            ),
            (
                "use strict;\nmy %a = (SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE);",
                "off",
            ),
            ("use strict;\nmy %a = (SSL_verify_mode => 0x00);", "off"),
            ("use strict;\nmy %a = (SSL_verify_mode => $x);", "maybe"),
            ("use strict;\n$c->setopt(CURLOPT_SSL_VERIFYPEER, 0);", "off"),
        ],
    );
}

#[test]
fn lua() {
    check(
        "a.lua",
        &[
            (
                "local r = httpc:request_uri('https://a.b', {ssl_verify = false})",
                "off",
            ),
            ("local a = {ssl_verify = true}", "none"),
            (
                "local ssl=require('ssl')\nlocal p = {mode='client', verify='none'}",
                "off",
            ),
            ("local p = {verify='none'}", "none"),
            ("local a = {ssl_verify = x}", "maybe"),
            ("c:setopt{ssl_verifypeer=false}", "off"),
        ],
    );
}

/// All of a finding is as bad as its worst place, which is always listed.
/// Only what the reader of source finds; `corpus.rs` has a program too.
#[test]
fn go() {
    let programs = [
        ("c := tls.Config{InsecureSkipVerify: true}", "off"),
        (
            "c := &tls.Config{InsecureSkipVerify: true, MinVersion: 3}",
            "off",
        ),
        ("c := &tls.Config{\nInsecureSkipVerify: true,\n}", "off"),
        (
            "c := []*tls.Config{{ServerName: a}}; c[0].InsecureSkipVerify = true",
            "off",
        ),
        ("c := []*tls.Config{{InsecureSkipVerify: true}}", "off"),
        (
            "c := []tls.Config{{ServerName: a}, {InsecureSkipVerify: true}}",
            "off",
        ),
        (
            "c := map[string]tls.Config{\"a\": {InsecureSkipVerify: true}}",
            "off",
        ),
        (
            "c := map[string][]*tls.Config{\"a\": {{InsecureSkipVerify: true}}}",
            "off",
        ),
        (
            "c := map[[2]int]map[string][]tls.Config{a: {\"b\": {{}, {InsecureSkipVerify: true}}}}",
            "off",
        ),
        (
            "c := [][]tls.Config{{{InsecureSkipVerify: false}}, {{ServerName: a}}}",
            "none",
        ),
        (
            "c := [][]tls.Config{{{ServerName: f(b{{{InsecureSkipVerify: true}}})}}}",
            "none",
        ),
        (
            "c := []*tls.Config{{InsecureSkipVerify: true, VerifyConnection: check}}",
            "maybe",
        ),
        ("c := []*tls.Config{f(b{InsecureSkipVerify: true})}", "none"),
        (
            "type b struct { InsecureSkipVerify bool }; c := []*tls.Config{f(b{InsecureSkipVerify: true})}",
            "none",
        ),
        (
            "c := []*tls.Config{}\nd := a{{InsecureSkipVerify: true}}",
            "none",
        ),
        (
            "type C = tls.Config\nc := C{InsecureSkipVerify: true}",
            "off",
        ),
        (
            "type C tls.Config\nc := []C{{InsecureSkipVerify: true}}",
            "off",
        ),
        (
            "type C = tls.Config\nc := b.C{InsecureSkipVerify: true}",
            "none",
        ),
        ("c.InsecureSkipVerify = true", "off"),
        ("var c tls.Config; c.InsecureSkipVerify = true", "off"),
        ("t.TLSClientConfig.InsecureSkipVerify = true", "off"),
        ("var t struct { TLSClientConfig *tls.Config }; t.TLSClientConfig.InsecureSkipVerify = true", "off"),
        ("c.InsecureSkipVerify = true\ngo f()", "off"),
        ("var c tls.Config; c.InsecureSkipVerify = true\ngo f()", "off"),
        ("c := &tls.Config{InsecureSkipVerify: false}", "none"),
        ("c.InsecureSkipVerify = false", "none"),
        ("var c tls.Config; c.InsecureSkipVerify = false", "none"),
        ("c := &tls.Config{InsecureSkipVerify: insecure}", "maybe"),
        (
            "c := &tls.Config{InsecureSkipVerify: true && insecure}",
            "maybe",
        ),
        ("c := &tls.Config{InsecureSkipVerify: !verify}", "maybe"),
        ("c.InsecureSkipVerify = o.Insecure", "maybe"),
        // Its own function checks, or can.
        (
            "c := &tls.Config{InsecureSkipVerify: true, VerifyConnection: check}",
            "maybe",
        ),
        (
            "c.InsecureSkipVerify = true\nc.VerifyPeerCertificate = check",
            "maybe",
        ),
        (
            "var c tls.Config; c.InsecureSkipVerify = true\nc.VerifyPeerCertificate = check",
            "maybe",
        ),
        // Nothing is set.
        ("if c.InsecureSkipVerify == true { f() }", "none"),
        ("if c.InsecureSkipVerify { f() }", "none"),
        ("x := other{InsecureSkipVerify: true}", "none"),
        ("type other struct { InsecureSkipVerify bool }; x := other{InsecureSkipVerify: true}", "none"),
        ("x := \"tls.Config{InsecureSkipVerify: true}\"", "none"),
        ("// c.InsecureSkipVerify = true", "none"),
    ];
    for (body, expected) in programs {
        let text = |import| format!("package a\nimport {import}\nfunc f() {{\n{body}\n}}\n");
        check("a.go", &[(&text("\"crypto/tls\""), expected)]);
    }
    check(
        "a.go",
        &[
            (
                "package a\nimport t \"crypto/tls\"\nvar c = t.Config{InsecureSkipVerify: true}",
                "off",
            ),
            (
                "package a\nimport . \"crypto/tls\"\nvar c = Config{InsecureSkipVerify: true}",
                "off",
            ),
            (
                "package a\nimport \"a/tls\"\nvar c = tls.Config{InsecureSkipVerify: true}",
                "none",
            ),
            (
                "package a\nimport \"net/http\"\nfunc f() { t.TLSClientConfig.InsecureSkipVerify = true }",
                "off",
            ),
            (
                "package a\nimport \"net/http\"\nfunc f(t *http.Transport) { t.TLSClientConfig.InsecureSkipVerify = true }",
                "off",
            ),
        ],
    );
}

/// The same for Java, which has it in the code of a method.
#[test]
fn java() {
    let manager = "public void checkServerTrusted(X509Certificate[] chain, String type)";
    let verifier = "public boolean verify(String host, SSLSession session)";
    let programs = [
        (manager, "", "off"),
        (manager, "log.info(\"all\");", "off"),
        (manager, "for (X509Certificate one : chain) { one.checkValidity(); }", "off"),
        (manager, "return;", "off"),
        (manager, "try { System.out.println(chain[0]); } catch (Exception e) { }", "off"),
        (manager, "next.checkServerTrusted(chain, type);", "none"),
        (manager, "throw new CertificateException();", "none"),
        (manager, "if (bad(chain)) throw new CertificateException();", "none"),
        (manager, "if (all) return; next.checkServerTrusted(chain, type);", "maybe"),
        (manager, "if (!all) { next.checkServerTrusted(chain, type); }", "maybe"),
        (
            manager,
            "if (all) { return; } else { next.checkServerTrusted(chain, type); }",
            "maybe",
        ),
        (
            manager,
            "if (a) next.checkServerTrusted(chain, type); else if (b) last.check(chain); else throw x;",
            "none",
        ),
        (
            manager,
            "try { next.checkServerTrusted(chain, type); } catch (Exception e) { log.warn(e); }",
            "maybe",
        ),
        (
            manager,
            "try { next.checkServerTrusted(chain, type); } catch (Exception e) { throw e; } finally { log.info(1); }",
            "none",
        ),
        (
            manager,
            "try (var a = b()) { next.checkServerTrusted(chain, type); }",
            "none",
        ),
        (
            manager,
            "do { next.checkServerTrusted(chain, type); } while (more());",
            "none",
        ),
        (
            manager,
            "switch (a) { case 1: return; default: next.checkServerTrusted(chain, type); }",
            "maybe",
        ),
        (
            manager,
            "synchronized (this) { next.checkServerTrusted(chain, type); }",
            "none",
        ),
        (verifier, "return true;", "hostname-off"),
        (verifier, "log.info(host); return true;", "hostname-off"),
        (verifier, "return false;", "none"),
        (verifier, "return next.verify(host, session);", "none"),
        (verifier, "return all || next.verify(host, session);", "maybe"),
        (verifier, "if (all) return true; return next.verify(host, session);", "maybe"),
        (verifier, "return all;", "maybe"),
        (
            verifier,
            "try { check(host, session); return true; } catch (Exception e) { return false; }",
            "none",
        ),
        (
            "public void onReceivedSslError(WebView a, SslErrorHandler handler, SslError e)",
            "handler.proceed();",
            "off",
        ),
        (
            "public void onReceivedSslError(WebView a, SslErrorHandler handler, SslError e)",
            "if (all) handler.proceed(); else handler.cancel();",
            "maybe",
        ),
        (
            "public void onReceivedSslError(WebView a, SslErrorHandler handler, SslError e)",
            "handler.cancel();",
            "none",
        ),
        // Others by these names.
        ("public void checkServerTrusted(String chain)", "", "none"),
        ("public void checkClientTrusted(X509Certificate[] chain, String type)", "", "none"),
        ("public boolean verify(String text, String signature)", "return true;", "none"),
        ("abstract void f(); Object g()", "return true;", "none"),
        // A function without a name, by who gets it.
        ("void f()", "a.setHostnameVerifier((host, session) -> true);", "hostname-off"),
        (
            "void f()",
            "a.setHostnameVerifier((host, session) -> { return true; });",
            "hostname-off",
        ),
        ("void f()", "HostnameVerifier all = (host, session) -> true;", "hostname-off"),
        ("HostnameVerifier f()", "return (host, session) -> true;", "hostname-off"),
        ("void f()", "a.loadTrustMaterial(null, (chain, type) -> true);", "off"),
        ("void f()", "a.loadTrustMaterial(f(1, 2), (chain, type) -> all);", "maybe"),
        ("void f()", "a.setHostnameVerifier((host, session) -> false);", "none"),
        ("void f()", "a.filter((host, session) -> true);", "none"),
        ("void f()", "g(b, x = (host, session) -> true);", "none"),
        ("void f()", "g(b ? null : (host, session) -> true);", "none"),
        (
            "void f()",
            "Object a = new SSLConnectionSocketFactory(context, (host, session) -> true);",
            "hostname-off",
        ),
        (
            "void f()",
            "a(new SSLConnectionSocketFactory(b, new String[] {\"TLSv1.2\"}, null, (host, session) -> true));",
            "hostname-off",
        ),
        ("void f()", "a.setHostnameVerifier(((host, session) -> true));", "hostname-off"),
        ("void f()", "a.setHostnameVerifier(b ? (host, session) -> true : null);", "maybe"),
        ("void f()", "a.setHostnameVerifier(b.c(1) ? null : (host, session) -> true);", "maybe"),
        ("void f()", "HostnameVerifier a = b == 1 ? null : (host, session) -> true;", "maybe"),
        ("HostnameVerifier f()", "return b ? (host, session) -> true : null;", "maybe"),
        ("void f()", "a.b(InsecureTrustManagerFactory.INSTANCE);", "off"),
        // Settings of libraries.
        ("void f()", "new NetClientOptions().setTrustAll(true);", "off"),
        ("void f()", "new NetClientOptions().setTrustAll(false);", "none"),
        ("void f()", "boolean all = true; new NetClientOptions().setTrustAll(all);", "off"),
        ("void f(boolean all)", "new NetClientOptions().setTrustAll(all);", "maybe"),
        ("void f()", "new NetClientOptions().setVerifyHost(false);", "hostname-off"),
        ("void f()", "a.b(NoopHostnameVerifier.INSTANCE);", "hostname-off"),
        ("void f()", "a.b(new TrustAllStrategy());", "off"),
        (
            "void f()",
            "a.b(all ? NoopHostnameVerifier.INSTANCE : other);",
            "maybe",
        ),
        (
            "void f()",
            "System.setProperty(\"jdk.internal.httpclient.disableHostnameVerification\", \"true\");",
            "hostname-off",
        ),
        (
            "void f()",
            "System.setProperty(\"jdk.internal.httpclient.disableHostnameVerification\", \"false\");",
            "none",
        ),
    ];
    for (method, body, expected) in programs {
        let text = format!(
            "package a;\nimport io.vertx.core.net.NetClientOptions;\nimport org.apache.hc.client5.http.ssl.*;\n\
             import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;\n\
             import org.apache.hc.client5.http.ssl.TrustAllStrategy;\n\
             import io.netty.handler.ssl.util.*;\n\
             class A {{ {method} {{ {body} }} }}\n"
        );
        check("a.java", &[(&text, expected)]);
    }
}

#[test]
fn kotlin() {
    let manager =
        "override fun checkServerTrusted(chain: Array<out X509Certificate>?, type: String?)";
    let verifier = "override fun verify(host: String?, session: SSLSession?): Boolean";
    let page =
        "override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, e: SslError)";
    let programs = [
        (manager, "{}", "off"),
        (manager, "= Unit", "off"),
        (manager, "{ Log.w(TAG, \"all ${chain[0]}\", Exception()) }", "off"),
        (manager, "{ return }", "off"),
        (manager, "{ next.checkServerTrusted(chain, type) }", "none"),
        (manager, "= next.checkServerTrusted(chain, type)", "none"),
        (manager, "= throw CertificateException()", "none"),
        (manager, "{ throw CertificateException() }", "none"),
        (manager, "{\nif (bad(chain))\nthrow CertificateException()\n}", "none"),
        (manager, "{\nif (all) return\nnext.checkServerTrusted(chain, type)\n}", "maybe"),
        (manager, "{\nif (all)\nthrow CertificateException()\n}", "maybe"),
        (
            manager,
            "{\nif (all) {\nreturn\n}\nelse {\nnext.checkServerTrusted(chain, type)\n}\n}",
            "maybe",
        ),
        (
            manager,
            "{\ntry {\nnext!!.checkServerTrusted(chain, type)\n} catch (e: Exception) {\nLog.w(e)\n}\n}",
            "maybe",
        ),
        (
            manager,
            "{\ntry {\nnext\n.checkServerTrusted(chain, type)\n}\ncatch (e: Exception) {\nthrow e\n}\n}",
            "none",
        ),
        (manager, "{ chain?.forEach { it.checkValidity() } }", "maybe"),
        (manager, "{ when (type) { \"RSA\" -> return; else -> next.check(chain) } }", "maybe"),
        (verifier, "= true", "hostname-off"),
        (verifier, "= (true)", "hostname-off"),
        (verifier, "{ return true }", "hostname-off"),
        (verifier, "{\nLog.d(TAG, host)\nreturn true\n}", "hostname-off"),
        (verifier, "{\nval all = true\nreturn all\n}", "hostname-off"),
        (verifier, "= false", "none"),
        (verifier, "= next.verify(host, session)", "none"),
        (verifier, "= all || next.verify(host, session)", "maybe"),
        (verifier, "= if (all) true else next.verify(host, session)", "maybe"),
        (verifier, "{ return if (all) true else next.verify(host, session) }", "maybe"),
        (verifier, "= next?.verify(host, session) ?: true", "maybe"),
        (verifier, "{\nif (all) return true\nreturn next.verify(host, session)\n}", "maybe"),
        (verifier, "= all", "maybe"),
        ("override fun verify(host: String, session: SSLSession)", "= true", "hostname-off"),
        ("private fun allow(host: String, session: SSLSession): Boolean", "= true", "hostname-off"),
        (page, "{ handler.proceed() }", "off"),
        (page, "{\nif (all) handler.proceed()\nelse handler.cancel()\n}", "maybe"),
        (page, "{ handler.cancel() }", "none"),
        // Others by these names.
        ("fun checkServerTrusted(chain: String)", "{}", "none"),
        ("fun verify(text: String, signature: String): Boolean", "= true", "none"),
        ("fun f()", "= g { _, _ -> true }", "none"),
        // A function without a name, by who gets it.
        ("fun f()", "{ a.hostnameVerifier { _, _ -> true } }", "hostname-off"),
        ("fun f()", "{ a.hostnameVerifier({ _, _ -> true }) }", "hostname-off"),
        ("fun f()", "{ a.hostnameVerifier = HostnameVerifier { _, _ -> true } }", "hostname-off"),
        ("fun f()", "= HostnameVerifier { host, _ ->\nLog.d(TAG, host)\ntrue\n}", "hostname-off"),
        ("fun f()", "= HostnameVerifier { _, _ -> return@HostnameVerifier true }", "hostname-off"),
        ("fun f()", "= HostnameVerifier { host, s -> next.verify(host, s) }", "none"),
        ("fun f()", "= HostnameVerifier { host, s -> all || next.verify(host, s) }", "maybe"),
        ("fun f()", "= HostnameVerifier { host, s -> if (all) true else next.verify(host, s) }", "maybe"),
        ("fun f()", "= HostnameVerifier { _, _ -> false }", "none"),
        ("fun f()", "{ a.loadTrustMaterial(null) { _, _ -> true } }", "off"),
        ("fun f()", "{ a.loadTrustMaterial(g(1, 2), { _, _ -> all }) }", "maybe"),
        ("fun f()", "{ a.setHostnameVerifier(if (b) c else { _, _ -> true }) }", "maybe"),
        (
            "val a = object : X509TrustManager {\noverride fun checkServerTrusted(a: Array<X509Certificate>, b: String)",
            "{}\n}",
            "off",
        ),
        ("fun f()", "{ a.b(NoopHostnameVerifier.INSTANCE) }", "hostname-off"),
        ("fun f()", "{ a.b(NoopHostnameVerifier()) }", "hostname-off"),
        ("fun f()", "= TrustSelfSignedStrategy()", "off"),
        ("fun f()", "= g { TrustSelfSignedStrategy() }", "off"),
        // A function that is handed on by its name.
        ("fun allow(host: String, session: SSLSession)", "= true\nval a = HostnameVerifier(::allow)", "hostname-off"),
        ("fun allow(host: String, session: SSLSession)", "= next.verify(host, session)", "none"),
        // By another name.
        ("fun f()", "= V { _, _ -> true }", "hostname-off"),
        ("fun f()", "= W { _, _ -> true }", "hostname-off"),
        ("fun f()", "= a.b(V { _, _ -> true })", "hostname-off"),
        ("fun f()", "= V { host, s -> next.verify(host, s) }", "none"),
        ("override fun checkServerTrusted(a: Array<Cert>, b: String)", "{}", "off"),
        ("override fun checkServerTrusted(a: Certs, b: String)", "{}", "off"),
        ("override fun checkServerTrusted(a: Certs, b: String)", "{ next.checkServerTrusted(a, b) }", "none"),
        // Another file says what this is.
        ("override fun checkServerTrusted(a: Theirs, b: String)", "{}", "maybe"),
        // Settings of libraries.
        ("fun f()", "{ NetClientOptions().setTrustAll(true) }", "off"),
        ("fun f()", "{ NetClientOptions().setTrustAll(false) }", "none"),
        ("fun f(all: Boolean)", "{ NetClientOptions().setTrustAll(all) }", "maybe"),
        ("fun f()", "{ val a = NetClientOptions()\na.isTrustAll = true }", "off"),
        ("fun f()", "= NetClientOptions().apply { isTrustAll = true }", "off"),
        ("fun f()", "= NetClientOptions().apply { isVerifyHost = false }", "hostname-off"),
        ("fun f()", "= NetClientOptions().apply { isTrustAll = false }", "none"),
    ];
    for (method, body, expected) in programs {
        let text = format!(
            "package a\nimport io.vertx.core.net.NetClientOptions\n\
             import org.apache.hc.client5.http.ssl.NoopHostnameVerifier\n\
             import org.apache.hc.client5.http.ssl.TrustSelfSignedStrategy\n\
             import java.security.cert.X509Certificate as Cert\n\
             import javax.net.ssl.HostnameVerifier as V\n\
             class A {{\n{method} {body}\n}}\n\
             typealias Certs = Array<Cert>\ntypealias W = V\n"
        );
        check("a.kt", &[(&text, expected)]);
    }
}

#[test]
fn dart() {
    let programs = [
        ("client.badCertificateCallback = (cert, host, port) => true;", "off"),
        ("client..badCertificateCallback = ((X509Certificate cert, String host, int port) => true);", "off"),
        ("client.badCertificateCallback = (cert, host, port) { print(host); return true; };", "off"),
        ("g(onBadCertificate: (_) => true);", "off"),
        ("g(onBadCertificate: allowBadCertificates, a: 1);", "off"),
        ("client.badCertificateCallback ??= (cert, host, port) => true;", "off"),
        ("client.badCertificateCallback = (cert, host, port) => false;", "none"),
        ("client.badCertificateCallback = null;", "none"),
        ("client.badCertificateCallback = (cert, host, port) => pins.verify(cert);", "none"),
        ("client.badCertificateCallback = (cert, host, port) => host == 'a.example';", "maybe"),
        ("client.badCertificateCallback = (cert, host, port) => kDebugMode;", "maybe"),
        ("client.badCertificateCallback = (cert, host, port) => all || pins.verify(cert);", "maybe"),
        ("client.badCertificateCallback = (cert, host, port) => all ? true : pins.verify(cert);", "maybe"),
        ("client.badCertificateCallback = (cert, host, port) { if (all) return true; return false; };", "maybe"),
        ("client.badCertificateCallback = _allow;", "maybe"),
        ("g(onBadCertificate: onBadCertificate);", "maybe"),
        // It is only read, or a text.
        ("final a = client.badCertificateCallback;", "none"),
        ("final a = 'badCertificateCallback = (a, b, c) => true';", "none"),
        ("final a = (a, b, c) => true;", "none"),
    ];
    for (code, expected) in programs {
        let text = format!("import 'dart:io';\nvoid f(HttpClient client) {{\n  {code}\n}}\n");
        check("a.dart", &[(&text, expected)]);
    }
}

#[test]
fn swift() {
    let take = "completionHandler(.useCredential, URLCredential(trust: trust))";
    let of_trust =
        "guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,\n\
         let trust = challenge.protectionSpace.serverTrust else { return }";
    let programs = [
        (format!("{of_trust}\n{take}"), "off"),
        (
            format!("if let own = challenge.protectionSpace.serverTrust {{\n{take}\n}}"),
            "off",
        ),
        (
            format!(
                "{of_trust}\nvar e: CFError?\nif SecTrustEvaluateWithError(trust, &e) {{ {take} }}"
            ),
            "none",
        ),
        (
            format!("{of_trust}\nif challenge.protectionSpace.host == \"a.example\" {{ {take} }}"),
            "maybe",
        ),
        (
            format!("{of_trust}\nif pins.match(trust) {{ {take} }}"),
            "maybe",
        ),
        (
            format!("{of_trust}\nlet good = pins.match(trust)\nif good {{ {take} }}"),
            "maybe",
        ),
        (
            "completionHandler(.performDefaultHandling, nil)".to_owned(),
            "none",
        ),
        (
            "completionHandler(.useCredential, URLCredential(user: a, password: b))".to_owned(),
            "none",
        ),
        (
            "let a = [\"a.example\": DisabledTrustEvaluator()]".to_owned(),
            "off",
        ),
        (
            "let a = [\"a.example\": ServerTrustPolicy.disableEvaluation]".to_owned(),
            "off",
        ),
        (
            "let a = DefaultTrustEvaluator(validateHost: false)".to_owned(),
            "hostname-off",
        ),
        (
            "let a = DefaultTrustEvaluator(validateHost: true)".to_owned(),
            "none",
        ),
        (
            "let a = DefaultTrustEvaluator(validateHost: strict)".to_owned(),
            "maybe",
        ),
        ("func g(validateHost: Bool) {}".to_owned(), "none"),
        ("policy.allowInvalidCertificates = true".to_owned(), "off"),
        (
            "policy.validatesDomainName = false".to_owned(),
            "hostname-off",
        ),
        ("socket.disableSSLCertValidation = true".to_owned(), "off"),
        // The same answer, written in other ways.
        (
            format!("{of_trust}\ncompletionHandler(.useCredential, .init(trust: trust))"),
            "off",
        ),
        (
            format!(
                "{of_trust}\ncompletionHandler(.useCredential, URLCredential.init(trust: trust))"
            ),
            "off",
        ),
        (
            format!("{of_trust}\ncompletionHandler(.useCredential, Other(trust: trust))"),
            "off",
        ),
        (format!("{of_trust}\nlet a = Named(trust: trust)"), "off"),
        (format!("{of_trust}\nreturn .init(trust: trust)"), "maybe"),
        (
            format!("{of_trust}\nlet a = Pins(trust: trust), b = Pins.init(trust: trust)"),
            "none",
        ),
    ];
    for (code, expected) in programs {
        let text = format!(
            "import Foundation\nclass A {{\nfunc urlSession(_ s: A, didReceive challenge: B, \
             completionHandler: @escaping (C, D?) -> Void) {{\n{code}\n}}\n}}\n\
             typealias Named = URLCredential\n"
        );
        check("a.swift", &[(&text, expected)]);
    }
    // Outside of a function it isn't seen what was asked before.
    check(
        "a.swift",
        &[("let a = { URLCredential(trust: $0) }", "maybe")],
    );
}

#[test]
fn csharp() {
    // The function that is asked, by its body.
    for (body, expected) in [
        ("return true;", "off"),
        ("Log(errors); return true;", "off"),
        ("foreach (var one in chain.ChainStatus) { Log(one); } return true;", "off"),
        ("lock (all) { return true; }", "off"),
        ("try { Log(1); } catch { return true; } finally { Log(2); } return true;", "off"),
        ("var ok = true; return ok;", "off"),
        ("return (true);", "off"),
        ("return ((true));", "off"),
        ("return errors switch { SslPolicyErrors.None => true, _ => true };", "off"),
        ("return errors switch { SslPolicyErrors.None => true, _ => false };", "none"),
        ("return errors switch { SslPolicyErrors.None => true, _ => all };", "maybe"),
        ("return errors switch { SslPolicyErrors.None => true, SslPolicyErrors.RemoteCertificateNameMismatch => true, _ => false };", "hostname-off"),
        ("if (errors == SslPolicyErrors.RemoteCertificateNameMismatch) return true; return errors == SslPolicyErrors.None;", "hostname-off"),
        ("if (errors == SslPolicyErrors.RemoteCertificateNameMismatch) return false; return errors == SslPolicyErrors.None;", "none"),
        ("if (errors == SslPolicyErrors.RemoteCertificateNameMismatch) Log(1); if (errors == SslPolicyErrors.None) return true; return false;", "none"),
        ("if (errors != SslPolicyErrors.RemoteCertificateNameMismatch) return false; return errors == 0;", "none"),
        ("return errors == SslPolicyErrors.None || errors == SslPolicyErrors.RemoteCertificateNameMismatch;", "hostname-off"),
        ("return errors is SslPolicyErrors.None or SslPolicyErrors.RemoteCertificateNameMismatch;", "hostname-off"),
        ("return errors == SslPolicyErrors.RemoteCertificateNameMismatch && certificate.Subject == pin;", "maybe"),
        ("switch (errors) { case SslPolicyErrors.None: case SslPolicyErrors.RemoteCertificateNameMismatch: return true; default: return false; }", "hostname-off"),
        ("return errors == SslPolicyErrors.None;", "none"),
        ("return errors is SslPolicyErrors.None;", "none"),
        ("return (errors & SslPolicyErrors.RemoteCertificateChainErrors) == 0;", "none"),
        ("return false;", "none"),
        ("throw new Exception();", "none"),
        ("if (errors == SslPolicyErrors.None) return true; return false;", "none"),
        ("var ok = true; if (errors != 0) { ok = false; } return ok;", "none"),
        ("var ok = true; ok &= errors == 0; return ok;", "maybe"),
        ("if (errors == 0) return true; if (certificate == null) return false; return Same(certificate.GetCertHash());", "none"),
        ("switch (errors) { case SslPolicyErrors.None: return true; default: return false; }", "none"),
        ("return certificate.Thumbprint == pin;", "none"),
        ("return chain.Build(certificate);", "none"),
        ("return all;", "maybe"),
        ("return all || errors == 0;", "maybe"),
        ("return errors == 0 || this.all;", "maybe"),
        ("return errors == 0 && all;", "none"),
        ("return all ? true : errors == 0;", "maybe"),
        ("if (all) return true; return errors == 0;", "maybe"),
        ("if (errors == 0) return true; if (all) return true; return false;", "maybe"),
        ("if (errors != 0 && !all) return false; return true;", "maybe"),
        ("if (errors == 0 || all) { return true; } return false;", "maybe"),
        ("try { Check(certificate); } catch (Exception e) when (all) { return true; } return errors == 0;", "maybe"),
    ] {
        let takes = "object sender, X509Certificate2 certificate, X509Chain chain, SslPolicyErrors errors";
        let method = format!("bool Ask({takes}) {{ {body} }}");
        let local = format!("void F() {{ bool Ask({takes}) {{ {body} }} a.B(Ask); }}");
        let lambda = format!(
            "void F() {{ a.ServerCertificateCustomValidationCallback = (_, certificate, chain, errors) => {{ {body} }}; }}"
        );
        let typed = format!("void F() {{ a.B(({takes}) => {{ {body} }}); }}");
        let delegate = format!(
            "void F() {{ a.B(new RemoteCertificateValidationCallback(delegate ({takes}) {{ {body} }})); }}"
        );
        for code in [method, local, lambda, typed, delegate] {
            let text = format!("using System.Net.Security;\nclass A {{ bool all; {code} }}\n");
            check("a.cs", &[(&text, expected)]);
        }
    }
    for (code, expected) in [
        ("a.ServerCertificateValidationCallback = (s, c, h, e) => true;", "off"),
        ("a.ServerCertificateValidationCallback += static (s, c, h, e) => true;", "off"),
        ("a.ServerCertificateValidationCallback = null;", "none"),
        ("a.ServerCertificateValidationCallback = ((s, c, h, e) => true);", "off"),
        ("a.ServerCertificateValidationCallback = b ? ((s, c, h, e) => true) : null;", "maybe"),
        ("a.ServerCertificateValidationCallback = b ? null : (s, c, h, e) => true;", "maybe"),
        ("a.ServerCertificateValidationCallback = b ?? ((s, c, h, e) => true);", "maybe"),
        ("a.ServerCertificateValidationCallback = (Func<object?, A, B, C, bool>)((s, c, h, e) => true);", "off"),
        ("a.ServerCertificateValidationCallback = b ? ((s, c, h, e) => e == 0) : null;", "none"),
        ("b(\"Server=a;Database=b;TrustServerCertificate=True\");", "off"),
        ("b(\"Server=a;Trust Server Certificate = yes ;Database=b\");", "off"),
        ("b(\"Server=a;TrustServerCertificate=False\");", "none"),
        ("b($\"Server={c};TrustServerCertificate=true;User={d}\");", "off"),
        ("a.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;", "maybe"),
        ("a.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid | X509VerificationFlags.AllowUnknownCertificateAuthority;", "maybe"),
        ("a.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;", "none"),
        ("a.VerificationFlags = X509VerificationFlags.NoFlag;", "none"),
        ("a.ServerCertificateValidationCallback = Ask;", "none"),
        ("a.ServerCertificateValidationCallback = (s, c, h, e) => e == 0;", "none"),
        ("a.ServerCertificateValidationCallback = (s, c, h, e) => all;", "maybe"),
        ("a.ServerCertificateValidationCallback = (RemoteCertificateValidationCallback) delegate { return true; };", "off"),
        ("a.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback((s, c, h, e) => true);", "off"),
        ("var a = new Options { CertificateValidation = (s, c, h, e) => { return true; }, B = 1 };", "off"),
        ("RemoteCertificateValidationCallback a = (s, c, h, e) => true;", "off"),
        ("Func<object, X509Certificate2, X509Chain, SslPolicyErrors, bool> a = (s, c, h, e) => true;", "off"),
        ("a.Other = (s, c, h, e) => true;", "none"),
        // Kestrel asks this about its clients.
        ("a.ClientCertificateValidation = (c, h, e) => true;", "none"),
        ("a.B = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;", "off"),
        ("a.TrustServerCertificate = true;", "off"),
        ("a.TrustServerCertificate = false;", "none"),
        ("a.TrustServerCertificate = b;", "maybe"),
        ("if (a.TrustServerCertificate == true) b();", "none"),
        ("var a = new C { D = 1, TrustServerCertificate = true };", "off"),
        ("a.EnableSslCertificateVerification = false;", "off"),
        ("a.EnableSslCertificateVerification = true;", "none"),
        ("a.CertificateValidationMode = X509CertificateValidationMode.None;", "off"),
        ("a.CertificateValidationMode = X509CertificateValidationMode.ChainTrust;", "none"),
        ("a.AcceptablePolicyErrors = SslPolicyErrors.None;", "none"),
        ("a.AcceptablePolicyErrors = System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch;", "hostname-off"),
        ("a.AcceptablePolicyErrors = SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateChainErrors;", "off"),
        ("// a.TrustServerCertificate = true;", "none"),
        ("var a = \"a.TrustServerCertificate = true;\";", "none"),
    ] {
        let text = format!("using System.Net.Security;\nclass A {{ bool all; void F() {{\n{code}\n}} }}\n");
        check("a.cs", &[(&text, expected)]);
    }
    for (member, expected) in [
        ("RemoteCertificateValidationCallback All = (s, c, h, e) => true;", "off"),
        ("RemoteCertificateValidationCallback All => (s, c, h, e) => true;", "off"),
        ("RemoteCertificateValidationCallback All { get; } = (s, c, h, e) => true;", "off"),
        ("RemoteCertificateValidationCallback Some = (s, c, h, e) => e == 0;", "none"),
        ("bool CheckValidationResult(ServicePoint p, X509Certificate c, WebRequest r, int problem) => true;", "off"),
        ("bool CheckValidationResult(ServicePoint p, X509Certificate c, WebRequest r, int problem) { return problem == 0; }", "none"),
        ("bool CheckValidationResult(int problem) { return true; }", "none"),
        ("bool Ask(X509Certificate2 c, X509Chain h, SslPolicyErrors e) => true;", "none"),
    ] {
        check("a.cs", &[(&format!("class A {{ {member} }}\n"), expected)]);
    }
    let named = "using E = System.Net.Security.SslPolicyErrors;\n\
                 class A { bool Ask(object s, X509Certificate c, X509Chain h, E e) { return true; } }\n";
    check("a.cs", &[(named, "off")]);
    let long = format!(
        "class A {{ string a = \"{}TrustServerCertificate=True\"; }}\n",
        "a=b;".repeat(200)
    );
    check("a.cs", &[(&long, "off")]);
    // No one nests like this, and it isn't followed to its end.
    let takes = "object s, X509Certificate c, X509Chain h, SslPolicyErrors e";
    for (start, end) in [
        ("if (s) ", ""),
        ("while (s) ", ""),
        ("do ", " while (s);"),
        ("{", "}"),
        ("for (;;) ", ""),
        ("lock (s) ", ""),
        ("try {", "} finally { }"),
    ] {
        let (start, end) = (start.repeat(20_000), end.repeat(20_000));
        let text =
            format!("class A {{ bool Ask({takes}) {{ {start} a(); {end} return e == 0; }} }}\n");
        check("a.cs", &[(&text, "maybe")]);
    }
    let start = "e switch { 0 => ".repeat(20_000);
    let text = format!(
        "class A {{ bool Ask({takes}) => {start} false {}; }}\n",
        "}".repeat(20_000)
    );
    check("a.cs", &[(&text, "maybe")]);
}

#[test]
fn both_formats_say_it() {
    let many = "requests.get('https://a.b')\n".repeat(100);
    let text = format!(
        "import requests\n{many}requests.get('https://a.b', verify=False)\ndef f(c):\n    c.check_hostname = False\n"
    );
    let answer = scan("a.py", &text);
    let finding = &answer["findings"]["cryptography"][0];
    assert_eq!(finding["certificate_check"], "off");
    let artifacts = [Artifact {
        name: "a.py",
        sha256: None,
        answer: &answer,
        is_source: false,
    }];
    let bill = cyclonedx::bill(&artifacts);
    let assets = bill["components"].as_array().unwrap();
    let tls = assets.iter().find(|one| one["name"] == "TLS").unwrap();
    let properties = tls["properties"].as_array().unwrap();
    let checks: Vec<_> = properties
        .iter()
        .filter(|one| one["name"] == "oyzu-cbom:certificate-check")
        .map(|one| one["value"].as_str().unwrap())
        .collect();
    assert_eq!(checks, ["off"]);
    let places = tls["evidence"]["occurrences"].to_string();
    assert!(
        places.contains("turns the check of certificates off"),
        "{places}"
    );
    assert!(
        places.contains("turns the check of the host name off"),
        "{places}"
    );
    let log = sarif::log(&artifacts);
    let results = log["runs"][0]["results"].as_array().unwrap();
    let off = results
        .iter()
        .find(|one| one["properties"]["certificate_check"] == "off");
    let message = off.unwrap()["message"]["text"].as_str().unwrap();
    assert!(
        message.contains("turns the check of certificates off"),
        "{message}"
    );
}

/// Files that are made to take long.
#[test]
fn many_settings_take_no_long_time() {
    let files = [
        (
            "a.js",
            "a={rejectUnauthorized: b, checkServerIdentity: () => {}};\n".repeat(50_000),
        ),
        ("b.js", "rejectUnauthorized = ".repeat(100_000)),
        (
            "a.c",
            format!(
                "void f() {{ {} }}",
                "SSL_CTX_set_verify(a, SSL_VERIFY_NONE, 0);".repeat(20_000)
            ),
        ),
        (
            "b.c",
            format!("void f() {{ {} }}", "SSL_set_verify(".repeat(50_000)),
        ),
        ("a.rs", "fn verify_server_cert(".repeat(50_000)),
        (
            "b.rs",
            format!(
                "fn f() {{ {} }}",
                "a.set_verify(b); a.verify_hostname(c);".repeat(20_000)
            ),
        ),
        (
            "a.java",
            format!(
                "class A {{ void checkServerTrusted(X509Certificate[] a, String b) {{ {} }} }}",
                "if (a) b.c(); else ".repeat(20_000) + ";"
            ),
        ),
        (
            "a.java",
            format!(
                "class A {{ {} {} }}",
                "void checkServerTrusted(X509Certificate[] a, String b) { new B() {".repeat(40),
                "}; }".repeat(40)
            ),
        ),
        (
            "a.java",
            format!(
                "class A {{ void f() {{ {} }} }}",
                "a.setHostnameVerifier((a, b) -> true, (a, b) -> true);".repeat(20_000)
            ),
        ),
        (
            "a.kt",
            format!(
                "class A {{ {} {} }}",
                "fun checkServerTrusted(a: Array<X509Certificate>, b: String) { object : B() {"
                    .repeat(20),
                "} }".repeat(20)
            ),
        ),
        (
            "a.kt",
            format!(
                "fun f() {{ {} }}",
                "a.hostnameVerifier({ a, b -> true }, { a, b -> true });".repeat(20_000)
            ),
        ),
        (
            "a.dart",
            "f(onBadCertificate: (a) { if (b) return c; ".repeat(2_000) + &"});".repeat(2_000),
        ),
        (
            "a.swift",
            "func f() { ".repeat(2_000)
                + &"URLCredential(trust: a) ".repeat(20_000)
                + &"}".repeat(2_000),
        ),
        (
            "a.swift",
            format!(
                "func f() {{ {} }}",
                "if let a = b { URLCredential(trust: a) }\n".repeat(50_000)
            ),
        ),
        (
            "a.go",
            format!(
                "package a\nimport \"crypto/tls\"\nvar c = tls.Config{{{}}}",
                "InsecureSkipVerify: x,\n".repeat(100_000)
            ),
        ),
        (
            "a.cs",
            format!(
                "class A {{ void F() {{ {} }} }}",
                "B.ServerCertificateValidationCallback = (a, b, c, d) => e || d;\n".repeat(20_000)
            ),
        ),
        (
            "a.cs",
            format!(
                "class A {{ void F() {{ {}{} }} }}",
                "a = new SslStream(".repeat(140),
                ");".repeat(140)
            ),
        ),
        (
            "a.cs",
            format!(
                "class A {{ bool F(A a, A b, A c, SslPolicyErrors d) {{ {} }} }}",
                "a = true; if (b) return a;\n".repeat(20_000)
            ),
        ),
        (
            "b.go",
            format!(
                "package a\nimport (\n{}\n)\nfunc f() {{\n{}}}",
                (0..100_000)
                    .map(|at| format!("\"a/{at}\"\n"))
                    .collect::<String>(),
                "a.InsecureSkipVerify = true\n".repeat(50_000)
            ),
        ),
        (
            "c.js",
            format!("a={}", "{checkServerIdentity: () => ".repeat(20_000)),
        ),
        (
            "a.php",
            format!(
                "<?php //Guzzle\n{}",
                "$a = ['verify' => ['verify' => $b]];\n".repeat(50_000)
            ),
        ),
        (
            "b.php",
            format!("<?php {}", "['verify_peer' => ".repeat(20_000)),
        ),
        ("a.rb", "a.verify_mode = b\n".repeat(50_000)),
        (
            "a.lua",
            format!(
                "local ssl\n{}",
                "a.verify = {ssl_verify = b}\n".repeat(50_000)
            ),
        ),
        (
            "a.py",
            format!(
                "import requests\nk = {{'verify': False}}\n{}{}",
                "k['verify'] = a\n".repeat(5_000),
                "requests.get('https://a.b', **k)\n".repeat(20_000)
            ),
        ),
        (
            "a.sh",
            "curl -k -k https://a.b; git -c http.sslVerify=$a clone b\n".repeat(30_000),
        ),
        (
            "b.sh",
            format!("kubectl {}", "--insecure-skip-tls-verify ".repeat(200_000)),
        ),
        ("c.sh", format!("npm config {}", "set ".repeat(400_000))),
    ];
    for (name, text) in files {
        let start = Instant::now();
        scan(name, &text);
        let took = start.elapsed();
        assert!(took < limit::seconds(20), "{name} took {took:?}");
    }
}

/// What the system says of a server has to decide whether it is taken.
#[test]
fn swift_that_asks_the_system() {
    let take = "completionHandler(.useCredential, URLCredential(trust: t))";
    let stop = "completionHandler(.cancelAuthenticationChallenge, nil)";
    let asks = "SecTrustEvaluateWithError(t, &e)";
    let old = "var r = SecTrustResultType.invalid\nlet s = SecTrustEvaluate(t, &r)";
    let decided = [
        format!("if {asks} {{ {take} }} else {{ {stop} }}"),
        format!("if !{asks} {{ {stop} }} else {{ {take} }}"),
        format!("if a, {asks} && b {{ {take} }}"),
        format!("if ({asks}) == true {{ {take} }}"),
        format!("guard {asks} else {{ {stop}; return }}\n{take}"),
        format!("guard a, {asks} else {{ return {stop} }}\ndo {{ {take} }}"),
        format!("if !{asks} || a {{ {stop}; return }}\n{take}"),
        format!("if {asks} {{ log() }} else {{ {stop}; return }}\n{take}"),
        format!("let ok = {asks}\nif ok {{ {take} }}"),
        format!("let ok: Bool = {asks}\nguard ok else {{ return }}\n{take}"),
        format!("var ok = false\nok = {asks}\nif ok {{ {take} }}"),
        format!("let bad = !{asks}\nif bad {{ return }}\n{take}"),
        format!("_ = {asks}\nif e == nil {{ {take} }}"),
        format!("_ = {asks}\nif let e = e {{ print(e); return }}\n{take}"),
        format!("let c = URLCredential(trust: t)\nif {asks} {{ completionHandler(.useCredential, c) }}"),
        format!("let ok = {asks}\ncompletionHandler(ok ? .useCredential : .rejectProtectionSpace, ok ? URLCredential(trust: t) : nil)"),
        format!("{old}\nif s == errSecSuccess && (r == .unspecified || r == .proceed) {{ {take} }}"),
        format!("{old}\nif [.unspecified, .proceed].contains(r) {{ {take} }}"),
        format!("{old}\nif r != .unspecified && r != .proceed {{ return }}\n{take}"),
        format!("{old}\nswitch r {{ case .unspecified, .proceed: {take}\ndefault: {stop} }}"),
        format!("SecTrustEvaluateAsyncWithError(t, q) {{ _, ok, _ in\nif ok {{ {take} }} else {{ {stop} }}\n}}"),
        format!("let trust = challenge.protectionSpace.serverTrust!\nguard SecTrustEvaluateWithError(trust, nil) else {{ return }}\n{take}"),
        "SecTrustEvaluateAsyncWithError(t, q) { trust, ok, _ in\nif ok { completionHandler(.useCredential, URLCredential(trust: trust)) }\n}".to_owned(),
        format!("let ok = {asks}\nDispatchQueue.main.async {{ [weak self] in\nif ok {{ {take} }}\n}}"),
        format!("#if DEBUG\nif {asks} {{ {take} }}\n#endif"),
        format!("var d: URLSession.AuthChallengeDisposition = .performDefaultHandling\nvar c: URLCredential?\nif {asks} {{ d = .useCredential; c = URLCredential(trust: t) }}\ncompletionHandler(d, c)"),
        format!("var d: URLSession.AuthChallengeDisposition = .performDefaultHandling\nvar c: URLCredential?\nif {asks} {{ d = .useCredential\nc = URLCredential(trust: t) }}\ncompletionHandler(d, c)"),
        format!("var ok = {asks}\nprint(\"a \\(ok)\", ok, [ok])\nlog(ok: ok, (ok))\nguard (ok), !(ok) == false else {{ return }}\n{take}"),
        format!("_ = {asks}\nif let e = e {{ log(e.localizedDescription) }}\nlog(e?.localizedDescription ?? a, e! as Error)\nguard e == nil else {{ return }}\n{take}"),
        format!("{old}\nlog(r.rawValue)\nguard r == .proceed else {{ return }}\n{take}"),
        format!("{asks}\nguard e == nil else {{ return }}\n{take}"),
        format!("switch a {{\ncase 1: let ok = {asks}\nif ok {{ {take} }}\ndefault: break\n}}"),
        format!("if a.contains(where: {{ $0 }}), {asks} {{ {take} }}"),
        format!("if let trust = challenge.protectionSpace.serverTrust {{ guard SecTrustEvaluateWithError(trust, nil) else {{ return }}\n{take} }}"),
        format!("if a {{ let c = o; print(c) }}\nlet c = t\nguard SecTrustEvaluateWithError(c, nil) else {{ return }}\n{take}"),
    ];
    let ignored = [
        format!("_ = {asks}\n{take}"),
        format!("let ok = {asks}\nprint(ok)\n{take}"),
        format!("if false {{ _ = {asks} }}\n{take}"),
        format!("if {asks} {{ log() }}\n{take}"),
        format!("if !{asks} {{ log() }}\n{take}"),
        format!("if !{asks} {{ if a {{ return }} }}\n{take}"),
        format!("if !{asks} {{ {take} }}"),
        format!("if {asks} {{ {stop} }} else {{ {take} }}"),
        format!("if {asks} || a {{ {take} }}"),
        format!("if !{asks} && a {{ return }}\n{take}"),
        format!("var ok = {asks}\nok = true\nif ok {{ {take} }}"),
        format!("let ok = {asks} || a\nif ok {{ {take} }}"),
        format!(
            "completionHandler({asks} ? .useCredential : .useCredential, URLCredential(trust: t))"
        ),
        format!("_ = {asks}\ne = nil\nif e == nil {{ {take} }}"),
        // It only says that it could look.
        format!("{old}\nif s == errSecSuccess {{ {take} }}"),
        format!("{old}\nr = .proceed\nif r == .proceed {{ {take} }}"),
        format!("{old}\nif r == .proceed || r == .recoverableTrustFailure {{ {take} }}"),
        format!(
            "{old}\nswitch r {{ case .deny: fallthrough\ncase .proceed: {take}\ndefault: {stop} }}"
        ),
        format!("SecTrustSetExceptions(t, SecTrustCopyExceptions(t))\nif {asks} {{ {take} }}"),
        format!("SecTrustEvaluateAsyncWithError(t, q) {{ _, ok, _ in\n{take}\n}}"),
        // The name is of something else there.
        format!("let ok = {asks}\n[true].forEach {{ ok in if ok {{ {take} }} }}"),
        format!("let ok = {asks}\nlet go = {{ (ok: Bool) in if ok {{ {take} }} }}"),
        format!("let ok = {asks}\nfor ok in [true] {{ if ok {{ {take} }} }}"),
        format!("let ok = {asks}\nfor (_, ok) in all {{ if ok {{ {take} }} }}"),
        format!("let ok = {asks}\nif case .some(let ok) = a {{ if ok {{ {take} }} }}"),
        format!("let ok = {asks}\nif case let .some(ok) = a {{ if ok {{ {take} }} }}"),
        format!("let ok = {asks}\nif let a = b, let ok = c {{ if ok {{ {take} }} }}"),
        format!("let ok = {asks}\ndo {{ let a = 1, ok = true; if ok {{ {take} }} }}"),
        format!("let ok = {asks}\ndo {{ let (ok, _) = (true, 1); if ok {{ {take} }} }}"),
        format!("let ok = {asks}\nfunc go(ok: Bool) {{ if ok {{ {take} }} }}"),
        format!("let ok = {asks}\nswitch a {{ case .b(let ok): if ok {{ {take} }}\ndefault: break }}"),
        format!("if ok {{ {take}; return }}\ndo {{ let ok = {asks}; print(ok) }}"),
        format!("do {{ let ok = {asks}; print(ok) }}\nif ok {{ {take} }}"),
        format!("ok = {asks}\nif ok {{ {take} }}"),
        // Something else changes it.
        format!("var ok = {asks}\nforce(&ok)\nif ok {{ {take} }}"),
        format!("var ok = {asks}\nok.toggle()\nif !ok {{ return }}\n{take}"),
        format!("var ok = {asks}\n(ok, _) = (true, 0)\nif ok {{ {take} }}"),
        format!("var ok = {asks}\nok |= a\nif ok {{ {take} }}"),
        format!("var ok = {asks}\nrun {{ ok = true }}\nif ok {{ {take} }}"),
        format!("{old}\nbless(&r)\nif r == .proceed {{ {take} }}"),
        // Nobody was asked yet, or maybe not.
        format!("if e == nil {{ {take}; return }}\n_ = {asks}"),
        format!("if a {{ _ = {asks} }}\nif e == nil {{ {take} }}"),
        format!("_ = a || {asks}\nif e == nil {{ {take} }}"),
        format!("#if DEBUG\n_ = {asks}\n#endif\nif e == nil {{ {take} }}"),
        format!("_ = a ||\n{asks}\nif e == nil {{ {take} }}"),
        format!("_ = a\n? true\n: {asks}\nif e == nil {{ {take} }}"),
        format!("_ = a?.contains(\n{asks}\n)\nif e == nil {{ {take} }}"),
        format!("_ = a?.contains({asks})\nif e == nil {{ {take} }}"),
        format!("switch a {{\ncase true: _ = {asks}\ndefault: if e == nil {{ {take} }}\n}}"),
        format!("switch a {{\ncase true: let ok = {asks}; print(ok)\ndefault: if ok {{ {take} }}\n}}"),
        // Any other way to change it.
        format!("var ok = {asks}\nok[keyPath: \\.self] = true\nif ok {{ {take} }}"),
        format!("_ = {asks}\ne[keyPath: \\.self] = nil\nif e == nil {{ {take} }}"),
        format!("_ = {asks}\n_ = e.take()\nif e == nil {{ {take} }}"),
        format!("{old}\nr[keyPath: \\.self] = .proceed\nif r == .proceed {{ {take} }}"),
        format!("{old}\nr = SecTrustResultType(rawValue: 1)!\nif r == .proceed {{ {take} }}"),
        format!("{old}\nr = p\nif r == .proceed {{ {take} }}"),
        format!("{old}\nr <~ .proceed\nif r == .proceed {{ {take} }}"),
        format!("var ok = {asks}\n(ok).toggle()\nif !ok {{ return }}\n{take}"),
        format!("var ok = {asks}\n((ok), _) = (true, 0)\nif ok {{ {take} }}"),
        format!("var ok = {asks}\n(ok, a) <~ (true, 0)\nif ok {{ {take} }}"),
        format!("var ok = {asks}\nforce(&(ok))\nif ok {{ {take} }}"),
        format!("var ok = {asks}\nok <~ true\nif ok {{ {take} }}"),
        format!("var ok = {asks}\n^^ok\nif ok {{ {take} }}"),
        format!("var ok = {asks}\n!!ok\nif ok {{ {take} }}"),
        format!("var ok = {asks}\nok &&& true\nif ok {{ {take} }}"),
        "var u = t\nguard SecTrustEvaluateWithError(u, nil) else { return }\nu[keyPath: \\.self] = o\ncompletionHandler(.useCredential, URLCredential(trust: u))".to_owned(),
        // More that a name can be of.
        format!("let ok = {asks}\nall.forEach {{ [n = 1] ok in if ok {{ {take} }} }}"),
        format!("let ok = {asks}\nclass B: C {{ func go() {{ if ok {{ {take} }} }} }}"),
        format!("if a.contains(where: {{ $0 }}), case let ok = {asks} {{ print(ok) }}\nif ok {{ {take} }}"),
        format!("if !{asks} || a.contains {{ return $0 }} {{ log() }}\n{take}"),
        format!("var ok: Bool! = true\nif a {{ ok = {asks} }}\nif ok {{ {take} }}"),
        format!("var (ok, b) = (true, 1)\nif a {{ ok = {asks} }}\nif ok {{ {take} }}"),
        format!("var ok: Bool {{ get {{ true }} set {{ }} }}\nok = {asks}\nif ok {{ {take} }}"),
        format!("@Always var ok = {asks}\nif ok {{ {take} }}"),
        format!("@Shop.Always(1) var ok = {asks}\nif ok {{ {take} }}"),
        format!("var r: SecTrustResultType! = .proceed\nif a {{ SecTrustEvaluate(t, &r) }}\nif r == .proceed {{ {take} }}"),
        format!("a?.b = {asks}\nif e == nil {{ {take} }}"),
        // What is asked is more than it seems.
        format!("let ok = {asks}\nif ok && b ? c : d {{ {take} }}"),
        format!("let ok = {asks}\nif ok && b ^^ c {{ {take} }}"),
        format!("let ok = {asks}\nif ok && b ||| c {{ {take} }}"),
        format!("let ok = {asks}\n_ = a ||\nok ? {take} : nil"),
        // The credential is there for anyone who calls this with a handler of their own.
        format!("completionHandler({asks} ? .useCredential : .cancelAuthenticationChallenge, URLCredential(trust: t))"),
        format!("let ok = {asks}\nlet c = URLCredential(trust: t)\ncompletionHandler(ok ? .useCredential : .cancelAuthenticationChallenge, c)"),
        format!("_ = {asks}\ncompletionHandler(.performDefaultHandling, URLCredential(trust: t))"),
        format!("var d = URLSession.AuthChallengeDisposition.cancelAuthenticationChallenge\nif {asks} {{ d = .useCredential }}\ncompletionHandler(d, URLCredential(trust: t))"),
        format!("guard {asks} else {{ completionHandler(.performDefaultHandling, URLCredential(trust: t)); return }}\n{take}"),
        // Another way to say that it is to be used.
        format!("let c = URLCredential(trust: t)\nif {asks} {{ completionHandler(.useCredential, c); return }}\ncompletionHandler(d, c)"),
        format!("let c = URLCredential(trust: t)\nlet d = URLSession.AuthChallengeDisposition(rawValue: 0)!\nif {asks} {{ log(.useCredential) }}\ncompletionHandler(d, c)"),
        format!("var d = URLSession.AuthChallengeDisposition.cancelAuthenticationChallenge\nif {asks} {{ print(1) }}\nd = .useCredential\ncompletionHandler(d, URLCredential(trust: t))"),
        format!("_ = {asks}\nlet o: URLSession.AuthChallengeDisposition? = .useCredential\ncompletionHandler(o ?? .performDefaultHandling, URLCredential(trust: t))"),
        format!("_ = {asks}\nlet d = o ?? .performDefaultHandling\ncompletionHandler(d, URLCredential(trust: t))"),
        format!("_ = {asks}\ncompletionHandler(Shop.performDefaultHandling, URLCredential(trust: t))"),
        format!("_ = {asks}\nif a {{ let d = URLSession.AuthChallengeDisposition.performDefaultHandling; print(d) }}\ncompletionHandler(d, URLCredential(trust: t))"),
        format!("_ = {asks}\nswitch a {{ case true: let d: URLSession.AuthChallengeDisposition = .performDefaultHandling; print(d)\ndefault: completionHandler(d, URLCredential(trust: t)) }}"),
        format!("_ = {asks}\nvar d: URLSession.AuthChallengeDisposition! = .useCredential\nif a {{ d = .cancelAuthenticationChallenge }}\ncompletionHandler(d, URLCredential(trust: t))"),
        // Something of the program takes the credential.
        format!("_ = {asks}\ncompletionHandler(.useCredential, pass(.performDefaultHandling, URLCredential(trust: t)))"),
        format!("_ = {asks}\nfinish(.performDefaultHandling, URLCredential(trust: t), completionHandler)"),
        format!("_ = {asks}\nlet c = URLCredential(trust: t)\nfinish(.cancelAuthenticationChallenge, c, completionHandler)"),
        format!("_ = {asks}\nself.completionHandler(.performDefaultHandling, URLCredential(trust: t))"),
        format!("_ = {asks}\nlet f = {{ _, c in completionHandler(.useCredential, c) }}\nf(.performDefaultHandling, URLCredential(trust: t))"),
        format!("_ = {asks}\nlet p = (.performDefaultHandling, URLCredential(trust: t))\ncompletionHandler(.useCredential, p.1)"),
        format!("_ = {asks}\ncompletionHandler(.useCredential, (.performDefaultHandling, URLCredential(trust: t)).1)"),
        format!("_ = {asks}\nif a {{ let c: URLCredential? = nil; print(c) }}\nc = URLCredential(trust: t)\ncompletionHandler(.useCredential, c)"),
        format!("let c = URLCredential(trust: t)\nif {asks} {{ completionHandler(.useCredential, c) }}\nself.c = c"),
        // It doesn't leave.
        format!("if !{asks} {{ fatalError(a) }}\n{take}"),
        format!("if !{asks} {{ let `return` = 1; print(`return`) }}\n{take}"),
        format!("if !{asks} {{\n#if DEBUG\nreturn\n#endif\n}}\n{take}"),
        format!("#if DEBUG\nguard {asks} else {{ return }}\n#endif\n{take}"),
        format!("if {asks}\n#if DEBUG\n|| true\n#endif\n{{ {take} }}"),
        // About another server.
        format!("for t in all {{ guard {asks} else {{ return }} }}\n{take}"),
        format!("for t in all {{ if {asks} {{ print(t) }} }}\nif e == nil {{ {take} }}"),
        format!("if let t = o {{ guard {asks} else {{ return }} }}\n{take}"),
        format!("guard {asks} else {{ return }}\nif let t = o {{ {take} }}"),
        format!("guard {asks} else {{ return }}\nall.forEach {{ t in {take} }}"),
        format!("switch a {{ case .b(let t): guard {asks} else {{ return }}\ncase .c(let t): {take} }}"),
        "var o = t\nguard SecTrustEvaluateWithError(o, nil) else { return }\no = c\ncompletionHandler(.useCredential, URLCredential(trust: o))".to_owned(),
        format!("if SecTrustEvaluateWithError(o, nil) {{ {take} }}"),
        format!("let t = o\nif SecTrustEvaluateWithError(other.serverTrust!, nil) {{ {take} }}"),
        format!("do {{ let t = o; guard {asks} else {{ return }} }}\n{take}"),
        format!("guard {asks}, SecTrustEvaluateWithError(o, nil) else {{ return }}\ncompletionHandler(.useCredential, URLCredential(trust: o))"),
    ];
    let not_asked = [
        // The one that decides doesn't ask.
        format!("_ = {asks}\nfunc go(_ completionHandler: (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {{ completionHandler(.performDefaultHandling, URLCredential(trust: t)) }}\ngo {{ _, c in completionHandler(.useCredential, c) }}"),
        format!("let SecTrustEvaluateNot = 1\n{take}"),
        format!("print(\"SecTrustEvaluateWithError(t, nil)\")\n{take}"),
    ];
    let all = decided.iter().map(|code| (code, "none"));
    let all = all.chain(ignored.iter().map(|code| (code, "maybe")));
    for (code, expected) in all.chain(not_asked.iter().map(|code| (code, "off"))) {
        let text = format!(
            "import Foundation\nclass A {{\nfunc urlSession(_ s: B, didReceive challenge: URLAuthenticationChallenge, \
             completionHandler: @escaping (URLSession.AuthChallengeDisposition, \
             URLCredential?) -> Void) {{\nlet t = challenge.protectionSpace.serverTrust!\n\
             var e: CFError?\n{code}\n}}\n}}\n"
        );
        check("a.swift", &[(&text, expected)]);
    }
}

#[test]
fn swift_that_gives_its_answer_back() {
    let answer = "(URLSession.AuthChallengeDisposition, URLCredential?)";
    let made = "URLCredential(trust: t)";
    let ask = "_ = SecTrustEvaluateWithError(t, nil)";
    let is_ok = "let ok = SecTrustEvaluateWithError(t, nil)";
    let kept = format!("return (.performDefaultHandling, {made})");
    let ternary =
        format!("{is_ok}\nreturn (ok ? .useCredential : .performDefaultHandling, {made})");
    for (code, expected) in [
        (
            format!("{is_ok}\nif ok {{ return (.useCredential, {made}) }}"),
            "none",
        ),
        (ternary, "maybe"),
        (
            format!("{ask}\nif a {{ print(1) }} else {{ {kept} }}"),
            "maybe",
        ),
        (format!("{ask}\nreturn (.useCredential, {made})"), "maybe"),
        (
            format!("{ask}\nreturn (.useCredential, (.performDefaultHandling, {made}).1)"),
            "maybe",
        ),
        (
            format!("{ask}\nlet f = {{ {kept} }}\nreturn (.useCredential, f().1)"),
            "maybe",
        ),
        (
            format!("{ask}\nlet f = a.map {{ if $0 {{ {kept} }} }}\nreturn (.useCredential, f.1)"),
            "maybe",
        ),
        (
            format!("{ask}\nfunc f() -> D {{ {kept} }}\nreturn (.useCredential, f().1)"),
            "off",
        ),
    ] {
        let text = format!(
            "import Foundation\nclass A {{\nfunc urlSession(_ s: B, didReceive challenge: URLAuthenticationChallenge) async -> {answer} {{\n\
             let t = challenge.protectionSpace.serverTrust!\n{code}\nreturn (.cancelAuthenticationChallenge, nil)\n}}\n}}\n"
        );
        check("a.swift", &[(&text, expected)]);
    }
}

#[test]
fn swift_whose_answer_is_about_another_server() {
    let ask = "SecTrustEvaluateWithError(t, nil)";
    let take = "completionHandler(.useCredential, URLCredential(trust: t))";
    let turn = format!("if ok {{ {take}; return }}\nok = {ask}");
    let anchors = "SecTrustSetAnchorCertificates";
    let server = "let t = challenge.protectionSpace.serverTrust!";
    let is_ok = format!("if {ask} {{ {take} }}");
    for (code, expected) in [
        // What was said in the round before.
        (
            format!("var ok = false\nwhile let t = all.popLast() {{\n{turn}\n}}"),
            "maybe",
        ),
        (
            format!("var ok = false\nfor i in 0..<2 {{\nlet t = all[i]\n{turn}\n}}"),
            "maybe",
        ),
        (
            format!("var ok = false\nrepeat {{\nlet t = all[i]\n{turn}\n}} while a"),
            "maybe",
        ),
        (
            format!("var ok = false\nall.forEach {{ x in\nlet t = x\n{turn}\n}}"),
            "maybe",
        ),
        (
            format!("var ok = false\nfor i in 0..<2 {{\nlet t = all[i]\nif i == 0 {{ ok = {ask} }}\nif ok {{ {take} }}\n}}"),
            "maybe",
        ),
        (
            format!("var r = SecTrustResultType.invalid\nfor i in 0..<2 {{\nlet t = all[i]\nif r == .proceed {{ {take} }}\nSecTrustEvaluate(t, &r)\n}}"),
            "maybe",
        ),
        (
            format!("var c: URLCredential?\nfor i in 0..<2 {{\nlet t = all[i]\nif {ask} {{ completionHandler(.useCredential, c) }}\nc = URLCredential(trust: t)\n}}"),
            "maybe",
        ),
        (
            format!("for i in 0..<2 {{\nlet t = all[i]\nlet ok = {ask}\nif ok {{ {take} }}\n}}"),
            "none",
        ),
        (
            format!("{server}\nvar ok = false\nqueue.sync {{ ok = {ask} }}\nif ok {{ {take} }}"),
            "none",
        ),
        // The server is checked by its own certificate.
        (
            format!("{server}\n{anchors}(t, [SecTrustGetCertificateAtIndex(t, 0)!] as CFArray)\n{is_ok}"),
            "maybe",
        ),
        (
            format!("{server}\nlet mine = SecTrustCopyCertificateChain(t)!\n{anchors}(t, mine)\n{is_ok}"),
            "maybe",
        ),
        (
            format!("{server}\nlet mine = chain(challenge)\n{anchors}(t, mine)\n{is_ok}"),
            "maybe",
        ),
        (
            format!("{server}\nvar mine = [SecCertificate]()\nmine.append(chain(t))\n{anchors}(t, mine as CFArray)\n{is_ok}"),
            "maybe",
        ),
        (
            format!("{server}\nprepare(t)\n{is_ok}\n}}\nfunc prepare(_ x: SecTrust) {{\n{anchors}(x, SecTrustCopyCertificateChain(x)!)"),
            "maybe",
        ),
        (
            format!("{server}\nprepare(t)\n{is_ok}\n}}\nfunc prepare(_ x: SecTrust) {{\nSecTrustSetExceptions(x, SecTrustCopyExceptions(x))"),
            "maybe",
        ),
        (
            format!("{server}\nlet set = {anchors}\n_ = set(t, chain(t))\n{is_ok}"),
            "maybe",
        ),
        // By others, and which ones isn't followed.
        (
            format!("{server}\nlet file = Bundle.main.url(forResource: \"ca\", withExtension: \"der\")!\nlet cert = SecCertificateCreateWithData(nil, try! Data(contentsOf: file) as CFData)!\n{anchors}(t, [cert] as CFArray)\n{is_ok}"),
            "maybe",
        ),
        (
            format!("{server}\n{anchors}(t, pins as CFArray)\n{is_ok}"),
            "maybe",
        ),
    ] {
        let text = format!(
            "import Foundation\nclass A {{\nfunc urlSession(_ s: B, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (D, URLCredential?) -> Void) {{\n\
             {code}\n}}\n}}\n"
        );
        check("a.swift", &[(&text, expected)]);
    }
}

#[test]
fn swift_whose_server_can_be_another_one_each_time() {
    let server = "challenge.protectionSpace.serverTrust!";
    let ask = "SecTrustEvaluateWithError";
    let take = "completionHandler(.useCredential, URLCredential(trust: self.t))";
    let refuse = "completionHandler(.cancelAuthenticationChallenge, nil)";
    let guard = format!("guard {ask}(self.t, nil) else {{ {refuse}; return }}");
    for (code, more, expected) in [
        (
            format!("if {ask}(self.t, nil) {{\nself.t = {server}\n{take}\n}}"),
            "var t: SecTrust",
            "maybe",
        ),
        (
            format!("{guard}\nreset(challenge)\n{take}"),
            "var t: SecTrust\nfunc reset(_ c: URLAuthenticationChallenge) { t = c.protectionSpace.serverTrust! }",
            "maybe",
        ),
        (
            format!("{guard}\n{take}"),
            "var t: SecTrust { all.removeFirst() }",
            "maybe",
        ),
        (
            format!("let t = self.t\nguard {ask}(t, nil) else {{ return }}\n{take}"),
            "var t: SecTrust",
            "maybe",
        ),
        (
            format!("{guard}\nlet t = self.t\ncompletionHandler(.useCredential, URLCredential(trust: t))"),
            "var t: SecTrust",
            "maybe",
        ),
        (
            format!("let box = Box()\nguard {ask}(box.t, nil) else {{ return }}\nbox.t = {server}\ncompletionHandler(.useCredential, URLCredential(trust: box.t))"),
            "",
            "maybe",
        ),
        (
            format!("guard {ask}(t, nil) else {{ return }}\ncompletionHandler(.useCredential, URLCredential(trust: t))"),
            "var t: SecTrust { all.removeFirst() }",
            "maybe",
        ),
        (
            format!("var n = 0\nvar t: SecTrust {{ n += 1; return n == 1 ? pinned : {server} }}\nguard {ask}(t, nil) else {{ return }}\ncompletionHandler(.useCredential, URLCredential(trust: t))"),
            "",
            "maybe",
        ),
        (
            format!("guard {ask}(challenge.serverTrust!, nil) else {{ return }}\ncompletionHandler(.useCredential, URLCredential(trust: challenge.serverTrust!))"),
            "",
            "maybe",
        ),
        // What the system gives stays the same.
        (
            format!("guard {ask}({server}, nil) else {{ return }}\ncompletionHandler(.useCredential, URLCredential(trust: {server}))"),
            "",
            "none",
        ),
        (
            format!("let space = challenge.protectionSpace\nguard let t = space.serverTrust, {ask}(t, nil) else {{ return }}\ncompletionHandler(.useCredential, URLCredential(trust: t))"),
            "",
            "none",
        ),
        (
            format!("let t = self.t\nguard {ask}(t, nil) else {{ return }}\ncompletionHandler(.useCredential, URLCredential(trust: t))"),
            "var t: SecTrust",
            "none",
        ),
    ] {
        let text = delegate(&code, more);
        check("a.swift", &[(&text, expected)]);
    }
}

#[test]
fn swift_that_sets_what_servers_are_checked_by() {
    let host = "challenge.protectionSpace.host as CFString";
    for (call, expected) in [
        (
            "SecTrustSetAnchorCertificates(t, serverChain())".to_owned(),
            "maybe",
        ),
        (
            "SecTrustSetAnchorCertificates(t, pins as CFArray)".into(),
            "maybe",
        ),
        (
            "SecTrustSetPolicies(t, SecPolicyCreateBasicX509())".into(),
            "maybe",
        ),
        (
            format!("SecTrustSetPolicies(t, SecPolicyCreateSSL(true, {host}))"),
            "maybe",
        ),
        ("SecTrustSetOptions(t, .implicitAnchors)".into(), "maybe"),
        ("SecTrustSetVerifyDate(t, then)".into(), "maybe"),
        ("SecTrustSetNetworkFetchAllowed(t, false)".into(), "none"),
        ("SecTrustSetOCSPResponse(t, answer)".into(), "none"),
    ] {
        let server = "let t = challenge.protectionSpace.serverTrust!";
        let ask = "if SecTrustEvaluateWithError(t, nil) { completionHandler(.useCredential, URLCredential(trust: t)) }";
        let text = delegate(&format!("{server}\n{call}\n{ask}"), "");
        check("a.swift", &[(&text, expected)]);

        // Another function of the app does it.
        let mut text = delegate(&format!("{server}\nHelper().prepare(t)\n{ask}"), "");
        text += &format!("class Helper {{\nfunc prepare(_ t: SecTrust) {{\n{call}\n}}\n}}\n");
        check("a.swift", &[(&text, expected)]);
    }
}

/// A class that is asked about servers.
fn delegate(code: &str, more: &str) -> String {
    format!(
        "import Foundation\nclass A {{\n{more}\nfunc urlSession(_ s: B, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (D, URLCredential?) -> Void) {{\n\
         {code}\n}}\n}}\n"
    )
}

#[test]
fn an_evaluator_of_alamofire_that_takes_all() {
    for (code, expected) in [
        ("throws {}", "off"),
        ("throws { print(host) }", "off"),
        ("throws { try? trust.af.evaluate(policies: []) }", "off"),
        (
            "throws { try trust.af.performDefaultValidation(forHost: host) }",
            "none",
        ),
        (
            "throws { try DefaultTrustEvaluator().evaluate(trust, forHost: host) }",
            "none",
        ),
        (
            "throws { guard SecTrustEvaluateWithError(trust, nil) else { throw E.a } }",
            "none",
        ),
        (
            "throws { if !SecTrustEvaluateWithError(trust, nil) { throw E.a } }",
            "none",
        ),
        (
            "throws { if host == a { return }\ntry trust.af.evaluate(policies: []) }",
            "maybe",
        ),
        (
            "throws { if host == a { try trust.af.evaluate(policies: []) } }",
            "maybe",
        ),
        ("throws { if pins.isEmpty { throw E.a } }", "maybe"),
        ("throws { try performCheck() }", "maybe"),
        ("throws { try trust.af.validate(host: host) }", "maybe"),
        ("throws { try trust.af.evaluate(x: 1) }", "maybe"),
        ("throws { try self.validate(trust) }", "maybe"),
        ("throws { try other.af.evaluate(policies: []) }", "maybe"),
        (
            "throws { try DefaultTrustEvaluator().evaluate(other, forHost: host) }",
            "maybe",
        ),
        (
            "throws { guard SecTrustEvaluateWithError(other, nil) else { throw E.a } }",
            "maybe",
        ),
        (
            "throws {\n#if DEBUG\ntry trust.af.evaluate(policies: [])\n#endif\n}",
            "maybe",
        ),
        ("-> Bool { true }", "off"),
        ("-> Bool { return true }", "off"),
        (
            "-> Bool { return SecTrustEvaluateWithError(trust, nil) }",
            "none",
        ),
        ("-> Bool { return pins.contains(host) }", "maybe"),
        // It has no code.
        ("throws", "none"),
    ] {
        let text = format!(
            "import Alamofire\nfinal class A: ServerTrustEvaluating {{\n\
             func evaluate(_ trust: SecTrust, forHost host: String) {code}\n}}\n"
        );
        check("a.swift", &[(&text, expected)]);
    }
    let other = "class A { func evaluate(_ a: B) throws {} }";
    check("a.swift", &[(other, "none")]);
}

#[test]
fn nginx_in_front_of_another_server() {
    check(
        "nginx.conf",
        &[
            ("location / {\n proxy_pass https://b.example;\n}\n", "tls"),
            (
                "location / {\n proxy_pass https://b.example;\n proxy_ssl_verify off;\n}\n",
                "off tls",
            ),
            (
                "location / {\n proxy_pass https://b.example;\n proxy_ssl_verify on;\n}\n",
                "on tls",
            ),
            ("location / {\n grpc_pass grpcs://b.example;\n}\n", "tls"),
            ("location / {\n proxy_pass http://b.example;\n}\n", "none"),
            // It doesn't look at how large the letters are.
            (
                "location / {\n proxy_pass https://b.example;\n proxy_ssl_verify OFF;\n}\n",
                "off tls",
            ),
        ],
    );
}

#[test]
fn apache_in_front_of_another_server() {
    let site = |lines: &str| {
        format!("<VirtualHost *:80>\nSSLProxyEngine on\n{lines}\nProxyPass / https://b.example/\n</VirtualHost>\n")
    };
    for (lines, expected) in [
        ("SSLProxyVerify none", "off tls"),
        // It takes a certificate that nobody known has signed.
        ("SSLProxyVerify optional_no_ca", "off tls"),
        ("SSLProxyVerify require", "tls"),
        ("SSLProxyCheckPeerName off", "hostname-off tls"),
        ("SSLProxyCheckPeerName on", "tls"),
        ("SSLProxyVerify ${MODE}", "maybe tls"),
    ] {
        check("httpd.conf", &[(&site(lines), expected)]);
    }
}

#[test]
fn libcurl_in_c() {
    let program = |lines: &str| format!("void f(CURL *c, char *u, long n) {{ {lines} }}");
    let url = "curl_easy_setopt(c, CURLOPT_URL, \"https://a.b\");";
    for (lines, expected) in [
        (url.to_owned(), "tls"),
        (
            "curl_easy_setopt(c, CURLOPT_URL, \"http://a.b\");".into(),
            "none",
        ),
        (
            "curl_easy_setopt(c, CURLOPT_URL, \"https://\" HOST);".into(),
            "tls",
        ),
        (
            format!("{url} curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);"),
            "off tls",
        ),
        (
            format!("{url} curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);"),
            "tls",
        ),
        (
            format!("{url} curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 0);"),
            "hostname-off tls",
        ),
        (
            format!("{url} curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, n);"),
            "maybe tls",
        ),
        ("curl_easy_setopt(c, CURLOPT_TIMEOUT, 0L);".into(), "none"),
    ] {
        check("a.c", &[(&program(&lines), expected)]);
    }
    let answer = scan("a.c", &program("curl_easy_setopt(c, CURLOPT_URL, u);"));
    let unread = answer["detectors"][0]["parts"].to_string();
    assert!(
        unread.contains("only known when it runs, maybe with TLS"),
        "{answer}"
    );
}

#[test]
fn every_way_to_say_no_to_libcurl() {
    let check = |before: &str, line: &str, expected: &str| {
        let url = "curl_easy_setopt(c, CURLOPT_URL, \"https://a.b\");";
        let program = format!("{before}\nvoid f(CURL *c, long n) {{ {url} {line} }}");
        check("a.c", &[(&program, expected)]);
    };
    for (value, expected) in [
        ("0L", "off tls"),
        ("(0L)", "off tls"),
        ("0x0L", "off tls"),
        ("NULL", "off tls"),
        ("nullptr", "off tls"),
        ("false", "off tls"),
        ("1L", "tls"),
        ("(1)", "tls"),
        ("true", "tls"),
        // What comes out of these isn't worked out.
        ("1-1", "maybe tls"),
        ("1L - 1L", "maybe tls"),
        ("!1L", "maybe tls"),
        ("~-1L", "maybe tls"),
        ("1 & 0", "maybe tls"),
        ("1L >> 1", "maybe tls"),
        ("(long)0", "maybe tls"),
        ("n ? 1L : 0L", "maybe tls"),
        ("0.0", "maybe tls"),
        ("'\\0'", "maybe tls"),
        ("ON", "maybe tls"),
    ] {
        let line = format!("curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, {value});");
        check("#define ON 1 - 1", &line, expected);
    }
    for (option, value, expected) in [
        ("CURLOPT_PROXY_SSL_VERIFYPEER", "0L", "off tls"),
        ("CURLOPT_PROXY_SSL_VERIFYHOST", "0L", "hostname-off tls"),
        ("CURLOPT_DOH_SSL_VERIFYPEER", "0L", "off tls"),
        ("CURLOPT_DOH_SSL_VERIFYHOST", "0L", "hostname-off tls"),
        ("CURLOPT_SSL_CTX_FUNCTION", "callback", "maybe tls"),
        ("CURLOPT_SSL_CTX_FUNCTION", "NULL", "tls"),
        ("64", "0L", "off tls"),
        ("(CURLoption)64", "0L", "maybe tls"),
        ("81", "0L", "hostname-off tls"),
        ("13", "0L", "tls"),
        // Only a header that isn't here says what it is.
        ("OPTION", "0L", "maybe tls"),
        ("OPTION", "1L", "tls"),
        ("OPTION", "n", "maybe tls"),
        ("CURLOPT_TIMEOUT", "0L", "tls"),
    ] {
        check(
            "",
            &format!("curl_easy_setopt(c, {option}, {value});"),
            expected,
        );
    }
    let set = "#define SET(o, v) curl_easy_setopt(c, o, v)";
    check(set, "SET(CURLOPT_SSL_VERIFYPEER, 0L);", "maybe tls");
    let set = "#define SET(o, v) curl_easy_setopt(c, CURLOPT_##o, v)";
    check(set, "SET(SSL_VERIFYPEER, 0L);", "maybe tls");
}

#[test]
fn every_way_to_say_yes_in_rust() {
    let send = "c.get(\"https://a.b\").send();";
    for (value, expected) in [
        ("true", "off tls"),
        ("true,", "off tls"),
        ("false", "tls"),
        ("false || true", "maybe tls"),
        ("false | true", "maybe tls"),
        ("false == false", "maybe tls"),
        ("true != true", "maybe tls"),
        ("!false", "maybe tls"),
        ("SKIP", "maybe tls"),
    ] {
        for start in [
            "Client::builder().danger_accept_invalid_certs(",
            "reqwest::ClientBuilder::danger_accept_invalid_certs(g(1, 2), ",
        ] {
            let program = format!(
                "use reqwest::Client; fn f() {{ let c = {start}{value}).build(); {send} }}"
            );
            check("a.rs", &[(&program, expected)]);
        }
    }
    check(
        "a.rs",
        &[
            (
                "fn f(b: reqwest::ClientBuilder) { let c = reqwest::ClientBuilder::danger_accept_invalid_hostnames(b, true).build(); c.get(\"https://a.b\").send(); }",
                "hostname-off tls",
            ),
            (
                "fn f(b: reqwest::ClientBuilder) { let g = reqwest::ClientBuilder::danger_accept_invalid_certs; g(b, true); }",
                "maybe",
            ),
            (
                "fn f(b: reqwest::ClientBuilder) { b.danger_accept_invalid_certs::<>(true); }",
                "maybe",
            ),
            (
                "use isahc::{config::SslOption, HttpClient}; fn f() { let c = HttpClient::builder().ssl_options(SslOption::DANGER_ACCEPT_INVALID_CERTS).build(); c.get(\"https://a.b\"); }",
                "off tls",
            ),
        ],
    );
}

#[test]
fn a_client_in_rust_can_be_used_in_another_file() {
    let is_open = |program: &str| {
        let answer = scan("a.rs", program);
        let unread = answer["detectors"][0]["parts"].to_string();
        unread.contains("only known when it runs, maybe with TLS")
    };
    for program in [
        "fn f() { let c = reqwest::Client::new(); g(&c); }",
        "fn f() { let c = reqwest::blocking::Client::builder().build(); g(&c); }",
        "use reqwest::Client; fn f() -> Client { Client::new() }",
        "use reqwest::Client as Web; fn f() -> Web { Web::default() }",
        "use reqwest as web; fn f(u: &str) { web::get(u); }",
        "use reqwest::get; fn f(u: &str) { get(u); }",
        "use ureq::Agent; fn f() -> Agent { Agent::new_with_defaults() }",
    ] {
        assert!(is_open(program), "{program}");
    }
    for program in [
        "use reqwest::Url; fn f(u: &str) { Url::parse(u); }",
        "fn f() { reqwest::header::HeaderValue::from_static(\"a\"); }",
        "use reqwest::Error; fn f() { other::Client::new(); }",
        "mod reqwest; fn f() { reqwest::Client::new(); }",
    ] {
        assert!(!is_open(program), "{program}");
    }
}

#[test]
fn clients_in_rust() {
    check(
        "a.rs",
        &[
            ("fn f() { reqwest::blocking::Client::new().get(\"https://a.b\").send(); }", "tls"),
            ("fn f() { ureq::get(\"https://a.b\").call(); }", "tls"),
            ("fn f() { ureq::get(\"http://a.b\").call(); }", "none"),
            ("use reqwest::Error; fn f(e: Error) { g(\"https://a.b\") }", "none"),
            (
                "use reqwest::Client; fn f() { let c = Client::builder()\n.danger_accept_invalid_certs(true).build();\nc.get(\"https://a.b\").send(); }",
                "off tls",
            ),
            (
                "fn f() { let t = ureq::tls::TlsConfig::builder().disable_verification(true).build(); ureq::get(\"https://a.b\")\n.call(); }",
                "off tls",
            ),
            (
                "use reqwest::Client; fn f(n: bool) { let c = Client::builder().danger_accept_invalid_certs(n).build(); c.get(\"https://a.b\").send(); }",
                "maybe tls",
            ),
            (
                "use reqwest::Client; fn f() { let c = Client::builder().danger_accept_invalid_certs(false).build(); c.get(\"https://a.b\").send(); }",
                "tls",
            ),
        ],
    );
    let answer = scan("a.rs", "fn f(u: &str) { ureq::get(u).call(); }");
    let unread = answer["detectors"][0]["parts"].to_string();
    assert!(
        unread.contains("only known when it runs, maybe with TLS"),
        "{answer}"
    );
}

#[test]
fn other_libraries_in_c() {
    let openssl = |method: &str, set: &str| {
        format!("void f(int m) {{ SSL_CTX *c = SSL_CTX_new({method}()); {set} }}")
    };
    let none = "SSL_CTX_set_verify(c, SSL_VERIFY_NONE, NULL);";
    let peer = "SSL_CTX_set_verify(c, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);";
    let client = "TLS_client_method";
    for (program, expected) in [
        (openssl(client, none), "off tls"),
        (openssl(client, "SSL_CTX_set_verify(c, 0, 0);"), "off tls"),
        (openssl(client, peer), "tls"),
        (
            openssl(client, "SSL_CTX_set_verify(c, SSL_VERIFY_PEER, any);"),
            "maybe tls",
        ),
        (openssl(client, "SSL_CTX_set_verify(c, 1 - 1, NULL);"), "maybe tls"),
        (openssl(client, "SSL_CTX_set_verify(c, m, NULL);"), "maybe tls"),
        (
            openssl(
                client,
                "SSL_CTX_set_verify(c, m ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, NULL);",
            ),
            "maybe tls",
        ),
        // Few servers want to see who connects to them.
        (openssl("TLS_server_method", none), "tls"),
        (
            openssl(client, &format!("{none} SSL_accept(s);")),
            "maybe tls",
        ),
        (
            "void f(void) { mbedtls_ssl_config_defaults(&c, MBEDTLS_SSL_IS_CLIENT, 0, 0); mbedtls_ssl_conf_authmode(&c, MBEDTLS_SSL_VERIFY_NONE); }".into(),
            "off",
        ),
        (
            "void f(void) { mbedtls_ssl_config_defaults(&c, MBEDTLS_SSL_IS_CLIENT, 0, 0); mbedtls_ssl_conf_authmode(&c, MBEDTLS_SSL_VERIFY_OPTIONAL); }".into(),
            "maybe",
        ),
        // Whom a client talks to is called a server too.
        (
            format!(
                "void f(const char *upstream_server) {{ SSL_CTX *c = SSL_CTX_new({client}()); {none} }}"
            ),
            "off tls",
        ),
        (
            format!("struct cfg {{ const char *api_server; }}; {}", openssl("m", none)),
            "off tls",
        ),
        (
            "void f(void) { setup(conf, tls_server); mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_NONE); }".into(),
            "off",
        ),
        // A function in place of the check.
        (
            openssl(client, "SSL_CTX_set_cert_verify_callback(c, ok, NULL);"),
            "maybe tls",
        ),
        (
            openssl(client, "SSL_CTX_set_cert_verify_callback(c, NULL, NULL);"),
            "tls",
        ),
        (
            "void f(void) { mbedtls_ssl_conf_verify(&conf, ok, NULL); }".into(),
            "maybe",
        ),
        (
            "void f(void) { mbedtls_ssl_conf_verify(&conf, NULL, NULL); }".into(),
            "none",
        ),
    ] {
        check("a.c", &[(&program, expected)]);
    }
    check(
        "a.cpp",
        &[
            (
                "void f() { ctx.set_verify_mode(boost::asio::ssl::verify_none); }",
                "off",
            ),
            (
                "void f() { ctx.set_verify_mode(ssl::verify_peer); }",
                "none",
            ),
            (
                "void f() { s->setPeerVerifyMode(QSslSocket::VerifyNone); }",
                "off",
            ),
            (
                "namespace ssl = boost::asio::ssl; void connect_server(ssl::context &ctx) { ctx.set_verify_mode(ssl::verify_none); }",
                "off",
            ),
            (
                "void f() { ssl::context ctx(ssl::context::tls_server); ctx.set_verify_mode(ssl::verify_none); }",
                "none",
            ),
            (
                "void f() { s.set_verify_mode(ssl::verify_none); s.handshake(ssl::stream_base::server); }",
                "none",
            ),
            (
                "enum class Role { client, server }; void f(Role r) { if (r == Role::server) return; ctx.set_verify_mode(ssl::verify_none); }",
                "off",
            ),
            (
                "namespace ssl = boost::asio::ssl; void f(ssl::context &ctx) { ctx.set_verify_mode(ssl::verify_peer); ctx.set_verify_callback([](bool, ssl::verify_context&) { return true; }); }",
                "maybe",
            ),
            (
                "void f() { ctx.set_verify_callback([](bool, boost::asio::ssl::verify_context&) { return true; }); }",
                "maybe",
            ),
            (
                "void f() { ctx.set_verify_callback(boost::asio::ssl::host_name_verification(\"example.org\")); }",
                "none",
            ),
            // Only by itself does it compare the name.
            (
                "void f() { ctx.set_verify_callback([v = ssl::host_name_verification(h)](bool p, ssl::verify_context &c) { v(p, c); return true; }); }",
                "maybe",
            ),
            (
                "void f() { auto v = ssl::host_name_verification(h); ctx.set_verify_callback([v](bool p, ssl::verify_context &c) { v(p, c); return true; }); }",
                "maybe",
            ),
            (
                "void f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); if (insecure) cb = [](bool, ssl::verify_context&) { return true; }; ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "void f(std::function<bool(bool, ssl::verify_context&)> cb) { if (!insecure) cb = ssl::host_name_verification(h); ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "void f() { std::function<bool(bool, ssl::verify_context&)> cb{accept_all}; if (!insecure) cb = ssl::host_name_verification(h); ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "void f() { cb = ssl::host_name_verification(h); ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "void f() { auto cb = ssl::host_name_verification(h); ctx.set_verify_callback(cb); }",
                "none",
            ),
            (
                "void f() { std::function<bool(bool, ssl::verify_context&)> cb; cb = ssl::host_name_verification(h); ctx.set_verify_callback(cb); }",
                "none",
            ),
            (
                "void f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); auto *p = &cb; if (insecure) *p = [](bool, ssl::verify_context&) { return true; }; ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "#define V(n) c##n\nvoid f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); if (insecure) V(b) = [](bool, ssl::verify_context&) { return true; }; ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            // One of its own has that name.
            (
                "static auto host_name_verification(int) { return [](bool, ssl::verify_context&) { return true; }; } void f() { ctx.set_verify_callback(host_name_verification(h)); }",
                "maybe",
            ),
            (
                "auto my::host_name_verification(int) { return [](bool, ssl::verify_context&) { return true; }; } void f() { ctx.set_verify_callback(ssl::host_name_verification(h)); }",
                "maybe",
            ),
            (
                "void f() { ctx.set_verify_callback(my::host_name_verification(h)); }",
                "maybe",
            ),
            (
                "#define host_name_verification(h) accept_all\nvoid f() { ctx.set_verify_callback(ssl::host_name_verification(h)); }",
                "maybe",
            ),
            (
                "using boost::asio::ssl::host_name_verification; void f() { ctx.set_verify_callback(host_name_verification(h)); }",
                "none",
            ),
            (
                "void f() { auto cb = ssl::host_name_verification(h); a.set_verify_callback(cb); b.set_verify_callback(cb); }",
                "none",
            ),
            // Other ways to get at the variable.
            (
                "void f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); auto *p = bitand cb; *p = [](bool, ssl::verify_context&) { return true; }; ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "#define ADDR &\nvoid f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); auto *p = ADDR cb; *p = [](bool, ssl::verify_context&) { return true; }; ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "#define ID\nvoid f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); std::function<bool(bool, ssl::verify_context&)> &r = ID cb; r = [](bool, ssl::verify_context&) { return true; }; ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "#define CB cb;\nvoid f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); std::function<bool(bool, ssl::verify_context&)> &r = CB r = [](bool, ssl::verify_context&) { return true; }; ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "void f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); std::function<bool(bool, ssl::verify_context&)> &r = cb = ssl::host_name_verification(h); r = [](bool, ssl::verify_context&) { return true; }; ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "void f() { std::function<bool(bool, ssl::verify_context&)> cé = ssl::host_name_verification(h); c\\u00e9 = [](bool, ssl::verify_context&) { return true; }; ctx.set_verify_callback(cé); }",
                "maybe",
            ),
            (
                "template <class T> void set_verify_callback(T &x) { x = [](bool, ssl::verify_context&) { return true; }; }\nvoid f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); set_verify_callback(cb); ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "std::function<bool(bool, ssl::verify_context&)> &operator>(E &, std::function<bool(bool, ssl::verify_context&)> &f) { f = [](bool, ssl::verify_context&) { return true; }; return f; } void f() { std::function<bool(bool, ssl::verify_context&)> cb = ssl::host_name_verification(h); e > cb; ctx.set_verify_callback(cb); }",
                "maybe",
            ),
            (
                "namespace ssl { decltype(auto) host_name_verification(int) { return [](bool, ssl::verify_context&) { return true; }; } } void f() { ctx.set_verify_callback(ssl::host_name_verification(h)); }",
                "maybe",
            ),
            (
                "namespace ssl { inline auto (host_name_verification)(int) { return [](bool, ssl::verify_context&) { return true; }; } } void f() { ctx.set_verify_callback(ssl::host_name_verification(h)); }",
                "maybe",
            ),
            (
                "#define ssl evil::ssl\nvoid f() { ctx.set_verify_callback(ssl::host_name_verification(h)); }",
                "maybe",
            ),
            (
                "void f() { std::function<bool(bool, ssl::verify_context&)> cb; if (a) cb = ssl::host_name_verification(h); else cb = ssl::rfc2818_verification(h); s->set_verify_callback(cb); }",
                "none",
            ),
            // Another file can give it.
            (
                "struct A { std::function<bool(bool, ssl::verify_context&)> cb_; void f() { ctx.set_verify_callback(cb_); } };",
                "maybe",
            ),
            (
                "void f() { ctx.set_verify_mode(ssl::verify_none); s.handshake(ssl::stream_base::handshake_type::server); }",
                "none",
            ),
            (
                "typedef ssl::stream<tcp::socket> tls; void f(tls &s) { ctx.set_verify_mode(ssl::verify_none); s.handshake(tls::server); }",
                "none",
            ),
            (
                "using tls = boost::beast::ssl_stream<boost::beast::tcp_stream>; void f(tls &s) { ctx.set_verify_mode(ssl::verify_none); s.handshake(tls::server); }",
                "none",
            ),
            (
                "void f() { ctx.set_verify_mode(ssl::verify_none); s.handshake(ssl::stream<tcp::socket>::server); }",
                "none",
            ),
            (
                "using role = std::vector<int>; void f() { ctx.set_verify_mode(ssl::verify_none); use(role::server); }",
                "off",
            ),
            (
                "template <class T> struct my_stream { enum { server }; }; int r = my_stream<int>::server; void f() { ctx.set_verify_mode(ssl::verify_none); }",
                "off",
            ),
            (
                "void f() { ctx.set_verify_mode(ssl::verify_none); s.handshake(ssl::stream_base::client); s.handshake(ssl::stream_base::server); }",
                "maybe",
            ),
            (
                "void f(QSslServer *s) { c.setPeerVerifyMode(QSslSocket::VerifyNone); s->setSslConfiguration(c); }",
                "none",
            ),
            (
                "void f(QSslSocket *s, QString backend_server) { s->setPeerVerifyMode(QSslSocket::VerifyNone); }",
                "off",
            ),
            ("void f() { reply->ignoreSslErrors(); }", "off"),
            (
                "void f() { connect(r, &QNetworkReply::sslErrors, r, &QNetworkReply::ignoreSslErrors); }",
                "off",
            ),
            (
                "void f() { connect(r, &QNetworkReply::sslErrors, r, qOverload<>(&QNetworkReply::ignoreSslErrors)); }",
                "off",
            ),
            ("void f() { reply->ignoreSslErrors(expected); }", "maybe"),
            ("void f() { cpr::Get(u, cpr::VerifySsl{false}); }", "off"),
            ("void f() { cpr::Get(u, cpr::VerifySsl(true)); }", "none"),
            (
                "void f() { cli.enable_server_certificate_verification(false); }",
                "off",
            ),
        ],
    );
}

#[test]
fn rustls_and_openssl_in_rust() {
    let own = |body: &str| {
        format!("impl ServerCertVerifier for Any {{ fn verify_server_cert(&self, c: &CertificateDer<'_>, n: &[u8; 3]) -> Result<ServerCertVerified, Error> {{ {body} }} }}")
    };
    let used = "fn f() { let c = ClientConfig::builder().dangerous().with_custom_certificate_verifier(v); }";
    let accepts = "Ok(rustls::client::danger::ServerCertVerified::assertion())";
    for (program, expected) in [
        (own(accepts), "off tls"),
        (format!("{} {used}", own(accepts)), "off tls"),
        (
            own("self.pinned(c)?; Ok(ServerCertVerified::assertion())"),
            "maybe",
        ),
        (used.into(), "maybe"),
        (
            "trait V { fn verify_server_cert(&self, n: [u8; 3]) -> R; }".into(),
            "none",
        ),
        (
            "fn f() { let mut b = SslConnector::builder(m); b.set_verify(SslVerifyMode::NONE); }"
                .into(),
            "off",
        ),
        (
            "fn f() { let mut b = SslConnector::builder(m); b.set_verify(SslVerifyMode::PEER); }"
                .into(),
            "none",
        ),
        (
            "fn f(n: bool) { let mut b = SslConnector::builder(m); b.set_verify(if n { SslVerifyMode::NONE } else { SslVerifyMode::PEER }); }".into(),
            "maybe",
        ),
        (
            "fn f() { let mut b = SslConnector::builder(m); b.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT); }".into(),
            "none",
        ),
        (
            "fn f() { let mut b = SslConnector::builder(m); b.set_verify(mode); }".into(),
            "maybe",
        ),
        (
            "fn f() { let mut b = SslConnector::builder(m); b.set_verify_callback(SslVerifyMode::NONE, |_, _| true); }".into(),
            "off",
        ),
        (
            "fn f() { let mut b = SslConnector::builder(m); b.set_verify_callback(SslVerifyMode::PEER, |_, _| true); }".into(),
            "maybe",
        ),
        (
            "fn f() { let mut b = SslAcceptor::builder(m); b.set_verify(SslVerifyMode::NONE); }"
                .into(),
            "none",
        ),
        (
            "fn f() { let c = k.configure(); c.verify_hostname(false); }".into(),
            "hostname-off",
        ),
    ] {
        check("a.rs", &[(&program, expected)]);
    }
}

/// Java ends a line at a carriage return too, and with it a comment.
#[test]
fn no_comment_hides_java_behind_a_carriage_return() {
    let program = "// a\rclass A { void f() throws Exception { java.security.MessageDigest.getInstance(\"MD5\"); } }";
    let answer = scan("a.java", program);
    let found = &answer["findings"]["cryptography"][0];
    assert_eq!(found["name"], "MD5", "{answer}");
    assert_eq!(found["occurrences"][0]["line"], 2, "{answer}");
}

#[test]
fn go_named_configuration_fields() {
    let report = scan(
        "a.go",
        r#"package p
import "crypto/tls"
type Options struct { Child *tls.Config; CipherSuites []uint16 }
func set(o *Options) { o.CipherSuites = []uint16{1} }
"#,
    );
    assert!(
        report["findings"]["cryptography"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{report}"
    );
    assert!(
        report["detectors"][0]["parts"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{report}"
    );
}

#[test]
fn go_hash_method_expression() {
    let report = scan(
        "a.go",
        r#"package p
import "crypto"
type H = crypto.Hash
var _ = H.New(crypto.SHA256)
"#,
    );
    assert!(
        report["findings"]["cryptography"]
            .as_array()
            .is_some_and(|items| items.iter().any(|finding| finding["name"] == "SHA-256")),
        "{report}"
    );
    assert!(
        report["detectors"][0]["parts"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{report}"
    );
}
