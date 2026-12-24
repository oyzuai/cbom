//! Connections that a program opens with something that uses TLS by itself. Only
//! the address says so, and one that can't be told is never left out.

use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use std::time::{Duration, Instant};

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
        assert!(took < Duration::from_secs(30), "{name}: {took:?}");
    }
}
