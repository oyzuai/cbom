# Ask a server what cryptography it offers

A file scan can tell you what cryptography a program contains. If you run a
server, you also need to know what answers at its address. The tool has a
separate command that asks the server and shows which settings its replies reveal,
including older settings you may want to turn off.

The `oyzu-cbom server NAME[:PORT]` command writes a text report or a
CycloneDX bill of cryptography (CBOM). A TLS reply can show a version, cipher
suite, key exchange group such as `X25519MLKEM768`, or a certificate sent in the
clear. An SSH reply can list algorithms advertised before login. Only ask servers
that you own or have permission to test.

The first implementation covers TLS. The SSH wire format below is for a later
version. The current command refuses `--protocol ssh` and `ssh://` targets
before lookup. `scan` and `diff` read files offline. An address found in a scan
never starts a server check.

![The server command checks its arguments, looks up names, and connects only to checked addresses within fixed limits. A failed lookup leaves a gap in the report. The scan command reads files offline.](servers.svg)

## Whom it may ask

`server` reads targets only from arguments. No file, standard input, environment
setting, scan, redirect, certificate, or lookup record adds targets. Reading a
target list from a file or CBOM in a later version requires a separate security
review, an explicit flag, and the same checks before any connection. That flag
would leave the `--allow-private` requirement in place.

The GitHub Action has no `server` input in the first version. If the Action adds
the command later, it must take targets only from workflow inputs. A file in the
checked-out repository must never choose where the runner connects.

### Target syntax and name lookups

Each target has one DNS name or IP address and can include a decimal port.
Put brackets around an IPv6 literal when you give a port. TLS is the default
protocol. The table below lists the port defaults and input limits. The SSH
default applies when SSH checking is added.

DNS names use ASCII letters, digits, and interior hyphens. Write international
names in their `xn--` form. Lowercase the name and remove one final dot for
comparison and for TLS server name indication (SNI), the name sent in the
ClientHello. Write IPv4 literals as four decimal octets without leading zeroes.
For anything parsed as a DNS name, reject a last label that is all digits or
starts with `0x` or `0X`. This rules out alternate numeric address spellings.
Reject IPv6 zones, URLs, paths, CIDR ranges, wildcards, and list syntax.

Check all arguments before any lookup. Use the system name service and look up
each distinct DNS name once. Pass the port separately as a numeric service.
Preserve the machine's hosts file and configured name-service order.
DNS must query only the given name, with no search suffixes. The configured
resolver can follow aliases for that name and use private DNS on a VPN.
The TLS command supports `hosts: files` and `hosts: files dns` on Linux with
glibc. It checks the hosts file first and uses absolute names for DNS.
Other name-service configurations report names as `not reached`. IP
literals remain available on all supported platforms.
The command uses direct sockets and ignores proxy settings.

Give each lookup its own worker and one-shot channel for the result. Wait for one
lookup at a time. Check the clock before using an answer. At the deadline the main
thread drops the receiver. A late answer cannot be pinned, logged, or reported.
Once four timed-out workers are still running, stop starting lookups. Report
each remaining name as
`not reached (resolver not answering, lookup not started)`.
The main thread never joins the workers. They do not extend the preflight and
probing deadline or delay process exit. A timed-out worker may keep sending
queries to the configured resolver until the system's own timeout or process
exit. It never connects to a target. Native cancellation on Windows and macOS
can come later.

An empty, failed, or timed-out lookup marks each target that uses that name as
`not reached` with its reason. Other targets continue through the address checks.
The address check could not see a timed-out name's answers. That name is never
dialed. Lookup time counts against the per-name deadline and the shared deadline
for preflight and probing.

### Which addresses pass

Apply the same rules to literal addresses and resolver answers. First convert
IPv4-mapped IPv6 to IPv4, whether written with a dotted tail or in hexadecimal.
Reject other IPv6 literals with a dotted tail. Apply the range checks to the
address bytes.

- **Always refused.** IPv4 `0.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`,
  and `240.0.0.0/4` (including `255.255.255.255`). Eligible IPv6 addresses
  must be in `2000::/3` (excluding `2002::/16` and `2001::/32`), or in
  one of the private IPv6 ranges listed below. Everything else is refused.
  This blocks the known translation ranges `64:ff9b::/96` and
  `64:ff9b:1::/48`. On Linux the address check refuses broadcast addresses
  marked by the local routing table. The command uses ordinary TCP sockets
  with no broadcast option on every platform. It cannot infer a remote
  subnet from an address alone. [RFC 4291, §2.5.5][ipv6],
  [RFC 6052][translation], [IANA IPv4][iana4], [IANA IPv6][iana6].
- **Always refused cloud addresses.** Alibaba Cloud metadata `100.100.100.200`
  and the Azure platform address `168.63.129.16` stay blocked. So does all of
  `fd00:ec2::/48`, including AWS metadata (`fd00:ec2::254`), DNS
  (`fd00:ec2::253`), and time (`fd00:ec2::123`). Google Cloud metadata
  (`fd20:ce::254`) and Oracle Cloud
  metadata (`fd00:c1::a9fe:a9fe`). The IPv4 link-local block
  `169.254.0.0/16` already covers the shared metadata address
  `169.254.169.254` and the AWS time address `169.254.169.123`.
  [Alibaba Cloud][alibaba], [Azure platform][azure], [Azure metadata][azuremeta],
  [AWS metadata][aws], [AWS DNS][awsdns], [AWS time][awstime],
  [Google Cloud][gcp], [Oracle Cloud][oci], [DigitalOcean][digitalocean].
- **Refused unless `--allow-private` is set.** Loopback `127.0.0.0/8` and
  `::1`. Private IPv4 `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`.
  Shared IPv4 `100.64.0.0/10`, protocol assignments `192.0.0.0/24`,
  benchmarking `198.18.0.0/15`, IPv6 unique local addresses `fc00::/7`, and
  IPv6 site-local addresses `fec0::/10`.
  The always-refused addresses in these ranges stay refused with the flag,
  including the AWS, Google Cloud, and Oracle Cloud IPv6 metadata addresses.
  A public name can point to an internal address. A script or CI job may also
  pass targets on your behalf. The flag makes permission to check private
  addresses explicit. [IANA IPv4][iana4], [IANA IPv6][iana6].

The example ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, and
`2001:db8::/32` are allowed for documentation. On a DNS64/NAT64-only
network, a name that resolves through one of the refused translation prefixes
will be rejected. A network can use a translation prefix of its own. The
command cannot recognize that a name leads to an IPv4 address through that
prefix. Use a native IPv6 target, by name or literal.

Finish the address checks before opening a target connection. A forbidden
literal rejects the run. For a timely lookup result, read up to the address limit
and one extra address only to detect overflow. Check all addresses obtained
within that bound, including the extra address, before deduplicating. A forbidden
address in that set rejects the run even if the result overflowed. Report overflow
as `not reached` when every checked address passed.
Sort by family, IPv4 first, then by address bytes. Pin the first address and
the port. The dialer accepts only a value made by the address check, with the
numeric socket address and the decision that let it pass. It
never looks up the name again, tries a second address, or follows a reply to
another destination. Check an identical target once. Different names or ports
that pin to the same IP share that IP's limits.

## How much it may do

An option can lower a count, byte limit, or deadline. The command rejects zero
or a value above the fixed ceiling before any lookup. The minimum pause is fixed.

| Limit | Rule |
| --- | --- |
| Target arguments | 1 to 20. DNS labels are 1 to 63 bytes and the whole name is at most 253 bytes without the final dot. Ports are 1 to 65535. The defaults are 443 for TLS and 22 for SSH. |
| Per DNS name | 1 lookup, up to 5 seconds and 32 addresses before deduplication, with one extra read to detect overflow. Pin 1 checked address from a usable result. |
| Lookup workers | Wait for 1 lookup at a time. Stop starting lookups when 4 timed-out workers are still running. |
| Across connections | 1 target socket at a time. Wait at least 250 ms from the end of one attempt to the start of the next, including after a failed dial or when changing addresses. |
| Per connection attempt | Up to 5 seconds from before the dial through the last parse or close. TLS offers 1–4 each get 250,000 bytes. Offers 5–7 each get 16,384 bytes, except offer 5 gets 250,000 bytes if it may read a certificate. An SSH attempt gets 65,536 bytes. |
| Per target | Up to 7 TLS attempts, or 4 with `--no-legacy`. SSH makes 1 attempt. Dial each scheduled offer at most once. Stop checking that target after a TCP refusal. |
| Per pinned IP | Up to 12 TCP attempts, including failed dials, 45 seconds of work, and 1,300,000 payload bytes. After pinning, count dial, write, read, parse, and pauses before attempts for that IP. Exclude lookup time and time spent on other IPs. A timeout allows the next distinct offer if time remains. Stop work for that IP after 2 consecutive timeouts. Any other result breaks the streak. |
| Preflight and probing | Up to 900 seconds from the start of preflight through the last probe, including all pauses. Report writing is outside the deadline. Up to 26,000,000 target TCP payload bytes read or written by the command. Resolver traffic does not count as target TCP payload. |
| TLS input | A plaintext record and an ordinary handshake body each hold at most 16,384 bytes. A session ID has at most 32 bytes. A Certificate body can hold its 3-byte list length plus up to 192 KiB of list data, with at most 16 DER certificates, each up to 64 KiB. |
| SSH input | Up to 8 pre-banner lines. Each line and the identification line may have up to 255 bytes including the ending. The SSH packet payload cap is 32,768 bytes and the total packet cap is 35,000 bytes. Allow up to 8 `IGNORE` or `DEBUG` packets before the algorithm list. Each algorithm name may have up to 64 bytes. |
| Memory | Up to 2 MiB of active server-derived buffers and parser state, including certificate parsing. Keep up to 64 KiB of report data per target. |
| Planned TLS work | One distinct named IP takes up to 41.5 seconds at minimum spacing, including its lookup. Its full schedule sends and reads up to 1,282,768 bytes if offer 5 can read a certificate, or 1,049,152 bytes otherwise. A lookup and two timeouts at minimum spacing take up to 15.25 seconds. At 20 distinct IPs, plan for up to 140 attempts, 834.75 seconds and 25,655,360 bytes. |
| Planned SSH work | One named IP takes up to 10 seconds and 65,536 bytes. At 20 distinct IPs, plan for up to 20 attempts, 204.75 seconds and 1,310,720 bytes. |

Use absolute deadlines on a monotonic clock. Apply the smallest remaining time
and byte allowance before each read or write. Recheck the clock after partial
I/O and during parsing. Receiving one byte never restarts a timer. Count the sum
of TCP payload bytes read and written, including framing, alerts, and invalid
bytes. The OS may receive more than the command reads. Close the socket when a
limit stops the exchange. An exhausted limit prevents new work in its scope. Mark skipped
offers as `couldn't tell (limit reached)` and targets with no TCP connection
as `not reached` with their reason. A target skipped because the whole run
exhausted its time or byte budget names that limit in its reason.

The planned times assume minimum spacing, include a lookup per name, and count
the 19 pauses between targets in a full run. Scheduling can take longer. Shared
IP budgets can cut the number of attempts. The independent run limits apply
even if a later version changes the plan for a target.

Send only the initial messages below and the TLS alerts needed to end the
exchange. There is no login, password, client certificate, HTTP, malformed
probe, vulnerability test, or application data. The peer sees the source IP,
the protocol messages, and either the TLS server name you supplied (if any)
or the SSH tool version. The OS supplies the random bytes. The command sends
no user name, machine name, environment value, or telemetry.

## How it asks

The first version uses direct TLS over TCP. The SSH design below also uses
direct TCP. STARTTLS for mail, databases,
and LDAP, QUIC, IPsec, and importing testssl.sh or nmap results are outside this
proposal.

The docs and `server --help` explain the default TLS schedule in plain words.

> The TLS check sends TLS 1.0, TLS 1.1, and older-suite TLS 1.2 hellos, including
> RC4 and 3DES, to find outdated server settings. Current TLS client standards
> forbid those old versions and RC4. These checks never complete a handshake
> or carry application data. Intrusion detection may log the hellos as a scan
> or temporarily block your address. Only ask servers you own or have
> permission to test. Use `--no-legacy` to send only the four modern offers.

[RFC 8996, §§4–5][oldtls], [RFC 7465, §2][rc4].

### TLS ClientHello

A fresh connection carries one ClientHello and ends during the server's initial
flight. In the descriptions below, byte values are hexadecimal. Integers are
unsigned and big-endian. A vector's length counts only the bytes that follow
its length field. Use the IANA names and numbers from a checked-in table. No
registry lookup runs during a check. [RFC 9846, §§4.2–4.3, 5.1][tls13],
[RFC 5246, §§6.2, 7.4.1][tls12], [IANA TLS parameters][ianatls],
[IANA TLS extensions][ianaext].

| Field | Offer 1, modern TLS 1.2 | Offers 2–4, TLS 1.3 |
| --- | --- | --- |
| TLS record | `16 03 01` and a 2-byte record length | Same |
| Handshake | `01` and a 3-byte body length | Same |
| Body prefix | `03 03`, 32 random bytes, and `00` for an empty session ID | Same. `03 03` is the legacy version field. |
| Cipher suite vector | `00 0c c0 2b c0 2f cc a9 cc a8 c0 2c c0 30` | `00 06 13 01 13 02 13 03` |
| Compression methods | `01 00` | `01 00` |
| Extensions | 2-byte total length, followed by the entries below | Same framing |

Run the offers in order. Offer 2 mixes hybrid and classical groups, offer 3
uses the hybrid group alone, and offer 4 uses only classical groups. Run the
older offers last so their replies or any temporary block cannot affect the
modern results already collected. Each offer has a fixed version and its own
connection. The command never retries with a lower version. Offer 5 may read
a certificate only if offer 1 read none. That decision sets its byte limit
before dialing.

| Offer | ClientHello version | Cipher suite vector |
| --- | --- | --- |
| 5, older suites | TLS 1.2 (`03 03`) | Length `00 34`, then all 26 codes below in order. |
| 6 | TLS 1.1 (`03 02`) | Length `00 1c`, then the 14 codes marked `5–7`, in order. |
| 7 | TLS 1.0 (`03 01`) | Same vector as offer 6. |

Start every ClientHello record with `16 03 01`. Use each offer's version in
the first two bytes of the ClientHello body.
Record and handshake lengths, the random, empty session ID, and `01 00`
compression methods use the framing above. Offers 5–7 use the same SNI and
extensions as offer 1 except for the signature list below.

| Cipher suites in order | Offers | IANA codes |
| --- | --- | --- |
| AES-CBC with SHA-1, ECDHE-ECDSA, ECDHE-RSA, and DHE-RSA | 5–7 | `c009 c00a c013 c014 0033 0039` |
| AES-CBC with SHA-256 or SHA-384, ECDHE-ECDSA, ECDHE-RSA, static RSA, and DHE-RSA | 5 | `c023 c024 c027 c028 003c 003d 0067 006b` |
| AES-GCM, DHE-RSA and static RSA | 5 | `009e 009f 009c 009d` |
| AES-CBC with SHA-1, static RSA | 5–7 | `002f 0035` |
| 3DES, static RSA, ECDHE-RSA, and ECDHE-ECDSA | 5–7 | `000a c012 c008` |
| RC4, static RSA, ECDHE-RSA, and ECDHE-ECDSA | 5–7 | `0005 c011 c007` |

The SHA-2 CBC and GCM rows require TLS 1.2. The other 14 suite IDs predate it.
These fixed checks leave out NULL, anonymous and export suites, and SSL 3.0.
They omit `TLS_FALLBACK_SCSV` (`56 00`) because each offer is an independent
check of a version. That signal requests rejection when a higher version is
available. [IANA cipher suites][ianaciphers], [RFC 5246, appendix A.5][tls12],
[RFC 3268][aescbc], [RFC 5288][gcm], [RFC 5289][eccsuites], [RFC 7507, §3][fallback].

Each extension entry starts with its 2-byte type and 2-byte data length. In
order, write these entries where applicable.

| Extension | Data bytes and when to send them |
| --- | --- |
| `server_name` (`00 00`) | DNS targets only. Write the 2-byte list length `3 + N`, `00` for DNS name, a 2-byte length `N`, and the `N` ASCII bytes of the normalized input name without its final dot. Use that same name for every offer. [RFC 6066, §3][sni]. |
| `supported_versions` (`00 2b`) | Offers 2–4 use `02 03 04` to offer exactly TLS 1.3. The other offers use the version in the ClientHello body. |
| `supported_groups` (`00 0a`) | Offers 1 and 4–7 use `00 06 00 1d 00 17 00 18` for X25519, P-256, and P-384. The mixed probe uses `00 08 00 1d 00 17 00 18 11 ec`. The hybrid-only probe uses `00 02 11 ec`. `11 ec` is `X25519MLKEM768`, group 4588. It combines X25519 with ML-KEM-768. [RFC 10024, §7.1][hybrid], [IANA TLS groups][ianatls]. |
| `signature_algorithms` (`00 0d`) | Offers 1–4 use `00 12 04 03 05 03 08 07 08 04 08 05 08 09 08 0a 04 01 05 01`. The last two identifiers cover RSA PKCS#1 certificate signatures in TLS 1.3 and can also be used in TLS 1.2. For offer 5, replace `00 12` with `00 16` and append `02 01 02 03` for RSA and ECDSA with SHA-1. Offers 6 and 7 omit the extension. |
| `ec_point_formats` (`00 0b`) | Offers 1 and 5–7 use `01 00` to ask for uncompressed points. |
| `extended_master_secret` (`00 17`) | Offers 1 and 5–7 use zero bytes. [RFC 7627][ems]. |
| `renegotiation_info` (`ff 01`) | Offers 1 and 5–7 use `00` for an empty prior-verify-data vector. The command never renegotiates. [RFC 5746][reneg]. |
| `key_share` (`00 33`) | TLS 1.3 only. `00 00` is the length of an empty share vector. This explicitly asks the server to choose a group. No private key or fake share is generated. [RFC 9846, §4.3.8][tls13]. |

There is no PSK, resumption, ALPN, early data, padding extension, or application
request. Offer 1 covers six ECDHE suites with RSA or ECDSA and AES-GCM or
ChaCha20-Poly1305. A server may need a suite, group, signature, or ALPN outside
these offers. An older server may also reject extensions in an older offer.
Report what the reply shows and leave the rest unknown.

### TLS replies

Read the 5-byte record header and cap plaintext records at 16,384 bytes.
Reassemble a handshake across records and read coalesced messages separately.
Each message has a 1-byte type and a 3-byte length. Cap each body at 16,384
bytes, except Certificate, which can contain its 3-byte list length plus the
bounded list. Check every nested length before reading, slicing, or allocating.
Stop if framing, message order, or a selected value is invalid. For the TLS 1.3
offers, a cleartext compatibility change-cipher-spec after the first ClientHello
has record type `14` and payload `01`. Discard it as the standard directs.
Stop at the first record that requires decryption. [RFC 9846, §§4.2.3–4.2.4, 5][tls13],
[RFC 5246, §§6, 7.4][tls12].

- For TLS 1.3, a HelloRetryRequest uses handshake type `02` like a ServerHello.
  The 32-byte random has this exact value.

  ```text
  cf 21 ad 74 e5 9a 61 11 be 1d 8c 02 1e 65 b8 91
  c2 a2 11 16 7a bb 8c 5e 07 9e 09 e2 c8 a8 33 9c
  ```

  Require legacy version `03 03`, the empty session ID echo, an offered suite,
  zero compression, and `supported_versions` with exactly `03 04`. Reject
  duplicate or forbidden extensions. Accept `key_share` in this reply only as a
  2-byte selected group from the offer. A cookie has a 2-byte length and a
  nonempty value. A cookie-only retry gives version and suite evidence and no
  group evidence. A retry with neither a valid cookie nor a group is invalid.
  A normal TLS 1.3 ServerHello cannot validly finish selection with this empty
  key share and no PSK. End the exchange after the first valid retry. Do not send
  a second ClientHello, process a key share, or carry the cookie to another
  connection. [RFC 9846, §§4.2.4, 4.3.2, 4.3.8][tls13].
- For offers 1 and 5–7, require a ServerHello (`02`) with a 2-byte version,
  a 32-byte random, a 1-byte session ID length up to 32, one offered suite,
  and zero compression. The optional extension block has a 2-byte total length.
  It cannot contain `supported_versions`. Accept a selected version from TLS 1.0
  through the offer's maximum only when the chosen suite applies to that version.
  Count the actual version and selected suite. Offer 1 thus requires TLS 1.2.
  Offers 5–7 stop after ServerHello, except offer 5 may read through Certificate
  when offer 1 read none. They do not read ServerKeyExchange.
  [RFC 2246, §7.4.1.3][tls10], [RFC 4346, §7.4.1.3][tls11], [RFC 5246, §7.4.1.3][tls12].
- For offer 1, an ECDHE ServerKeyExchange (`0c`) carries curve type `03`, a
  2-byte group, a 1-byte-length public point, a 2-byte signature scheme, and a
  2-byte-length signature. Check the group and signature scheme against the offer. Require a
  32-byte X25519 point, or a byte `04` followed by 64 or 96 bytes for P-256 or
  P-384. Check signature framing without verifying the signature. Record the
  group and signature as observed values. In TLS 1.2 the ECDSA signature field
  names the signature algorithm and hash. The certificate can identify the
  signing curve separately.
  Keep the selected version and suite if a later message fails. End after the
  server's empty ServerHelloDone (`0e 00 00 00`), or sooner on failure or a limit.
  Send no ClientKeyExchange, Finished, or answer to CertificateRequest.
  [RFC 5246, §§7.4.1–7.4.5][tls12], [RFC 8422, §5.4][ecc].
- Certificate (`0b`) is in cleartext on TLS 1.0–1.2. Its 3-byte list length
  frames entries of a 3-byte length followed by DER. Limit the list to 192 KiB,
  each DER entry to 64 KiB, and the list to 16 certificates. Reuse the existing DER
  reader for certificate algorithms and keys. A malformed, absent, truncated,
  or oversized certificate is a gap with its reason, including when a preceding
  certificate could be read. Show the chain as presented. There is no trust or
  identity verdict and no certificate URL, AIA, CRL, or OCSP fetch. TLS 1.3
  encrypts certificates after ServerHello. This first version has no keys to
  read them. Label a chain with the offer and the version selected in its reply.
  [RFC 2246, §7.4.2][tls10], [RFC 4346, §7.4.2][tls11], [RFC 5246, §7.4.2][tls12],
  [RFC 9846, §4.5.1][tls13].

When ending an otherwise valid TLS exchange early, send `user_canceled` and
then `close_notify` while alerts still use cleartext and the limits allow both
records. Send `15 vv vv 00 02 01 5a` followed by `15 vv vv 00 02 01 00`.
Use `03 03` in both records for TLS 1.3. For offers 1 and 5–7, use the version
selected by the reply.
Close without waiting for a reply. If the peer has already closed, framing is
unsafe, or a limit has expired, close the TCP socket at once.
[RFC 9846, §6.1][tls13], [RFC 5246, §7.2][tls12].

### SSH identification and algorithm lists (planned)

After connecting, send the ASCII line `SSH-2.0-oyzu_cbom_<version> oyzu-cbom`
followed by `0d 0a`. Use the build's package version with any hyphens replaced
by underscores in the version field. The comment carries the product name.
Read up to 8 pre-banner lines, each at most 255 bytes including its line ending.
Discard their contents.
The identification line also has a 255-byte limit. Accept `SSH-2.0-` with CRLF
and `SSH-1.99-` in SSH 2 compatibility mode, which may use LF. Require a
nonempty software version of printable ASCII bytes without spaces or hyphens.
A space can start optional comments. Reject a NUL anywhere in the identification.
SSH 1-only identification gives `couldn't tell (SSH 2 required)`. The report
names only the recognized protocol version.
[RFC 4253, §§4.2, 5][ssh].

Send one `SSH_MSG_KEXINIT` after the SSH 2 identification. The packet is a
4-byte `packet_length`, a 1-byte `padding_length`, the payload, and random
padding of at least 4 bytes. `packet_length` counts the padding length byte,
payload, and padding. Pad through the next legal multiple of 8 bytes including
the 4-byte length field. There is no MAC on the wire before keys. The payload
starts with byte `14` (decimal 20) and a 16-byte random cookie. It continues
with ten ASCII name-lists, each preceded by its 4-byte byte count, in this order.

| List | Client value |
| --- | --- |
| Key exchange | `curve25519-sha256,diffie-hellman-group14-sha256` |
| Server host key algorithms | `ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256` |
| Encryption, client to server then server to client | `aes128-ctr,aes256-ctr` for each |
| MAC, client to server then server to client | `hmac-sha2-256,hmac-sha2-512` for each |
| Compression, client to server then server to client | `none` for each |
| Languages, client to server then server to client | Two zero-length lists |

End the payload with `00` for `first_kex_packet_follows` and 4 zero reserved
bytes. Validate the server packet's length, padding and alignment before parsing
its lists. Cap payload at 32,768 bytes and total packet at 35,000 bytes. Allow
up to 8 well-formed `IGNORE` or `DEBUG` packets before the first KEXINIT and
discard their contents. Treat a disconnect, an unexpected packet, a bad list,
or a missing KEXINIT as `couldn't tell` with its reason. Validate all ten lists
and the trailing fields before publishing the server's algorithm lists. Keep
their order and direction. Keep IANA algorithm names and valid unknown names,
each at most 64 printable ASCII bytes. Mark known extension signals as signals
rather than key exchange algorithms. Skip language values in the report.

If the server says a guessed key exchange packet follows, close after KEXINIT
without reading that packet as evidence. The list shows algorithms offered by
the peer. No algorithm is reported as negotiated. No key exchange, host key,
SSH certificate, authentication request, or service request follows. Report
`SSH host key and certificate not read (stopped before key exchange)`.
[RFC 4251, §5][sshtypes], [RFC 4253, §§6–7, 9, 11][ssh],
[RFC 9142][sshkex], [IANA SSH parameters][ianassh].

## What it may say

The report says **what answered at this address**. A firewall or load balancer
may speak for the server. A different client or a different connection may get
a different answer. The probes stop before authentication and do not enumerate
every possible TLS suite or group. A TLS reply selects a suite. An SSH list
advertises algorithms. `Took` and `picked` describe one reply. They give no
answer for the other suites in that offer or for a full handshake. Tie every
legacy result to what answered at its pinned address. Every TLS report includes
`SSL 3.0, NULL, anonymous, and export suites were not tested`.

| Status | What makes it true |
| --- | --- |
| `offered` | A valid reply selected the TLS version, suite, or group named in the finding, or advertised the SSH algorithm in its KEXINIT. The evidence names the offer and whether the value was selected or advertised. |
| `refused` | A valid cleartext alert record (`15`) with the complete fatal `protocol_version` alert (`02 46`) answered an offer. Count the version named by that offer as refused on this connection only. A valid lower selection shows what the reply picked. It leaves the requested higher version unknown. |
| `couldn't tell` | A timeout, reset, TCP refusal, hang-up, general TLS alert, malformed or unexpected reply, unselected value, or skipped offer. TLS `handshake_failure` and `insufficient_security` can cover multiple incompatible parameters. Neither identifies an unsupported group or suite. |

A fatal `unrecognized_name` alert (`02 70`) gives `couldn't tell (server name
not accepted)`. A TLS setting that only accepts the right SNI can answer an
explicit DNS target normally. A literal has no SNI. If the server rejects it or
stays silent, the report says why the literal could not be checked and suggests
naming the DNS target in a new authorized run. There is no automatic retry with
another name or without SNI. [RFC 6066, §3][sni], [IANA TLS alerts][ianatls].

| Reply pattern | What you read |
| --- | --- |
| Valid retry selects `X25519MLKEM768` in either offer that includes it | `X25519MLKEM768 offered (selected before key exchange)` with the offer ID. |
| The mixed probe selects `X25519MLKEM768` with classical groups listed first | `X25519MLKEM768 selected over the classical groups in the mixed offer`. This is the preference observed in that offer. |
| Hybrid-only selects `X25519MLKEM768` and classical-only selects a classical group | The report lists both selections. A classical-only connection selected a group at this address. |
| Hybrid-only selects `X25519MLKEM768`, while classical-only gives a general alert or no reply | `X25519MLKEM768 offered. Classical-only: couldn't tell.` The first version cannot establish that a server insists on hybrid key exchange. |
| A server ignores an empty key share | `TLS 1.3 group: couldn't tell (timeout)` or the actual failure reason. Two consecutive timeouts stop all remaining offers. Any earlier TLS 1.2 evidence stays visible. |
| A TLS 1.2-only server answers a TLS 1.2 offer | `TLS 1.2 offered` and the selected suite, plus a group and certificates if read. Other version offers show `refused` only with a version alert. Silence or a general alert gives `couldn't tell`. |
| Offer 5 gets a valid `c0 13` selection | `At this address, offer 5 picked TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA from 26 older suites.` Include the selected version and say that the other suites were not tested individually. |
| Offer 7 gets a valid RC4 selection | `At this address, offer 7 took RC4 with TLS 1.0`. Include the exact IANA suite name. A general alert to offer 6 or 7 gives `couldn't tell`. |
| TLS 1.3 answers and all older offers refuse their versions | `Certificate not read (only TLS 1.3 answered, and its certificates are encrypted)`. If an older offer gives no version answer, report its `couldn't tell` reason beside `TLS 1.3 certificate not read (encrypted)`. Any cleartext chain is labelled with the version that sent it. |
| A balancer gives different replies | Show each answer beside its offer and IP. Add `Different replies at this address` when one TLS 1.3 offer selects the version and another explicitly refuses it. Also add it when offers 1 and 5 pick different versions, or one picks TLS 1.2 and the other explicitly refuses it. Show suite differences in the offer rows. The report gives no backend count. |

When you use `--no-legacy`, the text and CBOM say
`TLS 1.0, 1.1 and older TLS 1.2 suites not tested (--no-legacy)`.

### The text and the bill

`server` writes its own CycloneDX 1.7 document and uses the same algorithm
identifiers as `scan`. It sets `oyzu-cbom:mode=server` in the document metadata.
The metadata also records whether you used `--allow-private`. The first version
has no way to merge this bill into a scan and writes no SARIF.

With no format or output file specified, a terminal gets text and redirected
output gets CycloneDX. Select either with `--format text` or
`--format cyclonedx` and use `--output FILE` to write a file.
The address checks and authentication rules apply to the TLS probes. Output
paths use the operating system's file access, including network access and
authentication when writing to remote storage.

Use one entry in CycloneDX `services` per target. Its `endpoints` list identifies
the target by protocol, name or literal, and port, for example
`tls://example.com:443`. Use service properties for the pinned address, the
number of distinct addresses, and the offer IDs actually sent to that address.
TLS uses IDs 1–7. SSH uses `ssh-kexinit` when the client sent its algorithm list.
Omit unsent offers from that list. Give each scheduled offer its own outcome.
Endpoint entries have no file component or `oyzu-cbom:location`.
[CycloneDX 1.7 JSON reference][cyclonedx].

Attach positive findings to the service's `bom-ref` and the offer ID with
`oyzu-cbom:evidence=server`. The existing certificate reader works on the
bytes from the reply. A certificate finding points to the service and the
offer that produced it. It has no file path.
A signature hash the certificate reader does not report stays unknown.

An endpoint with usable evidence has coverage `incomplete` because the offers
cover only a sample. Use `unknown` if nothing could be read. Endpoint coverage
never says `complete`. The report never says `no cryptography found` for an
endpoint. Keep reasons for refused, unknown, and skipped checks in both outputs.
Keep a `not reached` entry for every target without a completed TCP connection.
For a failed lookup, keep the target name, port, and protocol with coverage
`unknown`, the reason, no address, and an empty list of offers sent. Count these
targets in the summary. Count targets that stopped at a limit too, for example
`1 of 3 targets stopped at a limit`.

The report includes the targets you supplied and the IP pinned for each target.
It can describe your internal network. Handle it like other internal documents.
Output may show the count of addresses returned after deduplication. It shows
no DNS alias chain or alternative address. A preflight error reports the reason
without echoing a blocked address. Keep raw banners, certificate bodies, subject
names, alternative names, cookies, and peer diagnostic text out of all output.
The same rules apply to error messages and any verbose or debug output.

Write the UTC time of the check once in the CBOM metadata and show that time in
text. Keep durations and random values out. List offers in schedule order.
Preserve the SSH peer's algorithm order. Sort other findings by endpoint,
offer, and registry ID. Base the document identifier on the evidence before
adding the timestamp. If the replies and preflight results stay the same,
changing the clock changes only the timestamp shown in both formats.

### Apply rules to a saved server bill (planned)

The current [rules check](rules.md) evaluates file-scan evidence. In the planned
workflow, save the server's CycloneDX report and check it offline.

```sh
oyzu-cbom check server.cdx.json --rules broken-today
```

The rules reader validates each observation's endpoint and sent offer against
the service record. Pass the validated observations to the evaluator as `server`
evidence. Built-in rules recognize this evidence without a file path. Use the
same canonical names and known fields as in a file scan for a selected TLS suite
or group, a certificate's recorded cryptography, or an advertised SSH algorithm.
Pass a selected TLS version as a positive TLS fact for that endpoint and offer.
Keep unobserved versions unknown. Do not treat the selected version as a complete
list. Rule results point back to the endpoint and offer. File paths, call
provenance, and peer trust stay unknown when a rule needs them.

Keep validated observations from partial replies. Report unvalidated or unread
fields as gaps. Keep each endpoint's coverage and gaps in the rules report,
including targets that were never reached. Sampling always leaves coverage
incomplete, so strict checking returns `4` even when every target answers and
no rule breaks. A broken rule still takes precedence (exit `3`).

`check` reads the saved report offline and leaves its bytes unchanged. `server`
uses the exit codes below. Rules stay explicit and file scan rules keep their
existing behavior.

### Example and exit codes

This is an excerpt of the text for
`oyzu-cbom server --no-legacy example.com alpha.example beta.example`.
The command reaches two targets. The third lookup times out. The names and IPs
are examples.

```text
What answered at this address
example.com:443 — Asked 192.0.2.10:443 (1 of 3 addresses, the others were not checked)
  TLS offers sent: 1, 2, 3, 4
  Offer 1 picked TLS 1.2 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
alpha.example:443 — Asked 192.0.2.11:443
  TLS offers sent: 1, 2, 3, 4
beta.example:443 — not reached (lookup timed out)
TLS 1.0, 1.1 and older TLS 1.2 suites not tested (--no-legacy)
1 of 3 targets not reached
1 of 3 targets stopped at a limit
```

The example returns exit 5 and keeps all three entries in the CBOM.

| Exit code | When it applies |
| --- | --- |
| `0` | Every target completed a TCP connection. If a peer connects and sends nothing, its offer is still marked `couldn't tell`. |
| `1` | A local failure, such as a failed report write. |
| `2` | An invalid argument or a forbidden address. Report that no check ran. |
| `3`, `4` | Reserved for the separate `check` command's rules results. |
| `5` | At least one target was `not reached`. Keep the results for the other targets. |

## What could go wrong

The tests start their own peers on `127.0.0.1` with `--allow-private`.
An injected resolver exercises DNS answers without sending DNS queries.
The [Linux comparison](../tests/corpus/server-tls-linux.sh) starts OpenSSL,
nginx, and Go with access to loopback only. It checks selected versions and
suites against local `openssl s_client` results for TLS 1.0 and 1.1 and
TLS 1.2 with CBC and GCM. For TLS 1.3, `s_client` checks the fixture's
configuration with a full handshake. The probe sends an empty key-share list,
and the script requires the version, suite, and group in the same retry for
offer 2. Compare initial replies as evidence for the same offer only when the
reference client can send a matching offer.
OpenSSH comparison belongs with the SSH implementation.
[OpenSSL server options][opensslserver].

The [Linux offline check](../tests/server-offline.sh) traces the commands
and compares file-scan output with the output from a network namespace.
It tests its detectors with a loopback dial and a lookup stopped before the
resolver can send anything. Windows and macOS run the source and dependency
checks.

For TLS 1.3 offers 2–4, use a loopback wire fixture. Capture a HelloRetryRequest
from a real local TLS server for each offer. Verify the ClientHello bytes,
including the empty `key_share` list. Replay the captured reply and check the
reported version, suite, and group. Check that no second ClientHello is sent.

| Risk | What stops it | Planned test |
| --- | --- | --- |
| A scan connects or a dependency connects for it | Only `src/server/` can resolve names or open sockets. `scan` has no path into that module. `server` never starts another program. | On every platform, check outside `src/server/` for APIs that resolve names or open sockets and for calls that launch network tools. Allow offline IP address parsing. Compare the resolved crate list to one a maintainer approved. Check that the gate accepts A and AAAA parsing and catches a forbidden network call and an extra crate. |
| A network call escapes the source check | Trace network calls and system lookups separately on the standard Linux runner. A lookup can use a hosts file without a network call. | Trace the full `scan` process tree with `strace -f -e trace=network` over the corpus and all supported options and argument forms. Fail on any network syscall. The trace must catch `server` dialing loopback. The lookup check must catch a lookup answered by a hosts file. Compare scan output byte for byte in a namespace without a network. On macOS and Windows, document that only the source and dependency checks apply. |
| An argument or a lookup changes where the command connects | Check every address from each usable result and dial only the pinned IP and port. Refuse the run before the first connection if any checked address is forbidden. | Check 20 and 21 targets, name and port bounds, numeric aliases, argument-only input, mapped addresses in both forms, locally directed broadcasts, and a mixed allowed and forbidden answer. Use a resolver whose answer changes if called again. Assert one lookup per distinct name and no second address, stale address, or target dial after preflight rejection. |
| A name points into the local network or to a cloud service | Private ranges require `--allow-private`. Always-refused addresses stay blocked with that flag. | Resolve a name to `127.0.0.1` and require the flag for it to pass. Try every always-refused range and named address, including `100.100.100.200` and `168.63.129.16`, with and without the flag. Test literals, DNS64 answers, and DNS results. Assert zero dials for a rejected run and check the private flag in report metadata. |
| A lookup stalls or fails | Give each lookup its own deadline and discard answers that arrive late. Keep failed lookups visible while other targets continue. | Test results with 32 and 33 addresses, no answers, and resolver errors. Simulate a lookup that never returns and one that returns after 5 seconds. Probing ends on time. The command skips the late answer and reports the target as `not reached` with exit 5. Supply five names whose lookups would hang. The fifth lookup never starts. Check the reason in text and the CBOM, and confirm that a reachable target keeps its results. |
| Proxies, credentials, or follow-on protocols leak data | Each connection uses a direct socket and a fixed offer. | Set proxy, TLS key-log, and credential environment traps. Record the outgoing bytes at a loopback peer. Check the exact initial messages and allowed shutdown. Assert zero requests for authentication, application data, redirects, or certificate URLs. |
| A connection stalls, drips bytes, floods, or hangs up | Check absolute deadlines and both directions of the byte limits. Keep partial evidence. | With a controlled clock and loopback peers, check the 5-second attempt and 45-second IP deadlines, one active socket, and the 250 ms pause. Test byte caps for both protocols and cleanup at the deadline. Use stalling, flooding, slow bytes, and mid-record close. |
| Many targets or aliases take too much time or traffic | Count failed dials, share the IP limits, and enforce separate run caps. | Exercise the 12th and 13th attempts with aliases and ports, the 1,300,000-byte IP limit, a single dial after TCP refusal, one timeout followed by a different offer, and two timeouts with no later offer. Use the controlled clock to spend more than 45 seconds resolving aliases of one IP. Check that only the run and name budgets charge the lookups and that attempts still share the IP budget. Check the defaults of 900 seconds and 26,000,000 bytes. Lower each run limit in turn and exhaust it across several targets while each IP is within its own limits. Check that raising a limit fails before lookup. |
| Malformed lengths or repeated messages consume memory | Byte readers have no sockets. Check each length before reading or allocating. Charge repeated and discarded bytes to the same limits. | Feed split and coalesced records, truncated vectors, oversized certificate lists and entries, bad SSH lengths and padding, overlong lines and names, and too many pre-banner or ignored packets. Check the TLS and SSH input caps, 2 MiB of active state, 64 KiB of retained data per target, and the reported reasons. Put both byte readers in `fuzz/targets.json`. |
| A peer name, error, or address leaks more than the report allows | Keep registry IDs and bounded, validated names. Use `name()` and the terminal sanitizer. Escape JSON with the serializer. | Include ANSI escapes, invalid UTF-8, overlong names, certificate names, aliases, alternate addresses, and a forbidden address. Check JSON, text, stderr, and verbose or debug output. Assert that only the pinned address and allowed names appear. Replay identical evidence at different times and check that only the timestamp changes. |
| The bill looks like a file scan or suggests full coverage | Put endpoints in services and connect evidence to a service and offer. Keep every gap visible. | Check the mode, service endpoints, property values, and certificate references. Assert no file locations, SARIF, `complete` coverage, or clean scan wording. Check exact output for all exit codes, a cookie-only retry, an ignored key share, required SNI, a general alert or reset, and mixed balancer replies. Early replies imply no trust verdict, hybrid requirement, or SSH negotiation. |
| A rules check treats a partial reply as conclusive | Feed endpoint coverage from the saved bill to the offline rules check. | With only inconclusive evidence, check exits `0` by default and `4` in strict mode. Assert the bill stays byte-for-byte identical. |
| An older TLS offer overstates what the reply shows | Use fixed legacy offers after the modern ones. Show the selected version and suite for each reply at that address. | Verify the seven-offer order, initial record version `03 01`, exact suite and extension bytes, and cutoff after ServerHello or the optional certificate. Check both offer 5 byte limits and TLS 1.0, 1.1, 1.2-only, and 1.3-only reply patterns. Check CBC and RC4 with local peers. Assert that `--no-legacy` sends exactly four hellos, shows the omitted offers, and records only sent IDs. Check differing replies to offers 1 and 5. |

## TLS 1.3 certificate collection comes later

The first version reads cleartext certificate chains. Its early TLS 1.3
replies can show versions, suites, and groups, but the certificate message is
encrypted. Reading it later requires a reviewed TLS library and a provider
that supports the project's platforms and licence rules. Evaluate rustls and
measure the release binary and build with an exact lockfile before choosing a
provider. Any later design keeps sockets in `src/server/`, turns off
resumption, client authentication, key logs, and URL fetching, and reports the
presented chain without claiming it is trusted.

[ipv6]: https://www.rfc-editor.org/rfc/rfc4291.html#section-2.5.5
[translation]: https://www.rfc-editor.org/rfc/rfc6052.html
[iana4]: https://www.iana.org/assignments/iana-ipv4-special-registry/
[iana6]: https://www.iana.org/assignments/iana-ipv6-special-registry/
[alibaba]: https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata
[aws]: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html
[awsdns]: https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html
[awstime]: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-ec2-ntp.html
[azure]: https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16
[azuremeta]: https://learn.microsoft.com/en-us/azure/virtual-machines/windows/instance-metadata-service
[oci]: https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm
[digitalocean]: https://docs.digitalocean.com/products/droplets/how-to/access-metadata/
[cyclonedx]: https://cyclonedx.org/docs/1.7/json/#services
[gcp]: https://docs.cloud.google.com/compute/docs/metadata/overview
[tls13]: https://www.rfc-editor.org/info/rfc9846/
[tls10]: https://www.rfc-editor.org/rfc/rfc2246.html
[tls11]: https://www.rfc-editor.org/rfc/rfc4346.html
[tls12]: https://www.rfc-editor.org/rfc/rfc5246.html
[ianatls]: https://www.iana.org/assignments/tls-parameters/
[ianaciphers]: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4
[ianaext]: https://www.iana.org/assignments/tls-extensiontype-values/
[sni]: https://www.rfc-editor.org/rfc/rfc6066.html#section-3
[hybrid]: https://www.rfc-editor.org/info/rfc10024/
[ems]: https://www.rfc-editor.org/rfc/rfc7627.html
[reneg]: https://www.rfc-editor.org/rfc/rfc5746.html
[oldtls]: https://www.rfc-editor.org/rfc/rfc8996.html
[rc4]: https://www.rfc-editor.org/rfc/rfc7465.html
[aescbc]: https://www.rfc-editor.org/rfc/rfc3268.html
[gcm]: https://www.rfc-editor.org/rfc/rfc5288.html
[eccsuites]: https://www.rfc-editor.org/rfc/rfc5289.html
[fallback]: https://www.rfc-editor.org/rfc/rfc7507.html
[opensslserver]: https://docs.openssl.org/3.5/man1/openssl-s_server/
[ecc]: https://www.rfc-editor.org/rfc/rfc8422.html#section-5.4
[ssh]: https://www.rfc-editor.org/rfc/rfc4253.html
[sshtypes]: https://www.rfc-editor.org/rfc/rfc4251.html#section-5
[sshkex]: https://www.rfc-editor.org/rfc/rfc9142.html
[ianassh]: https://www.iana.org/assignments/ssh-parameters/
