# Ask a server what cryptography it offers

This is a proposal. The `server` command and the behavior described here do not exist yet.

If you run a server, you can use the proposed `oyzu-cbom server example.com:443`
to see which cryptography answers at that address. You get a CycloneDX bill of
cryptography and a text report. See whether a reply picked an older TLS version
or cipher suite, or selected `X25519MLKEM768`. The check can also read certificates
sent in the clear. An SSH check lists the algorithms advertised before login.
Only ask servers that you own or have permission to test.

![The server command checks an explicit target, pins its address, and reads bounded replies. The scan command stays offline.](servers.svg)

`server` runs only when you name that command. `scan` reads files offline. An address
found in a scan never starts a server check. Implementation starts after
this proposal has passed a security review. The first implementation pull request
covers TLS. The second adds SSH.

## Whom it may ask

- `server` takes 1 to 20 target arguments. Each has one DNS name or IP address and
  an optional decimal port from 1 to 65535. Use brackets around an IPv6 literal
  when giving a port. TLS is the default and uses port 443. Select SSH explicitly
  with `--protocol ssh`. Its default port is 22. No port changes the protocol.
- Accept ASCII DNS labels of 1 to 63 bytes, up to 253 bytes for the name without
  its final dot. Accept letters, digits, and interior hyphens. Accept international
  names in their ASCII form. Lowercase the name and remove one final dot for
  comparison and SNI. Accept IPv4 only as four decimal octets with no leading zeroes.
  Reject ambiguous numeric names, IPv6 zones, URLs, paths, CIDR ranges, wildcards,
  and list syntax. Read targets only from arguments. No file, standard input,
  environment setting, scan, redirect, certificate, or lookup record adds targets.
- Check all arguments before any lookup. Resolve each distinct name once, as an
  absolute name, through the system resolver. Use its configured name service,
  which may send DNS traffic. No proxy or program-specific environment setting
  supplies a destination, changes resolution, or changes the probe. Take at most
  5 seconds per lookup and accept at most 32 returned addresses. An empty, failed,
  timed-out, or oversized result ends preflight with no target connection. DNS
  aliases may yield addresses for the original name. They never add names to ask.
- Normalize each address before checking it. Convert IPv4-mapped IPv6 addresses
  in either spelling to IPv4. Reject other IPv6 literals with a dotted tail, the
  deprecated IPv4-compatible range `::/96` except `::1`, and the known translation
  or tunnel prefixes `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, and `2001::/32`.
  Apply prefix rules to address bytes, including answers from the resolver. A
  router can apply its own translation to a unicast destination. A client cannot
  infer that translation from the address alone. [RFC 4291, §2.5.5][ipv6],
  [RFC 6052][translation], [IANA IPv4][iana4], [IANA IPv6][iana6].
- Reject IPv4 `0.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, and `240.0.0.0/4`,
  including `255.255.255.255`. Reject IPv6 `::`, `fe80::/10`, and `ff00::/8`.
  Reject directed broadcasts identified by the local interface or route and use
  only ordinary TCP sockets with no broadcast option. A remote subnet's prefix
  is generally unavailable to the client. Also reject the known metadata addresses
  `100.100.100.200`, `fd00:ec2::254`, and `fd20:ce::254`. Other private and loopback
  addresses can be checked with permission. [IANA IPv4][iana4], [IANA IPv6][iana6],
  [Alibaba Cloud][alibaba], [AWS][aws], [Google Cloud][gcp].
- If any address for any target is forbidden, reject the whole run before the
  first target TCP connection. Otherwise deduplicate the addresses and sort by
  family, IPv4 first, then by address bytes. Pin the first address and the port.
  The dialer accepts only the checked numeric socket address. It never resolves
  a name, tries a second address, or follows a reply to another destination. An
  identical target is checked once. Different names and ports that pin to the
  same IP share the IP's limits.

| Situation | What you read |
| --- | --- |
| Several addresses pass preflight | `Asked 192.0.2.10:443 (1 of 3 addresses, the others were not checked)` |
| A name returns one allowed address and one link-local address | `Target refused: name resolved to a blocked address. No server was checked.` |
| The input is `[::ffff:169.254.169.254]:443` or `[::ffff:a9fe:a9fe]:443` | `Target refused: blocked address 169.254.169.254.` |
| The input is `[::ffff:192.0.2.10]:443` | `Asked 192.0.2.10:443` |
| DNS changes after preflight | `Asked 192.0.2.10:443`, the pinned address. If it cannot be reached, the text gives that address and the reason. |

## How much it may do

These are fixed ceilings. An option can lower a count, a byte limit, or a
deadline. The CLI rejects zero or any value above the ceiling before a lookup.
The pause has a fixed minimum. No option lowers it.

| Limit | Rule |
| --- | --- |
| Concurrency | One target TCP connection at a time across the run. Preflight lookups run one at a time, before dialing. |
| Pause | At least 250 ms from the end of one TCP attempt until the start of the next, even across addresses or after a failed dial. |
| Per host | At most 12 TCP attempts, 45 seconds of work, and 1,300,000 TCP payload bytes sent plus received per pinned IP. A failed dial counts. Time includes resolution, dial, write, read, parsing, and pauses before this host's attempts. Idle time while working on another host is excluded. Each lookup has its own 5-second preflight deadline. Debit its actual elapsed time from the pinned IP's remaining time once known. |
| Per TCP attempt | At most 5 seconds from before the dial through the last parse or close. TLS offers 1–4 get 250,000 bytes each. Offers 5–7 get 16,384 bytes each, except offer 5 gets 250,000 bytes if it may read a certificate. An SSH attempt gets 65,536 bytes. Apply the smaller remaining host allowance on every operation. The byte count includes framing, alerts, and invalid bytes the process reads. The resolver has its own result and time limits. |
| Stops | Dial each scheduled offer once. After TCP refusal, stop checking that target. After one timeout, the next distinct offer may run if time remains. Two consecutive timeouts stop all work for that IP. An attempt ending for any other reason breaks the timeout streak. Expired budgets prevent new attempts and mark skipped offers as `couldn't tell (limit reached)`. |

Use a monotonic clock and absolute deadlines for I/O and parsing. Before each
read or write, set its maximum to the remaining time and byte allowance. Check
the clock again after progress, including partial I/O. Receiving one byte
never restarts a timer. The OS may receive data beyond the application read cap.
The command stops reading and closes its socket at the cap.

| One named host | Planned TCP attempts | Maximum work for one address with one name | TCP payload ceiling |
| --- | ---: | ---: | ---: |
| TLS | 7: four modern offers, then three legacy offers | 5 s lookup + 7 × 5 s + 6 × 0.25 s = 41.5 s at minimum spacing | 5 × 250,000 + 2 × 16,384 = 1,282,768 bytes if offer 5 may read a certificate. Otherwise 4 × 250,000 + 3 × 16,384 = 1,049,152 bytes. |
| SSH | 1: identification and one algorithm list | 5 s lookup + 5 s = 10 s | 65,536 bytes |

These totals fit within the IP limits. The 45-second deadline still applies if
scheduling takes longer, a pause crosses hosts, or aliases share the budget.
A silent TLS target still stops after two timeouts. With a lookup and one
250 ms pause, those attempts can take 15.25 seconds.

For 20 targets with distinct addresses, the full TLS schedule has 140 attempts,
up to 25,655,360 payload bytes, and 834.75 seconds at the per-attempt deadlines
and minimum spacing. The SSH schedule has 20 attempts, up to 1,310,720 bytes,
and 204.75 seconds on the same basis. Both estimates include 20 lookups at 5
seconds each and 19 pauses between targets.

Send only the initial messages below and any TLS alerts needed to end the
exchange. No login, password, client certificate, HTTP, malformed probe,
vulnerability test, or application data. The server sees the connecting IP, the
protocol messages, the TLS server name you typed if applicable, and the SSH tool
version. Random fields come from the OS random source. No user name, machine
name, environment value, or telemetry is sent.

## How it asks

The first version uses direct TLS and SSH over TCP. STARTTLS for mail, databases,
and LDAP, QUIC, IPsec, and importing testssl.sh or nmap results are outside this
proposal.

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
| TLS record | `16 03 03` and a 2-byte record length | `16 03 01` and a 2-byte record length, allowed for an initial ClientHello |
| Handshake | `01` and a 3-byte body length | Same |
| Body prefix | `03 03`, 32 random bytes, and `00` for an empty session ID | Same. `03 03` is the legacy version field. |
| Cipher suite vector | `00 0c c0 2b c0 2f cc a9 cc a8 c0 2c c0 30` | `00 06 13 01 13 02 13 03` |
| Compression methods | `01 00` | `01 00` |
| Extensions | 2-byte total length, followed by the entries below | Same framing |

Run the offers in order. Offer 2 mixes hybrid and classical groups, offer 3
uses the hybrid group alone, and offer 4 uses only classical groups. Then try
the older offers. Offer 5 reads a certificate only if offer 1 read none. That
decision sets its byte limit before dialing.

| Offer | Version and first record | Cipher suite vector |
| --- | --- | --- |
| 5, older suites | TLS 1.2 (`03 03`), record `16 03 03` | Length `00 34`, then all 26 codes below in order. |
| 6 | TLS 1.1 (`03 02`), record `16 03 02` | Length `00 1c`, then the 14 codes marked `5–7`, in order. |
| 7 | TLS 1.0 (`03 01`), record `16 03 01` | Same vector as offer 6. |

Use each offer's version in the first two bytes of the ClientHello body.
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
| `server_name` (`00 00`) | DNS targets only. Write the 2-byte list length `3 + N`, `00` for DNS name, a 2-byte length `N`, and the `N` ASCII bytes of the normalized input name without its final dot. Use the original target name for every offer, never its pinned IP or DNS alias. [RFC 6066, §3][sni]. |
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
these offers. The report leaves it unknown. The legacy checks deliberately
send historical ClientHellos to look for outdated configurations. Current TLS
standards prohibit offering RC4 and sending a ClientHello with TLS 1.0 or 1.1
in its version field. The probes end before completing any handshake.
[RFC 7465, §2][rc4], [RFC 8996, §§4–5][oldtls].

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
  group and signature scheme as observed values.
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

### SSH identification and algorithm lists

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
answer for the other suites in that offer or for a full handshake. Every TLS
report includes `SSL 3.0, NULL, anonymous, and export suites were not tested`.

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
| Offer 5 gets a valid `c0 13` selection | `Offer 5 picked ECDHE-RSA-AES128-SHA from 26 older suites. The other suites were not tested individually.` Include the version picked in that reply. |
| Offer 7 gets a valid RC4 selection | `Offer 7 took RC4 with TLS 1.0`. Include the exact IANA suite name. A general alert to offer 6 or 7 gives `couldn't tell`. |
| TLS 1.3 answers and all older offers refuse their versions | `Certificate not read (only TLS 1.3 answered, and its certificates are encrypted)`. If an older offer gives no version answer, report its `couldn't tell` reason beside `TLS 1.3 certificate not read (encrypted)`. Any cleartext chain is labelled with the version that sent it. |
| A balancer gives different replies | Show each answer beside its offer and IP. Add `Different replies at this address` when one TLS 1.3 offer selects the version and another explicitly refuses it. Also add it when offers 1 and 5 pick different versions, or one picks TLS 1.2 and the other explicitly refuses it. Show suite differences in the offer rows. The report gives no backend count. |

The CBOM uses the same CycloneDX version and algorithm identifiers as a scan.
Give a server component the original target, numeric address, port, protocol,
and offer IDs. Use `oyzu-cbom:evidence=server` for positive findings. Keep refused,
unknown, and skipped checks as explicit observation or coverage fields with
reasons. Keep coverage incomplete for an endpoint that answers because the
offers cover only a sample. Use unknown if nothing can be read. The text has
the same statuses and reasons. No raw banners, certificate bodies, cookies, or
peer-supplied diagnostic text enter either output.

Write the time of the check once as a UTC timestamp in report metadata and show
the same time in text. Keep durations and random values out of reports. Keep
probe rows in schedule order, preserve advertised SSH preference order, and
sort other findings by endpoint, offer, and registry ID. Base the document
identifier on the canonical evidence before adding the timestamp. Replaying
identical replies and preflight results with a different clock changes only
that timestamp and its text display.

Exit `2` for invalid arguments or a forbidden address. Report no completed
check when preflight rejects the run. Codes `3` and `4` belong to the rules for
reports. Exit `5` when a target was not reached. This includes a name that
preflight cannot resolve and a target that never completes a TCP connection.
Keep the results for reachable targets. A peer that connects and then sends
nothing still gets `couldn't tell`. Exit `1` for local failures such as a failed
report write.
Otherwise exit `0`, regardless of the peer's algorithms or reply.

## What could go wrong

All connection tests in step 2 use services started by the test on `127.0.0.1`.
Test address decisions and DNS changes with injected resolver and dialer
results. They never dial a DNS fixture's external address or use live DNS.
Check OpenSSL, nginx, Go, and OpenSSH in local containers with external network
access disabled. Include an OpenSSL server limited to TLS 1.0 and TLS 1.1 with
`-cipher 'ALL:@SECLEVEL=0'`. Include a separate TLS 1.2 server limited to CBC
with `-cipher 'ECDHE-RSA-AES128-SHA:@SECLEVEL=0'`. Compare what those peers send
with local `openssl s_client` and `ssh -vv` results within the same offers.
A test of each limit must fail if that limit is removed. [OpenSSL server options][opensslserver].

| Risk | What stops it | Step 2 test |
| --- | --- | --- |
| A scan starts a connection, or a dependency does it for the scan | Only `src/server/` can resolve names or open sockets. The `scan` dispatcher has no path into that module. The CLI never starts another program for a server check. | On all platforms, check source for `std::net`, `ToSocketAddrs`, socket crates, resolver calls, and subprocess tools such as `curl` outside `src/server/`. Compare the resolved crate list to a person-approved list. Test that the checks reject a forbidden import and an extra crate. |
| A network call escapes the source check | On GitHub's standard Linux runner, trace the full scan process tree. Fail on the first network syscall, including `socket` and `connect`. Trace libc lookup entry points separately since a lookup satisfied by a local file can make no network syscall. | Run `strace -f -e trace=network` on `scan` against the full corpus through every supported option and its applicable argument forms. The same trace checker must catch `server` dialing loopback. The libc lookup check must catch the test's positive control using a local hosts entry. Compare scan output byte for byte in a networkless namespace. On macOS and Windows, document that only the source and dependency test applies. |
| An argument, DNS reply, or later lookup changes where traffic goes | Preflight the entire list, normalize and check all addresses, then dial only the pinned numeric address and port. | Check 20 and 21 inputs, invalid names and ports, files, standard input, mapped and blocked addresses, locally directed broadcasts, mixed DNS results, and a resolver that supplies a new address if called again. Assert zero target connects on preflight rejection and exactly one lookup per distinct name. Check the printed address and test alternate-address fallback is absent. |
| Proxies, credentials, or follow-on protocols leak data | A direct socket and a fixed offer are the only ways to send. No ambient credentials, automatic discovery, or application requests. | Set proxy, TLS key-log, and credential environment traps. A loopback peer records every byte. Assert the exact initial messages and allowed shutdown, with zero requests for auth, application data, redirects, or certificate URLs. |
| A server stalls, drips bytes, floods, or hangs up | Absolute deadlines and read caps apply before each operation. Partial evidence stays visible. | A local peer stalls, sends a byte just before an idle timeout, floods, and closes mid-record. Check the 5-second and 45-second deadlines with a controlled clock, one active socket, the 250 ms minimum pause, byte limits in both directions, and cleanup at the deadline. |
| Repeated work overloads a host | Count failed dials, share limits across aliases and ports, stop after refusal or two consecutive timeouts as specified, and cap the knobs. | Exercise the 12th and 13th attempt using aliases, TCP refusal with one dial, one timeout followed by a different offer, and two timeouts with no later offer. Check that lowering any exposed limit works and raising one fails before dialing. |
| Nested lengths lie, input is fragmented, or a certificate claims gigabytes | Byte readers have no socket access. Check lengths before using them. Bound active server-derived buffers and parser state to 2 MiB, including DER work. Bound retained report data to 64 KiB per target. Charge repeated or skipped input to the same byte and time budgets. | Feed split and coalesced TLS records, truncated vectors, bad SSH packet lengths and padding, overlong banners, duplicate extensions, and oversized certificate entries. Assert bounded buffering and specific reported gaps on every rejection. Add one byte-parser fuzz target for TLS and one for SSH in `fuzz/targets.json`. |
| A peer writes a terminal escape, fake line, or forged evidence | Keep registry IDs and bounded validated names. Pass displayed names through `name()` and the terminal sanitizer. Escape JSON with the serializer. Omit all other peer text, including subject names that would need raw display. | Give the peer control characters, ANSI escapes, invalid UTF-8, and overlong names. Assert no raw control sequences in stdout or stderr and valid output JSON. Replay known, unknown, skipped, and conflicting replies with a fixed clock and compare the exact output. |
| An answer looks stronger than the evidence | Keep one result per offer, preserve gaps, and attach certificate evidence to its TLS version. | Assert the output for an ignored key share, TLS 1.2-only and TLS 1.3-only modes, a cookie-only retry, SNI required, mixed balancer replies, all exit codes, and a peer whose only reply is a general alert or reset. Assert no hybrid requirement, trust verdict, or SSH negotiation from early replies. |
| A legacy check overstates what an older reply shows | Older suites and versions have fixed offers after modern TLS. A reply gives one selected suite and version. | Assert the seven-offer order, exact suite and extension bytes, the cutoff after ServerHello or the optional certificate, and both byte limits for offer 5. Check old-version and CBC-only replies, RC4 with a scripted local peer, and `Different replies at this address` when offers 1 and 5 disagree on TLS 1.2. |

## Open questions

- **Should we read TLS 1.3 certificates in the first release?** Defer it. Without
  a TLS library, TLS 1.3 still gives early version, suite, and group observations.
  It cannot give the chain, certificate keys and signatures, or a trust verdict.
  Reading Certificate in TLS 1.3 needs a reviewed TLS library and a crypto
  provider to decrypt that message.

  If certificate collection becomes necessary, review rustls with the smallest
  maintained provider that meets supported platforms and the approved licence
  rules. Measure the release binary and build deltas with an exact lockfile.
  Keep socket I/O under `src/server/` and turn off resumption, client auth,
  key logs, and URL fetching. Decide how the report can show a peer's presented
  chain as unverified without a trust bypass shared by any other command.
- **How do we cancel DNS across platforms?** Require a resolver operation that
  stops within the deadline and cannot return a late address to the dialer. Keep
  the platform adapter inside `src/server/`. Do not use a blocking lookup in a
  detached worker. If a platform cannot meet this rule, enable only literal
  addresses there until the resolver is reviewed. Confirm that limitation with
  the security reader before implementation.
- **Should the first version check older TLS?** Keep the seven TLS offers above
  and the one SSH exchange if security review accepts the historical ClientHellos.
  Keep the legacy offers after the modern ones, end them at ServerHello or the
  optional certificate, and review any expansion separately.

[ipv6]: https://www.rfc-editor.org/rfc/rfc4291.html#section-2.5.5
[translation]: https://www.rfc-editor.org/rfc/rfc6052.html
[iana4]: https://www.iana.org/assignments/iana-ipv4-special-registry/
[iana6]: https://www.iana.org/assignments/iana-ipv6-special-registry/
[alibaba]: https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata
[aws]: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html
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
