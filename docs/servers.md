# Ask a server what cryptography it offers

This is a proposal. The `server` command and the behavior described here do not exist yet.

If you run a server, you can use the proposed `oyzu-cbom server example.com:443`
to see which cryptography answers at that address. You get a CycloneDX bill of
cryptography and a text report. Use them to check which TLS versions, cipher suites,
and key exchange groups answered, including `X25519MLKEM768`. The check also reads
certificates sent in the clear by TLS 1.2. An SSH check lists the algorithms advertised
before login. Only ask servers that you own or have permission to test.

![The server command checks an explicit target, pins its address, and reads bounded replies. The scan command stays offline.](servers.svg)

`server` runs only when you name that command. `scan` reads files offline. An address
found in a scan never starts a server check. Implementation starts after the
coordinator records security acceptance of this proposal. The first implementation
pull request covers TLS. The second adds SSH.
