# Settings and scripts

Much cryptography is chosen outside any program: the versions of TLS a server takes,
the ciphers it offers, the kind of key a certificate gets, whether a disk is
encrypted. This is how those files are read. The code is in `src/crypto/settings.rs`
and the folder beside it.

![A file goes to the reader for its language, which gives settings and commands to a table of what they mean](settings.svg)

| Language | Files |
| --- | --- |
| YAML and JSON | Kubernetes, Helm charts, Compose, GitHub workflows, Terraform plans, CloudFormation, Envoy, Ansible, any other |
| Bicep | `.bicep`, `.bicepparam`; Azure's templates in JSON and Pulumi's in YAML are read with those |
| Puppet, Chef | Manifests (`.pp`), and the recipes, attributes and resources of cookbooks (`.rb`) |
| Terraform | `.tf`, `.tfvars`, `.hcl` |
| Dockerfile | Its commands, variables and the scripts in it |
| nginx, Apache, HAProxy | By what is in the file, since their settings have no name of their own |
| stunnel, Postfix, Caddy | `stunnel*.conf`, `main.cf`, `master.cf`, and the HTTP Caddyfile |
| OpenSSL and MySQL | `.cnf` |
| Plain lines | `.conf`, `.cfg`, `.ini`, `.env` when no program-specific reader applies |
| TOML | `.toml` with the TOML 1.0 grammar. The Cargo manifest has its own reader |
| Java | `.properties`, `java.security`, VM options files and arguments, and `server.xml`, `context.xml` and `web.xml` of Tomcat |
| Android network settings | Text `network_security_config.xml` |
| IPsec | `ipsec.conf` and `ipsec.d/*.conf` public keys and authentication settings |
| Wi-Fi | Explicit ciphers and authentication in wpa_supplicant, hostapd, NetworkManager, iwd and Windows WLAN profiles |
| VPN | OpenVPN profiles and WireGuard configurations with both `[Interface]` and `[Peer]` |
| Kerberos | Explicit encryption types in `krb5.conf` and `kdc.conf` |
| DNS | DNSSEC records in text zones, BIND key files and TSIG key declarations |
| Jetty, WildFly, Liberty | Jetty's XML and `start.d/*.ini`; `standalone.xml`, `domain.xml`, `wildfly-config.xml` and scripts for `jboss-cli`, also of JBoss EAP; `server.xml` of Liberty |
| Passwords | `.htpasswd` and `shadow`: only how each is kept |
| SSH | `sshd_config`, `ssh_config` |
| Shell | `openssl`, `ssh-keygen`, `gpg`, `keytool`, `cryptsetup`, `curl` and others |
| PowerShell, batch files | `.ps1`, `.psm1`, `.psd1`, `.bat`, `.cmd`, and `.reg` files, also in UTF-16 |
| Templates | `nginx.conf.j2`, `sshd_config.erb` and `my.cnf.template` are read as what their name says before the end |
| SQL | Functions that hash and encrypt, how passwords are kept, TLS |
| XML | `web.config`, `app.config` and `machine.config` of the classic .NET Framework, `applicationHost.config` of IIS |

A text in one language is often within another: `nginx.conf` in a ConfigMap, a script
in Terraform, SQL in a command. It goes to its own reader, and what is found has the
line in the file it was written in.

## Files of other programs

The program-specific readers have first choice. For example, a HAProxy `listen`
section has a name after `listen`. A `listen = …` assignment is plain settings.
Unclaimed `.conf`, `.cfg`, `.ini` and `.env` files use the same assignment reader.
It accepts `=` and `:` assignments even when there are other kinds of lines in
the file. Space alone works when all assignments use space, every value is one
word or one quoted string, and the file contains only assignments, sections and
comments. A free-standing value such as `cipher=AES-256-GCM` or `tls:on` does not
meet the space rule. `[section]` and dotted names supply context.

`#`, `;` and `//` start a comment at the start of a line or after whitespace
outside a quote. `.ini` and `.env` join lines ending in a backslash, and `.env`
accepts `export NAME=value`. Their signed assignments retain the earlier TLS
address, Java option and password-hash interpretation. For compatibility, an
occurrence in one of these assignments shows the original setting name.
`.properties` uses the Java properties reader, including escaping and continuations.

Plain settings report the first unrecognized line that names cryptography, including
an include directive whose path names it. Braced blocks and their contents stay unread.
An unrecognized directive without a cryptographic name gives no unread reason.

TOML validates assignments, quoted and dotted keys, tables, arrays of tables, inline
tables, arrays and single-line and multiline strings. It validates booleans, numbers,
dates and times. An invalid document reports where reading stopped and contributes no
settings. The reader allows up to 4 MiB of text, 64 nested levels, 65,536 key parts and
values, and 1,024 bytes per decoded key part. Work on names and values also uses the
file's work budget.

The last key part names the setting. A dot inside a quoted TOML key is part of that
key. Earlier parts and enclosing tables carry TLS or cryptography context through all
levels. For example, `[tls]` makes `min_version` a TLS version. The occurrence shows
the two closest enclosing names and the last key part, at the line of the assignment.
Each value of a TOML list counts as it would alone. Without a name that selects
algorithms, only a value with a specific full algorithm or suite name counts, or one
with several of them, separated by commas, colons, semicolons or spaces. A text that
names one in any other way gives an unread reason, whatever stands between the names.
Bare labels such as `AES`, `DES` and `RSA`, and lists of features or keywords supply no
choice and give no reason. Fields for exclusions and disabled algorithms supply none either. A checksum digest is data.
An explicit hash name in a checksum setting can name the algorithm.

In a CycloneDX or SPDX inventory, a checksum identifies an artifact. For example,
listing SHA3-256 in a component's `hashes` does not mean the component uses SHA3-256.
The JSON and YAML reader recognizes CycloneDX component, tool and external reference
hashes and SPDX 2.x package, file and external document checksums. It checks that the
entry pairs a known hash name with a hexadecimal digest of the expected length.
Other settings in the same file are still read.

A setting that is turned on and has a version of TLS in its name allows that version.
When a setting name ends with the word `tls`, a scalar value can also state a
version, as in `upload_tls = TLSv1.3`. The reader accepts `TLSv1.3`, `TLS 1.3`,
`TLS1.3`, `VersionTLS13`, `TLS_1_3` and `TLSV1_3` for TLS 1.0 through 1.3,
and `TLSv1` for TLS 1.0. The entire scalar must be one of these spellings.
YAML and TOML lists are read one scalar item at a time.
Settings that refuse versions, such as `disable_tls`, do not allow a version.
The switch `upload_tls = 1` enables TLS without specifying a version.
Cloud policy names are interpreted by the policy settings that select them.
Where the program isn't known, a number other than `0` under a name for cryptography
gives an unread reason, unless the name says that it is an amount, such as a time limit,
a size or a port.

Names of packages can be those of algorithms. They are passed over only in the places
where `pyproject.toml`, `setup.cfg`, `tox.ini`, `Pipfile` and Gradle's `*.versions.toml`
list them. In `pyproject.toml`, the warnings that tests and checks are told to ignore
are passed over too. Every other setting in these files is read as anywhere else.

Credential sections can contain ordinary algorithm settings. A scalar whose own
name is a credential counts only if its complete value names an algorithm.
Credential values themselves are never quoted in findings or unread reasons.

## One table for all

Each reader only takes its language apart. What a setting means is in one place,
`settings/meaning.rs`, because `ssl_ciphers`, `sslCiphers` and
`nginx.ingress.kubernetes.io/ssl-ciphers` are the same thing. Names of algorithms,
suites and groups are in `settings/names.rs`. The group code points and the
interpretation of group lists are in `settings/tls_groups.rs`.

A list of cipher suites is taken apart: each finding of TLS has the suites, and the
algorithms in them are findings of their own at the same place. Such a finding has the
evidence `config`. A command that a script runs, such as `openssl enc -aes-256-cbc`,
is the script's `own-call`.

## Signature names and Android pins

YAML, JSON and Java properties share the signature names in
`settings/signature_names.rs`. SLH-DSA has the twelve FIPS 205 parameter sets,
with case, hyphens and underscores normalized. The reader recognizes named
prehash forms and the older SPHINCS+ simple and robust variants as separate
choices. It also reads named XMSS, XMSSMT, LMS, HSS, Falcon and FN-DSA choices.
Bare `LMS`, `HSS` and `Falcon` need a setting for a signature or a key's type.
The compact spellings `Falcon512` and `Falcon1024` also need one of these settings.
Each compact spelling must fill the entire scalar value or structured list item.
Signature lists are read entry by entry. The report gives a reason for an
unsupported choice or a newer signature name in a group of examples or excluded
choices. It records the setting's location and omits its value.

An Android text `network_security_config.xml` reports a SHA-256 public-key digest
and TLS for a `pin` in a `pin-set` directly under a `domain-config`. Domain
configurations can nest and each needs a domain. Pin text must decode to 32 bytes
under Android's Base64 rules. The digest name is case-insensitive and the report
omits the pin value. The reader reports configuration errors it detects without
reporting pins from a rejected configuration.
The report records a pin set's stated expiration date without evaluating it.
Trust in user certificates and a certificate source that can override pins each
produce a reason. Cleartext and debug overrides are outside the pin report.
An unknown pin digest, an unresolved resource reference in a pin or a parse
error in the Android XML reader gives a reason.
The text reader allows 1 MiB and 64 levels. Compiled Android XML still gives an
unread reason for the network security resource. The binary reader reads its
string pool and root but does not resolve element attributes.

## IPsec public keys

The IPsec reader takes `ipsec.conf` and any settings file with a `conn NAME`
line, as in `ipsec.d`. It identifies inline RSA keys from their exponent and
modulus. It also reads supported DER and SSH public-key encodings. Reports
include the key algorithm and any established size, and omit the key bytes.
References to certificates, DNS, key identifiers and separate key files give
an unread reason. Authentication settings can identify a signature algorithm
independently of the key.

## Allowed TLS groups and suites

The TLS finding lists the configured groups as allowed. Each named group also
has its own algorithm finding with configuration evidence. These settings say
what can be offered for negotiation. The list's order and the outcome of any
handshake are outside the file. The IANA code points are 256–260 for the five
`ffdhe` groups, 4587 for `SecP256r1MLKEM768`, 4588 for `X25519MLKEM768`,
and 4589 for `SecP384r1MLKEM1024`. The reader accepts these in decimal or hex.
See the [IANA TLS Supported Groups registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8).

- nginx `ssl_ecdh_curve` and `ssl_conf_command`, Apache `SSLOpenSSLConfCmd`,
  OpenSSL `Groups` and `Curves`, and HAProxy `curves` and `ssl-default-*`
  settings use the same group and cipher-suite interpretation.
- Envoy's `ecdh_curves` and `cipher_suites` in TLS parameters take lists of strings.
  Unread entries get a reason, and the reader retains the entries it understood.
  Other YAML settings use their ordinary interpretation.
- Java reads `jdk.tls.namedGroups`, `jdk.tls.client.protocols` and TLS cipher-suite
  properties in supported command lines, `JAVA_TOOL_OPTIONS`, `jvm.options`,
  `jvm.options.d/*.options` and `*.vmoptions`. Version prefixes in options files
  identify conditional options. The result includes their choices without deciding
  which Java version runs.

Unknown names get a reason at the directive. A removed group does not count as an
offer. A default group list is left to the software that supplies it.
On a line with several nginx settings, each group selector has its own byte
column in the occurrence context. The TLS finding and the individual group
findings share that context.

### Postfix

The reader recognizes `main.cf`, `main.cf.proto`, `main.cf.tls`, `master.cf`,
and `master.cf.proto`. It reads TLS security levels, legacy enable and enforce
switches, wrapper mode, fingerprint digests, and explicit groups and OpenSSL
cipher lists. A cipher grade gives the reader only a group of ciphers.
Certificate and key file parameters name inputs. Session caches and logging
add no algorithms.

Protocol settings accept named versions, exclusions and inclusive bounds.
Bounds can use hexadecimal versions. A lower bound without an upper bound
reports the known versions in range and leaves later versions open. An
empty protocol list allows all available versions.

The last assignment wins in `main.cf` and in each `master.cf` service. Both
forms of `-o` use the same settings table. Leading whitespace continues
a line, even across comments. The reader follows one whole-value `$name` or
`${name}` reference to a literal in the same settings scope. Other references
leave a reason. Defaults from other files and TLS policy maps are outside
this reading. Postfix's `may` and `encrypt` levels do not check the peer
certificate. The report treats them as mail TLS levels.
[Postfix 3.11.7 parameter source](https://github.com/vdukhovni/postfix/blob/v3.11.7/postfix/proto/postconf.proto)

### stunnel

The reader reads `curves`, `curve`, `ciphers`, `ciphersuites`, `sslVersion*`
and recognized TLS commands under `config = COMMAND:VALUE`. An empty curve
list adds no group. Its handling is left open because stunnel passes the
list to the linked OpenSSL build. Unknown OpenSSL commands leave a reason.

Client certificate checks use `client`, `verifyChain`, `verifyPeer`, and
the legacy `verify` levels. Each service starts with the settings above the
first section and can override them. An include leaves the effective
service settings open. A pre-shared key is an authentication option.

The report records `securityLevel = 0`, the requested FIPS mode, and use of
the legacy OpenSSL provider. `PSKsecrets` and session ticket keys are recorded
by purpose. The values of key and secret settings stay out of the report.
[stunnel 5.77 manual source](https://github.com/mtrojnar/stunnel/blob/stunnel-5.77/doc/stunnel.8.in)

### Caddyfile

The HTTP Caddyfile reader tokenizes words, quotes, backticks, heredocs, escapes,
comments and continued lines. It tracks a leading global block, site blocks
that open on the address line, and a single unbraced site. It follows
`handle`, `handle_path`, `handle_errors`, `route` and `handle_response`
blocks under proxies and `intercept`. It reports password hash schemes from
`basic_auth` accounts.

It reads `curves`, `ciphers` and `protocols` in site `tls` blocks, and
`key_type` there and in the global options. It recognizes HTTPS upstreams
and the HTTP transport's `tls`, final `tls_curves` list and
`tls_insecure_skip_verify`. Named HTTPS listeners still use TLS with
`auto_https off`, which disables automated certificate management and redirects.
[Caddy 2.11.4 adapter test](https://github.com/caddyserver/caddy/blob/v2.11.4/caddytest/integration/caddyfile_adapt/auto_https_off.caddyfiletest)

The reader leaves coverage reasons for imports and named route invocations,
unresolved directive and TLS choices, client certificate policies, unmodeled
TLS options and custom directives. Settings in snippets and named routes
remain deferred until their use can be resolved. Invalid TLS arguments, unsupported block layouts and
unclosed blocks also get coverage reasons.

## What isn't known

- **A variable or a template chooses it.** `algorithm = var.kind` and
  `{{ .Values.cipher }}` are reported as chosen when it is used. A default that is
  written beside the choice isn't taken for the answer.
- **It is a group.** What `HIGH`, `DEFAULT` or a cloud's ready-made policy has in it
  depends on the program that reads it, so it is reported as left to that. Versions of
  TLS that a policy's own documentation gives are listed.
- **It isn't understood.** A setting that names cryptography in a way that no rule
  fits is reported with its name and line.
- **It is not written correctly.** The file is reported from the line on where reading
  it ended.
- **A script runs what isn't written in it.** `eval "$X"`, `curl … | sh` and
  `"$TOOL" x` are reported as running a command that is only known when it runs, and
  `. ./other.sh` as running a script that is not there, unless a file with that name
  was read, wherever it is.
- **It is in another file.** `include` in nginx, Apache, SSH, OpenSSL and MySQL and
  `configSource` in .NET are reported when no such file was read. For `conf.d/*.conf`
  one has to be in a folder with that name. The files that nginx itself brings, such
  as `mime.types`, set nothing here and are left out.

- **The program's own default decides.** Apache encrypts a session as soon as it has a
  passphrase. Without a cipher in the same file that is reported as left to the
  default, because another file can have it.

`!RC4` and `-SSLv3` take something away, so they are never findings. Only what is left
of a list is.

A few settings only say *on*. Where a provider's documentation names the algorithm, as
Amazon's does for its disks and databases, it is listed. In China some of Amazon's
services use others, which can't be told from the file. Everywhere else it is reported
as encryption without an algorithm.

## The classic .NET Framework

Some of its settings mean something that their names don't say, so they are read before
the table is asked, as Microsoft's documentation has them:

- `machineKey` protects cookies and view state. `validation="SHA1"` is an HMAC with
  SHA-1, and `AES` or `3DES` there is a cipher and that HMAC. `decryption="Auto"` is AES,
  or DES if the key has 8 bytes. `validationKey` and `decryptionKey` are secrets: that one is
  written there is a finding of its own, a secret key, with its line and nothing else.
  The length of a key for AES is told, since it is part of the algorithm.
- `httpRuntime targetFramework` below 4.5, or a `compatibilityMode` for 2.0, keeps the
  older way to protect cookies. No setting names the algorithms of it, so it is reported.
- `algorithmSuite` of WCF, such as `Basic256Sha256`, is a cipher, a digest and the way a
  key is sent. `Transport` is TLS over HTTP, and over TCP only with a certificate.
- `sslProtocols="Tls"` is version 1.0 there, and `None` leaves it to Windows.
- A switch that brings back what older versions did for TLS is reported.
- A connection string is taken apart for whether it asks for TLS.
- Where a transformation takes a setting out, it isn't in use.

Names of classes and assemblies aren't settings. What is in them is found where they are.

## IIS

Its part of `web.config` and `applicationHost.config` are read with the settings of
.NET, since both are in one file. `settings/iis.rs` has what IIS means by them, also for
`appcmd`, `netsh http add sslcert` and the commands of PowerShell that set the same.

- A `binding` for `https` is TLS. Its `sslFlags` say how it finds a certificate, and those
  of `access` say whether TLS is needed, by names or as a number.
- An FTP server uses TLS only when it is given a certificate. With `SslAllow` it is up to
  the other side, and reported so.
- Which versions and ciphers there are is chosen in the registry of Windows (SCHANNEL),
  not here. Those are read in scripts and `.reg` files.
- `[enc:AesProvider:…:enc]` is a password that IIS encrypted with AES. The key for it is
  written in the same file, encrypted with RSA. Neither is ever in the output.
- Digest authentication is reported: no setting names its hash.

## CloudFormation

A template is YAML or JSON with functions in it. `!Sub a` and `{"Fn::Sub": "a"}` are the
same, so both become the second before anything is asked.

- `Fn::Sub`, `Fn::Join` and `Fn::Base64` make a text. It is put together with a mark for
  each `${…}` and `Ref`, so a script in `UserData` is read by the reader for shell. Its
  findings are at the line where the text begins when it is made of a list.
- What `Ref`, `Fn::If`, `Fn::FindInMap` and the others give is chosen when it is used. No
  side of a condition is taken, and neither is the default of a parameter. What stands
  in `Parameters`, `Mappings` and `Outputs` is in use only where a resource asks for it,
  so nothing there is a finding.
- A resource says its kind, as in Terraform. A key of KMS without a `KeySpec` is AES-256
  in GCM, as Amazon documents. A certificate without a `KeyAlgorithm` is left to the
  service.
- Nested stacks are reported when their template isn't there.

## Ansible

A list of tasks is told by its form: everything in the file is a list. The name of a
setting is then the module that does the work.

- Modules that make keys, certificates and disks are read as their documentation has
  them, also for what they take when nothing is said: `openssl_privatekey` makes RSA with
  4096 bits, and `openssl_csr` signs with SHA-256. Where that is left to another program,
  as for `luks_device`, it is reported.
- `shell` and `command` go to the reader for shell. What `copy`, `lineinfile` and
  `blockinfile` write is read as the file that it goes into. `state: absent` takes
  something away, so nothing in it is used.
- Filters such as `password_hash('sha512')` and `hash('sha1')` do cryptography themselves.
- A vault is AES-256 in CTR with HMAC-SHA-256, and its key comes from PBKDF2. What is in
  it can't be read, and that is reported.

A template of Puppet or Chef (`.erb`, `.epp`) is read as the settings around what Ruby
puts in, and `.erb` by the reader for Ruby too. In all of them both sides of an `if` are read, as in Helm.

## Puppet and Chef

Both say what a machine is to have in resources with settings. `settings/recipe.rs` has
the words, values and resources of both, `puppet.rs` and `chef.rs` the statements. A
recipe is also a program in Ruby, so the reader for Ruby reads it too.

- Only a value that is written where it is used counts. What a variable, a function, a
  lookup or a condition gives is reported as chosen when it runs. A setting that only
  hands a certificate on (`ssl_key => $ssl_key`) is reported too, since often there is none.
- Parameters of a class or a resource, and what they are by default, are choices and no
  use. The attributes of a cookbook are what it sets unless somebody else does, so they
  are read.
- `ensure => absent` and `action :delete` take something away, so nothing in it is used.
- `exec`, `cron`, `execute`, `bash` and `powershell_script` go to the readers for
  scripts, with what they ask before (`unless`, `not_if`). Code for another language is
  only reported. What `file` and `file_line` write is read as the file it goes into.
- Resources that make keys take what their own code has when nothing is said: `dhparam`
  of Puppet 512 bits, `openssl_dhparam` of Chef 2048. A certificate for a key that is
  there says nothing about it. No setting names the hash it is signed with.
- `pw_hash`, `mysql::password`, `sha256` and other functions of Puppet do cryptography
  themselves, also in `Deferred`.
- `.pp` is Pascal too. A file that begins like that isn't taken for Puppet.

## Azure and Pulumi

- Parameters of a template are what someone chooses when it is used. What is allowed for
  one, and its default, is no use of it, so a setting that takes one is reported as
  chosen. The same goes for `config` of Pulumi. Values in `.bicepparam`, in a parameter
  file and in `Pulumi.<stack>.yaml` are chosen, and they are read.
- An expression such as `"[concat('TLS', '1_2')]"` is put together if all of it is
  written there. What `parameters()`, `reference()` or `${key.arn}` stand for isn't
  followed.
- A resource that is only pointed to (`existing`) isn't made by the file. A module in
  the same files is read, and one from a registry is reported.
- Azure writes the parts of a VPN in its own way: `GCMAES256`, `DHGroup14`, `PFS2048`.
- Most of Pulumi's kinds are Terraform's (`aws:ebs/volume:Volume` is `aws_ebs_volume`),
  and mean the same here.
- `encryptionsalt` in the settings of a stack says that Pulumi keeps its secrets with a
  passphrase: AES-256 in GCM, with a key from PBKDF2 with SHA-256. With
  `secretsprovider` another service has the key, and that is reported.
- Programs for Pulumi in other languages are read as programs in those.

## Java

Java's own settings, those of Spring, Kafka and Quarkus, and what `-D` sets on a command
or in `JAVA_OPTS` have the same form, so one reader has them all.

- `server.ssl.enabled=false` is for everything that begins with `server.ssl.`, so nothing
  there is used. The same goes for a group `ssl` or `tls` in YAML with `enabled: false`.
- What `jdk.tls.disabledAlgorithms` and others like it list is refused, and so never a
  finding. `SunX509` and `PKIX` are called algorithms there, and only say who looks at
  certificates.
- `ssl.endpoint.identification.algorithm=` with nothing after it turns off that the name
  in a certificate is compared. That, `trust-all` and `trustServerCertificate` are told
  with the TLS they are for.
- An address says it too: `rediss://`, `?sslmode=require`, `;encrypt=true`. That of a page,
  `https://…`, doesn't say who goes there, so it is no finding.
- `${name:default}`, `#{…}` and `@name@` are chosen when it is built or runs. `ENC(…)` of
  Jasypt and `{cipher}…` of Spring are reported as encrypted.
- Programs keep what they say to people in the same kind of file. A text is told by its
  words, a place such as `{0}`, or letters that settings don't have. In a file that has
  mostly texts, or whose name says it is one (`messages_en.properties`), they are left
  out. Elsewhere one that names cryptography is reported.

Tomcat's `Connector` uses TLS only with `SSLEnabled="true"`. `scheme="https"` and `secure`
tell of a proxy in front. A `CredentialHandler` says how passwords are kept. For
Tomcat's `SecretKeyCredentialHandler`, the report records the password
derivation and its `iterations`. An omitted iteration count uses the handler's
default, and a property substitution leaves it open. If the algorithm is
unresolved, the iteration setting is named in an unread reason. An
`EncryptInterceptor` sets how servers talk to each other. `web.xml` can require
TLS for a page.

## Jetty, WildFly and Liberty

They are told apart by the first elements of their XML, since two of them call theirs
`server.xml` or begin with `<server>`.

- **Jetty.** Its XML calls the server's own code, and `SslContextFactory` is what holds
  the settings for TLS. Every Jetty comes with such a file, which only counts when its
  module is on and in which each value is a property. So TLS is a finding there only if
  something is written in it, and is otherwise reported as chosen when it starts.
  `--module=https` in `start.d` turns it on. What `ExcludeProtocols` and
  `ExcludeCipherSuites` list is not used, and what a pattern (`TLS_ECDHE.*`) lets in is
  up to the server. The files that describe modules (`.mod`) aren't read.
- **WildFly**, and with it JBoss EAP. A `server-ssl-context` or `https-listener` is TLS.
  How passwords are kept is in the mappers of a realm, and how somebody signs in is in
  `mechanism-name`. What they take when nothing is said comes from their schemas:
  `simple-digest-mapper` is MD5, `scram-mapper` is SHA-256. A `credential-store` doesn't
  say how it encrypts, so that is reported. Scripts for `jboss-cli` make the same parts
  with `:add(…)`, and go to the same rules. `write-attribute` says one setting only, so
  nothing is concluded from what it leaves out, and `:remove` is no use of anything.
- **Liberty.** What it takes by itself comes from the descriptions in its own code: a
  `jwtBuilder` signs with RS256, `openidConnectClient` with HS256. A setting can be an
  attribute or an element of its own. Passwords that begin with `{aes}` are encrypted and
  those with `{hash}` come from PBKDF2, while `{xor}` only hides them. `ltpa` signs and
  encrypts without a setting for it, which is reported. A port for https without
  anything in the file that turns TLS on is reported too, as the feature can be in
  another file.

## Scripts of Windows

- PowerShell calls .NET itself: `[System.Security.Cryptography.SHA256]::Create()`,
  `New-Object`, and the mode or key size that is set on a cipher later. These are read
  as calls. Commands that do cryptography are read with what they take when nothing is
  said, where Microsoft documents it: `Get-FileHash` is SHA-256, and
  `New-SelfSignedCertificate` makes RSA with 2048 bits. For others, such as
  `signtool sign` without `/fd`, that it isn't said is reported.
- What a variable holds isn't followed. `-Algorithm $kind` is chosen when it runs, and so
  are options that come from a table (`@options`), though the table itself is read.
- A command that only takes something away (`Disable-TlsCipherSuite`) is no use of it.
- `iex`, `cmd /c`, `powershell -Command` and `-EncodedCommand` run a text, which is read
  too if it is written there.
- Windows keeps its versions and ciphers of TLS in the registry, under `SCHANNEL`.
  `Enabled` with 1 is a finding, and with 0 it is none. It is read in the same way from
  PowerShell, `reg add`, `.reg` files and Ansible.
- Steps of a pipeline are read in the language they run in: `pwsh:` and `PowerShell@2` of
  Azure, `shell:` and `defaults` of GitHub, whose machines with Windows take PowerShell
  when nothing is said. So are Dockerfiles for Windows, `win_shell` and `win_command` of
  Ansible, and `<powershell>` in the `UserData` of a machine at Amazon.
- C# that a script compiles with `Add-Type` isn't read, and that is reported if it names
  cryptography.

## Envoy

The type of a message says what it is: `DownstreamTlsContext` is TLS even with nothing in
it. `[A|B]` in a list of suites is a group of equal ones. Settings that Envoy gets from
another program when it runs (`ads_config`, `lds_config`) are reported, and so are files
that it watches and that weren't read.

## Limits of network and build settings

An OpenVPN profile can list several possible ciphers. The scanner records
those choices without predicting which one a connection will use. WireGuard
has a fixed suite. For Wi-Fi, a passphrase alone says nothing about the cipher.
Kerberos includes are left unread, as are BIND includes and DNSSEC policy
blocks. See the [network coverage limits](../COVERAGE.md#known-limits).

For Fedora and RHEL, `/etc/crypto-policies/config` identifies the selected
profile. The scanner reads explicit algorithm lists in supported back-end
files. The profile name alone supplies no algorithm list.

With `--source`, the scanner recognizes [direct Groovy calls](source.md#how-groovy-source-is-read)
in `build.gradle` and `Jenkinsfile`. [Dependency records](source.md#versions-named-by-lock-files)
in `pom.xml` and Gradle lock files can identify library versions. The scanner
doesn't run the build or follow what a plugin does.

## Not read yet

The last column lists gaps in how the scanner interprets each format.
The [general reader](#files-of-other-programs) can still find explicit
settings in some of these files. Percentages show developer usage in the
[2025 Stack Overflow survey](https://survey.stackoverflow.co/2025/technology/).

| | What | Files | What the scanner can miss |
| --- | --- | --- | --- |
| 1 | Accounts and policy of Linux, in most images | `/etc/login.defs`, `/etc/pam.d/*`, `/etc/crypto-policies/state/CURRENT.pol`, `/etc/crypttab` | How passwords are kept, what the whole system allows, how disks are encrypted |
| 2 | PostgreSQL (56%) | `pg_hba.conf` and PostgreSQL-specific settings | Authentication rules and the settings that need PostgreSQL's own meanings |
| 3 | Redis and Valkey (28%, 2%), MongoDB (24%) | `redis.conf`, `mongod.conf`, which is YAML | TLS, encryption of what is stored |
| 4 | Build tools and CI (Make 23%, Maven 16%, Gradle 14%, CMake, Jenkins) | `Makefile`, `pom.xml`, `build.gradle`, `CMakeLists.txt`, `Jenkinsfile` | Commands generated by build steps and signing choices made by plugins |
| 5 | systemd | `*.service` | The command and variables of each program |
| 6 | Oracle (11%) | `sqlnet.ora` | Encryption and checksums of its connections |
| 7 | Mail: Exim and Dovecot | `exim.conf`, `dovecot.conf` | TLS, how passwords are kept |
| 8 | Proxies: Traefik and Squid | `traefik.toml`, `squid.conf` | Settings that need the proxy's own syntax or meanings |
| 9 | strongSwan | `swanctl.conf` | Cipher, digest and group proposals |
| 10 | Samba, OpenLDAP and BIND | `smb.conf`, `slapd.conf`, `named.conf` | Samba signing, LDAP TLS and BIND DNSSEC policies |
| 11 | More servers for Java: Spring's XML, WebLogic, traditional WebSphere, ActiveMQ | `applicationContext.xml`, `config.xml`, `security.xml`, `broker.xml` | TLS, how passwords are kept |
| 12 | Messages and logs: RabbitMQ, Kafka's sign-in, Mosquitto, Logstash | `rabbitmq.conf`, `jaas.conf`, `mosquitto.conf`, `logstash.conf` | TLS, SCRAM |
| 13 | Code in settings: Lua in nginx, Varnish | `content_by_lua_block`, `*.vcl` | Digests and tokens |
| 14 | Network devices and clocks | Settings of Cisco and Juniper, `snmpd.conf`, `ntp.conf` | IPsec, SNMP, keys for time |

Some forms are read, but a value in them isn't followed: what Hiera and the attributes of
a node give to Puppet and Chef, and a variable that the same script sets (`set H=MD5` in
a batch file, `$h = 'MD5'` in PowerShell). These are reported as chosen when it runs.

## Secrets

These files are full of passwords. The value of a setting is never written into the
answer, neither in a finding nor in what wasn't read: only the name of the setting, the
line and, when it is one, the name of an algorithm from this tool's own tables.
Names are shown: of settings, of the resources they belong to, and of the programs a
script starts. A password that someone uses as such a name would be seen. A
Secret of Kubernetes is only looked through for certificates and keys. The tests put a
password into every place where one can be, and look for it in all that is written.

## Choices

- The parsers are written here. A general one stops at the first template, has no lines
  for its values, or can be made to take minutes. These read what settings are written
  in, and report the rest.
- Names are cut to 256 letters where they are read, and what calls itself has a limit
  to its depth, so that a small file can't take minutes or all memory.
- Reading settings alone never makes a file of a program count as read. A script and a
  file of SQL do count, since they are the program.
