# Counting public names

[The table](../INTERFACES.md) counts distinct names in each source below. Overloads
share a name. Unknown means the evidence below was insufficient. This includes
names the scanner can handle by other routes, such as argument analysis. A name
on a reader list does not establish correct behavior for every use. A zero under
“Chooses nothing” means no names were set aside in that scope.

- Go, .NET and Node.js use the saved Linux x86-64 [watch results](../measured/).
  Go includes public functions and methods in the crypto packages the probe could
  build. The two unavailable package names have no member lists. .NET includes
  public members in the cryptography namespaces plus SslStream. Node includes
  crypto and subtle functions, excluding TLS and individual argument probes.
  A named result counts as known. Partial “Unknown” answers, explicit gaps and
  untried members remain unknown. Only silent names with a reviewed decision in
  knowledge/ count as choosing nothing. These rows change after rerunning the
  watch, so scanner changes alone do not refresh them.
- OpenSSL 3.5.7 and libsodium 1.0.18 count exported text and weak functions
  from Debian amd64 libssl3t64 3.5.7-1~deb13u3 and libsodium23 1.0.18-1+deb13u1.
  Public ABI names can include helpers. The check counts explicit native name
  cases and the longest matching prefix if it names an algorithm. Explicit
  unread cases stay unknown. A deferred argument lookup counts only as a reader
  list entry, with no claim about actual resolution. Size and primitive queries excluded by
  the native reader count as choosing nothing. Generic spelling rules are omitted.
- [Oracle JDK 21](https://docs.oracle.com/en/java/javase/21/docs/api/type-search-index.js)
  includes types under java.security, javax.crypto and javax.net.ssl. The check
  counts only the getInstance factory class table.
  [Bouncy Castle Java 1.87](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/type-search-index.js)
  includes types under org.bouncycastle.crypto and org.bouncycastle.pqc.crypto.
  The check counts literal class cases in `bouncy_castle` and classes ending
  in `Digest` whose stem matches a literal in the reader’s `hash` table,
  ignoring case. Both indices include interfaces and nested types, without
  separate method counts.
- [Python cryptography 45.0.7](https://cryptography.io/en/45.0.7/objects.inv)
  includes fully qualified documented classes, functions and methods. Only exact
  reader rows count. Explicit Quiet rows count as choosing nothing.

Regenerate with Python 3.11 or later from the repository root.

```sh
python3 watch/interfaces.py
python3 watch/test_interfaces.py
python3 watch/interfaces.py --check --base /path/to/previous.md
```

The pull request check compares exact fractions with the target branch. A missing
scope or lost denominator also fails. When a watched release line retires, review
the scope change explicitly. Only reader lists and release facts in this checkout
are needed. The generator does not execute release code.

To reproduce the five extra name lists, put the two type search indices in
`java.js` and `bc.js`, the Sphinx inventory in `py.inv` and the three shared
libraries under their sonames in one folder. Run `python3 watch/interface_facts.py FOLDER`
with GNU nm. The script checks the SHA-256 pins before extracting names. The
Bouncy Castle URL tracks the current release. When it changes, the old pin rejects
it. Keep the checked-in names until the new version, scope and totals are reviewed.
