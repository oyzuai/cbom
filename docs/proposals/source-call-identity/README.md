# Which library does this call use?

A team planning an upgrade can waste time replacing an algorithm its code
never selected. Two libraries may use the same name for different choices.
The scanner checks what the name means where the code uses it and reports
any gaps that prevent a decision.

**Accepted on January 2, 2027.** The [original proposal](https://github.com/oyzuai/cbom/tree/67075b00b408f6d2fb74cdbe8fb94728d7dbb428/docs/proposals/source-call-identity)
and diagram record the agreed approach. The examples below describe the target
behavior. The [source reader guide](../../source.md) describes current support.

## Why now

In an Android example, a developer imported one name directly and all the
names from another class. The scanner picked the wrong class's value and
said the source was fully read. Ignoring repeated names can also hide real
uses. In a [trial C reader](https://github.com/oyzuai/cbom/pull/384), adding
an unrelated field to a record made a genuine call disappear.

## Decision

**Use one rule for reporting calls.** Require evidence of the operation
and its choice at the point of use. Let each language reader decide which
declarations apply there. This leaves some complicated expressions unresolved
and makes those gaps visible. Keep the current parsers and report formats.

## What a developer would see

In the Android example, the two algorithms are named `RSA` and `ML-DSA-65`.
Put these two Java files in a folder called `precedence`.

The first file, `Namesake.java`, gives a field the value `RSA`.

```java
package local;
public class Namesake {
    public static final String KEY_ALGORITHM_ML_DSA_65 = "RSA";
}
```

In `Selection.java`, the star imports all eligible members of that class.
The next line explicitly imports the Android constant. That name wins.

```java
import static local.Namesake.*;
import static android.security.keystore.KeyProperties.KEY_ALGORITHM_ML_DSA_65;
import java.security.KeyPairGenerator;

class Selection {
    static KeyPairGenerator generator() throws Exception {
        return KeyPairGenerator.getInstance(KEY_ALGORITHM_ML_DSA_65, "AndroidKeyStore");
    }
}
```

Run the scanner from the parent folder. The source option selects the folder
and the format option requests machine-readable output.

```sh
oyzu-cbom scan --format json --source precedence
```

The first row summarizes [the baseline](https://github.com/oyzuai/cbom/commit/09fee1174804229db8dee610c727d3075bf013c1).
The next two illustrate the same scan as support improves.

| Reader | Selection.java, line 7 | Coverage |
| --- | --- | --- |
| Baseline | `source` · `RSA` | `covered` |
| Resolves the direct import, lacks its value | No algorithm attributed to this call | `partial` with a reason |
| Also knows the Android constant | `source` · `ML-DSA-65` | `covered` |

A source finding says what the code selects. Device support and execution
remain unknown.

## How it works

A **binding** connects a name to its declaration. Its **scope** is the part
of the program where that declaration applies. An **alias** gives the same
thing another name. A **selector** is the argument or option that chooses an
algorithm. Some operations make the choice themselves.

[![Source passes through the language reader and the library rule. Each candidate yields a finding, a coverage reason or no action.](diagrams/call-resolution.svg)](diagrams/call-resolution.svg)

1. Locate a candidate call or construction, its line and its enclosing
   function. Separate declarations, comparisons and reads from operations.
2. Resolve the called name and the object it acts on. A nearer declaration
   may hide an imported name. A field in an unrelated record cannot hide
   a C function.
3. The library rule identifies the relevant option. Ask the language reader
   for its value at this call. Apply a default only for a proven omission.

## Detail for implementers

### A shared result, local name resolution

Share a small internal result at the [reporting boundary](../../../src/crypto.rs)
for these rules. Use the existing [occurrence fields](../../source.md#what-a-reader-of-source-does)
and [coverage reporting](../../output.md#what-wasnt-read).

| Result per candidate | Required evidence | Effect |
| --- | --- | --- |
| Resolved | Call site, caller when known, library operation and fixed choice or selected value | Record the occurrence at the use, once per site and choice. |
| Unrelated | No call, or a proven different owner | Add neither an occurrence nor a warning for this rule. |
| Unresolved | A relevant call or supported library context with missing, conflicting or truncated evidence | Keep the existing reason or report the specific gap. Withhold the unproved claim. |

Require relevant context such as a matching header, import or receiver.
A bare string is insufficient. Preserve independent findings, other unread
reasons and the [evidence categories](../../output.md#how-sure-a-finding-is)
for scripts and source. Resolving one choice may retire its warning and any
`library-name` fallback conditioned solely on it.

Index declarations by scope, kind and name. Keep each binding's identity,
visibility range, origin and supported value. Pick the winning binding
**before** looking up its source or platform value. Combine duplicate imports
only when they refer to the same declaration.
Conflicting winners, unknown nearer bindings and alias cycles stop lookup.
Never retry a weaker match on failure.

Follow local values along a supported path to the same binding. Invalidate
a value on an untracked write, escape by reference, possible mutation or
disagreeing branches. Restore outer bindings on scope exit. Preserve
multi-file Java and Kotlin lookup. Keep other changes local to one file.
A universal grammar would duplicate existing parsers. Token offsets alone
cannot express these lifetimes.

### Acceptance cases and delivery order

Split work by reader. First reproduce each wrong or missing
occurrence on its base. Require the corrected report and unchanged controls
on identical inputs. Earlier drafts supply examples only.

1. **Android, Java and Kotlin.** In the [Java reader](../../../src/crypto/java/source.rs),
   prove the two-file example above in both import orders. For Java fields,
   respect local hiding, then prefer an explicit static import over a wildcard
   across both value tables. Repeated identical imports still resolve `EC`.
   Conflicting explicit owners or a runtime parameter stay partial. Separately
   add the [Android constant](https://developer.android.com/reference/android/security/keystore/KeyProperties#KEY_ALGORITHM_ML_DSA_65)
   for that exact owner. Check Kotlin aliases for the owner and generator,
   a same-named user class and an invented member.
2. **C declarations and PSA.** In the [native reader](../../../src/crypto/native/source.rs),
   share a forward pass over declarations and balanced statements. Track
   active bindings on a stack, ending each at the end of its scope. Separate
   ordinary names, tags, members and labels. With a PSA Crypto header and an
   initialized local operation,
   `psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256))`
   selects `HKDF-SHA-256`. Keep both calls when one is in an `if` condition
   and the other follows its block with a separate operation.
   Fields named after the function or `psa_key_derivation_operation_t` change
   neither result. A local function pointer blocks attribution. A dynamic
   selector leaves a gap.
3. **Windows CNG and OpenSSL.** Reuse that pass. Check the header, local handle,
   default provider, zero flags and argument two of `BCryptOpenAlgorithmProvider`
   for `BCRYPT_MLDSA_ALGORITHM` and `BCRYPT_MLKEM_ALGORITHM`. Report ML-DSA or
   ML-KEM at the call. Keep partial coverage for unknown parameters.
   A local selector set to SHA-256 cannot establish ML-DSA,
   even beside a provider reference. An empty statement, parenthesized read or
   unrelated output pointer must leave independent calls unchanged. Require the
   same proof for argument three before extending to `NCryptCreatePersistedKey`.
   Preserve [existing OpenSSL forwarding](../../../src/crypto/native/source/evp.rs).
   With `#define PICK(n) EVP_get_digestbyname(n)`, the comparison
   `EVP_get_digestbyname == picker` leaves a separate `PICK("sha384")`
   visible as SHA-384. Comma or parenthesized declarations of a local
   callable hide that target. Ignore inactive declarations. A removed
   wrapper cannot establish a call.
4. **C++ and Qt.** With the Qt header, recognize `QNetworkAccessManager`
   objects, pointers and references, including const pointers and comma
   declarations. Report Transport Layer Security (TLS) for `connectToHostEncrypted`
   even with a runtime host. Check labels, comparisons, the outer binding
   in a range expression and condition lifetimes through unbraced branches,
   `else`, `catch` and `do/while`. A local namesake or a manager declared
   as `Custom::QNetworkAccessManager` is unrelated.
   Avoid inferring owners through member chains. Keep address warnings for
   `get(request)`, arrays and globals. Likewise a supported top-level Botan
   constructor must remain distinct from a nested namesake or
   `namespace Botan = mock`.
5. **PHP.** In the [script reader](../../../src/crypto/scripts.rs), separate
   function, constant and class imports by namespace block, including grouped
   imports with mixed-case keywords. An alias for `openssl_pkey_new` works
   inside its block. A different block's local function stays unrelated.
   Test `OPENSSL_KEYTYPE_X25519` directly and via one adjacent assignment.
   Expect X25519 for the built-in. Apply the RSA default only for a proven
   omission in supported options. Keep the choice open for a shadowing
   `\define` with positional or reordered `constant_name` and `value`
   arguments, duplicate keys or a sibling expression that can mutate the
   selected variable.
6. **Zig.** In the [Zig reader](../../../src/crypto/zig.rs), resolve a direct
   alias of `std.crypto.auth.hmac.sha2.HmacSha256` at `Mac.init` and report
   HMAC-SHA-256. A `comptime Mac: type` parameter
   hides it through later parameters, error sets, `@TypeOf` in the return type
   and the body. Leave those choices open. Restore the alias for the very next
   container field and following function. Never evaluate compile-time code.

### Limits and proof

Never execute source, fetch dependencies or expand arbitrary macros. Charge
indexing, comparisons and lookups to the existing work budget. Bound retained
entries and alias depth, detect cycles and avoid rescanning the file per call.

Keep the native reader's 32-client limit. For new C setup checks use
a 256-token window in each direction, matching the native declaration lookback
to bound work per call. Use it only to confirm nearby setup and arguments.
The scope index must still account for earlier declarations and writes.
Mark coverage partial for missing proof, uncertain preprocessing or a limit
reached on a relevant call. Test both sides of each limit, including 32/33
receivers and 256/257 tokens.

Add cases to `tests/hostile.rs`, `tests/c_system_libraries.rs`,
`tests/connections.rs` and `tests/scripts.rs`. Check the command-line report
for exact names, lines, callers, evidence, coverage and reasons. Compare
before and after adding an unrelated declaration or changing import order.
Run the [repository checks](../../checks.md) and [pinned comparison](../../comparison-0.3.0.md#repeat-the-measurement).
Explain every changed occurrence, warning and fallback. Require no unexplained
losses or new false findings. Update reader documentation with each supported
subset. Settings, compiled readers and scoring are outside this proposal.

## Decision record

The readers share a result and keep their own name lookup. Missing evidence
stays visible in coverage. [The shared change](https://github.com/oyzuai/cbom/issues/397)
also applies to [Node padding](https://github.com/oyzuai/cbom/issues/391)
and [Ruby TLS groups](https://github.com/oyzuai/cbom/issues/395). Both need
evidence for the object at the point of use.
