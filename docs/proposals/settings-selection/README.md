# When does a setting select an algorithm?

A team retiring an old protocol needs to know which services still allow it.
The same version can appear in a rule that allows it or one that forbids
it. We propose reporting a choice only when the file shows which setting
applies and what it selects. If another value could replace it, the report
would explain the gap.

**Draft for discussion.** This proposal changes no scanner behavior.

## Why now

Two services in a recent comparison specify a version of Transport Layer
Security (TLS), the protocol protecting their connections. The scanner
missed both. Trial fixes counted a forbidden version in one example and a
cipher (an encryption algorithm) with a conflicting entry in another.

## Decision

**Start with a short list of supported settings.** Require an active field
with one unambiguous choice. This leaves unfamiliar settings for review.
Matching the last word alone would treat both `sync_tls` and `disable_tls`
as permission to use a version.

## What a developer would see

Save these lines in `transfer.conf`. They choose a protocol version and a cipher.

```ini
sync_tls = TLSv1.3
cipher = AES-256-GCM
```

Scan the file for a short, machine-readable report in JSON.

```sh
oyzu-cbom scan --format json transfer.conf
```

Both scans keep `AES-GCM-256` on line 2. The word `config` means a setting
made the choice.

| Scan | Line 1 | Coverage |
| --- | --- | --- |
| [Baseline](https://github.com/oyzuai/cbom/commit/a861161079eed39ea5d7ac00fc8f04a40dbec8e0) | Cannot interpret `sync_tls` | `partial` |
| Proposed, illustrative | `TLS` with `config` evidence | `covered` |

The full inventory would identify `sync_tls` and version 1.3. Replace the
version with `TLSv1.2_20xx` and repeat the scan. The setting would remain
unread and coverage would stay `partial`.

## How it works

A setting's **path** is the sequence of keys leading to it, such as
`crypto.suite`. Each reader checks the original keys. The shorter name
shown in the report can hide an enclosing group.

[![The file reader passes keys and origins to the settings rules. A known choice gets a location, an irrelevant field adds nothing and an uncertain choice gets a reason.](diagrams/selection.svg)](diagrams/selection.svg)

Keep the [existing readers](../../settings.md#one-table-for-all),
[report fields](../../output.md#facts-at-an-occurrence) and independent
findings and reasons.

- **Known.** Record the choice once at its setting and line. The connection
  may use something else.
- **Irrelevant.** A label like `version_label`, a test name or a disabled
  choice adds nothing.
- **Uncertain.** For conflicting choices or a version in an unfamiliar
  field like `backup_tls`, [explain the gap](../../output.md#what-wasnt-read)
  without quoting the value or claiming a version. Coverage can be
  `not-covered` if nothing else was read, or `partial` alongside findings.

## Detail for implementers

This covers only settings in [the comparison follow-up](https://github.com/oyzuai/cbom/issues/367).
The frozen drafts supply examples only.

### Version settings

For plain assignments, TOML tables and YAML or JSON documents, start with
the exact top-level keys [`sync_tls`](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/corpus/c/deskvault/etc/deskvault.conf#L15),
[`backhaul_tls`](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/corpus/c/meterseal/etc/meterseal.conf#L14),
`upload_tls` and `blockchain_tls`. Also allow `upload_tls` directly under
`tls`, `blockchain` or `block_storage`. Follow each format's key boundaries.
A quoted TOML key containing a dot is one key.

- Check the whole path for exclusions such as `disable_tls`, `not_tls` or a
  `disabled` parent. Honor `tls.enabled = false` even when it comes last.
  A conflicting or unknown switch leaves the choice uncertain. Matching
  `block` anywhere, as [draft 374](https://github.com/oyzuai/cbom/pull/374)
  did at `7ed9635d`, lost all three paths containing that text.
- Preserve switches. `upload_tls=1` or `true` enables TLS without choosing
  a version. `0` or `false` adds none. Keep existing version bounds and
  cloud policies such as `MinimumProtocolVersion: TLSv1.2_2021`.
- Match one complete value after decoding and trimming. Accept `TLSv1.0`
  through `TLSv1.3` and the named spellings in
  [the literal tests](https://github.com/oyzuai/cbom/blob/7ed9635d378328db7813d22180c34979451339ed/tests/settings.rs#L1236-L1270).
  Record that version as allowed and leave others open. A bare `1.3`,
  extra text or a policy suffix leaves a gap. [Draft 372](https://github.com/oyzuai/cbom/pull/372) at
  `6275958c` let the [policy suffix rule](../../../src/crypto/settings/names.rs)
  turn `upload_tls=TLSv1.2_20xx` into 1.2.

### When a generic suite names a cipher

In YAML and JSON only, accept one direct `suite` in a unique top-level
`crypto`, `cryptography` or `tls` mapping (a group of key-value pairs).
Require one literal naming a single cipher, as in
[`crypto.suite`](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/corpus/go/beacon-relay/configs/relay.yaml#L12-L13).
A list, hash or full TLS suite name here leaves a gap. Ignore test
suites and groups inside lists. Existing embedded flags take priority.
In `tls.suite`, `--tls-min-version=VersionTLS12` keeps its symbol
`--tls-min-version` and line.

[Draft 376](https://github.com/oyzuai/cbom/pull/376) at `a9aa32c8` still
reported `AES-GCM-128` for each of these separate documents.

```yaml
{crypto: {suite: AES-128-GCM, suite: }}
---
{crypto: {suite: AES-128-GCM}, crypto: }
```

For both rules, count keys by parent and document in the
[parser](../../../src/crypto/settings/yaml.rs), before empty entries drop
out of the [tree](../../../src/crypto/settings/tree.rs). Count omitted
values, nulls and containers in both inline and indented forms. A repeated
key on the path makes the choice uncertain in either order. A lone empty
or null `suite` leaves the choice open. Wait for a complete document before
reporting new findings.

Keep direct entries distinct from YAML merge values and computed results.
The [Terraform reader](../../../src/crypto/settings/terraform.rs) can give
several arguments the same path. In
`crypto = merge({ suite = "AES-128-GCM" }, var.crypto)`, the variable may
replace the cipher. Report the unresolved override. Neither argument proves
a choice. Never evaluate expressions or fetch inputs.

### Limits and first verification

Keep counts at zero, one or many. Charge key checks and retained entries
to the file's work budget, including keys with no value. Preserve the
tree's depth limit of 200 and separate caps of 1,048,576 levels and leaves.
Apply the existing [16 KiB value limit](../../../src/crypto/settings/meaning.rs).
A limit or truncated key leaves affected choices unread. Never rescan a
document per field.

After agreement, first add the two-line scan and its malformed variant to
[the settings tests](../../../tests/settings.rs). Reproduce the missing
version on the baseline. Require the illustrated results and verify
`sync_tls` and 1.3 in the full report. Next scan a two-line YAML file
with `suite: AES-256-GCM` under `crypto`. The baseline reports `covered`
with no cipher. The proposed result adds `AES-GCM-256` at
`crypto.suite` on line 2. Check both duplicates above, explicit nulls,
separate documents and the Terraform override. Require exact locations,
evidence, reasons and coverage. Keep the switch, flag, policy and disabled
controls. In [hostile tests](../../../tests/hostile.rs), check 16,384 and
16,385 bytes, repeated empty keys, exhausted work and secret values.

Run the [repository checks](../../checks.md) and compare the same
[pinned inputs](../../comparison-0.3.0.md#repeat-the-measurement) before
and after. Explain every changed finding or gap. Require no unexplained
losses or new false findings. Document each supported subset as it lands.

## Open decision

Should we adopt the recommended explicit paths and require proof of a
unique active choice, accepting visible gaps for other plausible settings?
