# Where the results can go

## GitHub

The action in `action.yml` reads the checkout, or what a job has built, and writes both
documents. With `code-scanning: true` the finds are shown under *Security* too.

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v6
  - run: make dist
  - uses: oyzuai/cbom@v0.2.0
    with:
      artifact: dist/server
      source: .
      code-scanning: true
```

The action downloads the program for the runner and checks its digest
against `action/release.txt` in the action itself. To use a local executable
instead, set `program` to its path.

Starting with 0.3.0, if GitHub returns 404 for both the download and its
release page, the action logs both versions and tries the previous release
once. It checks that download against `action/previous.txt`. A missing file
on a published release, a failed publication check or a digest mismatch stops
the action.

### Check rules in GitHub Actions

The v0.2.0 action predates the `rules` and `as-of` inputs. They require both
the 0.3.0 action and a compatible CLI. If you use the action from this
checkout while it still bundles v0.2.0, set `program` to the executable
built from the same checkout.

Set `rules: broken-today`, `rules: nist-ir-8547`, or give the action the path
to [a rules file](rules.md). Keep custom rules outside the pull request
checkout so the change under test can't rewrite its checks.

Set `as-of` to an ISO date or `today` (UTC) to select the evaluation date.
Without `as-of`, the built-in `nist-ir-8547` uses its fixed baseline and the
rows for 2036 never fail the build. The action uploads the CBOM and SARIF as
workflow artifacts, uploads SARIF to code scanning when requested, then
returns the rules exit code. A broken rule gives exit 3.

### Reading SARIF

What GitHub's code scanning wants of SARIF, and gets:

- A finding has level `note`, or `error` when it breaks a rule the caller gave the scan.
  SARIF has a kind for what only informs, but its level
  is `none`, which isn't one of those that GitHub knows.
- Each has a line. Where none is known, as in most programs, it is 1 and the result has
  the property `line` with the value `unknown`.
- Each has a fingerprint of its own, of what is used where, without the line. So an alert
  that someone has dismissed stays so when the code around it changes. GitHub can only
  make one by itself for files in the repository.
- Paths start in the folder that the command was run in, which is the checkout.
- A run has at most 25,000 results, since GitHub refuses more. If there are more, a
  notification says how many were left out.

`sarif-multitool validate --rule-kind "Sarif;Ghas"`, Microsoft's check for SARIF with
GitHub's rules in it, finds no errors.

## Dependency-Track

| Version | What it does with a CBOM |
| --- | --- |
| 5.1.0 | Takes it. Each algorithm, certificate and protocol is a component of the kind *cryptographic asset*, with its places (file, line and what is called) and `oyzu-cbom:evidence`. It leaves out the `cryptoProperties`, but the name has the mode and the key size: `AES-GCM-256`. |
| 4.14.8 | Accepts the upload, and then fails on it with `No enum constant … CRYPTOGRAPHIC_ASSET`. The project stays empty. This is so for the CBOM of any tool. |

This was tried with both, by sending them the documents of the planted artifacts over
their interface (`PUT` or `POST /api/v1/bom`).
