# Pre-commit and GitLab CI

[Install oyzu-cbom v0.3.0](../README.md#quick-start) for `--baseline`, `--rules`
and `--format reports`. To build the same release from source with Rust
1.99.1, run the following command.

```sh
cargo install --locked --git https://github.com/oyzuai/cbom --tag v0.3.0 oyzu-cbom
```

## Show changes before a commit

Create a baseline from the checkout you want to compare against. Review the
inventory before committing it. It can contain internal file and package names.

```sh
oyzu-cbom scan --source . --output .cbom-baseline.cdx.json
```

Add this entry to `.pre-commit-config.yaml`. The revision pins the
[hook definition](../.pre-commit-hooks.yaml) to the v0.3.0 commit.
Install the program separately on each machine that runs the hook.

```yaml
repos:
  - repo: https://github.com/oyzuai/cbom
    rev: 96da3e54894d83dc518459bca6ccd52215280099
    hooks:
      - id: oyzu-cbom
        args: [.cbom-baseline.cdx.json]
```

Run `pre-commit install` and `pre-commit run oyzu-cbom --all-files`.
The [system hook](https://pre-commit.com/#system) uses `oyzu-cbom` on PATH.
It scans the whole checkout once, including untracked files the scanner can
read. It shows added and removed findings and leaves the baseline unchanged.
A change alone does not block the commit. Missing input or a scan error does.
Keep the checkout directory name consistent across runs for comparable paths.

## Keep the reports in GitLab

Copy [ci/gitlab.yml](../ci/gitlab.yml) into the project at the same path
and include the local file from `.gitlab-ci.yml`.

```yaml
include:
  - local: /ci/gitlab.yml
```

The job needs an x86-64 Linux runner with a shell, curl, tar and sha256sum.
To use the signed v0.3.0 Linux archive, add these variables to the project's
`.gitlab-ci.yml`.

```yaml
variables:
  CBOM_VERSION: "0.3.0"
  CBOM_SHA256: "6880cfeab9b9108039fc50a7bf169c467c9a3346ce9ca421cb98d1dcef081ea5"
```

The job checks the archive digest before extraction. When upgrading, use the
numeric version without the leading `v` and the SHA-256 of the
[verified download](../release/README.md#verify-a-download) for x86-64 Linux.
Set `CBOM_RULES` to a rules file for the project or keep the built-in
`broken-today` rules.

Without `CBOM_VERSION`, the job checks a pinned source archive and builds it
with Rust 1.99.1 and Cargo using the locked dependencies. This requires access
to crates.io or a populated Cargo cache. If GitHub changes the compressed
source archive bytes, verify the new archive before updating its digest.

Start with no `cbom-reports` directory. GitLab retains the CycloneDX JSON and
SARIF 2.1.0 files even when a broken rule makes the job exit 3. Use a GitLab
version supporting [SARIF reports](https://docs.gitlab.com/ci/yaml/artifacts_reports/#artifactsreportssarif).
On older versions remove the `sarif` key under `reports` to keep the file as
a downloadable artifact only. Restrict access to the job artifacts as needed.

## Other CI systems

```sh
oyzu-cbom scan --source . --format text --baseline .cbom-baseline.cdx.json
oyzu-cbom scan --source . --rules broken-today --format reports --output cbom-reports
```

Preserve the second command's [exit code](rules.md) and upload the new
`cbom-reports` folder on success and failure. Add an artifact path after
`--` to inventory the build alongside the source.

## Test locally

With pre-commit 4.5.1, PyYAML and a current oyzu-cbom on PATH, run
`python ci/test_integrations.py`. The test creates a temporary Git repository
tagged with the hook definition and a separate project with a baseline.
It also exercises the Linux job with a local archive and a simulated download.
For a live pipeline check, use your own GitLab project's
[CI Lint](https://docs.gitlab.com/ci/yaml/lint/).

The [hook workflow](../.github/workflows/pre-commit.yml) runs just the tagged
hook test on Linux, macOS and Windows when a pull request changes the hook,
its test or the workflow. You can also start it manually. Each runner builds
the CLI from the checkout and tags a temporary copy of the hook manifest.
The test checks that a new SHA-256 finding appears and that the baseline
stays unchanged. It does not publish a tag or submit anything to GitLab.
