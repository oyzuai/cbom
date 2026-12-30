# Pre-commit and GitLab CI

Use a build that supports `--baseline`, `--rules` and `--format reports`.
Release v0.2.0 predates these options. One way to install a working version
on Linux, macOS or Windows with Rust 1.99.1 is to build the pinned checkout.

```sh
cargo install --locked --git https://github.com/oyzuai/cbom --rev a93b265eaa8edb5e52879a87970bb0df8651c0b4 oyzu-cbom
```

## Show changes before a commit

Create a baseline from the checkout you want to compare against. Review the
inventory before committing it. It can contain internal file and package names.

```sh
oyzu-cbom scan --source . --output .cbom-baseline.cdx.json
```

Add this entry to `.pre-commit-config.yaml`. Replace `HOOK_REVISION` with the
full SHA of a commit that contains [.pre-commit-hooks.yaml](../.pre-commit-hooks.yaml).
The installed program and the hook definition are pinned independently.

```yaml
repos:
  - repo: https://github.com/oyzuai/cbom
    rev: HOOK_REVISION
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
It checks a pinned source archive before extraction and builds with Rust
1.99.1 and Cargo using the locked dependencies. The runner needs access
to crates.io or a populated Cargo cache. If GitHub changes the compressed
archive bytes, verify the new archive before updating its digest.

For a release that supports both required scan options, set `CBOM_VERSION`
to its numeric version without the leading v, and `CBOM_SHA256` to the
64 lowercase hexadecimal digits for the x86-64 Linux tarball from a trusted
copy of that release's checksums. This skips the source build. A mismatched
digest stops the job before extraction. Set `CBOM_RULES` to a rules file for
the project, or keep the built-in `broken-today` rules.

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
