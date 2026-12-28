# What is checked before a change is merged

Everything here runs by itself for every pull request, on GitHub's own machines. No job
that runs the code of a pull request has a secret or may write to the repository, and it
leaves no cache behind for others.

| Check | What stops a merge | To run it yourself |
| --- | --- | --- |
| Rust, scripts | A test, a lint or the format fails | `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check` |
| Offline commands | Linux detects a network call or lookup from an offline command, or a file scan changes in a network namespace | `bash tests/server-offline.sh target/release/oyzu-cbom` after `cargo build --release --locked` |
| Fuzzing | A file that was made to break a reader breaks it, holds it up or fills the memory ([how to run it](fuzzing.md)) | `fuzz/run.py build` and `fuzz/run.py quick` |
| Dependencies and licences | Any known vulnerability, a licence not in [deny.toml](../deny.toml), a source other than crates.io, a library in a release without the text of its licence | `cargo deny check` and `release/notices.py` |
| Secrets | A key or password anywhere in the history | `gitleaks git .` |
| Code | CodeQL finds something critical or high in Rust, Python or the workflows | It is under Security once it ran |
| Workflows | Anything that actionlint or zizmor finds, such as an action that isn't pinned to a commit | `actionlint` and `zizmor .` |
| Contribution | A pull request from outside without a sign-off by the author on each commit, or that doesn't say what AI had to do with it | `git log --format='%an <%ae>%n%(trailers:key=Signed-off-by)'` |
| Guard | Hidden text, a change to the Contribution workflow from a fork, or a change from outside that needs a look and has no approval of this commit by someone else who may write here | Open the `Guard` status to see the run's summary |
| AI review | This check is advisory. A failed or pending status asks for a person's look | Open the `AI review` status or see [how it runs](ai-review.md) |

Guard runs from `main` when a pull request opens or changes and after Contribution.
It queues checks by pull request and head commit. The result records the reviews
on that pull request, so submitting or dismissing a review calls for a fresh
check. A push needs a new approval.

Guard reads the pull request through GitHub's API. It asks for a look at words
aimed at AI tools, files that give those tools instructions, changes to what
runs, and changes GitHub couldn't show in full. A maintainer can make changes to
`.github/workflows/contribution.yml` on a branch of this repository. On those
branches, the summary shows the same findings and only hidden text stops the check.

`.github/checks/tools.sh FOLDER actionlint cargo-deny gitleaks zizmor` gets the scanners for
Linux in the versions that the checks use, each by its digest.

The scans run for `main` every morning too, since a hole can become known in something
that hasn't changed. Dependabot proposes new versions once a week, seven days after they
came out, and at once if they close a hole. OpenSSF Scorecard looks at how the repository
is kept.

A false alarm of CodeQL is closed under Security, with a reason. One of the secret scan
gets its fingerprint into `.gitleaksignore`, in a pull request where everyone can see it.

The commits of our own people need no sign-off, and neither do those of Dependabot and
the release watch: only who may write here can push a branch to this repository. A pull
request from outside is merged with a merge commit, so that each sign-off stays with its
commit.
