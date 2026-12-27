# AI review of pull requests from outside

AI review starts after Contribution runs for a pull request event from a fork.
It reviews pull requests against `main`. Other bases get a pending
`Not reviewed: not for main` status. Changing the base to `main` starts
Contribution again and allows a review of the same head. A maintainer can also
dispatch **Fork AI review** on `main` with the number of any open pull request,
including one from a branch of this repository. The
status records the head commit and the base used for the review. AI review is
advisory and is not a required check.

![How AI review delivers findings and how a maintainer reads or settles them](ai-review.svg)

**Read** jobs queue and take turns reserving reviews. Read checks the current
head and base for a completed review before reading reservation history. It makes one JSON value from
the title, description, commit messages and diff. The value uses escapes for hidden
letters and fits in 300 KB. Binary files, unavailable patches and omitted parts
make the review partial. No job checks out the pull request.

**Ask** sends that value with the instructions from `main`. The model gets one
user message and has no tools or prior conversation. Claude Opus 5.6 is first.
When OpenAI is connected, GPT-6.2 Sol is the fallback if Claude cannot return a valid answer. Each
request allows up to 16,000 output tokens, including reasoning, and can run for
270 seconds. Each answer can include up to 20 findings. On a timeout the review moves to the next provider. The Ask job
allows 26 minutes for preparation, attempts at both providers and delivery of
the report artifact. Each try logs its input tokens, output tokens rounded up
to a multiple of 1,000, and estimated cost at standard prices rounded up to a
whole cent. The estimate uses the reported token counts and prices cached
tokens at the full input rate. If usage is unavailable, the log says
`use unknown`.

**Private delivery** sends the model's sentences to Code Scanning on `main`,
where people with access to the repository's security alerts can read them.
Each line of an alert is at most 38 characters, including the file name and
the two lines that hold the full head commit. File names keep ASCII letters,
digits and `._/-+`. Other characters become `?`. Sentences keep plain text
and underscores. Names and sentences that exceed their limits end in `...`.
Each model answer updates the
pull request's alerts. An answer with no findings closes the old alerts.
When the review does not get an answer, the old alerts stay open.
The job holds a one-use decryption key in memory. The run's artifacts can
contain its public certificate and a fixed-size report with encrypted findings. The key and the
provider credentials never go into an artifact. It checks for the report every
30 seconds. The receiver has
`security-events: write` as its only write permission.

**Say** publishes one status. A high or critical finding fails it. A partial
or unavailable review leaves it pending, and a complete review with no
high or critical finding succeeds. Public locations are limited to new lines
in newly added files absent from `main`, with a fixed sentence per kind.
When provenance is uncertain, the status points the maintainer to the private
review without giving finding details. If delivery fails, the status says the
details could not be delivered. It is pending unless a high or critical finding
made it fail. Findings outside the supplied diff are dropped. The job's log
says how many, and how many parts of the change were left out. A
changed head or base needs its own review. If a prior reservation holder has stopped
and left no AI review status, the status says `Not reviewed: an earlier try
did not finish` and stays pending. A run that cannot start admission also
leaves a pending status.

The admission job reserves at most one automatic review per head and base.
A maintainer can start another review after the earlier run ends. Admission
checks these limits in order over the previous 24 hours.

| Limit | Review starts counted |
| --- | --- |
| 3 per pull request | All starts for that pull request |
| 5 per outside account | All starts for that account's pull requests from forks |
| 30 across the repository | All starts |

The account limit uses the pull request opener's numeric GitHub account ID
across forks and pull requests. Reviews of branches in this repository and
older records without account IDs count only toward the pull request and
repository limits. A maintainer's manual dispatch bypasses the account
limit and counts toward it when reviewing a fork. The pull request and
repository limits also apply to manual dispatches.

If the account limit is reached, the status stays pending and says
`Not reviewed: this account had 5 AI reviews today`. A new push can start a
review when the account is below the limit again.

Admission reads the latest record of review starts from this workflow on
`main` and checks its receipt. When history is unavailable, the status stays
pending. Keep the history for at least 45 days and let it expire on schedule.
A start counts even if the run stops before sending a request.

A reservation is two artifacts of the same run, `cbom-ai-review-reservation` and
then `cbom-ai-review-slot`. If only the first one was uploaded, every review says
`Not reviewed: reservation history unavailable`. Delete that lone artifact to
start reviews again, and keep the pairs from earlier runs.

## Read alerts

From a trusted checkout, sign in to `gh` with an account that can run
workflows in this repository. Use OpenSSL 3 and Python 3. On Windows, use
Python 3.13 or later so the temporary key directory has private permissions.

```sh
python3 .github/checks/read_alerts.py --pull 123 --head FULL_COMMIT_SHA
```

Use the full head commit for the version you want to read. The commit must
be the pull request's head or appear in its commit list on GitHub. This also
works for closed and merged pull requests. The script prints two JSON lists.
`alerts` contains open alerts for the requested version. `other` contains the
pull request's remaining open alerts, including those with an abbreviated
commit. The job stops if the lists exceed the reply's fixed size. Empty
lists mean that there is nothing to check only when the version's AI review
status says that the review finished and its details were delivered.

The script makes a key for this request and sends the public certificate to
**Maintain AI review** on `main`. That run's public log shows an encrypted
reply of the same size whether there are alerts or none. The private key
stays on your machine and the script deletes it when it exits. Anyone can
see the review's commit status and public Actions logs. The alert text is
available in Code Scanning or to the holder of the key for a reply.

## Settle a review

In GitHub Actions, open **Maintain AI review** and choose **Run workflow**
on `main`. Enter the pull request number, its full head commit and an
answer. Leave the certificate field empty.

| Answer | What GitHub records |
| --- | --- |
| `clear` | Sets AI review to success and dismisses this version's open alerts as false positives. If `other` contains alerts, the job stops. |
| `tracked` | Sets AI review to success and leaves the alerts open. A later review can close them, so record the work elsewhere. |
| `change` | Sets AI review to failure and leaves the alerts open. The next reviewed version replaces them. |
| `fixed` | Marks the pull request's remaining alerts fixed, including alerts from earlier versions. Leaves the commit status alone. |

For `clear`, `tracked` and `change`, the pull request must be open and
have a finished AI review for its current head and base. If the review's
details could not be delivered, only `change` works. Start the review again
to use another answer. For `fixed`,
use the last head of a pull request merged into `main`.
A review that was already running can replace a settled status with a
failure or a pending result. An unavailable review leaves the settled status
in place.

## Setup

Reviews run on Claude alone for now. OpenAI is not connected. A provider is
skipped while its repository variables are missing.

The review code has no spending cap. The Claude workspace's monthly spend
limit in the [Claude Console](https://platform.claude.com/spending/spend-limits)
is the review's spending cap. Set it on a dedicated workspace before adding
the repository variables that enable review. If Claude reaches the limit,
the status stays pending and says `Not reviewed: Claude's monthly limit is reached`.
A maintainer can start a new review after raising the limit or after the month
resets.

Use a dedicated project if you configure OpenAI.
Both providers use GitHub's discovery endpoint, with issuer
`https://token.actions.githubusercontent.com`. The jobs use no GitHub
environment. The repository uses GitHub's immutable default subject
`repo:oyzuai@336506697/cbom@1509383950:ref:refs/heads/main`.

Use these exact claim assertions on both sides.

| Claim | Value |
| --- | --- |
| `repository` | `oyzuai/cbom` |
| `repository_owner` | `oyzuai` |
| `ref` | `refs/heads/main` |
| `workflow_ref` | `oyzuai/cbom/.github/workflows/ai-review.yml@refs/heads/main` |

See [GitHub's immutable subject format](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims).

### Claude

Register a federation issuer in discovery mode. Make a rule for a service
account in the dedicated workspace. Use the exact GitHub subject as
`subject_prefix`, audience `https://api.anthropic.com`, the four claims in the
table, OAuth scope `workspace:developer`, and `token_lifetime_seconds: 600`.
Anthropic can shorten that lifetime based on the remaining GitHub JWT lifetime.
The workspace must meet Claude Opus 5.6's retention requirements.

| Repository variable | Value |
| --- | --- |
| `ANTHROPIC_FEDERATION_RULE_ID` | Federation rule ID |
| `ANTHROPIC_ORGANIZATION_ID` | Claude organization ID |
| `ANTHROPIC_SERVICE_ACCOUNT_ID` | Target service account ID |
| `ANTHROPIC_WORKSPACE_ID` | Dedicated workspace ID |

See [GitHub Actions federation](https://platform.claude.com/docs/en/manage-claude/wif-providers/github-actions)
and the [Claude token exchange](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation).

### OpenAI

Register a workload identity provider for the GitHub issuer and audience
`https://api.openai.com/v1`. Use discovery. Add a service account mapping to the
dedicated project with the exact subject as `sub` and the four claims in the
table. Restrict the mapping to `api.model.request`. The JWT exchange has no
mapping lifetime setting. An access token expires with the GitHub token or
within one hour, whichever comes first.

| Repository variable | Value |
| --- | --- |
| `OPENAI_IDENTITY_PROVIDER_ID` | Workload identity provider ID |
| `OPENAI_SERVICE_ACCOUNT_ID` | Target service account ID |

See [GitHub Actions federation](https://developers.openai.com/api/docs/guides/workload-identity-federation/github-actions)
and the [OpenAI token exchange](https://developers.openai.com/api/reference/workload-identity-federation).

With neither provider configured, the status says `Not reviewed: not set up yet`.
