# The watch

The [public interface table](INTERFACES.md) and [unknown names](interfaces/unknown.txt)
use local release facts. See [scope and regeneration](interfaces/README.md).

Finds new releases of Go, Java, .NET, Node.js and OpenSSL, measures what each one does,
and holds that against what `oyzu-cbom` says. It uses no AI and never changes the
program. [docs/staying-current.md](../docs/staying-current.md) says what it is a part of.

```
cargo build --release
python3 watch/watch.py releases          # what is out, and what was measured
python3 watch/watch.py run               # measures what is new, and writes WATCHED.md
python3 watch/watch.py run --again       # everything, such as after a change to a reader
python3 watch/test_watch.py
```

It needs Linux on x86-64, Python 3.12, [gVisor](https://gvisor.dev)'s `runsc`, an ordinary
user (as root it refuses to run a release), a C compiler with make and Perl for
OpenSSL, and the `openssl` command for its own tests. Everything takes about 25 minutes
the first time, most of it for building OpenSSL.

| File | What it does |
| --- | --- |
| `libraries.toml` | What is watched |
| `releases.py` | Finds releases, and fetches one if its checksum is right |
| `box.py` | Runs a release without a network, secrets or a place to write to |
| `stacks.py`, `probes/` | Ask a release for all its names, write a use of each, and start a TLS client |
| `hello.py` | Reads what that client offers, outside the box |
| `reader.py` | Asks `oyzu-cbom` about the same uses and programs |
| `watch.py`, `report.py` | Compare the two, and write `measured/` and `WATCHED.md` |
| `machine.sh`, `measure.sh` | Put gVisor on a new machine, and measure there as a user without rights |
| `publish.py` | Says what is new, checks the results, and opens a pull request with them |
| `decided.toml` | Names that have no algorithm, and why. Those of Go, Java, .NET and Node.js are in `knowledge/` |

It also writes `knowledge/checked.json`: the releases with nothing open. `oyzu-cbom` has that
list inside it, and says so when a program was built with a newer Go, was compiled for a newer .NET, or comes
with a newer Java, .NET or Node.js. A newer patch release is a note, and a newer line makes the answer incomplete.
For Go TLS and OpenSSL, the release probes check the report against the version-specific
[upstream defaults and sources](../knowledge/key-exchange-defaults.json).
A new release can measure a difference without adding a default to the reader.
The scheduled look also lists new x/crypto, rustls and OpenSSH tags that lack a
verified row. It reads tags only for these libraries. A reviewer checks the
maker's tagged source before adding a row. For ranges, use
`python3 watch/default_blobs.py REPOSITORY TAG_PATTERN FILE...` to group
consecutive tags by the Git blob IDs of the files that decide the list. Review
the relevant source changes whenever the IDs change.

## What it doesn't see

- It checks that the program names *an* algorithm for each name, and not that it is the
  right one. `measured/` has each answer, so a change shows in review. What TLS offers is
  compared exactly.
- Settings are only tried for Go. For the others it is what they do with nothing set.
- TLS is looked at from the client's side.
- It asks for each name with nothing around it. A reader that says nothing about
  `key.Bytes()` may well have named the key where it was made.
- The checksum of a release comes from the same place as the release, so it shows that it
  arrived whole and not who made it. Signatures aren't checked. The box is therefore
  what we rely on.

- `WATCHED.md` has names that come from the releases. Anything that could format the page is
  taken out of them, but whoever reviews results should still read them as a stranger's text.

## By itself

[`watch.yml`](../.github/workflows/watch.yml) looks for new releases every three hours, on
the machines that GitHub gives to public repositories. A look without anything new takes about
a minute, and a new release some minutes more. OpenSSL takes longest, because it is built from source.

![Three jobs, each on a machine of its own: one looks, one runs the release in gVisor without a secret, and only the last one may write. A reviewer merges](on-github.svg)

| Job | What it does | Runs releases | May |
| --- | --- | --- | --- |
| `look` | Asks the publishers what is new | No | Read |
| `measure` | Builds the reader from `main`, and measures in the box | Yes | Read |
| `publish` | Checks the results, and opens a pull request or adds to the open one | No | Push a branch, open a pull request, start the checks |

**What if a release breaks out of the box?** Then it is a user without rights
([`measure.sh`](measure.sh)), on a machine that is thrown away. It can't become root or read the
files of the job, and there is no secret to find. It still has that machine's network, and it can
make up results. Those are read as data, held against a strict form, and shown in a pull request.
The job that opens it runs on another machine, only with programs from `main`.

**Nothing merges by itself.** The workflow has no step that merges. Its token could do so by
the rights that it needs for pushing, so the rule
[`only-owners-change-main`](../.github/rulesets/only-owners-change-main.json) takes that
away for every workflow. [`only-owners-change-tags`](../.github/rulesets/only-owners-change-tags.json)
does the same for tags. An owner imports both under Settings, Rules. The organization's own rules
don't replace them: they ask for a pull request, but not for anyone's approval, so a workflow could
merge its own.

**Strangers can't reach it.** It never starts for a pull request. When it looks for results that
wait, it passes over every fork, and it takes result files from a branch and never programs.

It counts on three settings under Settings, Actions, General:

- *Require approval for all external contributors*, so that a stranger's pull request runs nothing
  before someone has looked at it.
- *Read repository contents and packages permissions* as what a workflow may do when it doesn't say.
- *Allow GitHub Actions to create and approve pull requests*, which the last job needs.

To try it by hand, choose *Run workflow* on its page under Actions, with *again*
to measure everything once more.

GitHub tells whoever last changed the schedule when a run fails. It also stops the schedule
after 60 days in which nothing happens in the repository, and says so on that page.

[`checks.yml`](../.github/workflows/checks.yml) runs the tests for every pull request. GitHub doesn't
start those by itself for a pull request that a workflow opened, so the watch starts them.
For such a pull request GitHub also shows a second run that waits for approval. It would only do the same again.

The scheduled look also runs `python3 watch/cloud_tls.py`. It compares normalized
table text and cell boundaries on each provider page with the dated fingerprints
in `knowledge/cloud-tls.txt`. A change or a failed fetch emits a warning. Review
the provider tables before replacing a fingerprint or changing the inventory.
Rows below each source contain the exact name, protocol versions, IANA suites,
and advertised groups separated by pipes. API Gateway rows for TLS_1_0 and
TLS_1_2 append `@REGIONAL` or `@EDGE` to distinguish the two tables on the
[AWS policy page](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html).
These suffixes are internal lookup keys. The Regional table also covers private
endpoints. The edge TLS_1_2 row applies to custom domain names only.
A dash means the provider table does
not specify groups per policy. The CloudFront marker identifies service-wide
groups listed outside the policy table. The watch includes the lists on that
page and their TLS 1.3 restriction. No network access is used during a scan.

The last fingerprint watches the Microsoft.Cdn 2025-04-15 custom domain schema
for changes to Front Door's Bicep selector names. It adds no suite rows.
The Front Door policy table supplies the capabilities and their snapshot date.
