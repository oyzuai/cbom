# Contributing to oyzu-cbom

Thanks for helping. You don't have to write code: the most useful thing you can send is a
file that oyzu-cbom gets wrong.

- [Report something it missed or got wrong](#report-something-it-missed-or-got-wrong)
- [Set up](#set-up)
- [Make a change](#make-a-change)
- [Teach it something new](#teach-it-something-new)
- [Sign off your commits](#sign-off-your-commits)
- [If you use AI](#if-you-use-ai)
- [How a pull request is reviewed](#how-a-pull-request-is-reviewed)

Everyone here follows the [code of conduct](CODE_OF_CONDUCT.md). If you found a security
problem, please don't open an issue: [SECURITY.md](SECURITY.md) says how to report it
privately.

## Report something it missed or got wrong

[Open an issue](https://github.com/oyzuai/cbom/issues/new/choose) with the smallest source
or file that shows it, what is really in there, and what oyzu-cbom says. Please don't attach
a file you aren't allowed to share, or a private key that is used anywhere.

[COVERAGE.md](COVERAGE.md) lists the gaps we know of already.

## Set up

You need [Rust](https://rustup.rs), and Git. `rust-toolchain.toml` picks the right version
of Rust by itself.

```sh
git clone https://github.com/oyzuai/cbom
cd cbom
cargo build --release
./target/release/oyzu-cbom scan --output cbom.json tests/corpus/built/planted.jar
```

These have to pass before you send a change. The tests take a few minutes:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

If you have [oyzu](https://oyzu.ai), it builds the project too, and puts the
program under `dist/`. This is up to you: plain cargo does everything. oyzu runs on x86-64
only, so use cargo on ARM machines such as a Mac with Apple silicon.

```sh
oyzu config set --global plugins.preview true   # once: oyzu 0.4.0 has Rust as a preview
oyzu build         # the program
oyzu build --full  # with the format, lint and tests
```

While you work, run only the tests for your part, such as `cargo test --test python`. If you
change `action/`, `scoreboard/` or `watch/`, run the tests in that folder too.
[docs/checks.md](docs/checks.md) has everything that runs on a pull request.

## Make a change

For anything larger than a fix, open an issue first and say what you have in mind. It saves
you from writing something we can't take.

- **One change per pull request.** A small one is reviewed sooner.
- **Bring a test.** It should fail without your change and pass with it.
- **Never hide a gap.** If something can't be read, the output has to say so. A change that
  makes a result look cleaner needs a good reason.
- **Put a limit on whatever a file can repeat.** People scan files they don't trust, and a
  small file must not be able to take minutes or fill the memory.
  [docs/design.md](docs/design.md) explains the limits.
- **A new dependency needs a reason**, and a license that allows any use.

## Teach it something new

[docs/design.md](docs/design.md) explains how a file gets from the scan to the output.
In short:

| Where | What it does |
| --- | --- |
| `src/walk.rs`, `src/unpack/` | Open archives, packages and disk images, and hand on each file inside |
| `src/crypto/` | One reader for each language or kind of file, such as `python.rs` or `go.rs` |
| `src/crypto/algorithms.rs` | The names of algorithms, and what each one is |
| `src/cyclonedx.rs`, `src/sarif.rs` | Write the output |

**A call or a library that isn't known yet** goes into the reader of its language, with a
short case in the test of that name: `tests/python.rs` for Python, for example.

**A new language or kind of file** gets a reader of its own in `src/crypto/`, and a real
artifact with known cryptography planted in it:

1. Put its source in `tests/corpus/src/` and the command that builds it in
   `tests/corpus/build.sh`. The built file goes into `tests/corpus/built/`.
2. List what you planted in `tests/corpus/cases.json`.
3. Run `UPDATE_COVERAGE=1 cargo test --test corpus`. It writes [COVERAGE.md](COVERAGE.md)
   from what was found, so don't edit that file by hand. What isn't read yet is listed in
   `tests/corpus/planned.json`, and the text of the page is in `tests/corpus.rs`.
4. Add a damaged or malicious file of that kind to `tests/hostile.rs`.

Please open an issue before you start on one of these. We'll help you find your way.

## Sign off your commits

There is no agreement to sign. We use the
[Developer Certificate of Origin](https://developercertificate.org), as the Linux kernel
does: one line in each commit, with which you say that you wrote the change or have the right
to submit it under this project's [license](LICENSE).

```sh
git commit -s
```

That adds `Signed-off-by: Your Name <you@example.com>`, from your Git settings. It has to
match the author of the commit. The name and the address become public and stay in the
history, so use an address you're fine with. The `noreply` address from
[your GitHub settings](https://github.com/settings/emails) works.

Forgot it? For the last commit:

```sh
git commit --amend --signoff --no-edit
git push --force-with-lease
```

For all commits of your branch:

```sh
git fetch https://github.com/oyzuai/cbom main
git rebase --signoff FETCH_HEAD
git push --force-with-lease
```

If you contribute for your employer, make sure you're allowed to. The pull request form has
a line for the company's name. Filling it in is up to you.

## If you use AI

You can. You have to understand and stand behind every line, and say what you used it for.
Please read the [AI policy](AI_POLICY.md) before you open a pull request, because we close
those that don't follow it.

## How a pull request is reviewed

1. **Automated checks** run first: tests, lints, known vulnerabilities, secrets, and whether
   the form and the sign-off are there. For your first pull request, a maintainer has to
   start them.
2. **A maintainer reads it.** Expect questions about why you did it this way. Answer them
   yourself.
3. **A maintainer merges it.** Your commits stay as they are, with your name on them.

Automated checks can stop a pull request. They can't approve one.

If you've heard nothing for a week, leave a comment. If we say no, we'll say why.
