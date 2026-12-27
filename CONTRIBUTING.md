# Helping out

The most useful thing to send is something that oyzu-cbom misses or gets wrong: the smallest
source or file that shows it, what is really in there, and what the tool says. An
[issue](https://github.com/oyzuai/cbom/issues/new) is enough.

For a change to the code:

- It needs Rust 1.99.1, which `rust-toolchain.toml` picks.
- `cargo test`, `cargo clippy --all-targets` and `cargo fmt --check` have to be clean. The
  tests take some minutes.
- A new find comes with an artifact that has it planted, in `tests/corpus`, or with a small
  case in one of the other tests. A test that is red before the change and green after it
  says more than a description.
- `COVERAGE.md` is written by the tests: `UPDATE_COVERAGE=1 cargo test --test corpus`.
- What isn't read has to be said. A change that makes an answer look cleaner needs a good
  reason.
- Whatever a file repeats has to have a limit. [docs/design.md](docs/design.md) explains how.

By sending a change you agree that it is under the [Apache License 2.0](LICENSE).
