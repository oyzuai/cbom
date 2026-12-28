# Fuzzing

This tool reads files that strangers made. The fuzzer makes such files itself, millions of
them, from the artifacts of the tests, and keeps those that reach code no other did. A
file is a find if the tool

- breaks: it panics, or a number runs over
- takes longer than 25 seconds, or more than 2 GB of memory, for a file of at most 3 MB
- gives an answer that isn't honest: it says that it read everything, and lists what it
  didn't, or the other way round
- gives two answers for the same bytes.

[`fuzz/targets.json`](../fuzz/targets.json) has a target for each family of readers. It
says what files are called, which decides who reads them, what the fuzzer begins with, and
the words it can put in. `join` reads a checkout and what was built from it. `compare`
reads CycloneDX JSON and exercises scan comparison. `server-tls` reads TLS
records and presented certificates from bytes without opening a socket. `whole` takes
any name. A test fails if a reader is in no target.

## Run it

You need [rustup](https://rustup.rs) and `cargo install cargo-fuzz`, on Linux.

```
fuzz/run.py build          # some minutes, and again after each change
fuzz/run.py one java 10    # one target for ten minutes
fuzz/run.py quick          # all of them for a moment, the way each pull request does
```

A find is a file in `fuzz/artifacts/TARGET`. `fuzz/run.py show TARGET FILE` reads it again
and shows where it broke.

Which files the fuzzer tries depends on the machine. If the checks of a pull request found
something and `quick` doesn't find it here, let GitHub do it once more. Maintainers can do
that for our own branches:

```
python3 .github/checks/fuzz_find.py --pull 123 --commit SHA found
```

`SHA` is the commit that the log of "Fuzzing" says its HEAD is now at. The find comes back
encrypted in a public log, for a key that is made for this one time. The job always takes
about as long, and runs on the pull request's branch, which has to have this job too.

**Found something in a released version or on `main`? Please don't open an issue.** Report
it [in private](https://github.com/oyzuai/cbom/security/advisories/new).

## From a find to a test

1. Make it small by hand, or with `cargo fuzz tmin`. Its first byte only chose the name.
2. Write a test in [`tests/hostile.rs`](../tests/hostile.rs) that builds such a file in a
   few lines, and see it fail. A comment says what the file does to the reader.
3. Fix the reader. The fuzzer then has to get past that place: run its target again.

## Add a reader

Put its module into `reads` of the target that fits, a name that leads to it into `names`,
and what its format begins with into `words`. Add an artifact to `tests/corpus/built` if
there is none, because the fuzzer seldom invents a whole format. A family of its own gets a
target of its own: nothing but another entry in that file.

## Every night

[Fuzzing](../.github/workflows/fuzz.yml) runs each target for four hours on `main`, and
goes on from what it learned the night before. What it finds, with the file that does it,
is under Security, where only those who may write here can look. Each stays open there
until its file is read well: the next night tries that first. From a terminal, maintainers
get what is open, encrypted for one time as above, with
`python3 .github/checks/fuzz_find.py --open found`.

Its log, its jobs and what it leaves behind are public. None of them depends on what a
target found. The job Report at the end fails while anything is open, and doesn't say
where. The files kept for the next night are read again before that, with 5 seconds and
600 MB for each. One that needs more is a find, and isn't kept. Each job takes the same time.
