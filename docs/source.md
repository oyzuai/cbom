# Joining source to what ships

What ships is the answer. Source explains it: where to change something, and what is
written but isn't in the program. `src/join.rs` does this for the languages whose
source is read, which [COVERAGE.md](../COVERAGE.md) lists. A build that says what it
knows, `--build`, isn't there yet.

![Findings in the source and in the artifact are matched, and each gets one of four answers](source.svg)

```
oyzu-cbom scan --source ./checkout app.jar
```

## The four answers

Each place that uses something gets one. In CycloneDX, the property `oyzu-cbom:ships`
of an algorithm has every answer of its places, and each place says its own in
`additionalContext`. One that only the source has gets the scope `excluded`. In SARIF
each result has `ships`, `matched_by` and `counterpart`.

| Word | Meaning |
| --- | --- |
| `yes` | The artifact has it, and it is matched to a place in the source. |
| `dependency` | The artifact has it, and it came with a dependency. |
| `not-found` | The source has it, and the artifact doesn't. |
| `unknown` | It can't be told which of these it is. |

`not-found` is a claim, so it is only made when the artifact was read completely and
has no use of the same algorithm that nothing explains. Otherwise the answer is
`unknown`, and so it is for a place in the artifact that nothing in the source explains.
A hash that Go source names by its number, such as `crypto.SHA1`, is `unknown` as well,
because the program only has the number.
A program in C or C++ is always read in part, so what its source has and it doesn't is
`unknown` too. With several artifacts, what is in any of them ships.

## What is matched

Two findings can only match when they have the same algorithm. One can say more than
the other: `AES` in a program matches `AES-GCM` in its source, and both stay in the
answer. After that the best of these counts:

1. `content`: the same certificate.
2. `line`: the same file and line.
3. `caller`: the same function or method. A name that says no package, such as `open`
   in JavaScript or C, only counts in the same file, or in a bundle.
4. `file`: the same file.
5. `package`: the same folder of the source. Where the program doesn't say the file, the
   same package, crate or namespace: a compiler moves small functions into their callers.

The same algorithm somewhere else isn't a match. A name that fits two places in the
source matches neither, and is `unknown`.

## Who knows what

| | By itself | In a build |
| --- | --- | --- |
| Which source made the artifact | Taken from `--source` | Known, with the commit |
| Whose code it is | From package names in the artifact | Known from the lock file |
| The file and line | From what the compiler left in the artifact | The same, with the real path |
| Generated code | Looks like it has no source | Known |

A build gives what it knows in a file, `--build facts.json`. Nothing depends on one
build system, and without the file the same rules run on what the artifact says. The
answer will say which of the two it rests on, so a guess is never taken for a fact.

## What a reader of source does

A reader of source is a reader like the others, in `src/crypto/`, and calls `found`
with an `Occurrence`:

- `evidence` is `Source` for languages that are compiled. For Python, JavaScript and
  others that ship as they are written it is `OwnCall`, and `Cryptography::of_source`
  turns that into `Source` when a checkout is read.
- `location` is the path from the root of the source, and `line` is the line of the call.
- `caller` is spelled as the reader of the built file spells it: `com.example.Auth.login`
  for Java, `example.com/app/auth.Login` for Go. This is what the two are matched by.
- `source` stays empty. It is for the built file, which says there where it came from.

What it can't follow is reported as not read, like everywhere else. Tests are read
too, and the join shows that they don't ship.

Each stack also plants the same program twice, in `tests/corpus/src/joined` and as
built, with one use that the compiler or packager leaves out. A line that uses something
ends with `ships: yes` or `ships: not-found` (`unknown` where the program can only be
read in part), and the entry in `joined` of `cases.json`
has the test compare them.
