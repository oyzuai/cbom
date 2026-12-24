# Joining source to what ships

What ships is the answer. Source explains it: where to change something, and what is
written but isn't in the program. This is the plan for reading both. The readers for
built files are there today, and `Cryptography::of_source` is ready for readers of
source. The join itself and `--source` aren't built yet.

![Findings in the source and in the artifact are matched, and each gets one of four answers](source.svg)

```
oyzu-cbom scan --source ./checkout app.jar
```

## The four answers

Each finding gets one, as the property `oyzu-cbom:ships`.

| Word | Meaning |
| --- | --- |
| `yes` | The artifact has it, and it is matched to a place in the source. |
| `dependency` | The artifact has it, and it came with a dependency. |
| `not-found` | The source has it, and the artifact doesn't. |
| `unknown` | It can't be told which of these it is. |

`not-found` is a claim, so it is only made when the artifact was read completely.
Otherwise the answer is `unknown`, and so it is for a finding of the artifact that
nothing in the source explains.

## What is matched

Two findings can only match when they have the same algorithm. One can say more than
the other: `AES` in a program matches `AES-GCM` in its source, and the finding then
says both. After that the best of these counts, as the property `oyzu-cbom:matched-by`:

1. `line`: the same file and line.
2. `caller`: the same function or method.
3. `file`: the same file.
4. `package`: the same package, module or crate.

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
build system, and without the file the same rules run on what the artifact says.
`oyzu-cbom:source-known-by` says `build` or `names`, so a guess is never taken for a fact.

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

Each stack also plants the same program twice in `tests/corpus`, as source and as
built, with one use that the compiler or packager leaves out.
