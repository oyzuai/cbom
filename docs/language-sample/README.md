# Evidence for the [reader order](../next.md#which-reader-to-add-next)

On 29 December 2026, each GitHub code search returned 100 files. The
[reference list](references.tsv) keeps one matching file per public, non-fork
repository ID per language. The 396 rows can include the same repository in
different languages. To recount the rows from the repository root, run

```sh
tail -n +2 docs/language-sample/references.tsv | cut -f1 | sort | uniq -c
```

Search used `language:LANGUAGE "TERM"` with the terms below. Each snippet had
to match the form in the last column. We ignored lines starting with
`--`, `#`, `//`, `*` or `/*` after trimming leading whitespace. File extensions
were matched without regard to case. Ada and COBOL also ignored case in names.

| Language | Extension | Term | Form |
| --- | --- | --- | --- |
| Solidity | sol | keccak256 | Call syntax |
| Julia | jl | using SHA | Import or using |
| Haskell | hs | import Crypto.Hash | Ordinary or qualified import |
| D | d | std.digest.sha | Import with optional alias |
| R | r | openssl | Namespace or library call |
| OCaml | ml | Mirage_crypto.Hash | Qualified name |
| Nim | nim | nimcrypto | Import or from |
| Crystal | cr | openssl | Require an openssl path |
| Ada | adb | GNAT.SHA256 | With clause |
| COBOL | cob | SHA256 | Call or function ending in SHA256 |

Search rankings change. Different queries favor different coding styles.
This sample omits other libraries, alternative extensions such as `.cbl`,
and private projects. It can include vendored files, declarations and
comments. A reference may never execute. We ranked by the risk of silent
omissions and estimated work, using counts only to help order similar tasks.
Small means a focused lexer and an existing family of names. Medium adds
binding or type resolution. Large needs substantial new parsing.

## Repeat a file scan

Scans used oyzu-cbom 0.2.0 from local revision `a0831850`, based on
`7a01aada` with .NET symbol changes. Results are a dated snapshot.

The [scan manifest](scans.tsv) gives the repository, path, Git blob ID,
reference, byte length and result for each file. Use a local copy of the
listed blob under the indicated neutral name. Check its identity and run
the scanner on that file alone, for example

```sh
git hash-object --no-filters example.sol
oyzu-cbom scan --format text example.sol
```

The [contract](https://github.com/mztacat/Base/blob/63c226016c99ec02c168ce8017ece3f5f5a32dd3/ERC721.sol#L74-L75)
calls `keccak256` twice. The [Julia file](https://github.com/JuliaCI/Coverage.jl/blob/e85b94b5dde48ccd18e03c6ffc990cb14d0e653b/src/Coverage.jl#L6)
imports SHA. These checks concern single files. No sampled project was built,
loaded as a library or executed. The ONNX and MLflow fixtures were read only
as bytes. Neither their extensions nor the available code search results
identify how many models use cryptography.
