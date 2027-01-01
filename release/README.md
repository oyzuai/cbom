# Making a release

Everything is built on one Linux machine by `release/build.sh`, and the same commit gives
the same files anywhere. The workflow [Release](../.github/workflows/release.yml) does the
same on GitHub, tries each program on its own system with `release/try.sh`, and can put
them into a draft. Nothing is published until an owner publishes the draft.

## Each release

1. Everything that belongs in it is on `main`, with the new version in `Cargo.toml` and
   what is new in [`notes.md`](notes.md), whose first line names the version.
2. Start [Release](https://github.com/oyzuai/cbom/actions/workflows/release.yml) without a
   draft. All six tries have to be good: Linux, macOS and Windows, each on x86-64 and ARM.
   A program has to give the very same answer as the one for Linux does, for every planted
   artifact. One that doesn't isn't released, and the README says so.
3. On a clean checkout with its whole history, build and write down what came out:

   ```
   release/build.sh /tmp/release
   release/bills.py /tmp/release
   version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
   if [ "$version" != "$(head -n 1 action/release.txt)" ]; then
     cp action/release.txt action/previous.txt
   fi
   { echo "$version"; cat /tmp/release/SHA256SUMS; } > action/release.txt
   ```

   Check that `previous.txt` names the last published release. Keep it unchanged if
   you repeat a draft build. Commit both lists together in the last pull request
   before publication. They do not change what is built. Only when GitHub returns 404
   for both the new download and its release page does the action try the previous
   list and check its digest. A missing asset on a published release, a failed
   publication check or a digest mismatch stops the action.

   To rehearse the fallback locally on Linux, run
   `bash action/test.sh target/release/oyzu-cbom` from the repository root
   after building the release binary. The test uses local archives and mock
   responses. It checks that a later run starts with the current version
   again and that a network error on either download stops the action.
   It does not publish a release.
4. Once that is merged, start Release again with *draft*. It builds everything anew, stops
   if a single byte differs from the list, signs it, and checks its own signatures.
5. An owner reads the [draft](https://github.com/oyzuai/cbom/releases) and publishes it,
   which makes the tag. The rules let nobody else make one or move it.
6. Try what was published, from another repository: `uses: oyzuai/cbom@v…`, once with
   `code-scanning: true`.
7. Put the new version into the commands in the [README](../README.md),
   [docs/tools.md](../docs/tools.md) and *Verify a download* below.
8. Run the [comparison](../docs/comparison-0.3.0.md#repeat-the-measurement) with the
   verified Linux archive. Keep the earlier results. Add a scorecard named for the release,
   link it from the README and [first comparison](../docs/comparison.md), and record
   which versions and inputs you ran, including any failures or changes to the test.

## What a release has

- The six programs.
- For each program `….sbom.cdx.json`, the libraries that it was built from, and
  `….cbom.cdx.json`, the cryptography that it finds in itself. Both are CycloneDX 1.7.
- `SHA256SUMS`, with the digests of all of these.
- `oyzu-cbom-VERSION.sigstore.json`, the signature on each of these files. It says from which
  commit they were built, by which workflow and on whose machine (SLSA provenance v1).

There is no key that could be stolen. Sigstore gives the workflow a certificate for a few
minutes, which names the workflow, and each signature is in a public log. The job that
signs runs nothing that was built.

## Verify a download

With the [GitHub CLI](https://cli.github.com), in the folder of the download:

```
gh attestation verify oyzu-cbom-0.3.0-x86_64-linux.tar.gz --repo oyzuai/cbom \
  --signer-workflow oyzuai/cbom/.github/workflows/release.yml --source-ref refs/heads/main
```

It fails unless this workflow built exactly this file from `main`. With
`--bundle oyzu-cbom-0.3.0.sigstore.json` it takes the signature from the release in place of
asking GitHub for it. With `--predicate-type https://cyclonedx.org/bom --format json` it
gives you the two lists of what is in the program.

Without that tool, `sha256sum --check --ignore-missing SHA256SUMS` finds a damaged download,
but not one that somebody replaced together with the list.

To go further, build it yourself: `release/build.sh FOLDER` at the commit of the release
gives the same files, byte for byte.

## Settings of the repository

These have to be so before a release, and only an owner can see or change them:

- [Rules](https://github.com/oyzuai/cbom/settings/rules): both files in
  [`.github/rulesets`](../.github/rulesets) are imported and active, so that only owners
  change `main` and make tags.
- [Actions](https://github.com/oyzuai/cbom/settings/actions): workflows may only read
  unless they ask for more, and each one from outside waits for approval.
- [Security](https://github.com/oyzuai/cbom/settings/security_analysis): private reports
  of holes, secret scanning and push protection are on.
- [General](https://github.com/oyzuai/cbom/settings): a release can't be changed once it is
  published.
