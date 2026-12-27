# Making a release

Everything is built on one Linux machine by `release/build.sh`, and the same commit gives
the same files anywhere. The workflow [Release](../.github/workflows/release.yml) does the
same on GitHub, tries each program on its own system with `release/try.sh`, and can put
them into a draft. Nothing is published until an owner publishes the draft.

## Each release

1. Everything that belongs in it is on `main`, with the new version in `Cargo.toml`.
2. Start [Release](https://github.com/oyzuai/cbom/actions/workflows/release.yml) without a
   draft. All six tries have to be good: Linux, macOS and Windows, each on x86-64 and ARM.
   A program has to give the very same answer as the one for Linux does, for every planted
   artifact. One that doesn't isn't released, and the README says so.
3. On a clean checkout with its whole history, build and write down what came out:

   ```
   release/build.sh /tmp/release
   { sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1; cat /tmp/release/SHA256SUMS; } > action/release.txt
   ```

   This list is what the action checks its download against. It is the last change before
   the release, by itself in a pull request. It doesn't change what is built.
4. Once that is merged, start Release again with *draft*. It builds everything anew, and
   stops if a single byte differs from the list.
5. An owner reads the [draft](https://github.com/oyzuai/cbom/releases) and publishes it,
   which makes the tag. The rules let nobody else make one or move it.
6. Try what was published, from another repository: `uses: oyzuai/cbom@v…`, once with
   `code-scanning: true`.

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
