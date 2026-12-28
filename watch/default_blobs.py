#!/usr/bin/env python3
"""List consecutive upstream tags with identical blobs for selected files.

Use a disposable bare repository inside the checkout. No release is built,
checked out or run. Inspect a representative tag for each separate blob set
before adding any offers to the table.
"""

import argparse
import itertools
import json
import re
import subprocess
import tempfile
from pathlib import Path


def git(*args, cwd=None, stdin=None):
    return subprocess.run(
        ["git", *args], cwd=cwd, input=None if stdin is None else stdin.encode(),
        check=True, stdout=subprocess.PIPE,
    ).stdout.decode("utf-8")


def version_order(tag):
    return tuple(int(part) if part.isdigit() else part
                 for part in re.split(r"(\d+)", tag))


def collect(remote, pattern, files, directory):
    tags = [line.split("\t")[1].removeprefix("refs/tags/")
            for line in git("ls-remote", "--tags", "--refs", remote).splitlines()]
    tags = sorted((tag for tag in tags if pattern.fullmatch(tag)), key=version_order)
    if not tags:
        raise ValueError("no matching tags")
    git("init", "--bare", "--quiet", cwd=directory)
    git("remote", "add", "origin", remote, cwd=directory)
    git("config", "remote.origin.promisor", "true", cwd=directory)
    git("config", "remote.origin.partialCloneFilter", "blob:none", cwd=directory)
    git("fetch", "--quiet", "--depth=1", "--filter=blob:none", "--no-tags",
        "origin", "--stdin", cwd=directory,
        stdin="".join(f"refs/tags/{tag}:refs/tags/{tag}\n" for tag in tags))

    def blobs(tag):
        paths = git("ls-tree", "-r", f"refs/tags/{tag}", "--", *files, cwd=directory)
        return tuple((path, fields.split()[2]) for fields, path in
                     (line.split("\t", 1) for line in paths.splitlines()))

    groups = []
    for evidence, checked in itertools.groupby(tags, key=blobs):
        checked = list(checked)
        groups.append({
            "first": checked[0], "last": checked[-1], "tags": checked,
            "blobs": dict(evidence),
        })
    return groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", help="upstream GitHub owner/name")
    parser.add_argument("tag_pattern", type=re.compile)
    parser.add_argument("file", nargs="+")
    parser.add_argument("--scratch", type=Path, default=Path.cwd())
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository):
        parser.error("use a GitHub owner/name")
    remote = f"https://github.com/{args.repository}.git"
    with tempfile.TemporaryDirectory(prefix="default-blobs-", dir=args.scratch) as scratch:
        print(json.dumps(collect(remote, args.tag_pattern, args.file, scratch), indent=2))


if __name__ == "__main__":
    main()
