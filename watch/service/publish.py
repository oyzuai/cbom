#!/usr/bin/env python3
"""Gets the source for the watch, and opens a pull request with what it measured. It has
the keys for GitHub, so it never runs a release or anything that one made. What the watch
hands over is read as data, and checked first.

It signs in as a GitHub App (signin.py). What keeps that App from changing `main` is a
rule of the repository, and without the rule nothing here runs.

    publish.py source STATE SOURCE      the newest source
    publish.py results STATE RESULTS    a pull request, if anything is new
"""

import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import signin

REPOSITORY = signin.REPOSITORY
ADDRESS = f"https://github.com/{REPOSITORY}.git"
START = "watch/results-"
MOST = 2 << 20
SHAPE = {
    "library": str, "version": str, "platform": str, "offers": dict, "defaults": (dict, type(None)),
    "settings": list, "names": dict, "untried": dict, "new": list, "since": (str, type(None)), "gaps": list,
}
VERSION = r"\d[\w.+-]{0,40}"
# For an hour, from signin.py.
KEY = ""
BOT = {"NAME": "release watch", "EMAIL": "release-watch@users.noreply.github.com"}


def git(*arguments, at):
    # Not as an argument, which every user of the machine could read.
    header = base64.b64encode(f"x-access-token:{KEY}".encode()).decode()
    env = {"PATH": os.environ["PATH"], "HOME": str(at), "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": "http.https://github.com/.extraHeader",
           "GIT_CONFIG_VALUE_0": f"Authorization: Basic {header}"}
    env |= {f"GIT_{role}_{part}": value for role in ("AUTHOR", "COMMITTER") for part, value in BOT.items()}
    done = subprocess.run(["git", *arguments], cwd=at, env=env, check=True, stdout=subprocess.PIPE, text=True, timeout=600)
    return done.stdout.strip()


def github(path, body=None):
    return signin.ask(f"repos/{REPOSITORY}/{path}", KEY, body)


def clone(state):
    folder = state / "cbom"
    if not folder.exists():
        with tempfile.TemporaryDirectory(dir=state) as new:
            git("clone", "--quiet", ADDRESS, "cbom", at=Path(new))
            os.rename(Path(new) / "cbom", folder)
    git("fetch", "--quiet", "--prune", "origin", at=folder)
    return folder


def waiting():
    """The branch of a pull request with results that nobody merged yet."""
    for one in github("pulls?state=open&per_page=100"):
        if one["head"]["ref"].startswith(START) and one["head"]["repo"]["full_name"] == REPOSITORY:
            return one["head"]["ref"]
    return None


def source(state, target):
    """Programs only come from main. The results that wait in a pull request go with
    them, so that nothing is measured twice."""
    folder = clone(state)
    branch = waiting()
    main = git("rev-parse", "origin/main", at=folder)
    results = git("rev-parse", f"origin/{branch}", at=folder) if branch else main
    mark = target / ".commit"
    wanted = f"{main} {results}\n"
    if mark.exists() and mark.read_text() == wanted:
        return
    mark.unlink(missing_ok=True)
    git("checkout", "--quiet", "--force", "--detach", main, at=folder)
    git("checkout", "--quiet", results, "--", "watch/measured", at=folder)
    for old in target.iterdir():
        shutil.rmtree(old) if old.is_dir() and not old.is_symlink() else old.unlink()
    shutil.copytree(folder, target, dirs_exist_ok=True, symlinks=True, ignore=shutil.ignore_patterns(".git"))
    git("checkout", "--quiet", "--force", "--detach", main, at=folder)
    mark.write_text(wanted)


def results(folder):
    """The files that the watch wrote, by name. Anything that isn't one is an error."""
    found = {}
    for name in sorted(os.listdir(folder)):
        fits = re.fullmatch(r"(go|java|node|dotnet|openssl)-\d+(\.\d+)?\.json", name)
        if not fits:
            raise ValueError(f"no result has the name {name!r}")
        # A link could lead to the key.
        with open(os.open(Path(folder) / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                raise ValueError(f"{name} is no file")
            data = file.read(MOST + 1)
        if len(data) > MOST:
            raise ValueError(f"{name} is too large")
        one = json.loads(data)
        check(name, one, fits[1])
        found[name] = one
    return found


def check(name, one, library):
    if not isinstance(one, dict) or set(one) != set(SHAPE):
        raise ValueError(f"{name} doesn't have the parts of a result")
    if not all(isinstance(one[part], kind) for part, kind in SHAPE.items()) or one["library"] != library:
        raise ValueError(f"{name} has a part of another kind")
    if not all(re.fullmatch(VERSION, version) for version in (one["version"], one["since"] or "0")):
        raise ValueError(f"{name} has a version that is none")
    texts = [*one["names"].values(), *one["untried"].values(), *one["settings"], *one["new"], *one["gaps"]]
    for offer in one["offers"].values():
        if not isinstance(offer, dict) or set(offer) != {"groups", "reader"} or not isinstance(offer["groups"], list):
            raise ValueError(f"{name} has an offer that is none")
        texts += [*offer["groups"], *(offer["reader"] or [])]
    if not all(isinstance(text, str) for text in texts):
        raise ValueError(f"{name} has something else than text")


# The page for people, and which releases the program may take as checked.
WRITTEN = ("WATCHED.md", "knowledge/checked.json")


def page(copy):
    """Writes what follows from the results, only with programs from main: this user has the keys, and a
    branch can be changed without a review."""
    with tempfile.TemporaryDirectory() as folder:
        packed = f"{folder}/watch.tar"
        git("archive", f"--output={packed}", "origin/main", "watch", "knowledge", at=copy)
        with tarfile.open(packed) as archive:
            archive.extractall(folder, filter="data")
        shutil.rmtree(f"{folder}/watch/measured")
        shutil.copytree(copy / "watch/measured", f"{folder}/watch/measured")
        call = [sys.executable, f"{folder}/watch/watch.py", "report"]
        subprocess.run(call, cwd=folder, env={"PATH": os.environ["PATH"]}, check=True)
        for name in WRITTEN:
            shutil.copy(f"{folder}/{name}", copy / name)


def publish(state, folder):
    if not folder.exists():  # The watch never got as far as measuring.
        return
    found = results(folder)
    copy = clone(state)
    branch = waiting()
    git("checkout", "--quiet", "--force", "--detach", f"origin/{branch or 'main'}", at=copy)
    lines = []
    for name, one in found.items():
        path = copy / "watch/measured" / name
        if not path.exists() or json.loads(path.read_text()) != one:
            path.write_text(json.dumps(one, indent=1, ensure_ascii=False) + "\n")
            counts = f"{len(one['names'])} names, {len(one['new'])} new, {len(one['gaps'])} open"
            lines.append(f"- {one['library']} {one['version']}: {counts}")
    if not lines:
        return
    page(copy)
    title = "Results of the release watch"
    git("add", "watch/measured", *WRITTEN, at=copy)
    git("commit", "--quiet", "-m", title + "\n\n" + "\n".join(lines), at=copy)
    name = branch or f"{START}{datetime.now(timezone.utc):%Y%m%d-%H%M}"
    git("push", "--quiet", "origin", f"HEAD:refs/heads/{name}", at=copy)
    if not branch:
        body = "The release watch measured these releases. It uses no AI, and only results changed.\n\n"
        body += "\n".join(lines) + "\n\nWATCHED.md has what is open. An independent reviewer merges this.\n"
        print(github("pulls", {"title": title, "head": name, "base": "main", "body": body})["html_url"])


if __name__ == "__main__":
    what, state, folder = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    try:
        KEY = signin.sign_in(Path(os.environ["CREDENTIALS_DIRECTORY"]), write=what == "results")
    except signin.Refused as why:
        sys.exit(f"Not signed in to GitHub: {why}.")
    {"source": source, "results": publish}[what](state, folder)
