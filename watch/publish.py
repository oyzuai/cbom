#!/usr/bin/env python3
"""The parts of the release watch that talk to GitHub, where .github/workflows/watch.yml
starts them. What was measured is read as data here, and checked first. Nothing here runs a
release, or a program that one could have changed, and nothing merges.

    publish.py look [--again]        says which releases are new, and where results wait
    publish.py take BRANCH           puts the results that wait into this checkout
    publish.py collect FOLDER TO     copies results that a user without rights wrote
    publish.py results FOLDER        a pull request, if anything is new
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
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import cloud_tls
import watch

REPOSITORY = "oyzuai/cbom"
ADDRESS = f"https://github.com/{REPOSITORY}.git"
CHECKOUT = watch.HERE.parent
START = "watch/results-"
MOST = 2 << 20
SHAPE = {
    "library": str, "version": str, "platform": str, "offers": dict, "defaults": (dict, type(None)),
    "settings": list, "names": dict, "untried": dict, "new": list, "since": (str, type(None)), "gaps": list,
}
VERSION = r"\d[\w.+-]{0,40}"
BOT = {"NAME": "github-actions[bot]", "EMAIL": "41898282+github-actions[bot]@users.noreply.github.com"}


def git(*arguments, at):
    # Not as an argument, which every user of the machine could read.
    header = base64.b64encode(f"x-access-token:{os.environ['GITHUB_TOKEN']}".encode()).decode()
    env = {"PATH": os.environ["PATH"], "HOME": str(at), "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": "http.https://github.com/.extraHeader",
           "GIT_CONFIG_VALUE_0": f"Authorization: Basic {header}"}
    env |= {f"GIT_{role}_{part}": value for role in ("AUTHOR", "COMMITTER") for part, value in BOT.items()}
    done = subprocess.run(["git", *arguments], cwd=at, env=env, check=True, stdout=subprocess.PIPE, text=True, timeout=600)
    return done.stdout.strip()


def github(path, body=None):
    request = urllib.request.Request(
        f"https://api.github.com/repos/{REPOSITORY}/{path}", None if body is None else json.dumps(body).encode(),
        {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}", "Accept": "application/vnd.github+json",
         "Content-Type": "application/json", "User-Agent": "release-watch", "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        text = answer.read()
    return json.loads(text) if text else None


def waiting():
    """The branch of a pull request with results that nobody merged yet. Anyone can open a
    pull request, so only a branch of this repository counts."""
    for one in github("pulls?state=open&per_page=100"):
        name, home = one["head"]["ref"], one["head"]["repo"]
        if re.fullmatch(START + r"[\d-]+", name) and home and home["full_name"] == REPOSITORY:
            return name
    return ""


def take(branch):
    """Only the results. Programs always come from main."""
    if branch:
        git("fetch", "--quiet", "--depth=1", ADDRESS, f"refs/heads/{branch}", at=CHECKOUT)
        git("checkout", "--quiet", "FETCH_HEAD", "--", "watch/measured", at=CHECKOUT)


def look(again):
    branch = waiting()
    take(branch)
    todo, broken = watch.fresh(None, again)
    releases_by_library = {}
    for library, version in todo:
        releases_by_library.setdefault(library, []).append(version)
    watch.pq_to_check(releases_by_library)
    watch.defaults_to_check(releases_by_library)
    cloud_tls.check()
    names = " ".join(f"{library}={version}" for library, version in todo)
    print(f"New: {names or 'nothing'}")
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        out.write(f"releases={names}\nbranch={branch}\n")
    return 1 if broken else 0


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


def written(one):
    return json.dumps(one, indent=1, ensure_ascii=False) + "\n"


def collect(folder, to):
    """What a user without rights wrote, for a step that has some."""
    found = results(folder)
    to.mkdir(parents=True, exist_ok=True)
    for name, one in found.items():
        (to / name).write_text(written(one))


def publish(folder):
    found = results(folder)
    branch = waiting()
    with tempfile.TemporaryDirectory() as new:
        git("clone", "--quiet", ADDRESS, "cbom", at=Path(new))
        copy = Path(new) / "cbom"
        git("checkout", "--quiet", "--detach", f"origin/{branch or 'main'}", at=copy)
        lines = []
        for name, one in found.items():
            path = copy / "watch/measured" / name
            if not path.exists() or json.loads(path.read_text()) != one:
                path.write_text(written(one))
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
    # GitHub doesn't start the checks by itself for what a workflow pushed.
    github("actions/workflows/checks.yml/dispatches", {"ref": name})


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["look", *more] if more in ([], ["--again"]):
            sys.exit(look(bool(more)))
        case ["take", branch]:
            take(branch)
        case ["collect", folder, to]:
            collect(Path(folder), Path(to))
        case ["results", folder]:
            publish(Path(folder))
        case _:
            sys.exit(__doc__)
