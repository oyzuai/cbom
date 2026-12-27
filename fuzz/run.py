#!/usr/bin/env python3
"""Runs the fuzzer. docs/fuzzing.md says how to use it.

    fuzz/run.py build              Builds it, with what each target begins with
    fuzz/run.py quick              Every target for a moment, always with the same tries
    fuzz/run.py one TARGET MINUTES One target for as long as you like, with all it says
    fuzz/run.py show TARGET FILE   Reads one file again, and shows what breaks
    fuzz/run.py night TARGET MINUTES LEARNED OPEN REPORT
                                   One target on all processors. It goes on from the
                                   folder LEARNED, and writes what it found to REPORT,
                                   with those of the alerts in OPEN that still break it

Everyone can read what `quick` and `night` say, and a find is a hole nobody has closed yet.
`quick` only repeats what anyone can run, so it says that something was found, not what.
Nothing about `night` that others can see depends on what it found: not what it says, how
it ends, how long it takes or what it leaves in LEARNED.
"""

import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from functools import cached_property
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGETS = {of["name"]: of for of in json.loads((HERE / "targets.json").read_text())}
MACHINE = "x86_64-unknown-linux-gnu"
PROGRAM = HERE / "target" / MACHINE / "release/read"
CORPUS = HERE / "corpus"
# A file may take this many seconds, and this much memory in MB. The walk allows a
# target 128 MB for files, and the rest is for what the fuzzer itself keeps.
SECONDS, MEMORY = 25, 2048
# The same for a file that is read again, with less going on at the same time. What
# others get to see stays below this.
SECONDS_AGAIN, MEMORY_AGAIN = 5, 600
# The largest file that is made. One program of Go is not far below.
LARGEST = 3_200_000
# The most letters of a file in an alert, and how many seconds each larger one and all of
# them get to be made smaller.
FITS, SHRINKING, SHRINKING_ALL = 60_000, 300, 900
# A night always takes this many seconds longer than its fuzzing. So long may it take to
# choose what is kept.
AFTERWARDS, CHOOSING = 2_700, 1_200
KINDS = {"crash": "breaks the tool", "timeout": "takes too long", "oom": "takes too much memory"}


def command(target, *arguments):
    words = CORPUS / f"{target}.words"
    # Where the program is in memory plays a part in which files it tries next.
    return ["setarch", "-R", PROGRAM, f"-dict={words}", f"-timeout={SECONDS}", f"-rss_limit_mb={MEMORY}", f"-max_len={LARGEST}", *arguments]


def start(target, *arguments, limit=(), **more):
    return subprocess.run([*limit, *command(target, *arguments)], env={**os.environ, "FUZZ_TARGET": target}, **more)


def quietly(target, *arguments, **more):
    return start(target, *arguments, **more, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def again(target, *arguments, **more):
    # The last one of the same name counts.
    return quietly(target, f"-timeout={SECONDS_AGAIN}", f"-rss_limit_mb={MEMORY_AGAIN}", *arguments, **more)


def build():
    # The tool has no unsafe code, so nothing is lost without AddressSanitizer, and it
    # reads five times as many files. Parts are compiled at the same time.
    flags = f"{os.environ.get('RUSTFLAGS', '')} -Ccodegen-units=16".strip()
    subprocess.run(["cargo", "fuzz", "build", "--sanitizer", "none", "--target", MACHINE, "read"], check=True, cwd=HERE, env={**os.environ, "RUSTFLAGS": flags})

    def seeds(target):
        shutil.rmtree(CORPUS / target, ignore_errors=True)
        env = {**os.environ, "FUZZ_TARGET": target, "FUZZ_SEEDS": str(CORPUS / target)}
        made = subprocess.run([PROGRAM], env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        return f"{target}: {made.stdout.strip()}"

    with ThreadPoolExecutor(os.cpu_count()) as each:
        print(*each.map(seeds, TARGETS), sep="\n")


def quick():
    def run(target):
        found = HERE / "artifacts" / target
        shutil.rmtree(found, ignore_errors=True)
        found.mkdir(parents=True)
        runs = TARGETS[target]["runs"]
        with tempfile.TemporaryDirectory() as learned:
            # Reading the folder again from time to time would make each run another one.
            done = quietly(target, "-seed=1", "-reload=0", f"-runs={runs}", f"-artifact_prefix={found}/", learned, CORPUS / target)
        if done.returncode == 0:
            return f"{target}: read {runs} files", True
        kinds = {path.name.split("-")[0] for path in found.iterdir()}
        what = " and ".join(sorted({KINDS.get(kind, "stops it") for kind in kinds})) or "stops it"
        return f"{target}: FOUND a file that {what}. The same command leaves it in fuzz/artifacts/{target} for you", False

    with ThreadPoolExecutor(os.cpu_count()) as each:
        results = list(each.map(run, TARGETS))
    print(*[text for text, _ in results], sep="\n")
    return all(good for _, good in results)


def place(target, content, text):
    """The line of ours that it broke at, and what it said there."""
    of = TARGETS[target]
    names = of["names"] + ([] if "pairs" in of else of.get("source", []))
    read_as = f"Read as {names[content[0] % len(names)]}." if content else ""
    at = re.search(r"panicked at (\S+?):(\d+):\d+:\n(.*)", text)
    if not at:
        return "fuzz/targets.json", 1, read_as
    file = at[1].removeprefix(f"{HERE.parent}/")
    if not (HERE.parent / file).is_file() and (HERE / file).is_file():
        file = f"fuzz/{file}"
    if not (HERE.parent / file).is_file():
        return "fuzz/targets.json", 1, f"{at[3]} ({at[1]}:{at[2]})"
    # The checks of the fuzzer itself are the same lines for every reader.
    return file, int(at[2]), f"{at[3]} {read_as}" if file.startswith("fuzz/") else at[3]


class Find:
    """A file that breaks the tool, and where."""

    def __init__(self, target, path):
        self.path, self.kind = path, path.name.split("-")[0]
        self.target = target
        content = path.read_bytes()
        # Only one that breaks it says where. There can be hundreds of the slow ones.
        text = self.read.stdout.decode(errors="replace") if self.kind == "crash" else ""
        self.file, self.line, self.said = place(target, content, text)
        # Numbers in what it says can be of the file. They don't make it another place.
        same = re.sub(r"\d+", "0", self.file + self.said)
        self.name = f"{self.kind}/{target}/{hashlib.sha256(same.encode()).hexdigest()[:12]}"
        # It is packed, since it's put into a text.
        self.packed = base64.b64encode(gzip.compress(content, mtime=0)).decode()

    @cached_property
    def read(self):
        return again(self.target, self.path)

    @property
    def happens(self):
        return self.read.returncode != 0


def shrink(target, find, seconds):
    """The same find with a smaller file, if there is one that an alert can hold."""
    smaller = find.path.with_name(f"{find.path.name}.smaller")
    again(target, "-minimize_crash=1", f"-max_total_time={seconds}", f"-exact_artifact_path={smaller}", find.path)
    if smaller.is_file():
        other = Find(target, smaller)
        if other.happens and other.name == find.name:
            return other
    return find


def reopen(target, alerts, folder):
    """The files of the alerts that are open, and the alerts that have none."""
    files, others = [], []
    for number, alert in enumerate(alerts):
        kind, of = alert["name"].split("/")[:2]
        if of != target:
            continue
        packed = re.search(r"base64 -d <<<'([A-Za-z0-9+/=]+)'", alert["help"])
        if packed:
            files.append(folder / f"{kind}-open-{number}")
            files[-1].write_bytes(gzip.decompress(base64.b64decode(packed[1])))
        else:
            others.append(alert)
    return files, others


def report(target, found, dropped, alerts, folder, commit):
    """What breaks the tool, once for each place, in the form that code scanning takes.

    An alert that isn't in here closes. So one that is open is in here until its file is
    read well. That a night didn't come across it again says nothing. One of DROPPED only
    counts if it breaks the tool once more.
    """
    opened, others = reopen(target, alerts, folder)
    places = {}
    for find in (Find(target, path) for path in [*found, *dropped]):
        places.setdefault(find.name, []).append(find)
    for find in (Find(target, path) for path in opened):
        if find.happens:
            places.setdefault(find.name, []).append(find)

    rules, results = {}, []

    def add(name, help_text, message, file, line):
        kind = name.split("/")[0]
        rules[name] = {
            "id": name,
            "shortDescription": {"text": f"A file {KINDS[kind]} ({target})"},
            "help": {"text": help_text, "markdown": help_text},
            "properties": {"security-severity": "7.0", "tags": ["security", "fuzzing"]},
        }
        location = {"artifactLocation": {"uri": file}, "region": {"startLine": line}}
        results.append(
            {
                "ruleId": name,
                "level": "error",
                "message": {"text": message[:900]},
                "locations": [{"physicalLocation": location}],
                "partialFingerprints": {"primaryLocationLineHash": name},
            }
        )

    left = SHRINKING_ALL
    for name, finds in places.items():
        finds.sort(key=lambda find: len(find.packed))
        find = next((find for find in finds[:3] if find.happens), None)
        find = find or next((find for find in finds if find.path not in dropped), None)
        if not find:
            continue
        if len(find.packed) > FITS and left > 0:
            began = time.monotonic()
            find = shrink(target, find, min(SHRINKING, int(left) + 1))
            left -= time.monotonic() - began
        how = f"base64 -d <<<'{find.packed}' | gunzip > found\nfuzz/run.py show {target} found"
        if len(find.packed) > FITS:
            size = find.path.stat().st_size
            how = f"# {size} bytes are too many to put here. Close this alert by hand.\nfuzz/run.py one {target} 300"
        message = f"A file {KINDS[find.kind]} here. {find.said}"
        if len(finds) > 1:
            message += f" {len(finds)} files do this, and this is the smallest. Others may have another reason."
        if not find.happens:
            message += " It didn't when it was read once more."
        add(name, f"At {commit}:\n\n```\n{how}\n```", message, find.file, find.line)
    for alert in others:
        if alert["name"] not in rules:
            add(*(alert[key] for key in ("name", "help", "message", "file", "line")))
    tool = {"driver": {"name": "Fuzzing", "rules": list(rules.values())}}
    run = {"tool": tool, "results": results}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def night(target, minutes, learned, alerts, out):
    learned = Path(learned)
    alerts = json.loads(Path(alerts).read_text())
    commit = subprocess.run(["git", "rev-parse", "HEAD"], check=True, stdout=subprocess.PIPE, text=True, cwd=HERE).stdout.strip()
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        found, dropped, smaller, earlier, more = (folder / name for name in ("found", "dropped", "smaller", "earlier", "more"))
        for new in (found, dropped, smaller):
            new.mkdir()
        # What it learns now may break the tool. So nothing is in LEARNED until that is
        # checked, however this ends.
        learned.mkdir(parents=True, exist_ok=True)
        shutil.copytree(learned, earlier)
        shutil.move(learned, more)
        ignore = [f"-ignore_{kind}=1" for kind in ("crashes", "timeouts", "ooms")]
        limits = [f"-fork={os.cpu_count()}", f"-max_total_time={int(minutes) * 60}", f"-artifact_prefix={found}/"]
        if quietly(target, min((CORPUS / target).iterdir())).returncode != 0:
            sys.exit("The fuzzer doesn't start.")
        began = time.monotonic()
        end = began + int(minutes) * 60 + AFTERWARDS
        done = quietly(target, *ignore, *limits, more, CORPUS / target)
        is_whole = time.monotonic() - began >= int(minutes) * 60
        # Only what adds something is kept for the next night, and only what is read well
        # and soon. The others are finds.
        limit = ["timeout", "--kill-after=5", str(CHOOSING)]
        merged = again(target, "-merge=1", f"-artifact_prefix={dropped}/", smaller, CORPUS / target, more, limit=limit)
        files, slow = ([path for path in of.iterdir() if path.name.split("-")[0] in KINDS] for of in (found, dropped))
        Path(out).write_text(json.dumps(report(target, files, slow, alerts, folder, commit), indent=1))
        # Many slow files can use up the time. That would show, so it goes on with what it had.
        shutil.copytree(smaller if merged.returncode == 0 else earlier, learned)
        time.sleep(max(0, end - time.monotonic()))
    if not is_whole:
        sys.exit(f"The fuzzer itself stopped early, with {done.returncode}.")
    print(f"{target}: done, knows {len(os.listdir(learned))} files")
    return True


def main():
    match sys.argv[1:]:
        case ["build"]:
            build()
        case ["quick"]:
            return quick()
        case ["one", target, minutes]:
            learned = HERE / "learned" / target
            found = HERE / "artifacts" / target
            learned.mkdir(parents=True, exist_ok=True)
            found.mkdir(parents=True, exist_ok=True)
            limit = f"-max_total_time={float(minutes) * 60:.0f}"
            return start(target, "-seed=1", limit, f"-artifact_prefix={found}/", learned, CORPUS / target).returncode == 0
        case ["show", target, file]:
            return start(target, file).returncode == 0
        case ["night", target, minutes, learned, alerts, out]:
            return night(target, minutes, learned, alerts, out)
        case _:
            sys.exit(__doc__)
    return True


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
