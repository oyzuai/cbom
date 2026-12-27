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
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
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
# The most letters of a file in an alert, and how many seconds each larger one gets to be
# made smaller.
FITS, SHRINKING = 60_000, 300
# A night always takes this many seconds longer than its fuzzing. Choosing what is kept
# may take so many of them, and nothing new begins in the last ones.
AFTERWARDS, CHOOSING, LAST = 2_700, 1_200, 60
# One hole can bring tens of thousands of files in a night. So many are kept of each kind,
# name and size, where a size is all up to twice as large: another hole may only show in a
# larger file. All of them may have so many bytes.
OF_EACH, OF_ALL = 10, 4_000_000_000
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
        return f"{target}: FOUND a file that {what}. It is in fuzz/artifacts/{target}. For one that only GitHub finds see docs/fuzzing.md", False

    with ThreadPoolExecutor(os.cpu_count()) as each:
        results = list(each.map(run, TARGETS))
    print(*[text for text, _ in results], sep="\n")
    return all(good for _, good in results)


def name_of(target, content):
    of = TARGETS[target]
    names = of["names"] + ([] if "pairs" in of else of.get("source", []))
    return names[content[0] % len(names)] if content else "nothing"


def place(target, content, text):
    """The line of ours that it broke at, and what it said there."""
    read_as = f"Read as {name_of(target, content)}."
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
    """A file that breaks the tool, and where. That takes a look, if there is time for it."""

    def __init__(self, target, path, until):
        self.target, self.path, self.until = target, path, until
        self.kind = path.name.split("-")[0]
        self.size = path.stat().st_size
        # Only one that breaks it says where.
        text = self.read.stdout.decode(errors="replace") if self.kind == "crash" and self.is_time else ""
        self.file, self.line, self.said = place(target, path.read_bytes()[:1], text)
        # Numbers in what it says can be of the file. They don't make it another place.
        same = re.sub(r"\d+", "0", self.file + self.said)
        self.name = f"{self.kind}/{target}/{hashlib.sha256(same.encode()).hexdigest()[:12]}"

    @property
    def is_time(self):
        return time.monotonic() < self.until

    @cached_property
    def read(self):
        return again(self.target, self.path)

    @cached_property
    def happens(self):
        """Whether it does so once more, or None if nobody looked."""
        return self.read.returncode != 0 if "read" in vars(self) or self.is_time else None

    @property
    def how(self):
        """The kind that it was when it was read once more. A slow file can break it too."""
        # What breaks can say anything, even a line that looks like the fuzzer's.
        if b"panicked at" in self.read.stdout:
            return "crash"
        said = re.search(rb"^==\d+== ERROR: libFuzzer: (timeout|out-of-memory)", self.read.stdout, re.M)
        return {b"timeout": "timeout", b"out-of-memory": "oom"}[said[1]] if said else "crash"

    @cached_property
    def packed(self):
        # It's put into a text.
        return base64.b64encode(gzip.compress(self.path.read_bytes(), mtime=0)).decode()


def smallest(target, folder):
    """Some files of each kind, name and size, the smallest first. The others are deleted."""
    kept, alike, room = [], Counter(), OF_ALL
    for size, path in sorted((path.stat().st_size, path) for path in folder.iterdir()):
        kind = path.name.split("-")[0]
        with path.open("rb") as file:
            like = kind, name_of(target, file.read(1)), size.bit_length()
        alike[like] += 1
        if kind in KINDS and alike[like] <= OF_EACH and size <= room:
            kept.append(path)
            room -= size
        else:
            path.unlink()
    return kept


def shrink(target, find):
    """The same find with a smaller file, if there is one that an alert can hold."""
    # What comes out has to be read once more, maybe in two forms.
    seconds = min(SHRINKING, int(find.until - time.monotonic()) - 4 * SECONDS_AGAIN)
    if seconds < 1:
        return find
    smaller = find.path.with_name(f"{find.path.name}.smaller")
    # It sets the largest size itself, and takes the time anew for each step.
    into = ["-max_len=0", f"-max_total_time={seconds}", f"-exact_artifact_path={smaller}"]
    again(target, "-minimize_crash=1", *into, find.path, limit=["timeout", "--kill-after=5", str(seconds)])
    made = smaller.read_bytes() if smaller.is_file() else b""
    # The first byte chooses what the file is called, and with that the reader. Putting it
    # back helps, unless what breaks the tool began there.
    for content in dict.fromkeys([find.path.read_bytes()[:1] + made[1:], made]) if made else ():
        smaller.write_bytes(content)
        other = Find(target, smaller, find.until)
        if other.happens and other.name == find.name and other.how == find.kind:
            return other
    return find


def read_well(control):
    """The files that a merge got through, by what it wrote down while it did."""
    lines = control.read_text().splitlines() if control.is_file() else []
    if len(lines) < 2:
        return []
    # How many files there are, how many of them are of the first folder, and their names.
    files = lines[2 : 2 + int(lines[0])]
    return [Path(files[int(line.split()[1])]) for line in lines[2 + len(files) :] if line.startswith("FT ")]


def reopen(target, alerts, folder):
    """The alerts that are open, with their files, and those that have none."""
    files, others = [], []
    for number, alert in enumerate(alerts):
        kind, of = alert["name"].split("/")[:2]
        if of != target:
            continue
        packed = re.search(r"base64 -d <<<'([A-Za-z0-9+/=]+)'", alert["help"])
        if packed:
            path = folder / f"{kind}-open-{number}"
            path.write_bytes(gzip.decompress(base64.b64decode(packed[1])))
            files.append((path, alert))
        else:
            others.append(alert)
    return files, others


def report(target, found, dropped, alerts, folder, commit, until):
    """What breaks the tool, once for each place, in the form that code scanning takes.

    An alert that isn't in here closes. So one that is open is in here until its file is
    read well. That a night didn't come across it again says nothing. One of DROPPED only
    counts if it breaks the tool once more. When the time UNTIL is there, it stops looking
    and says so.
    """
    opened, others = reopen(target, alerts, folder)
    places = {}
    # Those that are open come first, so that there is time to see which of them can close.
    for path, alert in opened:
        find = Find(target, path, until)
        if find.happens:
            places.setdefault(find.name, []).append(find)
        elif find.happens is None:
            others.append(alert)
    for find in (Find(target, path, until) for path in [*found, *dropped]):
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

    for name, finds in places.items():
        finds.sort(key=lambda find: find.size)
        find = next((find for find in finds[:3] if find.happens), None)
        find = find or next((find for find in finds if find.happens is None or find.path not in dropped), None)
        if not find:
            continue
        if len(find.packed) > FITS:
            find = shrink(target, find)
        how = f"base64 -d <<<'{find.packed}' | gunzip > found\nfuzz/run.py show {target} found"
        if len(find.packed) > FITS:
            how = f"# {find.size} bytes are too many to put here. Close this alert by hand.\nfuzz/run.py one {target} 300"
        message = f"A file {KINDS[find.kind]} here. {find.said}"
        if len(finds) > 1:
            message += f" {len(finds)} files do this, and this is the smallest. Others may have another reason."
        if find.happens is None:
            message += " There was no time to read it once more."
        elif not find.happens:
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
        found, dropped, smaller, more = (folder / name for name in ("found", "dropped", "smaller", "more"))
        for new in (found, dropped, smaller):
            new.mkdir()
        # What it learned may break the tool, earlier files too, since the tool is another one
        # by now. So nothing is in LEARNED until that is checked, however this ends.
        learned.mkdir(parents=True, exist_ok=True)
        shutil.move(learned, more)
        ignore = [f"-ignore_{kind}=1" for kind in ("crashes", "timeouts", "ooms")]
        limits = [f"-fork={os.cpu_count()}", f"-max_total_time={int(minutes) * 60}", f"-artifact_prefix={found}/"]
        if quietly(target, min((CORPUS / target).iterdir())).returncode != 0:
            sys.exit("The fuzzer doesn't start.")
        began = time.monotonic()
        end = began + int(minutes) * 60 + AFTERWARDS
        with ThreadPoolExecutor(1) as beside:
            fuzzing = beside.submit(quietly, target, *ignore, *limits, more, CORPUS / target)
            while not wait([fuzzing], timeout=60).done:
                # They could fill the disk.
                smallest(target, found)
        done = fuzzing.result()
        is_whole = time.monotonic() - began >= int(minutes) * 60
        # Only what adds something is kept for the next night, and only what is read well
        # and soon. The others are finds.
        limit = ["timeout", "--kill-after=5", str(CHOOSING)]
        control = folder / "control"
        into = [f"-merge_control_file={control}", f"-artifact_prefix={dropped}/", smaller]
        if again(target, "-merge=1", *into, CORPUS / target, more, limit=limit).returncode == 0:
            shutil.copytree(smaller, learned)
        else:
            # Many slow files can use up the time.
            learned.mkdir()
            for path in read_well(control):
                if path.parent == more:
                    shutil.copy(path, learned)
        files, slow = smallest(target, found), smallest(target, dropped)
        about = report(target, files, slow, alerts, folder, commit, end - LAST)
        Path(out).write_text(json.dumps(about, indent=1))
        time.sleep(max(0, end - time.monotonic()))
    if not is_whole:
        sys.exit(f"The fuzzer itself stopped early, with {done.returncode}.")
    print(f"{target}: done")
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
