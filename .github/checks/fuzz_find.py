#!/usr/bin/env python3
"""Gets what the short fuzzing finds on GitHub's machines, for one reader.

Which files the fuzzer tries depends on the machine, so a find of `fuzz/run.py quick` in a
pull request may not show up anywhere else. A job repeats the run there and prints what it
found in its public log, encrypted with a key that is made for this one time. The answer
always has the same size, also when there is nothing in it.

    python3 .github/checks/fuzz_find.py --pull N --commit SHA FOLDER

COMMIT is what the job "Fuzzing" said its HEAD is: the pull request merged into main.
"""

import argparse
import base64
from contextlib import contextmanager, redirect_stdout
import gzip
from io import StringIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from guard import Problem, checked_id, checked_sha
from read_alerts import TIMESTAMP, gh_api
from review_transport import CMS_OVERHEAD, alert_certificate, recipient, seal_bytes, unseal_bytes


BEGIN = "-----BEGIN CBOM FUZZING-----"
END = "-----END CBOM FUZZING-----"
SIZE = 400_000
FRAME = SIZE + CMS_OVERHEAD
# Every run takes about two minutes, and the last one begins before this.
SECONDS = 12 * 60
# The job takes this long whatever it finds, since everyone sees how long it took.
WHOLE = 18 * 60
# The end of what the fuzzer said about each file.
SAID = 3_000


def locked(finds, certificate):
    """The finds as a text of a fixed size. A file that has no room is only named."""
    finds = [dict(find) for find in finds]
    for find in sorted(finds, key=lambda find: -len(find["file"] or "")):
        if len(json.dumps(finds)) <= SIZE:
            break
        find["file"] = None
    data = json.dumps(finds).encode("ascii")
    if len(data) > SIZE:
        raise Problem("There was too much to say.")
    sealed = seal_bytes(data.ljust(SIZE), certificate)
    frame = (len(sealed).to_bytes(4, "big") + sealed).ljust(FRAME, b"\0")
    text = base64.b64encode(frame).decode("ascii")
    return "\n".join((BEGIN, *(text[at:at + 76] for at in range(0, len(text), 76)), END, ""))


def opened(log, key):
    lines = [TIMESTAMP.sub("", line) for line in log.splitlines()]
    if lines.count(BEGIN) != 1 or lines.count(END) != 1:
        raise Problem("The job log did not contain one answer.")
    frame = base64.b64decode("".join(lines[lines.index(BEGIN) + 1:lines.index(END)]), validate=True)
    end = 4 + int.from_bytes(frame[:4], "big")
    if len(frame) != FRAME or not 4 < end <= FRAME or any(frame[end:]):
        raise Problem("The job log did not contain a valid answer.")
    return json.loads(unseal_bytes(frame[4:end], key))


def look(run, seconds=0):
    """What `fuzz/run.py quick` finds here, or finds after some more tries in that time."""
    until = monotonic() + seconds
    # The job of the pull request had other variables. How much room they take plays a part
    # in which files are tried, so each time it's a bit more.
    os.environ.pop("CERTIFICATE", None)
    size = 0
    with redirect_stdout(StringIO()) as said:
        while (good := run.quick()) and monotonic() < until:
            size += 336
            os.environ["ROOM"] = "x" * size
    finds = []
    for target in run.TARGETS:
        folder = run.HERE / "artifacts" / target
        for path in sorted(folder.iterdir()) if folder.is_dir() else ():
            again = run.again(target, path)
            finds.append({"target": target, "name": path.name, "breaks_again": again.returncode != 0,
                          "said": again.stdout[-SAID:].decode("utf-8", "replace"),
                          "file": base64.b64encode(gzip.compress(path.read_bytes(), mtime=0)).decode("ascii")})
    if not good and not finds:
        finds.append({"target": "", "name": "", "breaks_again": False, "said": said.getvalue()[-SAID:], "file": None})
    return finds


@contextmanager
def silence():
    """Not even programs that are started can write to the log."""
    for stream in (sys.stdout, sys.stderr):
        stream.flush()
    kept = os.dup(1), os.dup(2)
    nowhere = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(nowhere, 1)
        os.dup2(nowhere, 2)
        yield
    finally:
        os.dup2(kept[0], 1)
        os.dup2(kept[1], 2)
        for file in (nowhere, *kept):
            os.close(file)


def answer():
    """In the job. Nothing but the encrypted text may depend on what was found."""
    until = monotonic() + WHOLE
    try:
        certificate = alert_certificate(os.environ["CERTIFICATE"])
        with silence():
            sys.path.insert(0, str(Path("fuzz").resolve()))
            import run
            text = locked(look(run, SECONDS), certificate)
        sleep(max(0, until - monotonic()))
        sys.stdout.write(text)
    except Exception:
        sleep(max(0, until - monotonic()))
        print("The run could not be answered.", file=sys.stderr)
        return 1
    return 0


def job_log(run_id):
    deadline = monotonic() + 40 * 60
    while json.loads(gh_api(f"actions/runs/{run_id}"))["status"] != "completed":
        if monotonic() > deadline:
            raise Problem("The dispatched run did not finish.")
        sleep(15)
    jobs = json.loads(gh_api(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100"))["jobs"]
    [job] = [item for item in jobs if item["name"] == "Repeat for one reader"]
    if job["conclusion"] != "success":
        raise Problem("The job did not succeed.")
    return gh_api(f"actions/jobs/{checked_id(job['id'])}/logs").decode("utf-8")


def ask(pull, commit, folder, ref=None):
    # Not on main, so that nothing the pull request's code leaves behind is used there.
    ref = ref or json.loads(gh_api(f"pulls/{pull}"))["head"]["ref"]
    with TemporaryDirectory(prefix="cbom-fuzz-") as scratch:
        key, certificate = recipient(Path(scratch))
        inputs = {"pull": str(pull), "commit": commit, "certificate": base64.b64encode(certificate).decode("ascii")}
        request = {"ref": ref, "return_run_details": True, "inputs": inputs}
        run_id = checked_id(json.loads(gh_api("actions/workflows/fuzz.yml/dispatches", request))["workflow_run_id"])
        print(f"Run {run_id}")
        finds = opened(job_log(run_id), key)
    folder.mkdir(parents=True, exist_ok=True)
    for find in finds:
        # The names come from the code of the pull request.
        name = re.sub(r"[^A-Za-z0-9-]", "_", f"{find['target']}-{find['name']}")[:100]
        (folder / f"{name}.txt").write_text(find["said"], encoding="utf-8")
        if find["file"] is not None:
            (folder / name).write_bytes(gzip.decompress(base64.b64decode(find["file"])))
        print(f"{name}: breaks again: {find['breaks_again']}")
    if not finds:
        print("Nothing was found this time.")


def main(argv=None):
    if (argv or sys.argv[1:]) == ["answer"]:
        return answer()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pull", type=int, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--ref", help="the branch whose workflow is used, if not that of the pull request")
    parser.add_argument("folder", type=Path)
    args = parser.parse_args(argv)
    try:
        ask(args.pull, checked_sha(args.commit), args.folder, args.ref)
    except (Problem, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"Could not get what was found. {error if isinstance(error, Problem) else ''}".rstrip(), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
