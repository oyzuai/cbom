"""Read a maintainer's AI review alerts through a one-use recipient."""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from guard import Problem, checked_id, checked_sha
from review_format import PULL_NUMBER
from review_transport import ALERT_BYTES, ALERT_FRAME_BYTES, BEGIN_ALERTS, END_ALERTS, recipient, unseal_bytes


TIMESTAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z ")


def open_log(log, key, pull, head):
    lines = [TIMESTAMP.sub("", line) for line in log.splitlines()]
    if lines.count(BEGIN_ALERTS) != 1 or lines.count(END_ALERTS) != 1:
        raise Problem("The job log did not contain one reply.")
    encoded = lines[lines.index(BEGIN_ALERTS) + 1:lines.index(END_ALERTS)]
    if (not encoded or any(len(line) != 76 for line in encoded[:-1])
            or not 1 <= len(encoded[-1]) <= 76):
        raise Problem("The job log did not contain a valid reply.")
    frame = base64.b64decode("".join(encoded), validate=True)
    end = 4 + int.from_bytes(frame[:4], "big")
    if len(frame) != ALERT_FRAME_BYTES or not 4 < end <= len(frame) or any(frame[end:]):
        raise Problem("The job log did not contain a valid reply.")
    data = unseal_bytes(frame[4:end], key)
    if len(data) != ALERT_BYTES:
        raise Problem("The reply did not have the expected size.")
    value = json.loads(data)
    if (not isinstance(value, dict) or set(value) != {"version", "pull", "head", "alerts", "other"}
            or type(value["version"]) is not int or value["version"] != 1
            or type(value["pull"]) is not int or value["pull"] != pull or value["head"] != head
            or any(not isinstance(value[key], list) or not all(isinstance(text, str) for text in value[key])
                   for key in ("alerts", "other"))):
        raise Problem("The reply did not match the request.")
    return value


def gh_api(path, data=None):
    args = ["gh", "api", "--hostname", "github.com", "-H", "X-GitHub-Api-Version: 2026-03-10",
            f"repos/oyzuai/cbom/{path}"]
    if data is not None:
        args.extend(["--method", "POST", "--input", "-"])
    return subprocess.run(args, input=json.dumps(data).encode() if data is not None else b"",
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=30).stdout


def run_log(run_id):
    deadline = monotonic() + 8 * 60
    while monotonic() < deadline:
        run = json.loads(gh_api(f"actions/runs/{run_id}"))
        if run["id"] != run_id:
            raise Problem("The dispatched run did not match.")
        if run["status"] == "completed":
            if run["conclusion"] != "success":
                raise Problem("The dispatched run did not succeed.")
            break
        sleep(5)
    else:
        raise Problem("The dispatched run did not finish.")

    jobs = json.loads(gh_api(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100"))["jobs"]
    [job] = [item for item in jobs if item["name"] == "Show AI review alerts" and item["run_id"] == run_id]
    if job["conclusion"] != "success":
        raise Problem("The alert job did not succeed.")
    return gh_api(f"actions/jobs/{checked_id(job['id'])}/logs").decode("utf-8")


def fetch_alerts(pull, head):
    # Earlier Python versions on Windows do not enforce a private mkdir mode.
    if os.name == "nt" and sys.version_info < (3, 13):
        raise Problem("A private temporary directory requires Python 3.13 on Windows.")
    with TemporaryDirectory(prefix="cbom-review-") as scratch:
        key, certificate = recipient(Path(scratch))
        request = {"ref": "main", "return_run_details": True,
                   "inputs": {"pull": str(pull), "head": head, "answer": "show",
                              "certificate": base64.b64encode(certificate).decode("ascii")}}
        dispatch = json.loads(gh_api("actions/workflows/ai-review-settle.yml/dispatches", request))
        run_id = checked_id(dispatch["workflow_run_id"])
        return open_log(run_log(run_id), key, pull, head)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pull", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args(argv)
    try:
        if not PULL_NUMBER.fullmatch(args.pull):
            raise Problem("A pull request number is required.")
        head = checked_sha(args.head.lower())
        print(json.dumps(fetch_alerts(int(args.pull), head), ensure_ascii=True))
    except (Problem, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("Could not read the AI review alerts.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
