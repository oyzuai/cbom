#!/usr/bin/env python3
"""Lets several tools look for the cryptography in the same projects, and counts what
each one finds of what is really there.

    scoreboard.py fetch FOLDER            downloads the projects, and checks the answers
    scoreboard.py run FOLDER TOOL PROGRAM lets one tool of tools.json look at them all
    scoreboard.py write                   writes SCOREBOARD.md from what they found

projects.json says what is really there: for each algorithm, a file of the source and
a text in it that anyone can look up. `fetch` stops if one of them isn't there.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).parent
PAGE = HERE.parent / "SCOREBOARD.md"
FOUND = HERE / "found.json"

# Names that say nothing, or that these answers leave out for everyone: random numbers,
# the mask function inside of RSA, and the hash inside of other algorithms.
UNCOUNTED = {
    "PRNG", "MGF1", "PBES2", "SHAKE256", "ENCRYPTIONALGORITHM", "SIGNATUREALGORITHM",
    "UNKNOWN CIPHER",
}
# Names that can stand for more than one algorithm. Each one that is there counts.
EITHER = {
    "EC": ["ECDSA", "ECDH"],
    "P-256": ["ECDSA", "ECDH"],
    "P-521": ["ECDSA", "ECDH"],
    "XDH": ["X25519", "X448"],
    "EDDSA": ["Ed25519", "Ed448"],
    "DES": ["DES", "3DES"],
}
SAME = {
    "BLOWFISHCBC": "Blowfish", "HMACSHA": "HMAC", "FFDH": "DH", "XOR": "XOR obfuscation",
    "ZIPCRYPTO": "PKZIP cipher", "STREAMLINED NTRU PRIME": "SNTRUP761",
    "SHA3": "SHA-3", "RSAES": "RSA", "RSASSA": "RSA", "TLSV1.2": "TLS", "TLSV1.3": "TLS",
}


def load(name):
    return json.loads((HERE / name).read_text())


def families(name, known):
    """The algorithms that a tool means by a name, each as a list of what it may be.
    `known` has every algorithm of the answers by its name in capitals."""
    # SHA256 is SHA-256.
    name = re.sub(r"\bSHA(1|224|256|384|512)\b", r"SHA-\1", name.upper())
    for start in ("HMAC", "PBKDF2", "DSA"):
        # Two in one, such as HMAC-SHA-256.
        if name.startswith(start + "-"):
            return [[known[start]], *families(name[len(start) + 1:], known)]
    parts = name.split("-")
    if parts[0].isdigit():
        # What is left of DSA-1024.
        return []
    for size in range(len(parts), 0, -1):
        start = "-".join(parts[:size])
        if start in UNCOUNTED:
            return []
        if start in EITHER:
            return [EITHER[start]]
        if start in SAME:
            return [[SAME[start]]]
        if start in known:
            return [[known[start]]]
    return [[name]]


def count(names, answers, known):
    """Which of the answers these names have, and which names are none of them."""
    found, wrong = set(), set()
    for name in names:
        for either in families(name, known):
            there = [one for one in either if one in answers]
            found.update(there)
            if not there:
                wrong.add(name)
    return found, wrong


def download(url, sha256, folder):
    path = folder / url.rsplit("/", 1)[1]
    if not path.exists():
        for wait in (5, 20, 60, None):
            try:
                with urllib.request.urlopen(url) as answer:
                    path.write_bytes(answer.read())
                break
            except urllib.error.HTTPError as error:
                if error.code != 429 or wait is None:
                    raise
                time.sleep(wait)
    if hashlib.sha256(path.read_bytes()).hexdigest() != sha256:
        sys.exit(f"{path} is not the file that was measured")
    return path


def unpack(path, folder):
    """The source of a project. Links and what points outside are left out."""
    if folder.exists():
        return
    if path.suffix == ".gz":
        with tarfile.open(path) as archive:
            archive.extractall(folder, filter="data")
    else:
        with zipfile.ZipFile(path) as archive:
            archive.extractall(folder)


def fetch(to):
    for project in load("projects.json"):
        folder = to / project["name"]
        folder.mkdir(parents=True, exist_ok=True)
        source, built = (download(**project[kind], folder=folder) for kind in ("source", "built"))
        unpack(source, folder / "source")
        for name, answer in project["answers"].items():
            path = folder / "source" / answer["in"]
            if answer["text"] not in path.read_text(errors="replace"):
                sys.exit(f"{project['name']}: {path} doesn't have the text for {name}")
        print(f"{project['name']}: {len(project['answers'])} answers, {built.name}")


def names(bill, only=None):
    """The algorithms and protocols in a CycloneDX document. With `only`, those that
    our own tool saw in one of these ways."""
    found = set()
    for part in bill.get("components", []):
        about = part.get("cryptoProperties", {})
        kind = about.get("assetType", "algorithm")
        if part.get("type") != "cryptographic-asset" or kind not in ("algorithm", "protocol"):
            continue
        places = part.get("evidence", {}).get("occurrences", [])
        ways = {re.split(r"[ ;,]", place.get("additionalContext", ""))[0] for place in places}
        if only is None or ways & set(only):
            found.add(part["name"])
    return sorted(found)


def run(to, tool, program):
    about = load("tools.json")[tool]
    found = json.loads(FOUND.read_text()) if FOUND.exists() else {}
    for project in load("projects.json"):
        folder = (to / project["name"]).resolve()
        output = folder / f"{tool}.json"
        output.unlink(missing_ok=True)
        fill = {
            "program": program,
            "source": str(folder / "source"),
            "built": str(folder / project["built"]["url"].rsplit("/", 1)[1]),
            "stack": project["stack"],
            "output": str(output),
        }
        command = [part.format(**fill) for part in about["command"]]
        start = time.monotonic()
        done = subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=900)
        if not output.exists():
            sys.exit(f"{tool} wrote nothing for {project['name']}:\n{done.stderr[-2000:]}")
        bill = json.loads(output.read_text())
        for column, only in about["columns"].items():
            found.setdefault(column, {})[project["name"]] = names(bill, only)
        print(f"{tool}, {project['name']}: {time.monotonic() - start:.1f} s")
    FOUND.write_text(json.dumps(found, indent=1, sort_keys=True) + "\n")


def table(lines):
    head, *rest = lines
    marks = ["---", *["---:"] * (len(head) - 1)]
    return "\n".join("| " + " | ".join(map(str, line)) + " |" for line in [head, marks, *rest])


def page():
    projects, tools, found = load("projects.json"), load("tools.json"), load("found.json")
    known = {name.upper(): name for one in projects for name in one["answers"]}
    known.setdefault("SHAKE256", "SHAKE256")
    # A tool that was tried again after it was made better has columns of its own.
    first = [name for tool in tools.values() if "after" not in tool for name in tool["columns"]]
    later = [name for tool in tools.values() if "after" in tool for name in tool["columns"]]
    columns = first + later
    right, wrong = {}, {}
    for project in projects:
        for column in columns:
            key = project["name"], column
            answers = project["answers"]
            right[key], others = count(found[column][project["name"]], answers, known)
            # What only a library inside of the finished file has.
            more = project.get("only_built", [])
            wrong[key] = others if not more else count(others, more, known)[1]

    def score(some, columns=first):
        lines = [["Project", "Really there", *columns]]
        for project in some:
            keys = [(project["name"], column) for column in columns]
            title = f"{project['name']} {project['version']} ({project['stack'].title()})"
            lines.append([title, len(project["answers"]), *(len(right[key]) for key in keys)])
        total = [sum(line[at] for line in lines[1:]) for at in range(1, len(lines[0]))]
        lines.append(["**All**", *(f"**{number}**" for number in total)])
        return table(lines)

    def details():
        for project in projects:
            yield f"### {project['name']} {project['version']}\n"
            if "note" in project:
                yield project["note"] + "\n"
            for column in columns:
                key = project["name"], column
                missing = [name for name in project["answers"] if name not in right[key]]
                line = f"- {column}: " + ("nothing missed" if not missing else "misses " + ", ".join(missing))
                if wrong[key]:
                    line += "; lists what isn't there: " + ", ".join(sorted(wrong[key]))
                yield line
            yield ""

    text = (HERE / "page.md").read_text()
    blind = [project for project in projects if project["blind"]]
    known_before = [project for project in projects if not project["blind"]]
    parts = {
        "BLIND": score(blind),
        "KNOWN": score(known_before),
        "LATER": score(projects, [*(name for tool in tools.values() if "after" in tool
                                    for name in tools[tool["after"]]["columns"]), *later]),
        "TOOLS": "\n".join(f"- **{name}** {tool['version']}: {tool['about']}" for name, tool in tools.items()),
        "DETAILS": "\n".join(details()).rstrip(),
    }
    for name, part in parts.items():
        text = text.replace(f"<!-- {name} -->", part)
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    todo = parser.add_subparsers(dest="todo", required=True)
    one = todo.add_parser("fetch")
    one.add_argument("folder", type=Path)
    one = todo.add_parser("run")
    one.add_argument("folder", type=Path)
    one.add_argument("tool")
    one.add_argument("program", help="where the tool is on this machine")
    one = todo.add_parser("write")
    one.add_argument("--check", action="store_true", help="only say if SCOREBOARD.md is out of date")
    args = parser.parse_args()
    if args.todo == "fetch":
        fetch(args.folder)
    elif args.todo == "run":
        run(args.folder, args.tool, args.program)
    elif not args.check:
        PAGE.write_text(page())
    elif PAGE.read_text() != page():
        sys.exit("SCOREBOARD.md is out of date: run scoreboard.py write")


if __name__ == "__main__":
    main()
