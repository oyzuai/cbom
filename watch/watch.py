#!/usr/bin/env python3
"""Finds new releases of the libraries that people use, measures what each one can do,
and holds that against what our own program says. It uses no AI, and changes nothing
but its own folder.

    watch.py releases           which releases there are, and which were measured
    watch.py run                measures the ones that weren't, and writes WATCHED.md
    watch.py report             writes WATCHED.md and knowledge/checked.json again
"""

import argparse
import fnmatch
import json
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import reader
import releases
import report
import stacks

HERE = Path(__file__).parent
MEASURED = HERE / "measured"
KNOWLEDGE = HERE.parent / "knowledge"
CACHE = Path.home() / ".cache/oyzu-cbom-watch"


def load(name):
    return tomllib.loads((HERE / name).read_text())


def decisions():
    """By library, the names that need nothing from us, and why. The knowledge of the
    program has them for the libraries that moved there."""
    decided = load("decided.toml")
    for path in KNOWLEDGE.glob("*.json"):
        nothing = json.loads(path.read_text()).get("nothing", {}) if path.name != "checked.json" else {}
        if nothing:
            decided[path.stem] = {"nothing": {name: why for why, names in nothing.items() for name in names}}
    return decided


def state(library, version, settings):
    """The file for a line of releases, with what its newest one was found to do."""
    return MEASURED / f"{library}-{releases.line(version, settings['lines'])}.json"


def read(path):
    return json.loads(path.read_text()) if path.exists() else None


def reason(decided, name):
    """Why a person decided that a name needs nothing from us."""
    for pattern, why in decided.items():
        if fnmatch.fnmatchcase(name, pattern):
            return why
    return None


def gaps(result, before, decided):
    """Everything that keeps this release from counting as checked."""
    nothing, gone = decided.get("nothing", {}), decided.get("gone", {})
    found = [f"silent about {name}" for name, answer in result["names"].items()
             if answer == "silent" and not reason(nothing, name)]
    found += [f"couldn't try {name}: {why}" for name, why in result["untried"].items() if not reason(nothing, name)]
    for setting, offer in result["offers"].items():
        found += [f"TLS offers {one}, which has no name here" for one in offer["groups"] if one.startswith("0x")]
        if offer["reader"] is None:
            found.append(f"doesn't say what TLS offers with {setting} set")
        elif set(offer["reader"]) != set(offer["groups"]):
            wrong = ", ".join(sorted(set(offer["reader"]) ^ set(offer["groups"])))
            found.append(f"wrong about what TLS offers with {setting} set: {wrong}")
    if not result["names"]:
        found.append("it has no names, so something went wrong")
    if before:
        lost = set(before["names"]) - set(result["names"])
        found += [f"{name} was there in {before['version']}" for name in sorted(lost) if not reason(gone, name)]
    return found


def measure(library, version, program, cache, before, decided):
    """One release, as the file about it says."""
    root = releases.unpacked(library, version, cache)
    with tempfile.TemporaryDirectory(prefix=f"watch-{library}-") as folder:
        found = stacks.measure(library, root, version, Path(folder))
        names = reader.answers(reader.report(program, found, found.files), found.uses)
        offers = {}
        for setting, offer in found.offers.items():
            # Apart, so that one setting's program can't answer for another's.
            groups = reader.groups(reader.report(program, found, [found.programs[setting]]))
            offers[setting] = {"groups": offer["groups"], "reader": groups}
    result = {
        "library": library,
        "version": version,
        "platform": "linux x86-64",
        "offers": offers,
        "defaults": found.offers.get("nothing"),
        "settings": found.settings,
        "names": dict(sorted(names.items())),
        "untried": dict(sorted(found.untried.items())),
    }
    # The same release again, such as for a newer reader, is held against the one before it.
    if before and before["version"] == version:
        result["new"], result["since"] = before["new"], before["since"]
    else:
        result["new"] = sorted(set(names) - set(before["names"])) if before else []
        result["since"] = before["version"] if before else None
    result["gaps"] = gaps(result, before, decided)
    return result


def fresh(chosen, again=False):
    """The releases to measure, as (library, version), and how many publishers can't be reached."""
    libraries, todo, broken = load("libraries.toml"), [], 0
    for library in chosen or libraries:
        settings = libraries[library]
        try:
            versions = releases.listed(library, settings)
        except Exception as error:  # A publisher that can't be reached must not hide the others.
            print(f"the releases of {library} could not be listed: {error}", file=sys.stderr)
            broken += 1
            continue
        for version in versions:
            before = read(state(library, version, settings))
            if again or not before or before["version"] != version:
                todo.append((library, version))
    return todo, broken


def named(text):
    """`go=1.27.5`, as (library, version)."""
    library, _, version = text.partition("=")
    if library not in stacks.ALL or not releases.VERSION.fullmatch(version):
        raise argparse.ArgumentTypeError(f"{text!r} is no release")
    return library, version


def work(arguments):
    libraries, decided = load("libraries.toml"), decisions()
    todo, broken = (arguments.release, 0) if arguments.release else fresh(arguments.library, arguments.again)

    def one(task):
        library, version = task
        before = read(state(library, version, libraries[library]))
        try:
            return measure(library, version, arguments.reader, arguments.cache, before, decided.get(library, {}))
        except Exception as error:  # One that breaks must not hide the others.
            return f"{library} {version} could not be measured: {type(error).__name__}: {error}"

    MEASURED.mkdir(exist_ok=True)
    with ThreadPoolExecutor(2) as pool:
        for task, result in zip(todo, pool.map(one, todo)):
            if isinstance(result, str):
                print(result, file=sys.stderr)
                broken += 1
                continue
            path = state(task[0], task[1], libraries[task[0]])
            path.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n")
            print(f"{task[0]} {task[1]}: {len(result['names'])} names, {len(result['new'])} new, {len(result['gaps'])} gaps")
    write(libraries)
    return 1 if broken else 0


def write(libraries):
    results = [read(path) for path in MEASURED.glob("*.json")]
    decided = decisions()
    for one in results:
        # What was decided since then counts too. What went away can't be seen in one release.
        mine = decided.get(one["library"], {})
        gone = [gap for gap in one["gaps"] if (name := gap.partition(" was there in "))[1] and not reason(mine.get("gone", {}), name[0])]
        one["gaps"] = gaps(one, None, mine) + gone
    results.sort(key=lambda one: releases.key(one["version"]), reverse=True)
    results.sort(key=lambda one: list(libraries).index(one["library"]))
    (HERE.parent / "WATCHED.md").write_text(report.text(libraries, results))
    checked = {}
    for one in results:
        if not one["gaps"]:
            checked.setdefault(one["library"], []).append(one["version"])
    (KNOWLEDGE / "checked.json").write_text(json.dumps(checked, indent=1) + "\n")


def show(libraries):
    versions = {library: releases.listed(library, settings) for library, settings in libraries.items()}
    pq_to_check(versions)
    defaults_to_check(versions)
    for library, settings in libraries.items():
        for version in versions[library]:
            before = read(state(library, version, settings))
            word = "never measured" if not before else "measured" if before["version"] == version else f"last measured {before['version']}"
            print(f"{settings['title']} {version}: {word}")


def pq_to_check(versions_by_library):
    rows = read(KNOWLEDGE / "pq-releases.json")
    for stack, project in (("go", "Go"), ("java", "JDK"), ("node", "Node.js"),
                           ("dotnet", ".NET"), ("openssl", "OpenSSL")):
        for version in versions_by_library.get(stack, ()):
            upstream = version.partition("+")[0] if stack == "java" else version
            if upstream not in rows.get(project, {}).get("checked", ()):
                print(f"{project} {version}: no reviewed post-quantum availability row")


def defaults_to_check(versions_by_library=None):
    table = read(KNOWLEDGE / "key-exchange-defaults.json")
    for library in releases.DEFAULT_SOURCES:
        try:
            version = releases.unverified_default(library, table[library])
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"couldn't list {library} releases for the defaults table: {error}", file=sys.stderr)
            continue
        if version:
            print(f"{library} {version}: no verified key exchange default")
    for stack, library in (("go", "crypto/tls"), ("java", "SunJSSE"), ("openssl", "OpenSSL")):
        for version in (versions_by_library or {}).get(stack, ()):
            if not releases.default_checked(table[library], version, java=stack == "java"):
                print(f"{library} {version}: no verified key exchange default")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["releases", "run", "report"])
    parser.add_argument("--library", action="append", choices=list(stacks.ALL))
    parser.add_argument("--release", action="append", type=named, metavar="LIBRARY=VERSION", help="these, and not what is new")
    parser.add_argument("--again", action="store_true", help="measures what was measured before too")
    parser.add_argument("--reader", type=Path, default=HERE.parent / "target/release/oyzu-cbom")
    parser.add_argument("--cache", type=Path, default=CACHE)
    arguments = parser.parse_args()
    if arguments.command == "releases":
        return show(load("libraries.toml"))
    if arguments.command == "report":
        return write(load("libraries.toml"))
    return work(arguments)


if __name__ == "__main__":
    sys.exit(main())
