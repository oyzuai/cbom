"""Asks our own program what it makes of the uses that stacks.py wrote, each of which
is a function, class or file with the name `use` and a number."""

import json
import re

import box

NUMBER = re.compile(r"(?<![A-Za-z0-9_])use\d+(?![A-Za-z0-9_])")


def report(program, found, files):
    """The report on some of the files that were made. It is written in a box too,
    because what it reads was made by the release."""
    program = program.resolve()
    text = found.run(["sh", "-c", 'exec "$0" scan "$@" 2>/dev/null', program, *sorted(files)], [program])
    return json.loads(text)


def crypto(document):
    return [one for one in document.get("components", []) if one["type"] == "cryptographic-asset"]


def values(component, name):
    listed = component.get("properties", [])
    return [one["value"] for one in listed if one["name"] == f"oyzu-cbom:{name}"]


def not_read(document):
    return [text for one in document.get("components", []) for text in values(one, "not-read")]


def answers(document, uses):
    """What the report says of each use: the algorithms that it names, or `said` if it
    says that it doesn't know, or `silent`."""
    named = {}
    for one in crypto(document):
        if values(one, "occurrences"):
            raise ValueError(f"the report leaves out where some {one['name']} is")
        for place in one["evidence"]["occurrences"]:
            context = place.get("additionalContext", "")
            # That it is in there, or that the linker kept it, says nothing about this use.
            if context.split(" ")[0] != "own-call":
                continue
            for use in set(NUMBER.findall(f"{place['location']} {context}")):
                named.setdefault(use, set()).add(one["name"])
    said = not_read(document)
    in_text = {use for text in said for use in NUMBER.findall(text)}
    words = {word for text in said for word in re.findall(r"[^\s\",;]+", text)}
    found = {}
    for use, name in uses.items():
        if use in named:
            found[name] = ", ".join(sorted(named[use]))
        # .NET's are said without where they are in: `CryptoConfig.CreateFromName`.
        elif use in in_text or name in words or ".".join(name.split(".")[-2:]) in words:
            found[name] = "said"
        else:
            found[name] = "silent"
    return found


def groups(document):
    """The key exchanges that TLS offers by itself in the only program of this report,
    or None if it doesn't say. An empty list would be a claim of its own."""
    for one in crypto(document):
        if one["name"] == "TLS" and values(one, "groups-from") in (["default"], ["build"]):
            for suite in one["cryptoProperties"]["protocolProperties"].get("cipherSuites", []):
                if "tlsGroups" in suite:
                    return suite["tlsGroups"]
    return None
