"""Count API names without fetching, building or executing any release."""
import argparse
from fnmatch import fnmatchcase
import json
from pathlib import Path
import re
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PAGE = HERE / "INTERFACES.md"
GAPS = HERE / "interfaces" / "unknown.txt"
RELEASES = {
    "bc": ("Bouncy Castle Java", "1.87", 988),
    "java": ("JDK", "21", 297),
    "openssl": ("OpenSSL", "3.5.7", 6463),
    "python": ("Python cryptography", "45.0.7", 716),
    "sodium": ("libsodium", "1.0.18", 607),
}


def read(path):
    if path.stat().st_size > 8 << 20:
        raise ValueError(f"oversize input {path}")
    return path.read_text(encoding="utf8")


def facts(text, expected):
    names = text.splitlines()
    if not 0 < len(names) == expected <= 20000 or sorted(set(names)) != names:
        raise ValueError("incomplete or unordered public names")
    if any(not re.fullmatch(r"[A-Za-z_][\w.]{0,255}", name, re.ASCII) for name in names):
        raise ValueError("invalid API name")
    return names


def measured(answers, nothing):
    groups = {}
    for name, answer in answers.items():
        if (not name or not name.isprintable() or len(name) > 1024
                or not isinstance(answer, str) or (answer and not answer.strip())):
            raise ValueError("invalid watch measurement")
        if answer == "silent" and any(fnmatchcase(name, pattern) for pattern in nothing):
            groups[name] = "nothing"
        elif answer in ("said", "silent", "untried", "") or "Unknown" in answer:
            groups[name] = "unknown"
        else:
            groups[name] = "known"
    return groups


def source(path, start, end):
    text = read(ROOT / "src/crypto" / path).split(start, 1)[1]
    if end not in text:
        raise ValueError(f"unterminated reader table in {path}")
    return text.split(end, 1)[0]


def native(names):
    rows = source("native/names.rs", "const STARTS:", "\n];")
    prefixes = re.findall(r'\(\s*"([\w]+)",\s*&\[([^\]]*)\]', rows)
    prefixes.sort(key=lambda pair: -len(pair[0]))
    exact = source("native/names.rs", "Some(match name {", "\n    })")
    direct = set(re.findall(r'"(\w+)"\s*(?=\||=>)', exact))

    # A match arm can explicitly report unread instead of naming a choice.
    unread = set()
    for arm in re.finditer(r'((?:"\w+"\s*\|\s*)*"\w+")\s*=>\s*(?:\{\s*)?Unread\(', exact):
        unread.update(re.findall(r'"(\w+)"', arm[1]))

    def classify(name):
        if name in unread:
            return "unknown"
        if name.startswith("crypto_") and name.endswith(("bytes", "_primitive")):
            return "nothing"
        if name in direct:
            return "known"
        for prefix, algorithms in prefixes:
            if name.startswith(prefix):
                return "known" if algorithms else "unknown"
        return "unknown"

    return {name: classify(name) for name in names}


def table(key, names):
    if key in ("openssl", "sodium"):
        return native(names)
    if key == "java":
        rows = source("java.rs", "const FACTORIES:", "\n    ];")
        keys = {s.replace("/", ".") for s in re.findall(r'"([\w/]+/\w+)"', rows)}
        return {n: "known" if n in keys else "unknown" for n in names}
    if key == "bc":
        rows = source("algorithms.rs", "fn bouncy_castle(", "\n}")
        keys = set(re.findall(r'"(\w+)"\s*(?=\||=>)', rows))
        if 'class.strip_suffix("digest")' in rows and "return hash(name)" in rows:
            hashes = source("algorithms.rs", "fn hash(", "\n}")
            keys.update(stem.lower() + "digest"
                        for stem in re.findall(r'"([A-Z0-9]+)"\s*(?=\||=>)', hashes))
        return {n: "known" if n.split(".")[-1].lower() in keys else "unknown" for n in names}
    rows = source("python/libraries.rs", "const ROWS:", "\n];")
    lookup = {k.replace("@", "cryptography.hazmat.primitives."): v
              for k, v in re.findall(r'\(\s*"([@\w.]+)",\s*(\w+)', rows)}
    return {n: "unknown" if n not in lookup else "nothing" if lookup[n] == "Quiet" else "known"
            for n in names}


def collect():
    rows = {}
    for key, (title, version, count) in RELEASES.items():
        names = facts(read(HERE / "interfaces" / f"{key}.txt"), count)
        rows[key] = title, version, table(key, names)
    watched = tomllib.loads(read(HERE / "libraries.toml"))
    if set(watched) != {"java", "openssl", "node", "dotnet", "go"}:
        raise ValueError("update the API scopes for the release watch")
    for key in ("node", "dotnet", "go"):
        decisions = json.loads(read(ROOT / "knowledge" / f"{key}.json"))["nothing"]
        nothing = [pattern for group in decisions.values() for pattern in group]
        paths = sorted((HERE / "measured").glob(key + "-*.json"))
        if not paths:
            raise ValueError(f"no measurements for {key}")
        for path in paths:
            data = json.loads(read(path))
            answers = dict(data["names"])
            for name in data["untried"]:
                if key != "go" or "." in name:
                    answers.setdefault(name, "untried")
            if key == "node":
                answers = {n: v for n, v in answers.items() if n.startswith("crypto.") and "(" not in n}
            if not answers or data["library"] != key or len(answers) > 20000:
                raise ValueError(f"incomplete measurements for {path}")
            rows[path.stem] = watched[key]["title"], data["version"], measured(answers, nothing)
    return dict(sorted(rows.items()))


def share(known, choices):
    return f"{100 * known / choices:.2f}%" if choices else "—"


def page(rows):
    lines = ["# Public names on the reader lists", "",
             "Run `python3 watch/interfaces.py` to regenerate this page and the [unknown names](interfaces/unknown.txt).",
             "The share is known names divided by known plus unknown. A dash means no denominator.",
             "The [scope and sources](interfaces/README.md) differ by library. These numbers cannot",
             "estimate what fraction of actual uses the scanner will recognize.", "",
             "| Scope | Library | Release | Names | Known | Chooses nothing | Unknown | Share |",
             "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |"]
    for key, (title, version, groups) in rows.items():
        values = list(groups.values())
        known, quiet, unknown = (values.count(label) for label in ("known", "nothing", "unknown"))
        if known + quiet + unknown != len(groups):
            raise ValueError("unclassified name")
        lines.append(f"| {key} | {title} | {version} | {len(groups)} | {known} | {quiet} | {unknown} | {share(known, known + unknown)} |")
    return "\n".join(lines) + "\n"


def gaps(rows):
    return "".join(f"{key}\t{version}\t{name}\n"
                   for key, (_, version, groups) in rows.items()
                   for name in sorted(groups) if groups[name] == "unknown")


def counts(text):
    totals = {}
    for line in text.splitlines():
        if line.startswith("| ") and line[2].islower():
            key, _, _, total, known, quiet, unknown, percent = (s.strip() for s in line.strip("|").split("|"))
            if (min(int(known), int(quiet), int(unknown)) < 0
                    or int(known) + int(unknown) + int(quiet) != int(total)
                    or percent != share(int(known), int(known) + int(unknown))
                    or key in totals):
                raise ValueError("invalid scope counts")
            totals[key] = int(known), int(known) + int(unknown)
    if not totals:
        raise ValueError("empty interface table")
    return totals


def guard(before, after):
    for key, (known, choices) in before.items():
        current, total = after.get(key, (0, 0))
        if key not in after or (choices and (not total or known * total > current * choices)):
            raise ValueError(f"lower share or missing denominator for {key}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rows = collect()
    rendered = page(rows)
    if args.base:
        guard(counts(read(args.base)), counts(rendered))
    for path, data in ((PAGE, rendered), (GAPS, gaps(rows))):
        if args.check:
            if path.stat().st_size > 8 << 20 or path.read_bytes() != data.encode():
                raise SystemExit(f"out of date: {path.name}")
        else:
            path.write_bytes(data.encode())
