#!/usr/bin/env python3
"""Lets many tools look for the cryptography in the same finished products and test
programs, and writes what each one found into docs/comparison.md.

    compare.py fetch FOLDER         downloads the products and test programs, and checks the answers
    compare.py run FOLDER TOOL...   lets tools of tools.json look at them all
    compare.py score FOLDER         counts what they found, and keeps it in found.json
    compare.py write [--check]      writes the tables of docs/comparison.md

products.json says what is really in each product: for each algorithm, a file of its
source and a text in it that anyone can look up. `fetch` stops if one of them isn't
there. The test programs and their scorer are Proofstein's, not ours.

`fetch` needs git, dpkg-deb and crane, `run` needs the tools themselves (tools.json says
which release), and `score` needs what Proofstein's requirements.txt lists.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAGE = HERE.parent / "docs" / "comparison.md"
FOUND = HERE / "found.json"
PROOFSTEIN = "https://github.com/proofstein/proofstein"
PROOFSTEIN_COMMIT = "1a2987c3fe881a9fe08981d1c25ed7af6f160ee0"

# How a tool may write each algorithm. The patterns are wide on purpose, so that nobody
# loses a point over spelling. A name that says no more than SHA-2 counts for SHA-256 and
# SHA-512, and one that says no more than EC or P-256 for ECDH and ECDSA.
SPELLED = {
    "AES": r"(?<!rs)aes|rijndael",
    "Argon2": r"argon2",
    "BLAKE2": r"blake2",
    "ChaCha20": r"chacha",
    "DH": r"(?<![a-z])dhe?(?![a-z])|diffie|ffdh|modp",
    "ECDH": r"ecdh|\becc?\b|p-?256|secp256r1",
    "ECDSA": r"ecdsa|\becc?\b|p-?(256|384|521)\b|secp",
    "Ed25519": r"ed-?25519|eddsa",
    "HKDF": r"hkdf",
    "HMAC": r"hmac",
    "MD5": r"md-?5",
    "ML-KEM": r"ml-?kem|kyber",
    "PBKDF2": r"pbkdf",
    "Poly1305": r"poly-?1305",
    "RSA": r"rsa|pkcs#?1",
    "SHA-1": r"sha-?1(?!\d)|hmac-?sha$",
    "SHA-256": r"sha-?256|sha-?2(?!\d)",
    "SHA-512": r"sha-?512|sha-?2(?!\d)",
    "Salsa20": r"salsa",
    "TLS": r"\btls|ssl",
    "X25519": r"x-?25519|curve-?25519|xdh",
    "bcrypt": r"bcrypt",
    "scrypt": r"scrypt",
}


def load(name):
    return json.loads((HERE / name).read_text())


# fetch


def download(url, sha256, folder):
    path = folder / url.removesuffix("/download").rsplit("/", 1)[1].replace("%20", " ")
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
    if path.suffix == ".deb":
        subprocess.run(["dpkg-deb", "-x", path, folder], check=True)
    elif path.suffix in (".zip", ".whl"):
        with zipfile.ZipFile(path) as archive:
            archive.extractall(folder)
    else:
        with tarfile.open(path) as archive:
            archive.extractall(folder, filter="data")


def clone(url, revision, folder):
    if folder.exists():
        return
    folder.mkdir(parents=True)
    for command in (["init", "-q"], ["fetch", "-q", "--depth", "1", url, revision], ["checkout", "-q", "FETCH_HEAD"]):
        subprocess.run(["git", *command], cwd=folder, check=True)


def image(reference, folder):
    """An image as an OCI layout, and its files as a container would see them."""
    if not (folder / "layout").exists():
        subprocess.run(["crane", "pull", "--platform", "linux/amd64", "--format", "oci", reference, folder / "layout"], check=True)
    blobs = folder / "layout" / "blobs"
    blob = lambda about: blobs / about["digest"].replace(":", "/")
    index = json.loads((folder / "layout" / "index.json").read_text())
    layers = json.loads(blob(index["manifests"][0]).read_text())["layers"]
    if not (folder / "files").exists():
        for layer in layers:
            with tarfile.open(blob(layer)) as archive:
                archive.extractall(folder / "files", filter="tar")


def fetch(to):
    clone(PROOFSTEIN, PROOFSTEIN_COMMIT, to / "proofstein")
    for name, product in load("products.json").items():
        folder = to / "products" / name
        folder.mkdir(parents=True, exist_ok=True)
        source = to / "sources" / name
        if "image" in product:
            image(product["image"], folder)
        else:
            path = download(product["url"], product["sha256"], folder)
            if not (folder / "files").exists():
                (folder / "files").mkdir()
                # As it lies on a disk once installed. A jar and an app stay in one piece.
                if path.suffix in (".jar", ".apk"):
                    shutil.copy(path, folder / "files")
                else:
                    unpack(path, folder / "files")
        if "git" in product["source"]:
            clone(product["source"]["git"], product["source"]["tag"], source)
        elif not source.exists():
            source.mkdir(parents=True)
            unpack(download(**product["source"], folder=folder), source)
        for algorithm, (file, text) in product["answers"].items():
            if text not in (source / file).read_text(errors="replace"):
                sys.exit(f"{name}: {source / file} doesn't have the text for {algorithm}")
        print(f"{name}: {len(product['answers'])} answers")


# run


def look(name, tool, target, output, command):
    """Starts one tool in the folder that it looks at. {in} is that folder, {out} the
    document to write and {tmp} an empty folder."""
    output.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as empty:
        fill = lambda text: text.replace("{in}", str(target)).replace("{out}", str(output)).replace("{tmp}", empty)
        environment = dict(os.environ, **{key: fill(value) for key, value in tool.get("environment", {}).items()})
        if "config" in tool:
            Path(empty, "config.yaml").write_text(fill(tool["config"]))
        done = subprocess.run([fill(part) for part in command], cwd=target, env=environment, capture_output=True, timeout=900)
        if tool.get("prints"):
            # Some print a greeting before the document.
            output.write_bytes(done.stdout[max(done.stdout.find(b"{"), 0):])
        elif "writes" in tool:
            for path in sorted(Path(empty).glob(tool["writes"]))[:1]:
                shutil.copy(path, output)
    try:
        json.loads(output.read_text())
    except (OSError, ValueError):
        output.unlink(missing_ok=True)
        print(f"{name}, {target}: no document (exit {done.returncode})")


def run(to, tools):
    about = load("tools.json")
    programs = to / "programs"
    if not programs.exists():
        # A copy, so that no tool can see the answers next to the programs.
        shutil.copytree(to / "proofstein" / "corpus", programs)
    (to / "found").mkdir(exist_ok=True)
    jobs = []
    for name in tools:
        tool = about[name]
        for program in sorted(programs.glob("*/*/")):
            jobs.append((name, tool, program.resolve(), (to / "found" / f"{program.name}__{name}.json").resolve(), tool["command"]))
        for product, what in load("products.json").items():
            whole = "image" in what and "image_command" in tool
            folder = to / "products" / product / ("layout" if whole else "files")
            command = tool["image_command"] if whole else tool.get("product_command", tool["command"])
            jobs.append((name, tool, folder.resolve(), (to / "found" / f"product-{product}__{name}.json").resolve(), command))
    with ThreadPoolExecutor(3) as pool:
        list(pool.map(lambda job: look(*job), jobs))


# score


def algorithms(document):
    """The algorithms that a CycloneDX document names, spelled our way."""
    found = set()
    for part in document.get("components") or []:
        about = part.get("cryptoProperties") or {}
        if part.get("type") != "cryptographic-asset" or about.get("assetType") == "certificate":
            continue
        more = about.get("algorithmProperties") or {}
        fields = ("algorithmFamily", "parameterSetIdentifier", "ellipticCurve", "curve")
        text = " ".join(str(one) for one in [part.get("name"), *(more.get(field, "") for field in fields)]).lower()
        # What is said exactly wins over the family next to it: SHA-224 of the family SHA-2
        # is not SHA-512, and ECDH on P-256 is not ECDSA.
        if re.search(r"sha-?(224|256|384|512)", text):
            text = re.sub(r"sha-?2(?!\d)", " ", text)
        if re.search(r"ecdh|ecdsa", text):
            text = re.sub(r"\becc?\b|p-?(256|384|521)\b|secp\w*", " ", text)
        found.update(name for name, pattern in SPELLED.items() if re.search(pattern, text))
    return found


def split_line(document):
    """Moves the line out of a place such as `src/a.c:12`, where Proofstein's scorer
    doesn't look for it. Without this, a tool that writes places so gets nothing."""
    for part in document.get("components") or []:
        for place in (part.get("evidence") or {}).get("occurrences") or []:
            both = re.fullmatch(r"(.*):(\d+)", str(place.get("location", "")))
            if both and "line" not in place:
                place["location"], place["line"] = both[1], int(both[2])


def join(documents):
    """One document of the several that a tool with more than one command writes."""
    first, *others = documents
    for at, other in enumerate(others):
        text = json.dumps(other.get("components") or [])
        names = {part["bom-ref"] for part in other.get("components") or [] if "bom-ref" in part}
        for name in sorted(names, key=len, reverse=True):
            text = text.replace(json.dumps(name), json.dumps(f"{at}-{name}"))
        first["components"] = (first.get("components") or []) + json.loads(text)
        first.pop("dependencies", None)
    return first


def score(to):
    tools = load("tools.json")
    products = load("products.json")
    # Commands of one tool are counted together, under the name of the first.
    whole = {}
    for name, tool in tools.items():
        whole.setdefault(tool.get("part_of", name), []).append(name)
    found = {"products": {}, "programs": {}}
    with tempfile.TemporaryDirectory() as empty:
        for name, parts in whole.items():
            documents = {}
            for part in parts:
                for path in (to / "found").glob(f"*__{part}.json"):
                    documents.setdefault(path.name.split("__")[0], []).append(json.loads(path.read_text()))
            for target, several in documents.items():
                document = join(several)
                if target.startswith("product-"):
                    found["products"].setdefault(name, {})[target[8:]] = sorted(algorithms(document))
                else:
                    split_line(document)
                    Path(empty, f"{target}__{name}.json").write_text(json.dumps(document))
            for product in products:
                found["products"].setdefault(name, {}).setdefault(product, [])
        subprocess.run(
            [sys.executable, "score.py", "--cboms", empty, "--out", f"{empty}/out", "--quiet"],
            cwd=to / "proofstein", check=True,
        )
        results = json.loads(Path(empty, "out", "results.json").read_text())
    for name, result in results["tools"].items():
        language, nowhere = {}, 0
        for one in results["results"]:
            if one["tool"] == name:
                pair = language.setdefault(one["language"], [0, 0])
                pair[0] += one["detected"]
                pair[1] += one["total"]
                nowhere += one["phantom_algorithm"]
        found["programs"][name] = {
            "found": result["detected"], "of": result["total"],
            "nowhere": nowhere,
            "claims_right": round(result["claim_precision"] * 100) if result.get("claim_precision") is not None else None,
            "language": language,
            "layer": {f"L{at}": [group["detected"], group["total"]] for at, group in result["by_layer"].items()},
        }
    FOUND.write_text(json.dumps(found, indent=1, sort_keys=True) + "\n")


# write


def table(lines):
    head, *rest = lines
    marks = ["---", *["---:"] * (len(head) - 1)]
    return "\n".join("| " + " | ".join(map(str, line)) + " |" for line in [head, marks, *rest])


def page(text):
    tools, products, found = load("tools.json"), load("products.json"), load("found.json")
    title = lambda name: f"[{tools[name]['title']}]({tools[name]['link']})"
    share = lambda pair: f"{100 * pair[0] / pair[1]:.0f}%"

    def right(name, product):
        return [one for one in products[product]["answers"] if one in found["products"][name][product]]

    programs = {name: one for name, one in found["programs"].items() if not tools[name].get("no_places")}
    ranked = sorted(programs, key=lambda name: (-programs[name]["found"], name))
    first = programs[ranked[0]]
    layers = {
        "L1": "Direct calls", "L2": "Renamed imports", "L3": "Wrappers",
        "L4": "Settings", "L5": "Unused dependencies", "L6": "Keys and certificates",
    }
    languages = {
        "c": "C", "cpp": "C++", "csharp": "C#", "go": "Go", "java": "Java", "javascript": "JS", "kotlin": "Kotlin",
        "php": "PHP", "python": "Python", "ruby": "Ruby", "rust": "Rust", "zig": "Zig",
    }
    overall = [["Tool", f"Found, of {first['of']}", "Share", "Reports with a match", "Reports of an algorithm that isn't on the test's list"]]
    by_layer = [["Tool", *layers.values()], ["*Really there*", *(first["layer"][one][1] for one in layers)]]
    by_language = [["Tool", *languages.values()], ["*Really there*", *(first["language"][one][1] for one in languages)]]
    for name in ranked:
        one = programs[name]
        overall.append([title(name), one["found"], share([one["found"], one["of"]]), f"{one['claims_right']}%", one["nowhere"]])
        by_layer.append([title(name), *(share(one["layer"][layer]) for layer in layers)])
        by_language.append([title(name), *(share(one["language"][language]) for language in languages)])

    built = [["Tool", *products, "All", "Other names"]]
    there = [len(product["answers"]) for product in products.values()]
    built.append(["*Really there*", *there, sum(there), ""])
    lines = []
    for name in found["products"]:
        some = [len(right(name, product)) for product in products]
        lines.append((-sum(some), name, some))
    for total, name, some in sorted(lines):
        # What a tool names besides the answers: from a library inside, or wrong.
        others = sum(len(set(found["products"][name][product]) - set(what["answers"])) for product, what in products.items())
        built.append([title(name), *some, f"**{-total}**", others])
    misses = []
    for product, what in products.items():
        ours = [one for one in what["answers"] if one not in right("oyzu-cbom", product)]
        misses.append(f"- {product}: " + (", ".join(ours) if ours else "nothing"))
    parts = {
        "PROGRAMS": table(overall), "LAYERS": table(by_layer), "LANGUAGES": table(by_language),
        "PRODUCTS": table(built), "MISSES": "\n".join(misses),
        "WHAT": "\n".join(f"- **{name}** {what['version']}: {what['about']}" for name, what in products.items()),
        "TOOLS": "\n".join(
            f"- {title(name)} {tool['version']} ({tool['licence']}). {tool['how']}"
            for name, tool in tools.items() if "part_of" not in tool
        ),
    }
    for name, part in parts.items():
        text, times = re.subn(
            rf"(<!-- {name} -->\n).*?(<!-- /{name} -->)", lambda at: f"{at[1]}{part}\n{at[2]}", text, flags=re.DOTALL)
        if times != 1:
            sys.exit(f"docs/comparison.md needs one place for {name}")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    todo = parser.add_subparsers(dest="todo", required=True)
    for name in ("fetch", "run", "score"):
        one = todo.add_parser(name)
        one.add_argument("folder", type=Path)
        if name == "run":
            one.add_argument("tools", nargs="+")
    one = todo.add_parser("write")
    one.add_argument("--check", action="store_true", help="only say if docs/comparison.md is out of date")
    args = parser.parse_args()
    if args.todo == "fetch":
        fetch(args.folder)
    elif args.todo == "run":
        run(args.folder, args.tools)
    elif args.todo == "score":
        score(args.folder)
    else:
        text = PAGE.read_text()
        if not args.check:
            PAGE.write_text(page(text))
        elif text != page(text):
            sys.exit("docs/comparison.md is out of date: run compare.py write")


if __name__ == "__main__":
    main()
