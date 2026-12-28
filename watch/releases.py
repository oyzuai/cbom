"""Which releases there are, and fetching one. Every file is held against the
checksum that its publisher gives for it. That shows that it arrived whole, and not
who made it: the checksum comes from the same place, and signatures aren't checked."""

import hashlib
import json
import re
import subprocess
import tarfile
import urllib.request
from pathlib import Path

MOST = 1 << 30
VERSION = re.compile(r"\d+(\.\d+){0,4}([a-z+.-]*\d*){0,2}")


class OnlyHttps(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, url):
        if not url.startswith("https://"):
            raise ValueError(f"led away from https: {url}")
        return super().redirect_request(request, file, code, message, headers, url)


def fetch(url, most=64 << 20):
    if not url.startswith("https://"):
        raise ValueError(f"not https: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "release-watch"})
    with urllib.request.build_opener(OnlyHttps).open(request, timeout=60) as answer:
        data = answer.read(most + 1)
    if len(data) > most:
        raise ValueError(f"larger than expected: {url}")
    return data


def tags(repository, pattern):
    """The tags of a repository that fit, without the pattern's own parts."""
    call = ["git", "ls-remote", "--tags", "--refs", f"https://github.com/{repository}"]
    listed = subprocess.run(call, check=True, capture_output=True, text=True, timeout=120).stdout
    names = (line.rpartition("refs/tags/")[2] for line in listed.splitlines())
    return [found[1] for found in map(re.compile(pattern).fullmatch, names) if found]


def key(version):
    """Sorts versions, with release candidates before what they lead to."""
    version, _, build = version.partition("+")
    numbers, rest = re.match(r"([\d.]*\d)(.*)", version).groups()
    # The texts and numbers in it take turns, so two of them can be compared.
    rest = [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", rest)]
    return [int(part) for part in numbers.split(".")], rest == [""], rest, int(build or 0)


def line(version, parts):
    return ".".join(re.match(r"[\d.]*\d", version)[0].split(".")[:parts])


def newest(versions, settings):
    """The newest version of each line that is watched, and of the next line its
    release candidate if there is nothing else yet."""
    lines = {}
    for version in versions:
        if not VERSION.fullmatch(version):
            continue
        name = line(version, settings["lines"])
        if name not in lines or key(version) > key(lines[name]):
            lines[name] = version
    order = sorted(lines, key=lambda name: [int(part) for part in name.split(".")], reverse=True)
    if "only" in settings:
        order = [name for name in order if name in settings["only"]]
    return [lines[name] for name in order[: settings.get("keep", len(order))]]


def go():
    every = json.loads(fetch("https://go.dev/dl/?mode=json&include=all"))
    return [release["version"].removeprefix("go") for release in every]


def java(only):
    return [
        version
        for major in only
        for version in tags(f"adoptium/temurin{major}-binaries", rf"jdk-({major}[\d.]*\+\d+)")
    ]


def node():
    # Its nightly builds and alphas come almost daily, and are left out.
    every = json.loads(fetch("https://nodejs.org/dist/index.json"))
    names = (release["version"].removeprefix("v") for release in every)
    return [name for name in names if re.fullmatch(r"\d+\.\d+\.\d+(-rc\.\d+)?", name)]


DOTNET = "https://builds.dotnet.microsoft.com/dotnet/release-metadata"


def dotnet():
    every = json.loads(fetch(f"{DOTNET}/releases-index.json"))
    return [line["latest-release"] for line in every["releases-index"]]


def openssl():
    return tags("openssl/openssl", r"openssl-(\d[\w.-]*)")


DEFAULT_SOURCES = {
    "golang.org/x/crypto": ("golang/crypto", r"(v\d+\.\d+\.\d+)"),
    "OpenSSH": ("openssh/openssh-portable", r"V_(\d+_\d+_P\d+)"),
    "rustls": ("rustls/rustls", r"v/(\d+\.\d+\.\d+)"),
}


def unverified_default(library, known):
    """The latest release with no verified default. This only looks at tags."""
    repository, pattern = DEFAULT_SOURCES[library]
    versions = tags(repository, pattern)
    if library == "OpenSSH":
        versions = [version.lower().replace("_p", "p").replace("_", ".")
                    for version in versions]
    latest = max(versions, key=lambda version: key(version.removeprefix("v")), default=None)
    return None if default_checked(known, latest) else latest


def default_checked(known, version, java=False):
    if version is None:
        return False
    if java:
        version = version.split("+", 1)[0]
    if isinstance(known, list):
        return any(version in row["versions"] for row in known)
    return version in known


def listed(library, settings):
    found = java(settings["only"]) if library == "java" else globals()[library]()
    versions = newest(found, settings)
    if not versions:
        raise ValueError(f"no release of {library} was found")
    return versions


def source(library, version):
    """Where a release is, and its checksum."""
    if library == "go":
        name = f"go{version}.linux-amd64.tar.gz"
        every = json.loads(fetch("https://go.dev/dl/?mode=json&include=all"))
        files = (file for release in every for file in release["files"])
        digest = next(file["sha256"] for file in files if file["filename"] == name)
        return f"https://dl.google.com/go/{name}", "sha256", digest
    if library == "java":
        major = line(version, 1)
        name = f"OpenJDK{major}U-jdk_x64_linux_hotspot_{version.replace('+', '_')}.tar.gz"
        tag = version.replace("+", "%2B")
        url = f"https://github.com/adoptium/temurin{major}-binaries/releases/download/jdk-{tag}/{name}"
        return url, "sha256", fetch(f"{url}.sha256.txt").split()[0].decode()
    if library == "node":
        name = f"node-v{version}-linux-x64.tar.gz"
        folder = f"https://nodejs.org/dist/v{version}"
        sums = dict(reversed(line.split()) for line in fetch(f"{folder}/SHASUMS256.txt").decode().splitlines())
        return f"{folder}/{name}", "sha256", sums[name]
    if library == "dotnet":
        every = json.loads(fetch(f"{DOTNET}/{line(version, 2)}/releases.json"))
        release = next(one for one in every["releases"] if one["release-version"] == version)
        file = next(one for one in release["sdk"]["files"] if one["name"] == "dotnet-sdk-linux-x64.tar.gz")
        return file["url"], "sha512", file["hash"]
    if library == "openssl":
        name = f"openssl-{version}.tar.gz"
        url = f"https://github.com/openssl/openssl/releases/download/openssl-{version}/{name}"
        return url, "sha256", fetch(f"{url}.sha256").split()[0].decode()
    raise ValueError(f"{library} can't be fetched")


def unpacked(library, version, cache):
    """The folder with a release in it."""
    folder = Path(cache) / f"{library}-{version}"
    done = folder / ".done"
    if not done.exists():
        url, kind, digest = source(library, version)
        data = fetch(url, MOST)
        if hashlib.new(kind, data).hexdigest() != digest.lower():
            raise ValueError(f"the checksum of {url} is wrong")
        folder.mkdir(parents=True, exist_ok=True)
        packed = folder / "packed"
        packed.write_bytes(data)
        with tarfile.open(packed) as archive:
            archive.extractall(folder, filter="data")
        packed.unlink()
        done.touch()
    inner = [path for path in folder.iterdir() if path.is_dir()]
    return inner[0] if len(inner) == 1 else folder
