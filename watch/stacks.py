"""Measures a release: which names it has, and what TLS offers when nobody chose. All
of the release's own code runs in the box, and only text and bytes come out of it."""

import json
import os
import re
import tempfile
from pathlib import Path

import box
import hello

PROBES = Path(__file__).parent / "probes"


class Measured:
    """`given` is what we write, which the box can only read. `/work` in the box is the
    folder `work`, where nothing outside writes or follows a link."""

    def __init__(self, folder):
        self.given, self.work = folder / "given", folder / "work"
        self.given.mkdir()
        self.work.mkdir()
        # The names that were asked for, by the use that asks, and where the uses are.
        self.uses = {}
        self.files = []
        # Names that no use could be written for, and why.
        self.untried = {}
        # What TLS offers, by what was set, and the program that has it set.
        self.offers = {}
        self.programs = {}
        self.settings = []

    def give(self, name, text):
        path = self.given / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        return path

    def probe(self, name):
        """One of our own programs."""
        return self.give(name.replace("/", "-"), (PROBES / name).read_text())

    def ask(self, name, file, text):
        """Writes a file of its own for one name. `USE` is the name of the use in it."""
        use = f"use{len(self.uses) + 1}"
        self.uses[use] = name
        self.files.append(self.give(file.replace("USE", use), text.replace("USE", use)))

    def run(self, command, read=(), env=None, seconds=600):
        return box.run(command, self.work, [self.given, *read], env, seconds)

    def offered(self, command, read=(), env=None, settings=({},)):
        """What a client offers with each of the settings. None if it doesn't start."""
        program = self.give("hello.py", Path(hello.__file__).read_text())
        call = ["python3", "-I", program, json.dumps(list(settings)), *command]
        lines = self.run(call, read, env).split()
        if len(lines) != len(settings):
            raise box.Failed("a client wrote something between the answers")
        return [None if line == "nothing" else hello.read(bytes.fromhex(line)) for line in lines]


def first(offers):
    if offers[0] is None:
        raise box.Failed("the client that sets nothing didn't connect")
    return offers[0]


GO_MODULE = "module {name}\n\ngo {line}\n"


def go_settings(root):
    """The settings of Go's cryptography, with the values that each may have."""
    table = (root / "src/internal/godebugs/table.go").read_text()
    # Names of values are only in the code, between quotes and behind `case`.
    code = "".join(path.read_text() for path in sorted((root / "src/crypto/tls").glob("*.go"))
                   if not path.name.endswith("_test.go"))
    words = {word for line in re.findall(r"^\s*case (\".*\"):", code, re.M) for word in re.findall(r'"([a-z0-9]+)"', line)}
    found = {}
    for name, package in re.findall(r'Name: "(\w+)", Package: "(crypto[\w/]*)"', table):
        found[name] = ["0", "1", "2"] + (sorted(words) if package == "crypto/tls" else [])
    if "tlsmaxrsasize" not in found:
        raise box.Failed("the list of settings can't be read any more")
    found["fips140"] = ["on", "only"]
    return found


def go(root, version, found):
    line = re.match(r"1\.(\d+)", version)[0]
    env = {"PATH": f"{root}/bin:/usr/bin:/bin", "GOTOOLCHAIN": "local", "CGO_ENABLED": "0", "GOPROXY": "off",
           "GOCACHE": "/work/cache", "GOFLAGS": "-trimpath", "GOROOT": str(root)}

    def program(folder, source, older=line):
        found.give(f"{folder}/go.mod", GO_MODULE.format(name=folder, line=older))
        found.give(f"{folder}/main.go", source)
        found.run(["sh", "-c", 'cd "$0" && go build -o /work/' + folder + " .", found.given / folder], [root], env)
        return f"/work/{folder}"

    names = program("names", (PROBES / "go/names/main.go").read_text())
    made = json.loads(found.run([names, root, "/work/uses"], [root], env))
    found.uses, found.untried = made["uses"], made["untried"]
    build = 'cp "$0" uses/ && cd uses && mkdir made && go build -o made/ ./...'
    found.run(["sh", "-c", build, found.give("go.mod", GO_MODULE.format(name="uses", line=line))], [root], env, 900)
    found.files = [f"/work/uses/made/{path.name}" for path in (found.work / "uses/made").iterdir()]

    # Each is tried in the environment first, which takes no time.
    source = (PROBES / "go/tls/main.go").read_text()
    settings = go_settings(root)
    found.settings = sorted(settings)
    tried = [f"{name}={value}" for name, values in settings.items() for value in values]
    client = program("client", source)
    offers = found.offered([client], settings=[{}] + [{"GODEBUG": setting} for setting in tried])
    found.offers["nothing"], found.programs["nothing"] = first(offers), client
    build = []
    for setting, offer in zip(tried, offers[1:]):
        # None: the program takes no such value, and says so by ending.
        if offer and offer["groups"] != offers[0]["groups"]:
            build.append((setting, line, f"//go:debug {setting}\n"))
    # An older line in go.mod keeps what was the default at that time.
    minor = int(line.split(".")[1])
    build += [(f"go 1.{old} in go.mod", f"1.{old}", "") for old in range(minor - 4, minor)]
    for at, (label, older, directive) in enumerate(build):
        client = program(f"client{at}", source.replace("package main", f"{directive}package main", 1), older)
        found.programs[label] = client
        found.offers[label] = first(found.offered([client]))


# How each kind of thing is asked for. The kinds that aren't here have no algorithm.
JAVA = {
    "MessageDigest": "java.security", "Signature": "java.security", "KeyPairGenerator": "java.security",
    "KeyFactory": "java.security", "SecureRandom": "java.security", "AlgorithmParameters": "java.security",
    "AlgorithmParameterGenerator": "java.security", "Cipher": "javax.crypto", "Mac": "javax.crypto",
    "KeyGenerator": "javax.crypto", "KeyAgreement": "javax.crypto", "KEM": "javax.crypto",
    "KDF": "javax.crypto", "SecretKeyFactory": "javax.crypto", "SSLContext": "javax.net.ssl",
}
JAVA_OTHER = {
    "CertPathBuilder", "CertPathValidator", "CertStore", "CertificateFactory", "Configuration",
    "GssApiMechanism", "KeyInfoFactory", "KeyManagerFactory", "KeyStore", "Policy", "SaslClientFactory",
    "SaslServerFactory", "TerminalFactory", "TransformService", "TrustManagerFactory", "XMLSignatureFactory",
}


def java(root, version, found):
    env = {"PATH": f"{root}/bin:/usr/bin:/bin"}
    programs = [found.give(name, (PROBES / "java" / name).read_text()) for name in ("Names.java", "Client.java")]
    found.run(["javac", "-d", ".", *programs], [root], env)
    names = set()
    for line in found.run(["java", "Names"], [root], env).splitlines():
        kind, name, modes = line.removeprefix("name\t").split("\t")
        if kind in JAVA:
            names.add((kind, name))
            if "/" not in name:
                names.update((kind, f"{name}/{mode}/NoPadding") for mode in modes.split("|") if mode)
        elif kind not in JAVA_OTHER:
            found.untried[f"{kind}: {name}"] = "is a new kind of thing, which nothing here asks for yet"
    for kind, name in sorted(names):
        text = "public class USE {\n    public static Object ask() throws Exception {\n"
        text += f"        return {JAVA[kind]}.{kind}.getInstance({json.dumps(name)});\n    }}\n}}\n"
        found.ask(f"{kind}: {name}", "uses/USE.java", text)
    found.run(["sh", "-c", 'javac -d uses "$0"/*.java', found.given / "uses"], [root], env)
    found.files = [f"/work/uses/{path.stem}.class" for path in found.files]
    found.offers["nothing"] = first(found.offered(["java", "Client"], [root], env))
    # A class doesn't say which Java runs it, so that one's own words go with it.
    found.run(["sh", "-c", 'mkdir app && cp Client.class "$0" app', root / "release"], [root], env)
    found.programs["nothing"] = "/work/app"


def node(root, version, found):
    env = {"PATH": f"{root}/bin:/usr/bin:/bin"}
    program = found.probe("node/names.js")
    names = json.loads(found.run(["node", "--no-deprecation", "--no-warnings", program], [root], env))
    calls = [(f"crypto.{name}", f"crypto.{name}(a, b, c, d)") for name in names["crypto"]]
    calls += [(f"crypto.subtle.{name}", f"crypto.subtle.{name}(a, b, c, d)") for name in names["subtle"]]
    calls += [(f"tls.{name}", f"tls.{name}(a, b, c, d)") for name in names["tls"]]
    for kind, call in [("hashes", "createHash({})"), ("ciphers", "createCipheriv({}, a, b)"),
                       ("curves", "createECDH({})"), ("keys", "generateKeyPairSync({}, a)")]:
        calls += [(f"crypto.{call.format(name)}", f"crypto.{call.format(json.dumps(name))}") for name in names[kind]]
    for name, call in sorted(calls):
        text = 'const crypto = require("crypto");\nconst tls = require("tls");\n\n'
        text += f"module.exports = function USE(a, b, c, d) {{\n  return {call};\n}};\n"
        found.ask(name, "USE.js", text)
    client = found.probe("node/client.js")
    found.offers["nothing"] = first(found.offered(["node", client], [root], env))
    # A script doesn't say which Node.js runs it, so that one goes with it.
    found.run(["sh", "-c", 'mkdir app && cp "$0" "$1" app', client, root / "bin/node"], [root], env)
    found.programs["nothing"] = "/work/app"


def dotnet(root, version, found):
    # The last one: .NET 9 otherwise reserves a file that is larger than the box allows.
    env = {"DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1",
           "DOTNET_EnableWriteXorExecute": "0"}
    csc = next(root.glob("sdk/*/Roslyn/bincore/csc.dll"))
    parts = next(root.glob("packs/Microsoft.NETCore.App.Ref/*/ref/*"))
    runtime = next(root.glob("shared/Microsoft.NETCore.App/*")).name
    references = "".join(f'-r:"{path}"\n' for path in sorted(parts.glob("*.dll")))
    compiler = [root / "dotnet", csc, "-nologo", "-noconfig", "-nostdlib", f"@{found.give('all.rsp', references)}"]
    settings = found.give("runtime.json", json.dumps(
        {"runtimeOptions": {"framework": {"name": "Microsoft.NETCore.App", "version": runtime}}}))
    found.run([*compiler, "-nullable", "-out:names.dll", found.probe("dotnet/Names.cs")], [root], env)
    call = 'mkdir uses && exec "$0" exec --runtimeconfig "$1" names.dll uses'
    names = json.loads(found.run(["sh", "-c", call, root / "dotnet", settings], [root], env))
    found.uses, found.untried = names["uses"], names["untried"]
    each = 'ls uses/*.cs | xargs -P 4 -I {} "$@" -warn:0 -out:{}.dll {}'
    found.run(["sh", "-c", each, "sh", *compiler], [root], env)
    found.files = [f"/work/uses/{path.name}" for path in (found.work / "uses").glob("*.dll")]


OPENSSL_BUILD = """
cp -r "$0" source && cd source
./Configure --prefix="$1" --libdir=lib no-docs no-tests >/dev/null
make -s -j4 build_sw >/dev/null 2>&1
make -s DESTDIR=/work/to install_sw install_ssldirs >/dev/null 2>&1
cd .. && rm -rf source
"""


def openssl(root, version, found):
    made = root.parent.with_name(f"made-{root.parent.name}")
    if not made.exists():
        with tempfile.TemporaryDirectory(dir=made.parent) as folder:
            partly = Path(folder) / "made"
            partly.mkdir()
            box.run(["sh", "-ec", OPENSSL_BUILD, root, made], partly, [root], None, 1800)
            os.rename(partly, made)
    bin, lib = made / f"to{made}/bin", made / f"to{made}/lib"
    env = {"PATH": f"{bin}:/usr/bin:/bin", "LD_LIBRARY_PATH": str(lib), "OPENSSL_MODULES": str(lib / "ossl-modules"),
           "OPENSSL_CONF": str(made / f"to{made}/ssl/openssl.cnf")}

    def listed(*what):
        return found.run(["openssl", "list", *what], [made], env)

    calls = [f"openssl {name}" for name in listed("-1", "-commands").split()]
    for kind, call in [("digest", "dgst -{} file"), ("cipher", "enc -{} -in file"), ("mac", "mac -macopt hexkey:00 -in file {}"),
                       ("kdf", "kdf -keylen 32 {}"), ("public-key", "genpkey -algorithm {}")]:
        names = openssl_names(listed(f"-{kind}-algorithms"))
        if not names:
            raise box.Failed(f"the list of each {kind} can't be read any more")
        calls += [f"openssl {call.format(name)}" for name in names]
    calls += [f"openssl s_client -connect host:443 -groups {name}" for name in listed("-tls-groups").strip().split(":")]
    for call in sorted(set(calls)):
        found.ask(call, "USE.sh", f"#!/bin/sh\n{call}\n")
    client = found.probe("openssl/client.sh")
    found.offers["nothing"], found.programs["nothing"] = first(found.offered(["sh", client], [made], env)), client


def openssl_names(text):
    """The first name that isn't a number of each algorithm, in one of its two ways to
    list them: `{ 2.16.840.1, SHA2-256, SHA256 } @ default` and `Name: RSA`."""
    names = set()
    for line in text.splitlines():
        if inside := re.search(r"\{ (.*) \}|^\s+(\S+) @ ", line):
            words = (inside[1] or inside[2]).split(", ")
            names.update(word for word in words if re.fullmatch(r"[A-Za-z][\w./-]*", word))
    return sorted(names)


ALL = {"go": go, "java": java, "node": node, "dotnet": dotnet, "openssl": openssl}


def measure(library, root, version, folder):
    found = Measured(folder)
    ALL[library](root, version, found)
    # Where it was unpacked says nothing about the release.
    found.untried = {name: why.replace(f"{root}/", "") for name, why in found.untried.items()}
    if not found.uses:
        raise box.Failed("no names were found")
    return found
