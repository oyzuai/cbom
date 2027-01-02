# oyzu-cbom 0.3.0 scorecard

On January 1, 2027 (UTC), we ran three Linux releases of oyzu-cbom on the same
ten finished products and 17 source projects as [the December comparison](comparison.md).
**0.3.0 found 73 of 76 product answers and 318 of 393 planted uses in source.**
That is six more product answers and 66 more planted uses than 0.2.0. We had seen
these inputs before and worked on some of the gaps. This measures progress on a
known test.

| Release | Product answers | Other names | Planted uses | Claims credited by Proofstein |
| --- | ---: | ---: | ---: | ---: |
| [0.3.0](https://github.com/oyzuai/cbom/releases/tag/v0.3.0) | 73/76 | 44 | 318/393 | 401/533 (75.2%) |
| [0.2.0](https://github.com/oyzuai/cbom/releases/tag/v0.2.0) | 67/76 | 42 | 252/393 | 336/453 (74.2%) |
| [0.1.0](https://github.com/oyzuai/cbom/releases/tag/v0.1.0) | 59/76 | 43 | 250/393 | 334/450 (74.2%) |

The 0.1.0 rerun matched both [original result sets](../comparison/found.json),
including each product's names and the source breakdown by language and kind of use.
The [data for this rerun](../comparison/0.3.0.json) include counts for each input,
missed plant IDs, partial reads, control files and measurements by trial.

## What changed

**Finished products.** Compared with 0.2.0, we gained BLAKE2 and scrypt in minisign,
ChaCha20 and Salsa20 in kdbxweb, and Salsa20 and scrypt in Aegis. All three misses
are in Dropbear. We found 9 of 12 there, missing Ed25519, RSA and X25519.

We count each [expected algorithm](../comparison/products.json) once per product.
The key checks selected uses against the source. The [name matcher](../comparison/compare.py)
is deliberately broad. For instance, “SHA-2” alone counts for both SHA-256 and
SHA-512. A match says nothing about a tool's ability to locate the use or recover
the key size. Other names can come from bundled libraries, certificates, gaps
in the key or mistakes. We haven't classified all 44. The two
[barcode false alarms](comparison.md#finished-products) in Aegis disappeared by
0.2.0. All three releases report **partial coverage** for all ten products.
A match on every expected name does not mean every file was read.

**Source.** Compared by project and plant ID, 0.3.0 kept every planted use detected
by either earlier release. Settings account for 44 of the 66 gains over 0.2.0.
Proofstein credited one of 19 wrapper cases. In that case we found the helper,
but missed the wrapper call itself.

| Kind of use | Planted | 0.1.0 | 0.2.0 | 0.3.0 |
| --- | ---: | ---: | ---: | ---: |
| Direct calls | 157 | 106 | 108 | 123 |
| Renamed imports | 29 | 24 | 24 | 28 |
| Wrappers | 19 | 1 | 1 | 1 |
| Settings | 118 | 70 | 70 | 114 |
| Unused dependencies | 20 | 0 | 0 | 3 |
| Keys and certificates | 50 | 49 | 49 | 49 |

[Proofstein's scorer](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/proofstein/scoring.py#L224-L287)
credits a compatible algorithm in the expected file or an accepted alternative.
It can credit a hybrid from its two parts. The line number does not affect
detection. A dependency component can score only for an unused dependency.
In the one credited [wrapper case](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/corpus/go/beacon-relay/internal/seal/seal.go#L31-L54),
all three releases report AES and AES-GCM on lines 35 and 39. The wrapper calls
the factory on line 54 of that file. The same reports count toward both the direct
and wrapper cases.

[Claim credit](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/proofstein/scoring.py#L177-L180)
counts matched pairs of component and file, divided by distinct claims of
component, file and line. It excludes dependency components. Proofstein charged none of the
three releases with a phantom algorithm or location. An uncredited claim can
still describe a real use. The corpus cannot establish a general false-positive rate.

Source scans reported partial coverage on 15 of 17 projects in 0.1.0 and 0.2.0,
and 13 in 0.3.0. Proofstein counted all 17 documents from 0.3.0, though its [1.7 family list](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/schemas/1.7/cryptography-defs.schema.json)
rejects `Falcon` in `ledger-svc` and `vaultkeeper`. Both documents passed
[`oyzu-cbom validate`](output.md#validate-a-cyclonedx-file-offline) with the
[family list shipped in 0.3.0](https://github.com/oyzuai/cbom/blob/v0.3.0/tests/schemas/cryptography-defs.schema.json#L275).

## Source locations

On January 2, 2027 (UTC), we ran an untimed, source-only replay of the 17 projects
on Linux using Rust 1.99.1 at [6b52e169](https://github.com/oyzuai/cbom/commit/6b52e1697c028ac4c99ab3d98a0f508e8544f073).
We built `target/debug/oyzu-cbom` with
`CARGO_PROFILE_DEV_OPT_LEVEL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --bin oyzu-cbom`.
Proofstein gave file credit to 318 of 393 plants in 0.3.0 and 322 of 393 in the
replay. Of the 323 planted direct calls, renamed imports, wrappers and settings,
256 of the 266 file matches in 0.3.0 and 261 of the 270 in the replay also had
exact line evidence. The other ten and nine, respectively, had compatible
findings on a different line in an accepted file.

| Kind of use | Planted | 0.3.0 file | 0.3.0 exact | 6b52e169 file | 6b52e169 exact |
| --- | ---: | ---: | ---: | ---: | ---: |
| Direct calls | 157 | 123 | 115 | 126 | 119 |
| Renamed imports | 29 | 28 | 28 | 28 | 28 |
| Wrappers | 19 | 1 | 0 | 1 | 0 |
| Settings | 118 | 114 | 113 | 115 | 114 |
| **Calls, imports, wrappers and settings** | **323** | **266** | **256** | **270** | **261** |
| Keys and certificates | 50 | 49 | — | 49 | — |
| Unused dependencies | 20 | 3 | — | 3 | — |

In each run, 49 key and certificate matches reported only the file, and three
matches were for unused dependencies. The one credited wrapper still had
compatible occurrences only on the factory's lines 35 and 39, with the planted
wrapper call on line 54. Flintlog's HMAC plant already had file credit from a
compatible SHA-256 finding on line 13. The replay also reports HMAC-SHA-256 at
the planted call on line 20, so it gains exact line evidence while retaining its
file credit. [Beacon Relay wrapper](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/corpus/go/beacon-relay/internal/seal/seal.go#L31-L54)
· [Flintlog digest](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/corpus/zig/flintlog/src/digest.zig#L13-L20)

We count a credited plant once when a compatible report occurrence resolves to
the same path and line as its primary site or an accepted alternative. Repeated
occurrences do not increase the count. In each run, three plants had exact
evidence only at an alternative and three had it at both. A split hybrid can
earn file credit from its two halves without an exact match for the full hybrid.
Neither run had such a case. Exact line evidence corroborates the reported
location. Algorithm parameters, runtime behavior and precision require other
evidence. Proofstein scored all 17 reports in both runs. Its pinned schema
rejected Falcon in `ledger-svc` and `vaultkeeper` in 0.3.0, and additionally in
`tinyattest` in the replay. [Check exact source lines](#check-exact-source-lines)

## Other tools, time and memory

OQS Scanner with its helpers came closest on source. Its 313 and our 318
overlap on 285 planted uses. We found 33 that OQS missed, OQS found 28 that
we missed and both missed 47. OQS found more unused dependencies (11 of 20)
than we did (3). On products qnsqy-cbom came closest, at 51 of 76. It had a
higher share of source claims credited and used less time and lower peak RSS
on the full 27-input pass. On the five repeated inputs, oyzu-cbom had the
shorter median time (0.633 s versus 1.080 s).

We ran the same 20 peers, including OQS both with and without helpers. The
[tool list](comparison.md#the-tools) gives versions and intended uses. Rows are
ordered by source detections. Several tools focus on finished programs or
keys alone.

**Claims** shows Proofstein's claim credit. **Unlisted** counts source components it
flags as [phantom algorithms](https://github.com/proofstein/proofstein/blob/1a2987c3fe881a9fe08981d1c25ed7af6f160ee0/proofstein/scoring.py#L378-L440)
because the algorithm family is absent from the answer key and applicable
exceptions. It excludes phantom locations, recorded separately in the data.
**Controls** counts negative inputs that produced a cryptographic asset.
A score of **0/10** means ten documents with no cryptographic assets.
It does not establish that every file was read. Only inputs with a document
count toward the accuracy denominators. A dash means there is no comparable
result.

<!-- RERUN -->
| Tool | Products | Source | Claims | Unlisted | Controls | Full (s) | Peak (MiB) | Five (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [oyzu-cbom 0.3.0](https://github.com/oyzuai/cbom) | 73/76 | 318/393 | 75.2% | 0 | 0/10 | 19.824 | 58.0 | 0.633 |
| [OQS + helpers](https://github.com/jimbo111/open-quantum-secure) | 34/76 | 313/393 | 57.0% | 64 | 6/10 | 99.440 | 308.4 | 14.671 |
| [qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom) | 51/76 | 221/393 | 82.2% | 0 | 0/10 | 8.300 | 40.6 | 1.080 |
| [pqproof](https://github.com/g1mn/pqproof) | 2/76 | 201/393 | 61.6% | 48 | 5/10 | 91.046 | 42.8 | 14.622 |
| [CryptoScan](https://github.com/csnp/cryptoscan) | 11/76 | 196/393 | 37.6% | 47 | 6/10 | 6.040 | 16.7 | 0.942 |
| [pqaudit](https://github.com/techwithshadab/pqaudit) | 8/76 | 185/393 | 83.1% | 0 | 0/10 | 24.044 | 60.6 | 3.861 |
| [Mondoo xgrep](https://www.npmjs.com/package/@mondoohq/xgrep) | 21/76 | 172/393 | 63.1% | 1 | 0/10 | 65.058 | 371.0 | 10.708 |
| [KVANT](https://github.com/ferlosec/kvant-scanner) | 7/76 | 116/393 | 78.4% | 1 | 1/10 | 32.722 | 72.3 | 4.281 |
| [SQAN](https://github.com/Quattro-Labs/sqan) | 0/76 | 114/393 | 44.3% | 4 | 3/10 | 1.439 | 12.4 | 0.223 |
| [cdxgen](https://github.com/cdxgen/cdxgen) | 7/76 | 100/393 | 58.7% | 0 | 0/10 | 382.762 | 522.8 | 55.775 |
| [OQS alone](https://github.com/jimbo111/open-quantum-secure) | 25/76 | 99/393 | 95.4% | 1 | 0/10 | 9.801 | 33.5 | 0.440 |
| [Gerion CBOM](https://github.com/gerion-appsec/gerion-cbom) | 6/76 | 93/393 | 75.3% | 0 | 0/10 | 29.684 | 60.8 | 4.667 |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | 7/76 | 74/393 | 79.9% | 9 | 0/10 | 214.965 | 484.0 | 32.158 |
| [ciphersift](https://github.com/SEG-UNIBE/ciphersift) | 4/76 | 58/393 | 60.4% | 0 | 0/10 | 49.930 | 167.1 | 9.152 |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) | 3/76 | 50/393 | 87.4% | 0 | 0/10 | 10.817 | 83.9 | 0.949 |
| [CBOM-Lens](https://github.com/OmniTrustILM/cbom-lens) | 4/76 | 49/393 | 88.0% | 0 | 0/10 | 43.331 | 339.5 | 26.017 |
| [pqscan](https://github.com/opsilux/pqscan) | 32/76 | 49/393 | 63.3% | 0 | 0/10 | 269.729 | 85.5 | 13.145 |
| [keylens cbom](https://github.com/keylens/cbom) | 4/17 | 40/393 | 19.7% | 2 | — | 4.060 | 16.1 | 0.239 |
| [qScan](https://github.com/quantakrypto/pqc-tools) | 3/76 | 40/393 | 27.5% | 6 | 0/10 | 247.458 | 297.8 | 1.563 |
| [Torvon](https://github.com/TorvonHQ/torvon) | 4/76 | 36/393 | 55.1% | 0 | 0/10 | 248.484 | 40.2 | 44.351 |
| [cbom-generator](https://github.com/CipherIQ/cbom-generator) | 0/76 | 31/393 | 63.3% | 0 | 0/10 | 2.979 | 32.8 | 0.142 |
| [PQCensus](https://github.com/XiantingWu/PQCensus) | 1/76 | — | — | — | 0/10 | 5.206 | 22.4 | 1.080 |
<!-- /RERUN -->

### What the numbers leave out

The 23 peer commands produced 834 documents in 851 first attempts, including
controls. All missing documents came from one tool. For every product with
a document, each peer's set of algorithm names matched December's results.

- **Keylens** [stops without writing a document](https://github.com/keylens/cbom/blob/8d75d87477a5a38ed43b37d8afa4e970fa4e3746/src/main.rs#L176-L179)
  when it finds no usage. This happened on seven products and all ten controls.
  Each time it said so and exited successfully. Its 4/17 covers only kdbxweb,
  pyzipper and filebrowser. Do not compare that fraction with a full run.
- **PQCensus** gives no source locations, so we excluded it from source scoring.
- **cbom-generator** used the listed cross-architecture command with the
  distribution resources installed. The Ubuntu YAML plugins did not load. We
  could not get a document with the explicit plugin flags. Its row covers
  the limited configuration. Proofstein rejected all 17 source documents
  from both this tool and Keylens against its schemas, but scored them.
- **[CryptoScan](https://github.com/csnp/cryptoscan/blob/v1.5.0/docs/ci.md#exit-code-control)**
  and **qScan** can exit 1 when they find something. We counted the documents
  they wrote on 15 and 18 such runs respectively across the 27 main inputs.
- **OQS** completed all seven helpers on the 27 main inputs. Its cdxgen helper
  failed on the Go variable-name control (`05-names`). The partial report still
  flagged that control. The assisted scan picked up one more unused Go
  dependency than in December and had 57% of claims credited, up from 35%.
  Both runs used OQS 2.2.1. We have not established why the results changed.
- **cdxgen** scored 100 planted uses, down from 113. It found 12 fewer in Go,
  two fewer in C++ and one more in JavaScript. With Go absent from its search
  path, cdxgen reported missing reachability evidence on both Go projects.
  In a separate check with Go 1.26.11 and cached modules, it scored **23/44**
  on Go instead of 11/44, matching December. It gained 14 planted uses and
  lost two unused dependencies. The table keeps the original timed pass.
  On the PHP project `parcel-desk`, Atom failed to collect evidence. cdxgen
  kept the cryptographic assets. We counted the partial report, which matched
  three of 25 planted uses, the same as in December.

### Reading the timings

For oyzu-cbom, scanning the files from the filebrowser container took 14.749 s
of the 19.824 s total and set the peak memory figure. The 17 source projects
together took 0.367 s.

We measured on x86-64 Linux with a quota of four CPUs and 16 GiB of memory.
These are observations on one shared machine. We serialized the scans, but
light background work continued. Hardware, filesystem caches and the work
each tool does affect both time and memory.

The **Full** column adds up elapsed times for the first timed pass over 17
programs and ten products, one command at a time. Peak RSS is the highest
resident memory reported for a single process in that pass. It does not add up the memory of
helpers running together. Timing includes startup and excludes sandbox setup,
downloads, extraction, controls and scoring. It covers all attempts, including
commands that produced no document. We did not clear the filesystem cache.
We had already scanned the inputs with oyzu-cbom. The components in all
its timed reports matched the first reports used for scoring. The peers
used the first timed reports for scoring.

The **Five** column is the median of three totals on five inputs. We used two
source programs (`gatehouse` and `ledger-svc`), two products (age and pyzipper)
and one negative control (`03-comments`).
We timed 0.3.0 and the peers. The earlier releases were runs for accuracy.

## Checks for false alarms

We also scanned ten small directories with no cryptographic operations. They
include a comment showing an API call, a label that looks like an algorithm,
and a method called `sha256` that only changes the case of a string. A directory
counts once if its report contains a `cryptographic-asset`. All three oyzu-cbom
versions flagged zero of ten. They marked the JSON color map as **not read**
and reported complete reads for the other nine. Silence on an unread input
doesn't show that the tool can distinguish real uses from lookalikes.

In a separate 0.3.0 check we put SHA3-256, SHA3-384 and SHA3-512 checksums
in CycloneDX and SPDX JSON inventories. The scanner read both and reported
no cryptographic assets. Adding a Python call to `hashlib.sha3_256` produced
only SHA3-256 at that call. It marked the XML and SPDX tag-value equivalents
as unread. See the [checksum tests](../tests/settings/sbom.rs).

## Repeat the measurement

Use Linux x86-64 and the [comparison prerequisites](comparison.md#do-it-again)
on a disposable machine. Use a checkout containing this page and its JSON
file. The script and manifests match the [measured commit](https://github.com/oyzuai/cbom/tree/7f96ad116d8be992f91eb379e73119e6aa8c935b/comparison).
We used Python 3.12.14, jsonschema 4.26.0 and referencing 0.37.0. Verify the
[release archive](../release/README.md#verify-a-download) and put its executable
first on `PATH`. The [data](../comparison/0.3.0.json) give each archive's SHA-256.
The original tools file still identifies 0.1.0. Check the version before scanning.

Run from the repository root. Copy the comparison files because `score` writes
`found.json` beside the script. Use a fresh folder for each release. Isolate scanners
from the network, credentials, other inputs and the answer keys. The commands
below assume you have provided the isolation. Never start the programs being
measured.

```sh
work=$(mktemp -d)
cp -R comparison "$work/"
run="$work/comparison/compare.py"
data="$work/data"
oyzu-cbom --version
# Use HTTPS for the Ubuntu package. The fetch step still checks its digest.
mkdir -p "$data/products/dropbear"
(cd "$data/products/dropbear" && curl -fsSLO https://archive.ubuntu.com/ubuntu/pool/universe/d/dropbear/dropbear-bin_2022.83-4_amd64.deb)
python3 "$run" fetch "$data"
python3 "$run" run "$data" oyzu-cbom
python3 "$run" score "$data"
```

The data file pins the comparison and Proofstein commits, product source revisions
and peer downloads. For the container, use the Linux amd64 manifest. We fetched
the pinned OCI index and verified each referenced digest before unpacking the
layers. We used HTTPS for the Ubuntu download and checked all product hashes
and source references with `fetch`.

For peers, pass the [command names](../comparison/tools.json) to `run` in
the same folder before `score`.
Include both `cbomkit` and `cbomkit-dir`, and both `sqan` and `sqan-iac`.
The scorer joins each pair's documents. Use a fresh writable input copy for
cdxgen. We ran offline in separate Linux namespaces, with no shared writable
cache. We set `CDXGEN_OFFLINE=true`, `npm_config_offline=true` and
`SYFT_CHECK_FOR_APP_UPDATE=false`. These details also affect reproduction.

- OQS used the [seven listed helpers](comparison.md#the-tools) on its search
  path, or none for the standalone row. We left out Semgrep. The helper
  `@cyclonedx/cdxgen` 10.10.7 ran without optional npm packages. Standalone
  `@cdxgen/cdxgen` 13.12.0 used `ATOM_CMD` pointing to its native Linux Atom.
  We used Node.js 24.22.3 and disabled npm install scripts. Standalone
  cdxgen had no external Go, Java, PHP, Python or C++ toolchain on `PATH`.
- For the separate Go check, run `go mod download` with Go 1.26.11 on copies
  of each project's `go.mod` and `go.sum` where present. Add Go to `PATH` and
  mount the resulting module cache read-only. Run the same cdxgen command
  offline on fresh copies of the original two projects with `GOPROXY=off`,
  `GOTOOLCHAIN=local` and `GOWORK=off`.
- We extracted CBOMkit-theia from its 1.3.0 Linux image. We built ciphersift
  with JDK 25.0.5 and kept dependency jars alongside its executable jar.
  We built Keylens in release mode. Its lockfile changed only the package's own
  version. We took pqscan and PQCensus from the source revisions in the data file.

Use the first run's output when it parses as JSON with `bomFormat` set to
`CycloneDX`, even if the exit status was nonzero or schema validation failed.
Check the documents in `$data/found` before using `$work/comparison/found.json`.
The scorer fills missing products with empty lists and can omit missing programs.
Keep missing documents separate and use only the answers for scored inputs.
Count one control flag per directory that reports at least one cryptographic asset,
even if several commands report it.
In the data file, `exceptions` records trial number and input for nonzero exits,
missing documents and helper errors.

### Check individual source misses

The comparison script keeps the totals. To see each plant ID and the
schema checks in `$work/details/results.json`, repeat its preparation step
and keep Proofstein's full report. Keep controls outside `$data/found`.

```sh
PYTHONPATH="$work/comparison" python3 - "$data" <<'PY'
import json, sys
from collections import defaultdict
from pathlib import Path
import compare

data = Path(sys.argv[1])
source = data / "source-documents"
source.mkdir()
groups = defaultdict(list)
for name, tool in compare.load("tools.json").items():
    for path in (data / "found").glob(f"*__{name}.json"):
        project = path.name.split("__")[0]
        if not project.startswith("product-"):
            groups[project, tool.get("part_of", name)].append(json.loads(path.read_bytes()))
for (project, tool), parts in groups.items():
    document = compare.join(parts)
    compare.split_line(document)
    (source / f"{project}__{tool}.json").write_text(json.dumps(document))
PY
python3 "$data/proofstein/score.py" --cboms "$data/source-documents" --out "$work/details"
```

### Check exact source lines

Use the normalized documents and Proofstein results from the previous step.
Run once per scanner build. This reads the file verdicts for layers 1–4 and
lists the credited plants without a compatible occurrence on an expected line.

```sh
PYTHONPATH="$data/proofstein" python3 -B - "$data/source-documents" "$work/details/results.json" <<'PY'
import json
import sys
from collections import Counter
from pathlib import Path

from proofstein.cbom import parse_cbom
from proofstein.matching import PathResolver, algorithms_compatible
from score import load_projects, project_file_index

documents, details = map(Path, sys.argv[1:])
results = [r for r in json.loads(details.read_bytes())["results"] if r["tool"] == "oyzu-cbom"]
assert len(results) == len({r["project"] for r in results}) == 17
projects = load_projects()
planted, credited, exact = Counter(), Counter(), Counter()
elsewhere = []
for result in results:
    project = projects[result["project"]]
    plants = {plant["id"]: plant for plant in project["assets"]}
    resolve = PathResolver(project_file_index(project)).resolve
    _, assets, error = parse_cbom((documents / result["source"]).read_bytes())
    assert error is None, error
    located = [(asset.names, {(resolve(o.file), o.line) for o in asset.occurrences if o.file})
               for asset in assets if not asset.is_dependency]
    for verdict in result["assets"]:
        layer = verdict["layer"]
        if layer not in (1, 2, 3, 4):
            continue
        planted[layer] += 1
        if not verdict["detected"]:
            continue
        credited[layer] += 1
        plant = plants[verdict["id"]]
        sites = {(s["file"], int(s["line"])) for s in [plant, *(plant.get("accept_locations") or [])]}
        if any(sites & places and any(algorithms_compatible(plant["algorithm"], n) for n in names)
               for names, places in located):
            exact[layer] += 1
        else:
            elsewhere.append((result["project"], plant["id"]))
assert sum(planted.values()) == 323
print("layer planted file exact")
for layer in range(1, 5):
    print(layer, planted[layer], credited[layer], exact[layer])
print("total", *(sum(count.values()) for count in (planted, credited, exact)))
print("project plant")
for project, plant_id in sorted(elsewhere):
    print(project, plant_id)
PY
```

### Time the commands and check the controls

To measure time, run the same commands serially. The `run` command above
is for accuracy and runs up to three processes at once. Start each process
in its target directory. Mount only that input, read-only except for cdxgen,
and give each command a fresh output directory. We allowed 900 seconds per
command and 128 MiB per peer output file. Use the source command for the
controls. Record the exit status, elapsed time from process launch to exit
(monotonic clock) and Linux `wait4` peak RSS in KiB. Keep the first document for scoring. Repeat
the five inputs above twice more. Sum the times of both commands when a tool
needs two. Use only the same five inputs for all three repeat totals.

To recreate the ten control directories in a fresh folder, run this from the
repository root and pass the same working directory as above.

```sh
python3 - "$work" <<'PY'
import json, sys
from pathlib import Path

cases = json.loads(Path("comparison/0.3.0.json").read_text())["controls"]
for name, case in cases.items():
    folder = Path(sys.argv[1], "controls", name)
    folder.mkdir(parents=True)
    (folder / case["filename"]).write_text(case["text"])
PY
```
