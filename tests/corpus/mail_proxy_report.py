"""Coverage and cryptographic evidence in a single-artifact scan."""


import re
from hashlib import sha256


def validate_caddy_fixtures(names):
    # Sorted filenames in caddytest/integration/caddyfile_adapt at Caddy v2.11.4.
    expected = "4113e426b4407e04449cc333ae486aec4104e52c37b5043204d590b11bfe0df6"
    names = sorted(names)
    if len(names) != 221 or sha256("\n".join(names).encode("utf-8")).hexdigest() != expected:
        raise ValueError("Caddy archive does not contain the v2.11.4 adapter fixture set")


def caddyfile_input(fixture):
    parts = re.split(rb"^----------[ \t]*\r?$", fixture, maxsplit=2, flags=re.MULTILINE)
    if len(parts) != 2:
        raise ValueError("expected exactly one Caddyfile adapter separator")
    return parts[0]


def read_report(bill):
    artifact = next(
        item for item in bill["components"]
        if item["type"] == "file" and item["bom-ref"].startswith("artifact:1:")
    )
    properties = artifact["properties"]
    coverage = next(item["value"] for item in properties if item["name"] == "oyzu-cbom:coverage")
    unread = [item["value"] for item in properties if item["name"] == "oyzu-cbom:not-read"]
    findings = set()
    occurrences = set()
    for item in bill.get("components", []):
        if item["type"] != "cryptographic-asset":
            continue
        name = item["name"]
        findings.add((name, "asset", item["cryptoProperties"]["assetType"]))
        for p in item.get("properties", []):
            if p["name"] in {"oyzu-cbom:version-allowed", "oyzu-cbom:group-allowed", "oyzu-cbom:certificate-check"}:
                findings.add((name, p["name"], p["value"]))
        for suite in item["cryptoProperties"].get("protocolProperties", {}).get("cipherSuites", []):
            if "name" in suite:
                findings.add((name, "suite", suite["name"]))
            findings.update((name, "group", group) for group in suite.get("tlsGroups", []))
        for place in item.get("evidence", {}).get("occurrences", []):
            occurrences.add((name, place.get("line"), place.get("symbol"), place.get("additionalContext")))
    return coverage, findings, occurrences, unread


def coverage_reduced(before, after):
    rank = {"not-covered": 0, "partial": 1, "covered": 2}
    return rank[after] < rank[before]


def unread_locations(filename, reasons):
    # A grouped reason exposes its representative location.
    located = re.compile(
        rf"^(?:\d+ times, such as in )?{re.escape(filename)}"
        r"(?::(\d+))?(?: \((.*?)\))?: "
    )
    locations = set()
    for reason in reasons:
        match = located.match(reason)
        if match:
            locations.add((int(match[1] or 0), match[2] or ""))
        else:
            locations.add((0, reason))
    return locations


def missing_unread_locations(filename, before, after, allowed=()):
    return unread_locations(filename, before).difference(unread_locations(filename, after), allowed)
