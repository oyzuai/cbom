"""Coverage and cryptographic evidence in a single-artifact scan."""


def read_report(bill):
    artifact = next(
        item for item in bill["components"]
        if item["type"] == "file" and item["bom-ref"].startswith("artifact:1:")
    )
    coverage = next(
        item["value"] for item in artifact["properties"] if item["name"] == "oyzu-cbom:coverage"
    )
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
        for place in item.get("evidence", {}).get("occurrences", []):
            occurrences.add((name, place.get("line"), place.get("symbol"), place.get("additionalContext")))
    return coverage, findings, occurrences


def coverage_reduced(before, after):
    rank = {"not-covered": 0, "partial": 1, "covered": 2}
    return rank[after] < rank[before]
