#!/usr/bin/env bash
# On Linux with the repository's Rust toolchain, curl, dpkg-deb and Python 3:
# bash tests/corpus/mail-proxy-real.sh [base-commit]
set -euo pipefail

root=$(git rev-parse --show-toplevel)
base=${1:-a68351e77122e8008b8f8e9ec8e00758b5d311ff}
mkdir -p "$root/.oyzu"
work=$(mktemp -d "$root/.oyzu/mail-proxy-comparison.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
mkdir "$work/base"
git -C "$root" archive "$base" | tar -x -C "$work/base"
export CARGO_TARGET_DIR="$work/target"
(cd "$work/base" && cargo build --locked -j 4 --bin oyzu-cbom)
cp "$CARGO_TARGET_DIR/debug/oyzu-cbom" "$work/before"
(cd "$root" && cargo build --locked -j 4 --bin oyzu-cbom)

if [[ -n ${MAIL_PROXY_INPUTS:-} ]]; then
    cp -- "$MAIL_PROXY_INPUTS/"{postfix.deb,stunnel.tar.gz,caddy.tar.gz} "$work/"
else
    curl -fsSL https://archive.ubuntu.com/ubuntu/pool/main/p/postfix/postfix_3.11.7-1ubuntu3_amd64.deb -o "$work/postfix.deb"
    curl -fsSL https://codeload.github.com/mtrojnar/stunnel/tar.gz/refs/tags/stunnel-5.77 -o "$work/stunnel.tar.gz"
    curl -fsSL https://codeload.github.com/caddyserver/caddy/tar.gz/refs/tags/v2.11.4 -o "$work/caddy.tar.gz"
fi

python3 -B - "$root/tests/corpus" "$work" "$CARGO_TARGET_DIR/debug/oyzu-cbom" <<'PY'
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tarfile

sys.path.insert(0, sys.argv[1])
from mail_proxy_report import (
    caddyfile_input,
    coverage_reduced,
    missing_unread_locations,
    read_report,
    validate_caddy_fixtures,
)

work, after = map(Path, sys.argv[2:])
before = work / "before"


def save(folder, name, data):
    path = work / folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


package = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", work / "postfix.deb"])
with tarfile.open(fileobj=BytesIO(package)) as deb:
    default = deb.extractfile("./usr/share/postfix/main.cf.debian").read()
    tls = deb.extractfile("./usr/share/postfix/main.cf.tls").read()
    main = save("postfix", "main.cf", default + tls)
    inputs = [main, save("postfix", "main.cf.tls", tls)]
    for name in ["main.cf.proto", "master.cf.proto"]:
        inputs.append(save("postfix", name, deb.extractfile(f"./etc/postfix/{name}").read()))

with tarfile.open(work / "stunnel.tar.gz") as source:
    prefix = "stunnel-stunnel-5.77/tools/"
    for member, name in [("stunnel.conf", "stunnel.conf"), ("stunnel.conf-sample.in", "stunnel-sample.conf")]:
        inputs.append(save("stunnel", name, source.extractfile(prefix + member).read()))

with tarfile.open(work / "caddy.tar.gz") as source:
    adapter = "caddy-2.11.4/caddytest/integration/caddyfile_adapt/"
    fixtures = [
        member for member in source
        if member.isfile() and member.name.startswith(adapter) and member.name.endswith(".caddyfiletest")
    ]
    try:
        validate_caddy_fixtures(member.name.removeprefix(adapter) for member in fixtures)
    except ValueError as error:
        sys.exit(str(error))
    for member in fixtures:
        try:
            content = caddyfile_input(source.extractfile(member).read())
        except ValueError as error:
            sys.exit(f"{member.name}: {error}")
        inputs.append(save("caddy", Path(member.name).stem + ".caddyfile", content))


def report(binary, path):
    scan = subprocess.run(
        [binary, "scan", "--format", "cyclonedx", path], check=True, capture_output=True
    )
    return read_report(json.loads(scan.stdout))


expected_partial = {
    "replaceable_upstream_partial_port",
    "replaceable_upstream_port",
    "site_address_invalid_port",
    "site_address_negative_port",
    "site_address_unsupported_scheme",
    "site_address_wss_invalid_port",
    "site_address_wss_scheme",
}
# These adapter fixtures configure automatic HTTPS without a finding at the option itself.
resolved_fixture_locations = {
    ("caddy", "auto_https_disable_redirects.caddyfile"): {(2, "auto_https")},
    ("caddy", "auto_https_ignore_loaded_certs.caddyfile"): {(2, "auto_https")},
    ("caddy", "auto_https_off.caddyfile"): {(2, "auto_https")},
    ("caddy", "bind_fd_fdgram_h123.caddyfile"): {(2, "auto_https")},
    ("caddy", "import_block_snippet_invalid_subdirective.caddyfile"): {(3, "auto_https")},
    ("caddy", "tls_automation_policies_10.caddyfile"): {(3, "auto_https")},
}
resolved_settings = {
    "caddy": {"ech", "forward_proxy_url", "network_proxy", "tls_curves"},
    "postfix": {
        prefix + option
        for prefix in (
            "smtp_tls_", "smtpd_tls_", "lmtp_tls_", "postscreen_tls_", "tlsproxy_tls_", "tlsproxy_client_"
        )
        for option in ("security_level", "protocols", "mandatory_protocols", "fingerprint_digest", "wrappermode")
    },
    "stunnel": {"fips", "provider", "securitylevel", "sslversion", "sslversionmin", "sslversionmax"},
}
failures = []
totals = Counter()
for path in sorted(inputs):
    old_state, old_names, old_places, old_unread = report(before, path)
    state, names, places, unread = report(after, path)
    lost = len(old_names - names) + len(old_places - places)
    fixture = path.relative_to(work)
    program = path.parent.name
    allowed = resolved_fixture_locations.get((program, path.name), set()) | {
        (line, symbol)
        for _, line, symbol, _ in places - old_places
        if line and symbol and symbol.lower() in resolved_settings[program]
    }
    # The old reader marked the opening block. Require a CA at the very
    # next line before accepting the more precise location in these samples.
    if program == "caddy":
        lines = path.read_text().splitlines()
        for name, line, symbol, _ in places - old_places:
            if (name == "TLS" and symbol == "pki ca (certificate authority)"
                    and line and 1 < line <= len(lines) and lines[line - 2].strip() == "pki {"):
                allowed.add((line - 1, "pki"))
    # These filenames formerly reached only the generic text fallback.
    if (program == "postfix" and path.name in {"main.cf.tls", "master.cf.proto"}
            and old_unread == [f"{path.name}: is text that names cryptography, and what it sets is not read yet"]
            and old_state == "not-covered" and state in {"partial", "covered"}):
        allowed.add((0, ""))
    missing = missing_unread_locations(path.name, old_unread, unread, allowed)
    print(f"{fixture}: {len(old_names)} -> {len(names)} findings, {old_state} -> {state}, {lost} lost")
    for line, setting in sorted(missing):
        print(f"{fixture}:{line}: missing coverage reason {setting}")
    totals[program] += 1
    expected = program == "caddy" and path.stem in expected_partial
    if lost or missing or (coverage_reduced(old_state, state) and not expected):
        failures.append(fixture)
    if path == main and (
        state != "partial"
        or ("TLS", "asset", "protocol") not in names
        or not any("names TLS material that was not read" in reason for reason in unread)
    ):
        failures.append(path.relative_to(work))
print("Forge launcher files: not run")
print("Compared " + ", ".join(f"{count} {name}" for name, count in sorted(totals.items())))
if failures:
    sys.exit("Check the results for " + ", ".join(map(str, failures)))
PY
