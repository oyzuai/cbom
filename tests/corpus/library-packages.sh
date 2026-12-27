#!/usr/bin/env bash
# Download fixed published samples, then scan them as data.
# Run with Rust 1.99.1. For optional comparison, use Syft and cdxgen builds
# from the revisions linked in the PR. The comparison prints each raw purl.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
out="$root/target/library-packages"
mkdir -p "$out"
fetch() { curl -fsSL "$1" -o "$out/${1##*/}"; }
maven=https://maven-central.storage-download.googleapis.com/maven2

fetch https://registry.npmjs.org/crypto-js/-/crypto-js-4.2.0.tgz
fetch https://registry.npmjs.org/tweetnacl/-/tweetnacl-1.0.3.tgz
fetch "$maven/org/mindrot/jbcrypt/0.4/jbcrypt-0.4.jar"
fetch "$maven/io/jsonwebtoken/jjwt-api/0.11.5/jjwt-api-0.11.5.jar"
fetch "$maven/io/jsonwebtoken/jjwt-impl/0.11.5/jjwt-impl-0.11.5.jar"
fetch https://files.pythonhosted.org/packages/e7/46/bd74733ff231675599650d3e47f361794b22ef3e3770998dda30d3b63726/pyjwt-2.10.1.tar.gz
fetch https://files.pythonhosted.org/packages/8e/a6/8452177684d5e906854776276ddd34eca30d1b1e15aa1ee9cefc289a33f5/pycryptodome-3.23.0.tar.gz
fetch https://files.pythonhosted.org/packages/5f/e9/a09476d436d0ff1402ac3867d933c61805ec2326c6ea557aeeac3825604e/pycryptodome-3.23.0-cp37-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl
fetch "$maven/org/bouncycastle/bcprov-jdk18on/1.78/bcprov-jdk18on-1.78.jar"
fetch "$maven/org/bouncycastle/bcprov-jdk18on/1.78.1/bcprov-jdk18on-1.78.1.jar"
fetch https://api.nuget.org/v3-flatcontainer/bouncycastle.cryptography/2.5.1/bouncycastle.cryptography.2.5.1.nupkg
fetch https://archive.ubuntu.com/ubuntu/pool/main/o/openssl/libssl3t64_3.0.13-0ubuntu3_amd64.deb
fetch https://dl-cdn.alpinelinux.org/alpine/v3.8/main/x86_64/libressl2.7-libcrypto-2.7.5-r0.apk
fetch https://static.crates.io/crates/sha2/sha2-0.10.8.crate
fetch https://static.crates.io/crates/russh/russh-0.49.2.crate
fetch https://registry.npmjs.org/elliptic/-/elliptic-6.6.1.tgz
fetch https://registry.npmjs.org/hash.js/-/hash.js-1.1.7.tgz
fetch https://rubygems.org/downloads/rbnacl-7.1.1.gem
(
  cd "$out"
  sha256sum -c <<'SUMS'
2d288a658b3eae000d7fadfdfdf5fe2bec3952cb19212360db8c7686c2b6ce09  crypto-js-4.2.0.tgz
5f8dc49cb4483e206ba3ebb22abbccfc0218c59b60fc78cce24197ced5b9e102  tweetnacl-1.0.3.tgz
e183f6f59404fc1e12073cfea4ace7ea103c900463cd21fb609a7c617ecdf624  jbcrypt-0.4.jar
bb806aa583bafce595a780f9fe8876e583a24067758688022027840f21b2723b  jjwt-api-0.11.5.jar
01269a421e89c611a5a91103f5e7c8d4d014fc8974214f083a247642020807a5  jjwt-impl-0.11.5.jar
3cc5772eb20009233caf06e9d8a0577824723b44e6648ee0a2aedb6cf9381953  pyjwt-2.10.1.tar.gz
447700a657182d60338bab09fdb27518f8856aecd80ae4c6bdddb67ff5da44ef  pycryptodome-3.23.0.tar.gz
c8987bd3307a39bc03df5c8e0e3d8be0c4c3518b7f044b0f4c15d1aa78f52575  pycryptodome-3.23.0-cp37-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl
1bf721b09758b3f55f2a5c875b6178ec6c41dddad854b0dead4b27a236f1943a  bcprov-jdk18on-1.78.jar
add5915e6acfc6ab5836e1fd8a5e21c6488536a8c1f21f386eeb3bf280b702d7  bcprov-jdk18on-1.78.1.jar
2120ddf1f4bafdc2092170450ddec5dc5434c335a4028e2bf1dbf271bf224fa7  bouncycastle.cryptography.2.5.1.nupkg
6cde53feabd28f26586a4db2ffb9fc84e7b0598aee15b33bee907b6392a92d24  libssl3t64_3.0.13-0ubuntu3_amd64.deb
797fd5c7d46604823fcb4e710c4318efb731567f64d8931fb9d0480c3631c077  libressl2.7-libcrypto-2.7.5-r0.apk
793db75ad2bcafc3ffa7c68b215fee268f537982cd901d132f89c6343f3a3dc8  sha2-0.10.8.crate
2b206640a622d63529540fc48036aa39f211b2b71432a451156004f40655cdb4  russh-0.49.2.crate
ae5132b694f62afc1738293c1b319be9a8822a4823fe15c515e39e7152a229c0  elliptic-6.6.1.tgz
8eadfe0cbd33052fedb65ed4bf9acfe4645eafaabf877d99e3b1d9d771668ca6  hash.js-1.1.7.tgz
f36f58b13307f7e8267532977bbaf1a07a0f28f21179bcb4e1894d6a55fc1e79  rbnacl-7.1.1.gem
SUMS
)
cargo build --locked --release
scanner="$root/target/release/oyzu-cbom"
for artifact in "$out"/*.{tgz,tar.gz,jar,whl,nupkg,deb,apk,crate,gem} "$root/tests/corpus/built/go-linux-amd64.zst"; do
  "$scanner" scan --output "$out/${artifact##*/}.cbom.json" "$artifact"
done
mkdir -p "$out/source"
tar -xzf "$out/russh-0.49.2.crate" -C "$out/source"
"$scanner" scan --source "$out/source/russh-0.49.2" --output "$out/russh-source.cbom.json"
if [[ ${AUDITABLE:-0} == 1 ]]; then
  # Requires cargo-auditable 0.7.8 on PATH. Build the checked-in Rust corpus
  # project and read its binary without running it.
  cargo auditable --version
  CARGO_TARGET_DIR="$out/auditable" cargo auditable build --locked --release \
    --manifest-path tests/corpus/src/rust/Cargo.toml -p planted
  "$scanner" scan --output "$out/auditable.cbom.json" "$out/auditable/release/planted"
fi

if [[ ${COMPARE_SBOMS:-0} != 1 ]]; then
  exit 0
fi

syft version
cdxgen --version
compare() {
  local artifact=$1 type=$2 purl=$3 path="$out/$1" source="$out/$1"
  case "$type" in
    npm)
      path="$out/resolved/$artifact/node_modules/${purl#pkg:npm/}"
      path=${path%@*}
      mkdir -p "$path"
      tar -xzf "$source" --strip-components=1 -C "$path"
      source="dir:$path"
      ;;
    python)
      path="$out/resolved/$artifact"
      mkdir -p "$path"
      tar -xzf "$source" -C "$path"
      source="dir:$path"
      ;;
    java) source="file:$source" ;;
  esac
  syft scan "$source" -o "cyclonedx-json=$out/$artifact.syft.json"
  cdxgen --no-install-deps --purl-source artifact -t "$type" -o "$out/$artifact.cdxgen.json" "$purl"
  for tool in cbom syft cdxgen; do
    printf '%s %s\n' "$artifact" "$tool"
    jq -r --arg expected "$purl" '.. | objects | .purl? | strings
      | select(. == $expected or startswith($expected + "?"))' "$out/$artifact.$tool.json"
  done
}

compare crypto-js-4.2.0.tgz npm pkg:npm/crypto-js@4.2.0
compare tweetnacl-1.0.3.tgz npm pkg:npm/tweetnacl@1.0.3
compare jbcrypt-0.4.jar java pkg:maven/org.mindrot/jbcrypt@0.4
compare pyjwt-2.10.1.tar.gz python pkg:pypi/pyjwt@2.10.1
compare pycryptodome-3.23.0.tar.gz python pkg:pypi/pycryptodome@3.23.0
