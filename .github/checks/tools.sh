#!/usr/bin/env bash
# Gets the scanners, each by the digest of the release that was looked at.
#
#   tools.sh FOLDER NAME...
set -euo pipefail
folder=$1 && shift
mkdir -p "$folder"

get() { # address, digest
  curl -fsSL --retry 3 -o "$folder/download" "$1"
  echo "$2  $folder/download" | sha256sum --check --strict --quiet
}

for name; do
  case $name in
    actionlint)
      get https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
        8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
      tar -xzf "$folder/download" -C "$folder" actionlint
      ;;
    cargo-deny)
      get https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz \
        f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c
      tar -xzf "$folder/download" -C "$folder" --strip-components=1 cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny
      ;;
    cargo-fuzz)
      get https://github.com/rust-fuzz/cargo-fuzz/releases/download/0.13.2/cargo-fuzz-0.13.2-x86_64-unknown-linux-musl.tar.gz \
        b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c
      tar -xzf "$folder/download" -C "$folder" cargo-fuzz
      ;;
    gitleaks)
      get https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
        551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
      tar -xzf "$folder/download" -C "$folder" gitleaks
      ;;
    zizmor)
      python3 -m venv "$folder/python"
      echo 'zizmor==1.33.1 --hash=sha256:49eb92a95347e7da58c3123e4d5b297dbb6fe8ecc328e9db68df14c08e25e151' >"$folder/download"
      "$folder/python/bin/pip" install --quiet --disable-pip-version-check --no-deps --only-binary :all: \
        --require-hashes --requirement "$folder/download"
      ln -sf python/bin/zizmor "$folder/zizmor"
      ;;
    *) echo "no such tool: $name" >&2 && exit 2 ;;
  esac
  rm "$folder/download"
done
