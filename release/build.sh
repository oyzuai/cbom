#!/usr/bin/env bash
# Builds oyzu-cbom as one file for each system, packed, with their digests.
#
#   release/build.sh FOLDER [TARGET...]
#
# Everything is built on one Linux machine, so nobody needs a Mac or Windows to
# make them. It needs these, which are only used here:
#   rust            the version in rust-toolchain.toml, with rustup for its targets
#   zig             links the programs for Mac and Windows, without their SDKs
#   cargo-zigbuild  tells it how: cargo install --locked cargo-zigbuild@0.25.1
#   python3         gathers the licences of everything that is linked in
#
# The same commit gives the same files: no path, no time and no file mode of this
# machine is in them. Linux programs are linked with musl and need nothing of the system they run
# on. It publishes nothing.
set -euo pipefail
umask 022
here=$(cd "$(dirname "$0")/.." && pwd)
[ $# -gt 0 ] || { sed -n '2,5s/^# \{0,1\}//p' "$0" >&2; exit 2; }
mkdir -p "$1" && out=$(cd "$1" && pwd) && shift
cd "$here"

all=(
  x86_64-unknown-linux-musl aarch64-unknown-linux-musl
  x86_64-apple-darwin aarch64-apple-darwin
  x86_64-pc-windows-gnullvm aarch64-pc-windows-gnullvm
)
[ $# -gt 0 ] || set -- "${all[@]}"

need() { [ "$2" = "$3" ] || { echo "needs $1 $2, and this is ${3:-not there}" >&2; exit 1; }; }
need zig 0.17.1 "$(zig version 2>/dev/null || true)"
need cargo-zigbuild 0.25.1 "$(cargo-zigbuild --version 2>/dev/null | cut -d' ' -f2 || true)"
rustup target add "$@"

version=$(cargo metadata --no-deps --format-version 1 | sed 's/.*"version":"\([^"]*\)".*/\1/')
sysroot=$(rustc --print sysroot)
# Of the last change to anything but the list of these digests, which is written after them.
# This needs the whole history.
[ "$(git rev-parse --is-shallow-repository)" = false ] || { echo "needs the whole history" >&2; exit 1; }
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct -- . ':!action/release.txt' ':!action/previous.txt')}
export SOURCE_DATE_EPOCH
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=symbols
CARGO_ZIGBUILD_ZIG_PATH=$(command -v zig) && export CARGO_ZIGBUILD_ZIG_PATH
# What strips a program for a Mac, and signs it again, looks for its library here.
export LD_LIBRARY_PATH=$sysroot/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
# Where things are on this machine is nobody's business.
remap="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}/registry/src=crates"
remap+=$'\x1f'"--remap-path-prefix=$here=oyzu-cbom"
remap+=$'\x1f'"--remap-path-prefix=$sysroot=rust"
target=${CARGO_TARGET_DIR:-$here/target}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
made=()

for triple; do
  flags=$remap
  # Without what is there for a debugger, which names files of this machine. It is left
  # out in the end anyway, but the linker makes the program's UUID from all it is given.
  case $triple in *-apple-*) flags+=$'\x1f-Clink-arg=-Wl,-S' ;; esac
  export CARGO_ENCODED_RUSTFLAGS=$flags
  # The oldest macOS that this Rust supports.
  case $triple in
    x86_64-apple-*) export MACOSX_DEPLOYMENT_TARGET=10.12 ;;
    aarch64-apple-*) export MACOSX_DEPLOYMENT_TARGET=11.0 ;;
  esac
  # A program for Windows has the time from above in it, and Cargo doesn't see that it changed.
  rm -rf "$target/$triple/release/.fingerprint/oyzu-cbom-"*
  cargo zigbuild --locked --release --target "$triple" --target-dir "$target"
  built=$target/$triple/release
  name=oyzu-cbom-$version-$triple
  # For the names of the systems that people know.
  name=${name/-unknown-linux-musl/-linux} name=${name/-apple-darwin/-macos}
  name=${name/-pc-windows-gnullvm/-windows}
  mkdir "$work/$name"
  install -m 644 README.md COVERAGE.md LICENSE NOTICE "$work/$name"
  # What the licences of all that is linked in ask for.
  release/notices.py "$triple" "$work/$name/licences"
  case $triple in
    *-windows-*) install -m 755 "$built/oyzu-cbom.exe" "$work/$name" ;;
    *) install -m 755 "$built/oyzu-cbom" "$work/$name" ;;
  esac
  case $triple in
    *-windows-*)
      find "$work/$name" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
      rm -f "$out/$name.zip"
      # In an order of its own, and not in that of the folder.
      (cd "$work" && find "$name" | LC_ALL=C sort | TZ=UTC zip -qX "$out/$name.zip" -@)
      made+=("$name.zip")
      ;;
    *)
      tar -C "$work" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 \
        --numeric-owner -c "$name" | gzip -n9 >"$out/$name.tar.gz"
      made+=("$name.tar.gz")
      ;;
  esac
done
cd "$out"
# Not those of another version that are still here.
sha256sum "${made[@]}" >SHA256SUMS
cat SHA256SUMS
