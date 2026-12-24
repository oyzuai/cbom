#!/bin/sh
# Builds the reader and measures what is new. It has no key, and is run as a user that
# can write nowhere else.
#   measure.sh SOURCE STATE RESULTS
set -eu
source=${1:?} state=${2:?} results=${3:?}

# Cargo looks at the times of files, so the copy is only made when the source changed.
if ! cmp -s "$source/.commit" "$state/source/.commit"; then
  rm -rf "${state:?}/source"
  cp -r "$source" "$state/source"
fi
cd "$state/source"
# Its own copy of Rust, in its home. It is there already after the first time.
version=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
oyzu --quiet install -g "rust@${version:?}"
CARGO_TARGET_DIR="$state/target" oyzu exec -- cargo build --release --locked --quiet

status=0
python3 watch/watch.py run --reader "$state/target/release/oyzu-cbom" --cache "$state/cache" || status=$?
# The releases are only needed once.
rm -rf "${state:?}/cache"
rm -f "${results:?}"/*.json
cp watch/measured/*.json "$results"/
exit "$status"
