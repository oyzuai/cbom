#!/bin/sh
# Measures releases as a user without rights, and hands over what it found. As root, after
# machine.sh and from a checkout with the program built.
#   measure.sh RESULTS LIBRARY=VERSION...
set -eu
results=${1:?}
shift
[ $# -gt 0 ] || { echo "Which releases?" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
state=/var/lib/cbom-watch
install -m 0755 "$root/target/release/oyzu-cbom" /opt/cbom-watch/oyzu-cbom
install -d -m 0755 -o cbom-watch -g cbom-watch "$state" "$state/tmp"
rm -rf "${state:?}/cbom"
install -d "$state/cbom"
cp -R "$root/watch" "$root/knowledge" "$state/cbom/"
chown -R cbom-watch:cbom-watch "$state/cbom"

for one; do set -- "$@" --release "$one"; shift; done
status=0
# Someone who breaks out of the box is this user. It can't become root, see the files of the
# job or reach Docker, and nothing that it started is left when this ends. The two addresses
# are where a machine at Azure, which GitHub's are, tells programs about itself.
systemd-run --quiet --wait --pipe --collect --unit=cbom-watch --uid=cbom-watch --gid=cbom-watch \
  --working-directory="$state/cbom" \
  --setenv=HOME="$state" --setenv=TMPDIR="$state/tmp" --setenv=PATH=/opt/cbom-watch:/usr/bin:/bin \
  -p MemoryMax=12G -p MemorySwapMax=0 -p TasksMax=4000 -p RuntimeMaxSec=80min \
  -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes \
  -p ReadWritePaths="$state" -p ProtectProc=invisible -p InaccessiblePaths=-/run/docker.sock \
  -p IPAddressDeny='169.254.169.254 168.63.129.16' \
  /usr/bin/python3 watch/watch.py run --reader /opt/cbom-watch/oyzu-cbom --cache "$state/cache" "$@" || status=$?
# It could have put anything there, so each file is checked and written again.
/usr/bin/python3 "$root/watch/publish.py" collect "$state/cbom/watch/measured" "$results"
exit "$status"
