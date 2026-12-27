#!/bin/sh
# Puts gVisor on a machine with Ubuntu 24.04, as root, and a user without rights that runs
# the releases. It is meant for GitHub's machines, which are thrown away after each job.
set -eu
gvisor=20261224.0
checksum=9936577ace87ed5e56bd3e07f8f6d3e5bb0d368795f6069117f996d0e742197cdeb6eb2d755278affe564751709c28514daab5f6d1c02b5f87f25d7f72fc39a0
here=$(cd "$(dirname "$0")" && pwd)

if [ ! -x /opt/cbom-watch/runsc ]; then
  new=$(mktemp -d)
  trap 'rm -rf "${new:?}"' EXIT
  curl -fsSL --proto '=https' --retry 3 -o "$new/gvisor" \
    "https://storage.googleapis.com/gvisor/releases/release/$gvisor/x86_64/gvisor.tar.bz2"
  echo "$checksum  $new/gvisor" | sha512sum -c --quiet
  install -d -m 0755 /opt/cbom-watch
  tar -xjf "$new/gvisor" -C /opt/cbom-watch --no-same-owner
  chmod -R a+rX /opt/cbom-watch
fi
install -m 0644 "$here/runsc.apparmor" /etc/apparmor.d/cbom-watch-runsc
apparmor_parser -r /etc/apparmor.d/cbom-watch-runsc
id cbom-watch >/dev/null 2>&1 ||
  useradd --system --user-group --home-dir /var/lib/cbom-watch --shell /usr/sbin/nologin cbom-watch
