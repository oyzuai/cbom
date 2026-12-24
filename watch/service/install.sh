#!/bin/sh
# Puts the release watch on a machine with Ubuntu 24.04, as root. It starts nothing: the
# timer is only turned on by hand, and without the token in /etc/cbom-watch/github the
# watch can't begin. If a program is missing it says which, and changes nothing.
#   install.sh             install.sh remove
set -eu
gvisor=20261224.0
gvisor_checksum=9936577ace87ed5e56bd3e07f8f6d3e5bb0d368795f6069117f996d0e742197cdeb6eb2d755278affe564751709c28514daab5f6d1c02b5f87f25d7f72fc39a0
oyzu=0.4.0
oyzu_checksum=1c0805e73f70ab5d21ee920381c256495fa1adf55186fa256beff17775afbd23
shim_checksum=ebc00eed85010a8980d8add201d05df086e59c6a324673a236f3231137ccaaf8
here=$(cd "$(dirname "$0")" && pwd)
units="cbom-watch.timer cbom-watch.service cbom-watch-source.service cbom-watch-publish.service"

if [ "${1:-}" = remove ]; then
  systemctl disable --now cbom-watch.timer 2>/dev/null || true
  for unit in $units; do rm -f "/etc/systemd/system/${unit:?}"; done
  systemctl daemon-reload
  if [ -f /etc/apparmor.d/cbom-watch-runsc ]; then
    apparmor_parser -R /etc/apparmor.d/cbom-watch-runsc || true
    rm -f /etc/apparmor.d/cbom-watch-runsc
  fi
  rm -rf /opt/cbom-watch /etc/cbom-watch /var/lib/cbom-watch /var/lib/cbom-source /var/lib/cbom-publish
  for user in cbom-watch cbom-publish; do userdel "$user" || true; done
  exit
fi

# Only where the watch looks too, and not what this shell can find besides.
missing=
for program in git ssh ssh-keygen bzip2 curl python3 gcc make perl; do
  PATH=/usr/bin:/bin command -v "$program" >/dev/null || missing="$missing $program"
done
if [ -x /usr/bin/python3 ] && ! /usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
  missing="$missing python3-of-version-3.12"
fi
if [ -n "$missing" ]; then
  echo "Nothing was changed. These programs are missing:" >&2
  for program in $missing; do echo "  $program" >&2; done
  exit 1
fi

fetch() {
  curl -fsSL --proto '=https' -o "$3" "$1"
  echo "$2  $3" | "$4" -c --quiet
}

for user in cbom-watch cbom-publish; do
  id "$user" >/dev/null 2>&1 ||
    useradd --system --user-group --home-dir "/var/lib/$user" --shell /usr/sbin/nologin "$user"
done
install -d -m 0755 /opt/cbom-watch /opt/cbom-watch/bin /opt/cbom-watch/gvisor
install -m 0755 "$here/measure.sh" "$here/publish.py" /opt/cbom-watch/
install -m 0644 "$here/known_hosts" /opt/cbom-watch/
new=$(mktemp -d)
trap 'rm -rf "${new:?}"' EXIT
# Its own, because those of others on the machine come and go.
if ! echo "$oyzu_checksum  /opt/cbom-watch/bin/oyzu" | sha256sum -c --status 2>/dev/null; then
  from="https://github.com/oyzuai/oyzu-releases/releases/download/oyzu/v$oyzu"
  fetch "$from/oyzu-linux-x86_64" "$oyzu_checksum" "$new/oyzu" sha256sum
  fetch "$from/oyzu-shim-linux-x86_64" "$shim_checksum" "$new/oyzu-shim" sha256sum
  install -m 0755 "$new/oyzu-shim" "$new/oyzu" /opt/cbom-watch/bin/
fi
if [ ! -x /opt/cbom-watch/gvisor/runsc ]; then
  fetch "https://storage.googleapis.com/gvisor/releases/release/$gvisor/x86_64/gvisor.tar.bz2" "$gvisor_checksum" "$new/gvisor" sha512sum
  tar -xjf "$new/gvisor" -C /opt/cbom-watch/gvisor --no-same-owner
  chmod -R a+rX /opt/cbom-watch/gvisor
fi
if [ -d /etc/apparmor.d ]; then
  install -m 0644 "$here/runsc.apparmor" /etc/apparmor.d/cbom-watch-runsc
  apparmor_parser -r /etc/apparmor.d/cbom-watch-runsc
fi
install -d -m 0700 /etc/cbom-watch
# Made here, so that the secret half never leaves the machine.
[ -f /etc/cbom-watch/push ] || ssh-keygen -q -t ed25519 -N '' -C cbom-release-watch -f /etc/cbom-watch/push
for unit in $units; do install -m 0644 "$here/$unit" /etc/systemd/system/; done
systemctl daemon-reload
echo "Installed, and off. This is the key to add to oyzuai/cbom as a deploy key that may write:"
cat /etc/cbom-watch/push.pub
echo "Then put the token in /etc/cbom-watch/github. watch/README.md has the rest."
