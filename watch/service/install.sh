#!/bin/sh
# Puts the release watch on a machine with Ubuntu 24.04, as root. It starts nothing: the
# timer is only turned on by hand, and without the key in /etc/cbom-watch/github the
# watch can't begin.
#   install.sh             install.sh remove
set -eu
gvisor=20261224.0
checksum=9936577ace87ed5e56bd3e07f8f6d3e5bb0d368795f6069117f996d0e742197cdeb6eb2d755278affe564751709c28514daab5f6d1c02b5f87f25d7f72fc39a0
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

for user in cbom-watch cbom-publish; do
  id "$user" >/dev/null 2>&1 ||
    useradd --system --user-group --home-dir "/var/lib/$user" --shell /usr/sbin/nologin "$user"
done
install -d -m 0755 /opt/cbom-watch /opt/cbom-watch/gvisor
install -m 0755 "$here/measure.sh" "$here/publish.py" /opt/cbom-watch/
if [ ! -x /opt/cbom-watch/gvisor/runsc ]; then
  packed=$(mktemp)
  curl -fsSL -o "$packed" "https://storage.googleapis.com/gvisor/releases/release/$gvisor/x86_64/gvisor.tar.bz2"
  echo "$checksum  $packed" | sha512sum -c --quiet
  tar -xjf "$packed" -C /opt/cbom-watch/gvisor --no-same-owner
  chmod -R a+rX /opt/cbom-watch/gvisor
  rm -f "$packed"
fi
if [ -d /etc/apparmor.d ]; then
  install -m 0644 "$here/runsc.apparmor" /etc/apparmor.d/cbom-watch-runsc
  apparmor_parser -r /etc/apparmor.d/cbom-watch-runsc
fi
install -d -m 0700 /etc/cbom-watch
for unit in $units; do install -m 0644 "$here/$unit" /etc/systemd/system/; done
systemctl daemon-reload
echo "Installed, and off. Put the key in /etc/cbom-watch/github, then: systemctl enable --now cbom-watch.timer"
