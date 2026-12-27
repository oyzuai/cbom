#!/usr/bin/env bash
# Packs the same three files, a jar, an assembly and a certificate, into every kind
# of package and image that the tool opens: packages.sh OUT, where OUT has
# planted.jar, Planted.dll and image.tar.zst already. build.sh runs it.
#
# It needs dpkg-deb, rpmbuild, cpio, lz4, node 22, python3 and what images.sh and
# windows.sh do, and lzfse.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1767225600 TZ=UTC
umask 022
pack() { node "$here/zstd.js" < "$1" > "$2"; }

root=$work/root
mkdir -p "$root"/{usr/share/java,usr/lib/app,etc/ssl}
cp "$out/planted.jar" "$root/usr/share/java/app.jar"
cp "$out/Planted.dll" "$root/usr/lib/app/Planted.dll"
cp "$here/cert.pem" "$root/etc/ssl/cert.pem"
ln -s app.jar "$root/usr/share/java/app-1.jar"
find "$root" -exec touch -h -d @$SOURCE_DATE_EPOCH {} +
script=$'#!/bin/sh\nopenssl rand -hex 16 > /etc/app.key\n'

# Debian, whose own tool writes xz.
mkdir -p "$work/deb/DEBIAN"
cp -a "$root/." "$work/deb/"
printf 'Package: planted\nVersion: 1.0\nArchitecture: all\nMaintainer: A <a@example.com>\nDescription: Planted\n' \
  > "$work/deb/DEBIAN/control"
printf %s "$script" > "$work/deb/DEBIAN/postinst"
chmod 755 "$work/deb/DEBIAN/postinst"
dpkg-deb --root-owner-group -Zxz -b "$work/deb" "$out/planted.deb" > /dev/null

# RPM, once with each way to compress that is still in use.
rpm() { # name, how to compress
  cat > "$work/planted.spec" <<SPEC
Name: planted
Version: 1.0
Release: 1
Summary: Planted
License: MIT
BuildArch: noarch
%description
Planted
%install
cp -a $root/. %{buildroot}/
%post
openssl rand -hex 16 > /etc/app.key
%files
/usr/share/java
/usr/lib/app
/etc/ssl/cert.pem
SPEC
  rpmbuild -bb --quiet --define "_topdir $work/rpm" --define "_binary_payload $2" \
    --define "_build_id_links none" --define "__os_install_post %{nil}" --define "_buildhost x" \
    --define "use_source_date_epoch_as_buildtime 1" "$work/planted.spec" 2> "$work/rpm.log" \
    || { cat "$work/rpm.log"; exit 1; }
  mv "$work"/rpm/RPMS/noarch/planted-1.0-1.noarch.rpm "$out/$1"
}
rpm planted.rpm w9.xzdio
rpm planted-bzip2.rpm w9.bzdio

python3 -I "$here/linux.py" "$root" "$work"
mv "$work/planted.apk" "$out/planted.apk"
pack "$work/planted.pkg.tar" "$out/planted.pkg.tar.zst"

# What Linux starts from: one archive for the processor, and a compressed one.
(cd "$root" && find etc | LC_ALL=C sort | cpio -o -H newc --quiet --reproducible) > "$work/initrd"
(cd "$root" && find usr | LC_ALL=C sort | cpio -o -H newc --quiet --reproducible) | lz4 -l -9 -q >> "$work/initrd"
cp "$work/initrd" "$out/initrd.img"

bash "$here/images.sh" "$root" "$out"
bash "$here/windows.sh" "$root" "$out"
mac=$(mktemp -d)
python3 -I "$here/mac.py" "$root" "$out" "$mac"
for file in "$mac"/*; do node "$here/zstd.js" < "$file" > "$here/../images/$(basename "$file").zst"; done
rm -r "$mac"
