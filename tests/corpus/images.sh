#!/usr/bin/env bash
# Puts the files of a folder into every kind of file system, disk and app image that
# the tool opens: images.sh ROOT OUT. packages.sh runs it. The apps and the most usual
# images go to OUT, and the other forms to tests/images, which tests/images.rs reads.
#
# It needs squashfs-tools, e2fsprogs, dosfstools, mtools, genisoimage, qemu-utils,
# ostree, flatpak, node 22 and python3, and to be root in a file system that keeps
# extended attributes.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$1" && pwd)
first=$root
out=$(cd "$2" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1767225600 E2FSPROGS_FAKE_TIME=1767225600 TZ=UTC LC_ALL=C.UTF-8
umask 022
images=$here/../images
mkdir -p "$images"
# Most of a small disk is empty, so each is kept compressed.
keep() { node "$here/zstd.js" < "$1" > "$images/$(basename "$1").zst"; }

squash() { # out, more settings
  mksquashfs "$root" "$1" -noappend -quiet -no-progress -all-root "${@:2}" > /dev/null
}
ext() { # out, kind, size, more settings
  truncate -s "$3" "$1"
  mke2fs -q -F -t "$2" -d "$root" -U 01234567-89ab-cdef-0123-456789abcdef \
    -E hash_seed=01234567-89ab-cdef-0123-456789abcdef,root_owner=0:0 "${@:4}" "$1"
}
fat() { # out, bits, size
  truncate -s "$3" "$1"
  mkfs.vfat --invariant -F "$2" "$1" > /dev/null
  # It has no links.
  (cd "$root" && find . -type d ! -name . -print | LC_ALL=C sort | while read -r folder; do
    mmd -i "$1" "::${folder#.}"
  done; find . -type f | LC_ALL=C sort | while read -r file; do
    mcopy -m -i "$1" "$file" "::${file#.}"
  done) < /dev/null
}

# Apps for Linux.
squash "$out/planted.snap" -comp xz
squash "$work/app.squashfs" -comp zstd
python3 -I "$here/disk.py" elf "$work/start"
cat "$work/start" "$work/app.squashfs" > "$out/planted.AppImage"
mkdir -p "$work/app/files" "$work/app/export"
cp -a "$root/." "$work/app/files/"
printf '[Application]\nname=org.example.Planted\nruntime=org.example.Platform/x86_64/1\n' > "$work/app/metadata"
ref=app/org.example.Planted/x86_64/stable
ostree init --repo="$work/repo" --mode=archive-z2
ostree commit --repo="$work/repo" -b "$ref" --tree="dir=$work/app" --owner-uid=0 --owner-gid=0 \
  --no-xattrs --timestamp="@$SOURCE_DATE_EPOCH" -s Planted \
  --add-metadata-string=xa.metadata="$(cat "$work/app/metadata")" > /dev/null
flatpak build-bundle "$work/repo" "$out/planted.flatpak" org.example.Planted stable > /dev/null

# File systems, in each of the forms that are laid out differently.
for how in gzip lzma lzo lz4; do squash "$work/$how.squashfs" -comp "$how"; keep "$work/$how.squashfs"; done
squash "$work/plain.squashfs" -noI -noD -noF -no-fragments -b 4096; keep "$work/plain.squashfs"
ext "$work/ext2.img" ext2 512K -b 1024; keep "$work/ext2.img"
ext "$work/ext4.img" ext4 2M -b 4096 -O ^has_journal; keep "$work/ext4.img"
ext "$work/ext4-inline.img" ext4 1M -b 1024 -I 1024 -O inline_data,meta_bg,^resize_inode,^has_journal
keep "$work/ext4-inline.img"
fat "$work/fat12.img" 12 256K; keep "$work/fat12.img"
fat "$work/fat16.img" 16 9M; keep "$work/fat16.img"
fat "$work/fat32.img" 32 34M; keep "$work/fat32.img"
genisoimage -quiet -no-pad -R -J -input-charset utf-8 -o "$out/planted.iso" "$root"
genisoimage -quiet -no-pad -J -input-charset utf-8 -o "$work/joliet.iso" "$root" 2> /dev/null; keep "$work/joliet.iso"

# Disks with parts, and those of virtual machines.
python3 -I "$here/disk.py" mbr "$work/mbr.img" "$work/ext2.img" "$work/fat12.img" "$work/gzip.squashfs"
python3 -I "$here/disk.py" gpt "$work/gpt.img" "$work/fat12.img" "$work/ext4.img"
keep "$work/mbr.img"
turn() { qemu-img convert -f raw "$work/$1.img" -O "${@:3}" "$2"; }
turn gpt "$out/planted.qcow2" qcow2 -c -o cluster_size=4k
turn mbr "$out/planted.vmdk" vmdk -o subformat=streamOptimized
turn mbr "$work/zstd.qcow2" qcow2 -c -o compression_type=zstd; keep "$work/zstd.qcow2"
turn mbr "$work/plain.qcow2" qcow2 -o compat=0.10,cluster_size=512; keep "$work/plain.qcow2"
turn mbr "$work/sparse.vmdk" vmdk; keep "$work/sparse.vmdk"
turn mbr "$work/dynamic.vhd" vpc; keep "$work/dynamic.vhd"
turn mbr "$work/fixed.vhd" vpc -o subformat=fixed; keep "$work/fixed.vhd"
turn mbr "$work/dynamic.vhdx" vhdx; keep "$work/dynamic.vhdx"
turn mbr "$work/dynamic.vdi" vdi; keep "$work/dynamic.vdi"

# Links: with a short path and with one that takes a block, through others, to a
# folder with nothing in it, and one that leads out of it.
long=$(printf 'usr/../%.0s' $(seq 40))usr/a.txt
mkdir -p "$work/links/usr/empty" "$work/links/lib"
root=$work/links
echo hello > "$root/usr/a.txt"
ln -s ../usr/a.txt "$root/lib/short"
ln -s "/$long" "$root/lib/long"
ln -s lib "$root/lib64"
ln -s /lib64/long "$root/usr/through"
ln -s ../usr/empty "$root/lib/empty"
ln -s /etc/ssl/key.pem "$root/lib/out"
squash "$work/links.squashfs"; keep "$work/links.squashfs"
ext "$work/links.ext2" ext2 128K -b 1024 -N 32; keep "$work/links.ext2"
ext "$work/links.ext4" ext4 1M -N 64 -b 1024 -I 1024 -O inline_data,^resize_inode,^has_journal
keep "$work/links.ext4"
genisoimage -quiet -no-pad -R -input-charset utf-8 -o "$work/links.iso" "$root"; keep "$work/links.iso"
rm -rf "$work/app/files"; mkdir -p "$work/app"; cp -a "$root/." "$work/app/"
ostree commit --repo="$work/repo" -b "$ref" --tree="dir=$work/app" --owner-uid=0 --owner-gid=0 \
  --no-xattrs --timestamp="@$SOURCE_DATE_EPOCH" -s Links \
  --add-metadata-string=xa.metadata="$(cat "$work/app/metadata")" > /dev/null
flatpak build-bundle "$work/repo" "$work/links.flatpak" org.example.Planted stable > /dev/null
keep "$work/links.flatpak"

# Things a file system or a disk has besides the contents of its files: extended
# attributes, folders of a CD that are deeper than it allows, and an older state.
mkdir -p "$work/besides/lib"
root=$work/besides
echo hello > "$root/lib/a.txt"
ln -s a.txt "$root/lib/link"
ext "$work/newer.img" ext2 128K -b 1024 -N 32
python3 -I "$here/disk.py" attributes "$root" "$here/cert.pem"
for size in 128 256; do
  file=$work/attributes$size.ext4
  ext "$file" ext4 256K -b 4096 -I $size -N 16 -O ^has_journal 2> /dev/null
  keep "$file"
done
squash "$work/attributes.squashfs"; keep "$work/attributes.squashfs"
# A value that is a file of its own, and one that many files have.
root=$work/apart; mkdir -p "$root"; : > "$root/a.txt"
ext "$work/apart.ext4" ext4 256K -b 4096 -I 128 -N 16 -O ea_inode,^has_journal 2> /dev/null
# There is room for only one of them.
printf 'Some text.\n%.0s' $(seq 270) > "$work/value"
debugfs -w -R "ea_set -f $work/value /a.txt user.first" "$work/apart.ext4" 2> /dev/null
debugfs -w -R "ea_set -f $here/cert.pem /a.txt user.cert" "$work/apart.ext4" 2> /dev/null
keep "$work/apart.ext4"
root=$work/shared; mkdir -p "$root"
for number in $(seq 16000); do : > "$root/$number"; done
ext "$work/shared.ext4" ext4 16M -b 65536 -I 128 -N 16384 -O ^has_journal 2> /dev/null
python3 -I "$here/disk.py" shared "$work/shared.ext4"
keep "$work/shared.ext4"
mkdir -p "$work/deep/1/2/3/4/5/6/7/8/9/10"
cp "$here/cert.pem" "$work/deep/1/2/3/4/5/6/7/8/9/10/"
genisoimage -quiet -no-pad -R -input-charset utf-8 -o "$work/deep.iso" "$work/deep" 2> /dev/null
keep "$work/deep.iso"
root=$work/deep
ext "$work/older.img" ext2 128K -b 1024 -N 32
qemu-img convert -f raw "$work/older.img" -O qcow2 -o cluster_size=4k "$work/snapshot.qcow2"
qemu-img snapshot -c before "$work/snapshot.qcow2"
qemu-io -f qcow2 -c "write -s $work/newer.img 0 128k" "$work/snapshot.qcow2" > /dev/null
keep "$work/snapshot.qcow2"

# Made to take long, or to go round and round.
mkdir -p "$work/large" "$work/many/a"
truncate -s 1T "$work/large/hole"
for number in $(seq 20000); do : > "$work/many/a/$number"; done
root=$work/large
ext "$work/hole.img" ext4 1M -b 4096 -O ^has_journal; keep "$work/hole.img"
truncate -s 16G "$work/large/hole"
squash "$work/hole.squashfs" -b 1M; keep "$work/hole.squashfs"
root=$work/many
squash "$work/many.squashfs"; keep "$work/many.squashfs"
rm -rf "$work/round"; mkdir -p "$work/round/files" "$work/round/export"; cp "$work/app/metadata" "$work/round/"; cp -a "$first/." "$work/round/files"
root=$work/round
ext "$work/round.img" ext2 512K -b 1024
debugfs -w -R "ln /files /files/usr/files" "$work/round.img" 2> /dev/null
keep "$work/round.img"
