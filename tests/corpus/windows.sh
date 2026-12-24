#!/usr/bin/env bash
# Packs the files of a folder as installers for Windows: windows.sh ROOT OUT.
# packages.sh runs it. The most usual ones go to OUT, and the other forms to
# tests/images, which tests/installers.rs reads.
#
# It needs wixl, msitools, nsis, 7zip, gcab, node 22 and python3.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$1" && pwd)
out=$(cd "$2" && pwd)
images=$here/../images
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1767225600 TZ=UTC LC_ALL=C.UTF-8
umask 022
keep() { node "$here/zstd.js" < "$1" > "$images/$(basename "$1").zst"; }
# Without links, which Windows doesn't have.
mkdir "$work/root"
(cd "$root" && find . -type f -print0 | xargs -0 cp --parents -pt "$work/root")
root=$work/root

cat > "$work/planted.wxs" <<XML
<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="6d8e2a56-0000-4000-8000-000000000001" Name="Planted" Language="1033" Version="1.0.0"
    Manufacturer="Example" UpgradeCode="6d8e2a56-0000-4000-8000-000000000002">
    <Package InstallerVersion="200" Compressed="yes"/>
    <Media Id="1" Cabinet="planted.cab" EmbedCab="yes"/>
    <Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="ProgramFilesFolder">
      <Directory Id="INSTALLDIR" Name="Planted"><Directory Id="Lib" Name="lib">
        <Component Id="Jar" Guid="6d8e2a56-0000-4000-8000-000000000003">
          <File Id="File1" Name="app.jar" Source="$root/usr/share/java/app.jar"/>
        </Component>
        <Component Id="Dll" Guid="6d8e2a56-0000-4000-8000-000000000004">
          <File Id="File2" Name="Planted.dll" Source="$root/usr/lib/app/Planted.dll"/>
        </Component>
        <Component Id="Pem" Guid="6d8e2a56-0000-4000-8000-000000000005">
          <File Id="File3" Name="cert.pem" Source="$root/etc/ssl/cert.pem"/>
        </Component>
      </Directory></Directory>
    </Directory></Directory>
    <Feature Id="All" Level="1">
      <ComponentRef Id="Jar"/><ComponentRef Id="Dll"/><ComponentRef Id="Pem"/>
    </Feature>
  </Product>
</Wix>
XML
wixl -o "$out/planted.msi" "$work/planted.wxs"
# A script in VBScript that is written in the table itself, which wixl can't make.
msibuild "$out/planted.msi" \
  -q "INSERT INTO \`CustomAction\` (\`Action\`, \`Type\`, \`Target\`) VALUES ('MakeKey', 38, 'CreateObject(\"WScript.Shell\").Run \"openssl rand 16\"')"

nsis() { # out, how to compress, more of that
  cat > "$work/planted.nsi" <<NSI
Unicode ${4:-true}
SetCompressor $2 $3
SetDateSave off
Name "Planted"
OutFile "$1"
InstallDir "\$PROGRAMFILES\\Planted"
Section
  SetOutPath "\$INSTDIR"
  File /r "$root/*"
  ExecWait 'cmd.exe /c openssl rand 16'
SectionEnd
NSI
  makensis -V1 "$work/planted.nsi" > /dev/null
}
nsis "$out/planted-nsis.exe" /SOLID lzma
nsis "$work/zlib.exe" /FINAL zlib; keep "$work/zlib.exe"
nsis "$work/zlib-solid.exe" /SOLID zlib false; keep "$work/zlib-solid.exe"
nsis "$work/lzma.exe" /FINAL lzma; keep "$work/lzma.exe"
nsis "$work/bzip2.exe" /FINAL bzip2; keep "$work/bzip2.exe"

pack7z() { (cd "$root" && 7z a -bso0 -bsp0 -mtm=off "$1" . "${@:2}"); }
pack7z "$work/planted.7z"
pack7z "$work/bcj2.7z" -mf=BCJ2; keep "$work/bcj2.7z"
pack7z "$work/bzip2.7z" -m0=bzip2 -ms=off -mhc=off; keep "$work/bzip2.7z"
pack7z "$work/deflate.7z" -m0=delta:4 -m1=deflate; keep "$work/deflate.7z"
pack7z "$work/lzma.7z" -m0=lzma -mf=BCJ; keep "$work/lzma.7z"
# A link is a file with a mark, as other systems have them.
mkdir -p "$work/links/usr/empty"
echo hello > "$work/links/usr/a.txt"
ln -s usr/a.txt "$work/links/in"
ln -s usr/empty "$work/links/empty"
ln -s /etc/ssl/key.pem "$work/links/out"
(cd "$work/links" && 7z a -bso0 -bsp0 -mtm=off -snl "$work/links.7z" .); keep "$work/links.7z"
pack7z "$work/ppmd.7z" -m0=ppmd; keep "$work/ppmd.7z"
pack7z "$work/locked.7z" -psecret -mhe=on; keep "$work/locked.7z"
(cd "$root" && find . -type f | cut -c3- | LC_ALL=C sort | xargs gcab -c -z "$work/zip.cab")
keep "$work/zip.cab"
python3 -I "$here/windows.py" "$root" "$work" "$work/planted.7z" "$work/zip.cab"
mv "$work/planted-7z.exe" "$work/planted-cab.exe" "$out/"
keep "$work/lzx.cab"
