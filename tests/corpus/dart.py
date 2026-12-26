"""Puts libraries that Dart compiled into the files of apps."""

import plistlib
import sys
import zipfile
from pathlib import Path


def write(path, files):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as out:
        for name, data in files.items():
            entry = zipfile.ZipInfo(name)
            entry.compress_type = zipfile.ZIP_DEFLATED
            out.writestr(entry, data)


out = Path(sys.argv[1])
read = lambda name: Path(name).read_bytes()
write(out / "flutter.apk", {"lib/x86_64/libapp.so": read("libapp.so")})
write(out / "flutter-hidden.apk", {"lib/x86_64/libapp.so": read("libhidden.so")})
about = {"CFBundleExecutable": "App", "CFBundleIdentifier": "io.flutter.flutter.app"}
folder = "Payload/Runner.app/Frameworks/App.framework/"
files = {
    folder + "Info.plist": plistlib.dumps(about, fmt=plistlib.FMT_BINARY),
    folder + "App": read("App"),
}
write(out / "flutter.ipa", files)
