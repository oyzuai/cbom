#!/usr/bin/env bash
# Builds the Android apps in tests/corpus/built. It is called by build.sh.
#
# It needs a JDK, openssl and these files, which are only used here:
#   R8       com.android.tools:r8, from Google's Maven repository
#   AAPT2    com.android.tools.build:aapt2, the program in it for this system
#   APKSIG   com.android.tools.build:apksig
#   ANDROID  org.robolectric:android-all, Android itself as a jar
#   BCPROV   Bouncy Castle, which only the Java compiler reads
#   OKHTTP   okhttp 4.12.0, okio-jvm 3.9.0 and kotlin-stdlib 2.0.21 from Maven Central,
#            with a colon between them
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$here/built src=$here/src/android
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
r8() { java -cp "$R8" "com.android.tools.r8.$1" --lib "$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")" "${@:2}"; }
zip_of() { jar --create --no-manifest --date=2026-01-01T00:00:00Z --file "$@"; }

javac -g:source,lines --release 17 -d "$work/stubs" $(find "$src/stubs" -name '*.java')
javac -g:source,lines --release 17 -cp "$work/stubs:$BCPROV" -d "$work/classes" \
  $(find "$src/app" "$here/src/java/planted" -name '*.java')
zip_of "$work/stubs.jar" -C "$work/stubs" .
zip_of "$work/classes.jar" -C "$work/classes" .

"$AAPT2" compile --dir "$src/res" -o "$work/res.zip"
link() { "$AAPT2" link -I "$ANDROID" --manifest "$src/AndroidManifest.xml" "$work/res.zip" "$@"; }
link -o "$work/debug.apk"
link -o "$work/release.apk"
link --proto-format -o "$work/bundle.zip"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/key" \
  -out "$work/certificate" -days 36500 -subj "/CN=app.example" 2>/dev/null
openssl pkcs12 -export -inkey "$work/key" -in "$work/certificate" -passout pass:x -out "$work/store"
finish() { java -cp "$APKSIG" "$src/Sign.java" "$work/$1.apk" "$out/$2" "$work/store"; }

# As it is built while it's written: every class, with its names and lines.
mkdir "$work/debug"
r8 D8 --min-api 26 --classpath "$work/stubs.jar" --output "$work/debug" "$work/classes.jar" 2>/dev/null
jar --update --date=2026-01-01T00:00:00Z --file "$work/debug.apk" -C "$work/debug" classes.dex
finish debug android-debug.apk

# As it is shipped: made smaller, with names of one letter.
mkdir "$work/release"
r8 R8 --release --min-api 26 --classpath "$work/stubs.jar" --pg-conf "$src/rules.pro" \
  --pg-map-output "$work/mapping.txt" --output "$work/release" "$work/classes.jar" 2>/dev/null
jar --update --date=2026-01-01T00:00:00Z --file "$work/release.apk" -C "$work/release" classes.dex
finish release android-release.apk

# The same for an app store, which has what the names were.
mkdir -p "$work"/bundle/base/{dex,manifest} "$work/bundle/BUNDLE-METADATA/com.android.tools.build.obfuscation"
(cd "$work/bundle/base" && jar --extract --file "$work/bundle.zip" && mv AndroidManifest.xml manifest)
cp "$work/release/classes.dex" "$work/bundle/base/dex"
cp "$work/mapping.txt" "$work/bundle/BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map"
zip_of "$out/android.aab" -C "$work/bundle" .

# Connections with and without a check of the certificate, from a jar that build.sh made.
mkdir "$work/checks"
r8 D8 --min-api 26 --output "$work/checks" "$out/checks.jar" 2>/dev/null
cp "$work/checks/classes.dex" "$out/checks.dex"
for project in commands own; do
  mkdir "$work/$project"
  r8 D8 --min-api 26 --output "$work/$project" "$out/$project.jar" 2>/dev/null
  cp "$work/$project/classes.dex" "$out/$project.dex"
done

# A library for apps.
mkdir "$work/library"
cp "$work/classes.jar" "$src/AndroidManifest.xml" "$work/library"
cp "$src/rules.pro" "$work/library/proguard.txt"
printf 'int string app_name 0x0\n' > "$work/library/R.txt"
zip_of "$out/android.aar" -C "$work/library" .

# One with a cryptography library in it, which is made smaller with the app. The
# list of what its classes were called is beside it, as builds leave it.
mkdir "$work/old" "$work/hidden"
javac -g:source,lines --release 17 -cp "$BCPROV" -d "$work/old" "$src"/library/ex/old/*.java
zip_of "$work/old.jar" -C "$work/old" .
zip_of "$out/lookup.jar" -C "$work/old" ex/old/Lookup.class
printf -- '-keep class ex.old.* { public static void main(java.lang.String[]); }\n-dontwarn **\n' \
  > "$work/old.pro"
r8 R8 --release --min-api 26 --pg-conf "$work/old.pro" --pg-map-output "$work/hidden/mapping.txt" \
  --output "$work/old" "$work/old.jar" "$BCPROV" 2>/dev/null
zip_of "$work/hidden/app.apk" -C "$work/old" classes.dex
zip_of "$out/android-hidden.zip" -C "$work/hidden" .

# The same with OkHttp, for the servers that an app connects to.
mkdir "$work/net" "$work/connects"
javac -g:source,lines --release 17 -cp "$OKHTTP" -d "$work/net" "$src"/net/ex/net/*.java
zip_of "$work/net.jar" -C "$work/net" .
printf -- '-keep class ex.net.* { static *** *(...); }\n-dontwarn **\n' > "$work/net.pro"
r8 R8 --release --min-api 26 --pg-conf "$work/net.pro" --pg-map-output "$work/connects/mapping.txt" \
  --output "$work/net" "$work/net.jar" ${OKHTTP//:/ } 2>/dev/null
zip_of "$work/connects/app.apk" -C "$work/net" classes.dex
zip_of "$out/android-connects.zip" -C "$work/connects" .
