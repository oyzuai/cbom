#!/usr/bin/env bash
# Builds the artifacts in tests/corpus/built from their sources. They are kept
# in the repository so that the tests need none of these compilers. After
# running it, update cases.json for whatever was planted.
#
# It needs go 1.27, a JDK, dotnet 10, openssl and its headers,
# gcc, zig 0.17, cargo, node 22, python3 and bcprov.jar
# (its path in BCPROV), which only the Java compiler reads.
set -euo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
here=$(cd "$(dirname "$0")" && pwd)
out=$here/built
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rm -rf "$out" && mkdir -p "$out"
pack() { node "$here/zstd.js" < "$1" > "$out/$2.zst"; }

# The folder of the headers alone, without those of the system beside it.
openssl_headers() {
  mkdir -p "$work/headers" && cp -rL /usr/include/openssl "$work/headers"
  cp -rL /usr/include/"$(gcc -print-multiarch)"/openssl "$work/headers" 2>/dev/null || true
  echo "$work/headers"
}

go_program() { # folder, system, processor, name, more flags
  (cd "$here/src/go" && CGO_ENABLED=0 GOOS=$2 GOARCH=$3 \
    go build -trimpath -buildvcs=false -ldflags="-s -w" "${@:5}" -o "$work/$4" "./$1")
  pack "$work/$4" "$4"
}
go_program planted linux amd64 go-linux-amd64 &
go_program planted linux arm64 go-linux-arm64 &
go_program planted windows amd64 go-windows-amd64.exe &
go_program planted darwin arm64 go-darwin-arm64 &
go_program planted linux amd64 go-pie -buildmode=pie &
go_program tls linux amd64 go-tls &
go_program clean linux amd64 go-clean &
wait

java_classes() { javac -g:source,lines --release 17 -cp "${BCPROV:-}" -d "$work/java/$1" "$here/src/java/$1"/*/*.java; }
for project in planted library arrays clean; do java_classes $project; done
jar_of() { jar --create --date=2026-01-01T00:00:00Z --file "$@"; }
jar_of "$out/planted.jar" -C "$work/java/planted" .
jar_of "$out/clean.jar" -C "$work/java/clean" .
jar_of "$out/arrays.jar" -C "$work/java/arrays" .
jar_of "$work/library.jar" -C "$work/java/library" .
jar_of "$out/shaded.jar" -C "$work/java/planted" . -C "$work/java/library" .
mkdir -p "$work"/boot/BOOT-INF/{classes,lib} "$work"/war/WEB-INF/{classes,lib}
for place in boot/BOOT-INF war/WEB-INF; do
  cp -r "$work/java/planted/." "$work/$place/classes"
  cp "$work/library.jar" "$work/$place/lib"
done
jar_of "$out/spring-boot.jar" --no-compress -C "$work/boot" .
jar_of "$out/planted.war" -C "$work/war" .

export DOTNET_CLI_TELEMETRY_OPTOUT=1
for project in planted clean; do
  cp -r "$here/src/dotnet/$project" "$work/dotnet-$project"
done
(cd "$work/dotnet-planted" && dotnet publish -v q --nologo -o "$work/dll" \
  && dotnet publish -v q --nologo -r linux-x64 --no-self-contained -p:PublishSingleFile=true -o "$work/single" \
  && dotnet pack -v q --nologo -o "$work/nupkg")
(cd "$work/dotnet-clean" && dotnet publish -v q --nologo -o "$work/dll")
cp "$work/dll/Planted.dll" "$work/dll/Clean.dll" "$out"
cp "$work"/nupkg/*.nupkg "$out/planted.nupkg"
pack "$work/single/Planted" dotnet-single-file

# C. Zig is a compiler for other systems with all they need, except OpenSSL: a
# library with the names of its functions takes its place.
c="$here/src/c"
mkdir "$work/c" && cd "$work/c"
gcc -s -O2 "$c/planted.c" -lcrypto -lssl -o c-linux-amd64
gcc -O0 "$c/planted.c" -lcrypto -lssl -o c-linux-names
gcc -O2 -c "$c/own.c" -DLIBRARY -o a_member_with_a_long_name.o
ar rcD libown.a a_member_with_a_long_name.o
gcc -s -O2 "$c/own.c" -o c-own
gcc -O2 "$c/clean.c" -o c-clean
gcc -s -O2 "$c/small.c" -lcrypto -o server
nm -Du c-linux-amd64 | sed -nE 's/ +U ([A-Za-z0-9_]+)@OPENSSL.*/void \1(void) {}/p' > openssl.c
zig cc -target aarch64-linux-gnu -shared openssl.c -o libcrypto.so
zig cc -target aarch64-linux-gnu -s -O2 -isystem "$(openssl_headers)" "$c/planted.c" ./libcrypto.so -o c-linux-arm64
zig cc -target x86_64-windows-gnu -s -O2 "$c/windows.c" -lbcrypt -ladvapi32 -o c-windows-amd64.exe
zig cc -target aarch64-macos -O2 -Wl,-undefined,dynamic_lookup "$c/apple.c" -o c-darwin-arm64
# The same program as source, and as what ships of it.
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -cf "$out/c-source.tar" -C "$c" shipped
mkdir shipped
for file in main.c seal.c login.cpp; do
  (cd "$c" && gcc -g -gz -O2 -ffunction-sections -ffile-prefix-map="$c"=. -c "shipped/$file" -o "$work/c/shipped/$file.o")
done
g++ -Wl,--gc-sections shipped/*.o -lcrypto -o c-shipped
for program in c-*; do pack "$program" "$program"; done
cp libown.a "$out"
mkdir -p base/usr/bin base/etc app/app
cp c-linux-amd64 base/usr/bin/tool
printf 'NAME="Planted"\n' > base/etc/os-release
cp server app/app
python3 -I "$here/layers.py" base app usr/bin/tool image-layers.tar
pack image-layers.tar image-layers.tar
cd "$here"

# What is not read yet.
(cd "$here/src/python" && python3 -I -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as wheel:
    for name in ("planted.py", "planted-1.0.0.dist-info/METADATA"):
        text = open(name).read() if name.endswith(".py") else "Metadata-Version: 2.1\nName: planted\nVersion: 1.0.0\n"
        wheel.writestr(zipfile.ZipInfo(name), text)
' "$out/planted-1.0.0-py3-none-any.whl")
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 --transform 's,^\.,package,' \
  -czf "$out/planted-1.0.0.tgz" -C "$here/src/node" ./index.js ./package.json
cp -r "$here/src/rust" "$work/rust"
(cd "$work/rust" && cargo build -q --release)
pack "$work/rust/target/release/planted" rust-linux-amd64

# Certificates and keys. The keys are made here and used nowhere.
mkdir "$work/keys" && cd "$work/keys"
openssl req -x509 -newkey rsa:3072 -nodes -keyout rsa.key -out rsa.crt -days 36500 -subj "/CN=rsa.example" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ec.key -out ec.crt -days 36500 -subj "/CN=ec.example" 2>/dev/null
openssl req -x509 -newkey ed25519 -nodes -keyout ed.key -out ed.crt -days 36500 -subj "/CN=ed.example" 2>/dev/null
openssl x509 -in ec.crt -outform der -out ec.der
openssl pkcs8 -topk8 -in rsa.key -passout pass:x -out locked.key
openssl pkcs12 -export -inkey ec.key -in ec.crt -passout pass:x -out store.p12
(cd "$here/src/go" && go run ./sshkey) > ssh_key
keytool -importcert -noprompt -storetype JKS -storepass changeit -alias ec -file ec.crt -keystore store.jks 2>/dev/null
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/keys.tar.gz" ./*

# The layout of a container image, with one layer in each compression.
mkdir -p "$work"/root/{app,etc/ssl,lib,usr/bin}
cp "$work/go-linux-amd64" "$work/root/app/server"
cp rsa.crt "$work/root/etc/ssl/cert.pem"
printf '[req]\ndefault_md = sha256\n' > "$work/root/etc/ssl/openssl.cnf"
printf '\177ELF not Go' > "$work/root/usr/bin/native"
cp "$out/planted.jar" "$work/root/lib/app.jar"
python3 -I "$here/image.py" "$work/root" "$work/image.tar"
pack "$work/image.tar" image.tar
du -sh "$out"; ls -la "$out"
