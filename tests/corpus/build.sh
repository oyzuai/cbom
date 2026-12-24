#!/usr/bin/env bash
# Builds the artifacts in tests/corpus/built from their sources. They are kept
# in the repository so that the tests need none of these compilers. After
# running it, update cases.json for whatever was planted.
#
# It needs go 1.27, a JDK, dotnet 10, openssl and its headers,
# gcc, cargo 1.99 with cargo-zigbuild and zig, node 22 with npm (which fetches
# the bundlers), python3, helm 3, terraform and bcprov.jar
# (its path in BCPROV), which only the Java compiler reads.
set -euo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
here=$(cd "$(dirname "$0")" && pwd)
out=$here/built
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rm -rf "$out" && mkdir -p "$out"
pack() { node "$here/zstd.js" < "$1" > "$out/$2.zst"; }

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
# These are also read as they were written.
(cd "$here/src/joined/go" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$work/go-joined" ./cmd/server)
pack "$work/go-joined" go-joined

java_classes() { javac -g:source,lines --release "${2:-17}" -cp "${BCPROV:-}" -d "$work/java/$1" "$here/src/java/$1"/*/*.java; }
for project in planted library arrays clean; do java_classes $project; done
jar_of() { jar --create --date=2026-01-01T00:00:00Z --file "$@"; }
jar_of "$out/planted.jar" -C "$work/java/planted" .
jar_of "$out/clean.jar" -C "$work/java/clean" .
jar_of "$out/arrays.jar" -C "$work/java/arrays" .
java_classes pieces
jar_of "$out/pieces.jar" -C "$work/java/pieces" .
# Older compilers put texts together in another way.
rm -r "$work/java/pieces"
java_classes pieces 8
jar_of "$out/pieces-8.jar" -C "$work/java/pieces" .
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
for project in planted clean classic basic; do
  cp -r "$here/src/dotnet/$project" "$work/dotnet-$project"
done
(cd "$work/dotnet-planted" && dotnet publish -v q --nologo -o "$work/dll" \
  && dotnet publish -v q --nologo -r linux-x64 --no-self-contained -p:PublishSingleFile=true -o "$work/single" \
  && dotnet pack -v q --nologo -o "$work/nupkg")
(cd "$work/dotnet-clean" && dotnet publish -v q --nologo -o "$work/dll")
for project in classic basic; do
  (cd "$work/dotnet-$project" && dotnet build -v q --nologo -c Release)
done
for version in net20 net48; do
  cp "$work/dotnet-classic/bin/Release/$version/Classic.exe" "$out/classic-$version.exe"
done
cp "$work/dotnet-basic/bin/Release/net48/Basic.dll" "$out"
cp "$work/dll/Planted.dll" "$work/dll/Clean.dll" "$out"
cp "$work"/nupkg/*.nupkg "$out/planted.nupkg"
pack "$work/single/Planted" dotnet-single-file

# JavaScript as it is published, installed and bundled.
node_src=$here/src/node
packed() { tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 --mode=u+rw,go+r "$@"; }
packed --transform 's,^\.,package,' -czf "$out/planted-1.0.0.tgz" -C "$node_src/planted" .
packed --transform 's,^\.,package,' -czf "$out/clean-1.0.0.tgz" -C "$node_src/clean" .
cp -r "$node_src/planted" "$work/app"
mkdir "$work/app/node_modules"
cp -r "$node_src/library" "$work/app/node_modules/planted-library"
packed --transform 's,^\.,app,' -czf "$out/node-app.tar.gz" -C "$work/app" .
npm install --silent --prefix "$work/tools" esbuild@0.28.2 webpack@5.114.2 webpack-cli@7.3.3
tool() { (cd "$work/app" && "$work/tools/node_modules/.bin/$1" "${@:2}"); }
tool esbuild index.js --log-level=error --bundle --minify --platform=node --format=esm \
  --external:bcryptjs --external:jsonwebtoken --outfile="$out/node-esbuild.mjs"
tool webpack --mode production --target node --entry ./index.js --output-library-type commonjs2 \
  --externals-type commonjs --externals bcryptjs --externals jsonwebtoken \
  -o "$work/webpack" --output-filename node-webpack.js > /dev/null
cp "$work/webpack/node-webpack.js" "$out"
tool esbuild "$node_src/web.ts" --log-level=error --minify --outfile="$out/web.min.js"
cp "$node_src/web.ts" "$node_src/page.html" "$out"
# One program as it is written, and as it is shipped with its source map.
packed --transform 's,^\.,checkout,' -czf "$out/node-checkout.tar.gz" -C "$here/src/joined/node" .
mkdir -p "$work/shipped/node_modules"
cp -r "$here/src/joined/node/." "$work/shipped"
cp -r "$node_src/library" "$work/shipped/node_modules/planted-library"
(cd "$work/shipped" && "$work/tools/node_modules/.bin/esbuild" src/main.ts --log-level=error \
  --bundle --minify --sourcemap --platform=node --outfile=dist/main.js)
packed --transform 's,^\.,shipped,' -czf "$out/node-shipped.tar.gz" -C "$work/shipped/dist" .

rust_program() { # program, target or nothing, profile, name
  local folder=$work/rust-$4 build=build
  if [ -n "$2" ]; then build=zigbuild; fi
  (cd "$here/src/rust" && CARGO_TARGET_DIR=$folder \
    cargo $build -q --locked --profile "$3" -p "$1" ${2:+--target "$2"})
  local built=$folder/$2/$3/$1
  if [ -e "$built.exe" ]; then built=$built.exe; fi
  pack "$built" "$4"
}
# Those of zig have no names, as most programs that are given to others.
rust_program planted "" release rust-linux-amd64
rust_program planted "" small rust-small
rust_program planted aarch64-unknown-linux-gnu release rust-linux-arm64
rust_program planted x86_64-pc-windows-gnu release rust-windows-amd64.exe
rust_program planted aarch64-apple-darwin release rust-darwin-arm64
rust_program tls "" release rust-tls
rust_program clean "" release rust-clean

# What is not read yet.
(cd "$here/src/python" && python3 -I -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as wheel:
    for name in ("planted.py", "planted-1.0.0.dist-info/METADATA"):
        text = open(name).read() if name.endswith(".py") else "Metadata-Version: 2.1\nName: planted\nVersion: 1.0.0\n"
        wheel.writestr(zipfile.ZipInfo(name), text)
' "$out/planted-1.0.0-py3-none-any.whl")
gcc -s -O2 "$here/src/c/main.c" -lcrypto -o "$work/native"
pack "$work/native" native-openssl

# Settings and scripts, most of which are used the way they are written.
settings=$here/src/settings
helm package "$settings/chart" --destination "$work" > /dev/null
mv "$work/planted-1.0.0.tgz" "$out/chart.tgz"
cp "$settings/kubernetes/all.yaml" "$out/kubernetes.yaml"
cp "$settings"/{docker/Dockerfile,nginx/nginx.conf,openssl/openssl.cnf} "$out"
cp "$settings"/{ssh/sshd_config,shell/keys.sh,sql/schema.sql} "$out"
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/terraform.tar.gz" -C "$settings/terraform" .
# It makes a plan without an account, since nothing in it asks for one.
cp -r "$settings/terraform" "$work/terraform"
(cd "$work/terraform" && terraform init -input=false > /dev/null \
  && terraform plan -input=false -refresh=false -out=plan > /dev/null \
  && terraform show -json plan > "$out/terraform-plan.json")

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
