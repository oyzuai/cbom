#!/usr/bin/env bash
# Builds the artifacts in tests/corpus/built from their sources. They are kept
# in the repository so that the tests need none of these compilers. After
# running it, update cases.json for whatever was planted.
#
# It needs go 1.27, a JDK, dotnet 11, openssl and its headers,
# gcc, clang with wasm-ld, zig 0.17, cargo 1.99 with cargo-zigbuild, node 22 with npm (which fetches
# the bundlers, bun and deno), python3, helm 3, terraform, php, ruby and bcprov.jar
# (its path in BCPROV), which only the Java compiler reads.
# The Kotlin compiler is run from its jars on Maven Central, whose folder is in
# KOTLIN: kotlin-compiler-embeddable, kotlin-daemon-embeddable, kotlin-stdlib
# and kotlin-reflect, kotlinx-coroutines-core-jvm and annotations.
# android.sh says what it needs for the Android apps.
# dart.sh needs the Dart SDK, whose folder is in DART.
# jvm-real.sh uses the pinned Groovy, Clojure and Scala compilers listed in src/jvm/README.md.
set -euo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
here=$(cd "$(dirname "$0")" && pwd)
out=$here/built
if [[ -L "$out" ]]; then
  printf 'Invalid corpus output directory: %s\n' "$out" >&2
  exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# build-aot.py builds these images with its own pinned toolchains.
mkdir -p "$out"
# newer.* are hand-written source fixtures, with no build step.
find "$out" -mindepth 1 -maxdepth 1 \
  ! -name 'newer.*' \
  ! -name dotnet-aot-linux-x64-clean.zst \
  ! -name dotnet-aot-linux-x64-planted.zst \
  ! -name graal-aot-linux-x64-planted.zst \
  -exec rm -rf -- {} +
cp "$here/src/julia/digests.jl" "$out/"
python3 -I "$here/aot-layouts.py"
python3 "$here/chrome-p256.py"
pack() { node "$here/zstd.js" < "$1" > "$out/$2.zst"; }
python3 -I "$here/extensions.py"

cp "$here/../made/pdb/Hash.fs" "$out/"

# Zig 0.17.1. Keep ordinary function symbols, without embedded debug paths.
cp "$here/src/solidity/Digests.sol" "$out/"
cp "$here/src/zig/choices.zig" "$out/"
zig build-exe "$out/choices.zig" -O Debug -fno-strip -femit-bin="$work/zig-full"
strip --strip-debug "$work/zig-full" -o "$work/zig-choices"
pack "$work/zig-choices" zig-choices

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
go_program checks linux amd64 go-checks &
go_program checks linux arm64 go-checks-arm64 &
go_program clean linux amd64 go-clean &
wait
# These are also read as they were written.
(cd "$here/src/joined/go" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$work/go-joined" ./cmd/server)
pack "$work/go-joined" go-joined
python3 "$here/go-wrappers.py"

java_classes() { javac -g:source,lines --release "${2:-17}" -cp "${BCPROV:-}" -d "$work/java/$1" "$here/src/java/$1"/*/*.java; }
for project in planted library arrays clean; do java_classes $project; done
jar_of() { jar --create --date=2026-01-01T00:00:00Z --file "$@"; }
python3 "$here/jvm.py"
bash "$here/jvm-real.sh"
javac -g:source,lines --release 17 -d "$work/java/joined" \
  "$here"/src/joined/java/src/main/java/com/example/shop/*.java
jar_of "$out/joined.jar" -C "$work/java/joined" .
java -cp "$KOTLIN/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect \
  -cp "$(echo "$KOTLIN"/kotlin-stdlib-[0-9]*.jar)" -jvm-target 17 -d "$work/java/joined-kotlin" \
  "$here"/src/joined/kotlin/src/main/kotlin/com/example/shop/*.kt
jar_of "$out/joined-kotlin.jar" -C "$work/java/joined-kotlin" .
# What these are called is all that matters of the libraries.
javac -g:source,lines --release 17 -implicit:none -sourcepath "$here/src/java/libraries" \
  -d "$work/java/checks" "$here/src/java/checks/ex/Checks.java"
jar_of "$out/checks.jar" -C "$work/java/checks" .
javac -g:source,lines --release 17 -implicit:none -sourcepath "$here/src/java/libraries" \
  -d "$work/java/known" "$here/src/java/known/ex/Known.java"
jar_of "$out/known.jar" -C "$work/java/known" .
python3 "$here/java-library-meanings.py"
python3 "$here/java-newer-algorithms.py"
javac -g:source,lines --release 17 -implicit:none -sourcepath "$here/src/java/libraries" \
  -d "$work/java/library-calls" "$here/src/java/library-meanings/Calls.java"
jar_of "$out/java-library-calls.jar" -C "$work/java/library-calls" .
javac -g:source,lines --release 17 -implicit:none -sourcepath "$here/src/java/libraries" \
  -d "$work/java/library-parameters" "$here/src/java/library-meanings/Parameters.java"
jar_of "$out/java-library-parameters.jar" -C "$work/java/library-parameters" .
java -cp "$KOTLIN/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect \
  -cp "$(echo "$KOTLIN"/kotlin-stdlib-[0-9]*.jar)" -jvm-target 17 \
  -d "$work/java/library-calls-kotlin" "$here/src/java/library-meanings/Calls.kt" \
  "$here/src/java/libraries"
jar_of "$out/kotlin-library-calls.jar" -C "$work/java/library-calls-kotlin" .
javac -g:source,lines --release 17 -implicit:none -sourcepath "$here/src/java/libraries" \
  -d "$work/java/filled" "$here/src/java/filled/ex/Filled.java"
jar_of "$out/filled.jar" -C "$work/java/filled" .
jar_of "$out/planted.jar" -C "$work/java/planted" .
jar_of "$out/clean.jar" -C "$work/java/clean" .
jar_of "$out/arrays.jar" -C "$work/java/arrays" .
java_classes commands
jar_of "$out/commands.jar" -C "$work/java/commands" .
java_classes own
jar_of "$out/own.jar" -C "$work/java/own" .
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
for project in planted clean classic basic checks libraries own commands starts; do
  cp -r "$here/src/dotnet/$project" "$work/dotnet-$project"
done
(cd "$work/dotnet-planted" && dotnet publish -v q --nologo -o "$work/dll" \
  && dotnet publish -v q --nologo -r linux-x64 --no-self-contained -p:PublishSingleFile=true -o "$work/single" \
  && dotnet pack -v q --nologo -o "$work/nupkg")
(cd "$work/dotnet-clean" && dotnet publish -v q --nologo -o "$work/dll")
for project in classic basic checks own commands starts; do
  (cd "$work/dotnet-$project" && dotnet build -v q --nologo -c Release)
done
for version in net20 net48; do
  cp "$work/dotnet-classic/bin/Release/$version/Classic.exe" "$out/classic-$version.exe"
done
cp "$work/dotnet-basic/bin/Release/net48/Basic.dll" "$out"
for project in pages pages-clean; do
  python3 -I "$here/archive.py" "$here/src/dotnet/$project" "$out/dotnet-$project.zip"
done
cp "$work/dotnet-checks/bin/Release/net11.0/Checks.dll" "$out/checks.dll"
cp "$work/dotnet-own/bin/Release/net11.0/Own.dll" "$out/own.dll"
cp "$work/dotnet-commands/bin/Release/net11.0/Commands.dll" "$out/commands.dll"
cp "$work/dotnet-starts/bin/Release/net11.0/Starts.dll" "$out/starts.dll"
cp "$work/dll/Planted.dll" "$work/dll/Clean.dll" "$out"
cp "$work"/nupkg/*.nupkg "$out/planted.nupkg"
pack "$work/single/Planted" dotnet-single-file
cp -r "$here/src/joined/csharp/src" "$work/dotnet-joined"
(cd "$work/dotnet-joined" && dotnet build -v q --nologo -c Release -o "$work/joined-dll")
cp "$work/joined-dll/Shop.dll" "$out/joined.dll"

# One assembly for each way in which an address can come to a client.
cp -r "$here/src/dotnet/opens" "$work/dotnet-opens"
for part in $(sed -n 's/^#e*l*if //p' "$work/dotnet-opens/Opens.cs"); do
  (cd "$work/dotnet-opens" && rm -rf obj \
    && dotnet build -v q --nologo -c Release -p:Part="$part" -o "$work/opens-out")
  mkdir -p "$work/opens" && cp "$work/opens-out/$part.dll" "$work/opens"
done
jar_of "$here/opens.zip" --no-manifest -C "$work/opens" .

bash "$here/android.sh"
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
shipped="$here/src/joined"
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -cf "$out/c-source.tar" -C "$shipped" c
mkdir shipped
for file in main.c seal.c login.cpp; do
  (cd "$shipped" && gcc -g -gz -O2 -ffunction-sections -ffile-prefix-map="$shipped"=. -c "c/$file" -o "$work/c/shipped/$file.o")
done
g++ -Wl,--gc-sections shipped/*.o -lcrypto -o c-shipped
for program in c-*; do pack "$program" "$program"; done
cp libown.a "$out"
# Source of Dart and Swift, without its tests.
source_of() {
  tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 --mode=go=rX,u+rw \
    --exclude=test --exclude=Tests -cf - -C "$2" . | gzip -n > "$out/$1"
}
source_of dart-source.tar.gz "$here/src/dart-source"
source_of swift-source.tar.gz "$here/src/joined/apple"
"$here/apple.sh" "$out"
"$here/dart.sh" "$out"
mkdir -p base/usr/bin base/etc app/app
cp c-linux-amd64 base/usr/bin/tool
printf 'NAME="Planted"\n' > base/etc/os-release
cp server app/app
python3 -I "$here/layers.py" base app usr/bin/tool image-layers.tar
pack image-layers.tar image-layers.tar
cd "$here"

# WebAssembly, with names, as part of a package without them, and as a component.
# A component that only holds a module is a header, a 1 and that with its length.
mkdir -p "$work/wasm/package" && cd "$work/wasm"
wasm() { # name of the output, more flags
  clang --target=wasm32 -nostdlib -ffreestanding -fno-builtin -O2 -Wl,--no-entry \
    "${@:2}" "$here/src/wasm/planted.c" -o "$1"
}
wasm wasm-named.wasm -Wl,--allow-undefined -DOPENSSL '-DSHA256="sha256_transform"' '-DMD5="md5_transform"'
wasm wasm-clean.wasm -Wl,-s -DCLEAN
wasm package/digests.wasm -Wl,-s '-DSHA256="b"' '-DMD5="c"'
wasm sponge.wasm -Wl,-s '-DKECCAK="d"'
cp "$here/src/wasm/package/"* package
printf 'module.exports = "%s";\n' "$(base64 -w0 sponge.wasm)" > package/packed.js
node -e '
  const module = require("fs").readFileSync("sponge.wasm");
  let [length, rest] = [[], module.length];
  do length.push((rest & 127) | (rest > 127 ? 128 : 0)); while ((rest >>= 7));
  const head = [0, 97, 115, 109, 13, 0, 1, 0, 1, ...length];
  require("fs").writeFileSync("wasm-component.wasm", Buffer.concat([Buffer.from(head), module]));
'
cp wasm-*.wasm "$out"
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 --mode=u+rw,go+r \
  -czf "$out/planted-wasm-1.0.0.tgz" package
cd "$here"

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
python3 "$here/cipher-marks.py"
# One program as it is written, and as it is shipped with its source map.
packed --transform 's,^\.,checkout,' -czf "$out/node-checkout.tar.gz" -C "$here/src/joined/node" .
mkdir -p "$work/shipped/node_modules"
cp -r "$here/src/joined/node/." "$work/shipped"
cp -r "$node_src/library" "$work/shipped/node_modules/planted-library"
(cd "$work/shipped" && "$work/tools/node_modules/.bin/esbuild" src/main.ts --log-level=error \
  --bundle --minify --sourcemap --platform=node --outfile=dist/main.js)
packed --transform 's,^\.,shipped,' -czf "$out/node-shipped.tar.gz" -C "$work/shipped/dist" .
# The same program in one file, by each tool that makes one.
npm install --silent --prefix "$work/apps" @electron/asar@4.3.4 bun@1.5.0 deno@2.9.10 postject@1.0.0-alpha.6
(
  cd "$work/shipped"
  bin=$work/apps/node_modules/.bin
  mkdir electron
  cp dist/* package.json electron
  "$bin/asar" pack electron "$out/node-electron.asar"
  "$bin/bun" build --compile src/main.ts --outfile "$work/bun" > /dev/null
  # Deno takes itself instead of fetching the smaller program that it uses else.
  DENORT_BIN=$(echo "$work"/apps/node_modules/@deno/*/deno) "$bin/deno" compile --quiet --no-check \
    --sloppy-imports --output "$work/deno" src/main.ts
  "$work/tools/node_modules/.bin/esbuild" src/main.ts --log-level=error --bundle --platform=node \
    --outfile=app.js
  echo '{"main": "app.js", "output": "app.blob", "disableExperimentalSEAWarning": true}' > sea.json
  node --experimental-sea-config sea.json 2> /dev/null
  cp "$(command -v node)" "$work/node"
  "$bin/postject" "$work/node" NODE_SEA_BLOB app.blob \
    --sentinel-fuse NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2 > /dev/null
)
python3 -I "$here/cut.py" bun "$work/bun" "$out/node-bun"
python3 -I "$here/cut.py" deno "$work/deno" "$out/node-deno"
python3 -I "$here/cut.py" "$work/shipped/app.blob" "$work/node" "$out/node-sea"

"$here/scripts.sh" "$out"
# `src/python/run.py` runs what is planted against the real libraries.
python3 -I "$here/python.py" "$here/src/python" "$out"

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
# The same program as source, as registries have it.
cp -r "$here/src/rust" "$work/rust-source"
(cd "$work/rust-source" && CARGO_TARGET_DIR=$work/rust-crate \
  cargo package -q --locked --no-verify --allow-dirty -p planted)
cp "$work/rust-crate/package/planted-1.0.0.crate" "$out"
rust_program clean "" release rust-clean
(cd "$here/src/joined/rust" && CARGO_TARGET_DIR=$work/rust-joined cargo build -q --locked --release)
pack "$work/rust-joined/release/shop" rust-joined

# What is not read yet.

# Settings and scripts, most of which are used the way they are written.
settings=$here/src/settings
python3 "$here/dnssec-fixtures.py"
helm package "$settings/chart" --destination "$work" > /dev/null
mv "$work/planted-1.0.0.tgz" "$out/chart.tgz"
cp "$settings/kubernetes/all.yaml" "$out/kubernetes.yaml"
cp "$settings"/{docker/Dockerfile,nginx/nginx.conf,openssl/openssl.cnf} "$out"
cp "$settings"/{apache/httpd.conf,haproxy/haproxy.cfg} "$out"
python3 "$here/settings-fixtures.py"
cp "$settings/envoy/envoy.yaml" "$out"
cp "$settings/cloudformation/stack.yaml" "$out/cloudformation.yaml"
cp "$settings"/{dotnet/*,iis/applicationHost}.config "$out"
cp "$settings"/{ssh/sshd_config,shell/keys.sh,sql/schema.sql} "$out"
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/terraform.tar.gz" -C "$settings/terraform" .
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/ansible.tar.gz" -C "$settings/ansible" .
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/windows.tar.gz" -C "$settings/windows" .
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/azure.tar.gz" -C "$settings/azure" .
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/pulumi.tar.gz" -C "$settings/pulumi" .
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/java-settings.tar.gz" -C "$settings/java" .
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/java-servers.tar.gz" -C "$settings/java-servers" .
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/postfix.tar.gz" -C "$settings/postfix" .
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/machines.tar.gz" -C "$settings/machines" .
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
bash "$here/packages.sh" "$out"
python3 -I "$here/linux-kernel.py"
gcc -O2 -fno-pic -mcmodel=kernel -fno-asynchronous-unwind-tables -c "$here/../made/kernel-module.c" -o "$out/kernel-module.ko"
du -sh "$out"; ls -la "$out"
