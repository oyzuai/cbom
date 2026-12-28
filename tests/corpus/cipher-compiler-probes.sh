#!/usr/bin/env bash
# Run with Clang and LLD 19.1.7 and JDK 17.0.18. Nothing it builds is run.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
out=$repo/target/cipher-compiler-probes
mkdir -p "$out"/{planted,clean}
cd "$out"

cat > rounds.c <<'EOF'
static volatile unsigned char sigma[] = "expand 32-byte k";
static volatile unsigned output;

static unsigned rot(unsigned x, unsigned n) {
    return (x << n) | (x >> (32 - n));
}

void entry(unsigned a, unsigned b, unsigned c, unsigned d) {
    a += sigma[b & 15];
#pragma clang loop unroll(full)
    for (int i = 0; i < 2; ++i) {
        a += b; d = rot(d ^ a, 16);
        c += d; b = rot(b ^ c, 12);
        a += b; d = rot(d ^ a, 8);
        c += d; b = rot(b ^ c, 7);
    }
    output = a ^ b ^ c ^ d;
}
EOF
cat > clean.c <<'EOF'
static volatile unsigned output;
void entry(unsigned a) {
    output = a + 2;
}
EOF
for name in rounds clean; do
    clang-19 --target=aarch64-linux-gnu -O2 -ffreestanding -nostdlib \
        -fuse-ld=lld -static -Wl,-e,entry -Wl,-s "$name.c" -o "$name.elf"
done

curl -fsSLo bcprov.jar \
    https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk18on/1.80/bcprov-jdk18on-1.80.jar
curl -fsSLo r8.jar \
    https://dl.google.com/dl/android/maven2/com/android/tools/r8/8.5.35/r8-8.5.35.jar
sha256sum -c - <<'SUMS'
e8ad209f8c58d291a37ca9750e9e9fac60596956c983e49dd8282381dd8b3249  bcprov.jar
4733945987ee0a840fafc34080b135259e01678412e07212b23f706334290294  r8.jar
SUMS
cat > CipherCalls.java <<'EOF'
import org.bouncycastle.crypto.engines.Salsa20Engine;
import org.bouncycastle.crypto.generators.SCrypt;

public final class CipherCalls {
    static byte[] password(byte[] input, byte[] salt) {
        return SCrypt.generate(input, salt, 16, 1, 1, 32);
    }

    static void mix(int[] input, int[] output) {
        Salsa20Engine.salsaCore(8, input, output);
    }

    interface Core {
        void apply(int rounds, int[] input, int[] output);
    }

    static Core callback() {
        return Salsa20Engine::salsaCore;
    }
}
EOF
cat > Ordinary.java <<'EOF'
public final class Ordinary {
    static int f(int x) {
        return Integer.rotateLeft(x, 7);
    }
}
EOF
javac --release 17 -cp bcprov.jar -d planted CipherCalls.java
javac --release 17 -d clean Ordinary.java
java -cp r8.jar com.android.tools.r8.D8 --min-api 26 --classpath bcprov.jar \
    --output planted planted/CipherCalls*.class
java -cp r8.jar com.android.tools.r8.D8 --min-api 26 --output clean clean/Ordinary.class
