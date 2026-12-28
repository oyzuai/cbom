#!/usr/bin/env bash
# Build two real class-file inputs for the rules gate. Use a JDK 17 or later.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/target/rules-proof"
mkdir -p "$out"
javac -version
cat >"$out/LegacySignature.java" <<'EOF'
import java.security.Signature;
class LegacySignature {
    static Signature engine() throws Exception {
        return Signature.getInstance("SHA1withRSA");
    }
}
EOF
cat >"$out/ChecksumOnly.java" <<'EOF'
import java.security.MessageDigest;
class ChecksumOnly {
    static byte[] checksum(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(data);
    }
}
EOF
javac --release 17 -d "$out" "$out/LegacySignature.java" "$out/ChecksumOnly.java"
jar --create --file "$out/legacy-signature.jar" -C "$out" LegacySignature.class
jar --create --file "$out/checksum-only.jar" -C "$out" ChecksumOnly.class
