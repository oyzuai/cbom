// Libraries that do it for their callers, and aren't in the jar. The comments say
// what each line uses.
package ex;

import static com.nimbusds.jose.JWSAlgorithm.ES384;

import com.auth0.jwt.algorithms.Algorithm;
import com.google.common.hash.Hashing;
import io.jsonwebtoken.Jwts;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.codec.digest.HmacAlgorithms;
import org.apache.commons.codec.digest.HmacUtils;

public class Known {
    String digests(byte[] data) {
        String all = DigestUtils.sha256Hex(data); // uses: SHA-256
        all += new DigestUtils("SHA3-512").digestAsHex(data); // uses: SHA3-512
        all += org.springframework.util.DigestUtils.md5DigestAsHex(data); // uses: MD5
        return all + Hashing.sha512() + Hashing.murmur3_128(); // uses: SHA-512
    }

    String mac(byte[] key, byte[] data) {
        return new HmacUtils(HmacAlgorithms.HMAC_SHA_384, key).hmacHex(data); // uses: HMAC-SHA-384
    }

    Object[] tokens(String secret) {
        return new Object[] {
            Algorithm.HMAC256(secret), // uses: HMAC-SHA-256
            Jwts.ENC.A256GCM, // uses: AES-GCM-256
            ES384, // uses: ECDSA-P-384 SHA-384
        };
    }

    java.util.function.Supplier<Object> later() {
        return Hashing::sha1; // uses: SHA-1
    }

    /** What it does with the methods it gets is not followed. */
    static class Longer extends DigestUtils {
        Longer() {
            super("SHA3-512"); // uses: SHA3-512
        }
    }
}
