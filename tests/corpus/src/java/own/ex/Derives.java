package ex;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Keys from a secret, made with nothing but a hash. */
public class Derives {
    /** Named by its method. */
    static byte[] hkdfExpand(byte[] secret, byte[] info) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret, "HmacSHA256"));
        mac.update(info);
        return mac.doFinal(new byte[] {1});
    }

    /** Named by its class. */
    static class ConcatKdf {
        static byte[] derive(byte[] secret, byte[] info) throws GeneralSecurityException {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(ByteBuffer.allocate(4).putInt(1).array());
            digest.update(secret);
            return digest.digest(info);
        }
    }

    /** Only says how one is made. */
    static class Pbkdf2Settings {
        int rounds = 600_000;
    }
}
