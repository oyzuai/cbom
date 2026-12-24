package pieces;

import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.Mac;

/** Names that are put together from pieces when the program runs. */
public class Pieces {
    private final String cipher;
    private final String mode;

    Pieces(String cipher, String mode) {
        this.cipher = cipher;
        this.mode = mode;
    }

    /** Nothing here is a cipher that isn't used, such as Twofish with GCM. */
    static Pieces[] all() {
        return new Pieces[] {
            new Pieces("AES", "GCM"),
            new Pieces("Twofish", "CTR"),
            new Pieces("Serpent", "CBC"),
        };
    }

    Cipher create() throws Exception {
        return Cipher.getInstance(cipher + "/" + mode + "/NoPadding");
    }

    static Mac mac(int size) throws Exception {
        String digest = size > 256 ? "SHA512" : "SHA256";
        return Mac.getInstance("Hmac".concat(digest));
    }

    static KeyPairGenerator keys(String curve) throws Exception {
        KeyPairGenerator keys = KeyPairGenerator.getInstance("EC");
        keys.initialize(new ECGenParameterSpec(curve));
        return keys;
    }

    public static void main(String[] args) throws Exception {
        for (Pieces pieces : all()) {
            pieces.create();
        }
        mac(args.length);
        keys("secp384r1");
    }
}
