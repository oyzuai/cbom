package arrays;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

/** One method for every kind of name, so a name doesn't say who gets it. */
class Several {
    static Object make(int kind, String name) throws GeneralSecurityException {
        switch (kind) {
            case 0:
                return Cipher.getInstance(name);
            case 1:
                return KeyFactory.getInstance(name);
            case 2:
                return MessageDigest.getInstance(name);
            default:
                return KeyGenerator.getInstance(name);
        }
    }

    static Object[] all() throws GeneralSecurityException {
        return new Object[] {make(0, "RSA"), make(3, "AES"), make(0, "AES"), make(2, "SHA-512")};
    }
}
