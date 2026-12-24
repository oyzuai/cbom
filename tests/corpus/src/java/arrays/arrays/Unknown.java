package arrays;

import java.security.MessageDigest;

/** A name that means nothing to the class that gets it. */
class Unknown {
    static MessageDigest handed() throws Exception {
        return digest("AES");
    }

    static MessageDigest joined() throws Exception {
        return joined("DES", "ECB");
    }

    private static MessageDigest digest(String name) throws Exception {
        return MessageDigest.getInstance(name);
    }

    private static MessageDigest joined(String from, String to) throws Exception {
        return MessageDigest.getInstance(from + "/" + to);
    }
}
