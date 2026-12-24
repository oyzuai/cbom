package arrays;

import java.security.MessageDigest;

/** The platform puts what it is given into an array. */
class Copied {
    static final String[] NAMES = {"SHA-256"};

    static MessageDigest make(String[] given) throws Exception {
        System.arraycopy(given, 0, NAMES, 0, 1);
        return MessageDigest.getInstance(NAMES[0]);
    }

    static void call() throws Exception {
        make(new String[] {"SHA-512"});
    }
}
