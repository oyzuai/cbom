package arrays;

import java.security.MessageDigest;

/** A name is put into an array that is in a field, by another method. */
class Put {
    static final String[] NAMES = {"SHA-256"};

    static void change() {
        NAMES[0] = "MD5";
    }

    static MessageDigest make() throws Exception {
        change();
        return MessageDigest.getInstance(NAMES[0]);
    }
}
