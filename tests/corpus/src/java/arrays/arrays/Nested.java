package arrays;

import java.security.MessageDigest;

/** An array is inside another one, through which something is put into it. */
class Nested {
    static MessageDigest make() throws Exception {
        String[] names = {"SHA-256"};
        String[][] all = {names};
        all[0][0] = System.getenv("DIGEST");
        return MessageDigest.getInstance(names[0]);
    }
}
