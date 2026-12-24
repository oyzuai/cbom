package arrays;

import java.security.MessageDigest;
import java.util.Arrays;

/** The list is only read, so nothing gets into its array. */
class Looked {
    static MessageDigest make(String name) throws Exception {
        String[] names = {"SHA-256"};
        if (Arrays.asList(names).contains(name)) {
            return null;
        }
        return MessageDigest.getInstance(names[0]);
    }
}
