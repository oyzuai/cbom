package arrays;

import java.security.MessageDigest;
import java.util.Arrays;

/** What is put into the list is put into its array. */
class Listed {
    static MessageDigest make() throws Exception {
        String[] names = {"SHA-256"};
        Arrays.asList(names).set(0, System.getenv("DIGEST"));
        return MessageDigest.getInstance(names[0]);
    }
}
