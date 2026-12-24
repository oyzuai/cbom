package arrays;

import java.security.MessageDigest;

/** An array is handed to a method that puts a name into it. */
class Handed {
    static void fill(String[] names) {
        names[0] = "SHA-1";
        names[1] = System.getenv("DIGEST");
    }

    static MessageDigest make() throws Exception {
        String[] names = {"SHA-256", "SHA-256"};
        fill(names);
        return MessageDigest.getInstance(names[0]);
    }

    /** This one is only read, and has nothing to do with the other. */
    static MessageDigest other() throws Exception {
        String[] names = {"SHA-384"};
        return MessageDigest.getInstance(first(names));
    }

    static String first(String[] names) {
        return names[0];
    }
}
