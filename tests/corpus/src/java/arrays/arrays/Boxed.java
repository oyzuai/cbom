package arrays;

import java.security.MessageDigest;

/** The same, with the text in an array. */
class Boxed {
    static MessageDigest digest() throws Exception {
        StringBuilder own = new StringBuilder("MD");
        Object[] box = {own};
        more(box);
        return MessageDigest.getInstance(own.toString());
    }

    private static void more(Object[] box) {
        ((StringBuilder) box[0]).append("5");
    }
}
