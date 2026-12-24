package arrays;

import java.security.MessageDigest;
import java.util.function.Consumer;

/** The platform hands the array to code that can't be told here. */
class Passed {
    static MessageDigest make(Consumer<String[]> change) throws Exception {
        String[] names = {"SHA-256"};
        change.accept(names);
        return MessageDigest.getInstance(names[0]);
    }
}
