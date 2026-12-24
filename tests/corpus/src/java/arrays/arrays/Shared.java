package arrays;

import java.security.MessageDigest;

/** Another method finds the text in a field, and adds to it. */
class Shared {
    private StringBuilder name;

    MessageDigest digest() throws Exception {
        StringBuilder own = new StringBuilder("MD");
        name = own;
        more();
        return MessageDigest.getInstance(own.toString());
    }

    private void more() {
        name.append("5");
    }
}
