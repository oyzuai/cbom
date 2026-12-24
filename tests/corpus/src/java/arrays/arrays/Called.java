package arrays;

import java.io.File;
import java.io.FilenameFilter;
import java.security.MessageDigest;

/** The platform calls a method that the program calls too. */
class Called implements FilenameFilter {
    @Override
    public boolean accept(File folder, String name) {
        try {
            return MessageDigest.getInstance(name) != null;
        } catch (Exception e) {
            return false;
        }
    }

    static String[] list(File folder) {
        new Called().accept(folder, "SHA-224");
        return folder.list(new Called());
    }
}
