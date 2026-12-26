// Programs that are started, written in the ways that Java has. The comments say
// what each line uses.
package ex;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class Commands {
    private static final String TOOL = "openssl";
    private static final String[] ALWAYS = {"openssl", "dgst", "-sha384", "a"};

    Process constant() throws IOException {
        return Runtime.getRuntime().exec(ALWAYS); // uses: SHA-384
    }

    void line(String file) throws IOException {
        Runtime.getRuntime().exec("openssl dgst -sha256 " + file); // uses: SHA-256
    }

    void words(File file) throws IOException {
        Runtime.getRuntime().exec(new String[] {"openssl", "dgst", "-md5", file.getPath()}); // uses: MD5
    }

    Process each(String in, String out) throws IOException {
        return new ProcessBuilder(TOOL, "enc", "-aes-256-cbc", "-pbkdf2", "-in", in, "-out", out).start(); // uses: AES-CBC-256 PBKDF2
    }

    Process list(String file) throws IOException {
        List<String> words = new ArrayList<>();
        words.add("openssl");
        words.add("dgst");
        words.add("-sha512");
        words.add(file);
        return new ProcessBuilder(words).start(); // uses: SHA-512
    }

    Process both(boolean isOld) throws IOException {
        List<String> words = new ArrayList<>(Arrays.asList("openssl", "dgst"));
        words.add(isOld ? "-sha1" : "-sha224");
        return new ProcessBuilder(words).directory(new File("a")).start(); // uses: SHA-1 SHA-224
    }

    void shell() throws IOException {
        ProcessBuilder builder = new ProcessBuilder();
        builder.command("sh", "-c", "sha256sum a | ssh-keygen -t ed25519"); // uses: SHA-256 Ed25519
        Runtime.getRuntime().exec("openssl version -a".split(" "));
    }

    void other() throws IOException {
        new ProcessBuilder("git", "commit", "-m", "a").start();
        new ProcessBuilder(Arrays.asList("ls", "-l")).start();
    }
}
