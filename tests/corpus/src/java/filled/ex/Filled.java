// Commands that something else has a hand in. The lines that say `open` start one
// that isn't known as it is written here.
package ex;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.Function;
import org.apache.commons.exec.CommandLine;

public class Filled {
    static void fill(List<String> words) {
        words.add("openssl");
        words.add("md5");
    }

    static void set(String[] words) {
        words[0] = "openssl";
        words[1] = "md5";
    }

    void given(List<String> more) throws IOException {
        List<String> words = new ArrayList<>();
        fill(words);
        new ProcessBuilder(words).start(); // open
        List<String> started = new ArrayList<>();
        started.add("openssl");
        fill(started);
        new ProcessBuilder(started).start(); // open
        List<String> handed = new ArrayList<>();
        more.forEach(handed::add);
        new ProcessBuilder(handed).start(); // open
        List<String> inside = new ArrayList<>();
        more.forEach(word -> inside.add(word));
        new ProcessBuilder(inside).start(); // open
        String[] array = {"ls", "-l"};
        set(array);
        new ProcessBuilder(array).start(); // open
        List<String> replaced = new ArrayList<>();
        replaced.add("ls");
        replaced.set(0, "openssl");
        new ProcessBuilder(replaced).start(); // open
    }

    void later() throws IOException {
        ProcessBuilder builder = new ProcessBuilder("openssl");
        builder.command().add("md5"); // open
        builder.start();
        new CommandLine("openssl").addArgument("md5"); // open
        CommandLine.parse("openssl").addArgument("md5"); // open
        Function<List<String>, ProcessBuilder> starts = ProcessBuilder::new; // open
    }

    void known() throws IOException {
        List<String> words = new ArrayList<>();
        Collections.addAll(words, "openssl", "dgst", "-md5");
        System.out.println(words + String.join(" ", words));
        for (String word : words) {
            System.out.println(word);
        }
        ProcessBuilder builder = new ProcessBuilder(words); // uses: MD5
        System.out.println(builder.command());
        builder.start();
        String[] array = {"git", "status"};
        System.out.println(Arrays.toString(array));
        new ProcessBuilder(array).start();
        new CommandLine("git").addArgument("status");
        List<String> others = new ArrayList<>();
        others.add("git");
        fill(others);
        new ProcessBuilder(others).start();
        new ProcessBuilder().command("git", "status").start();
    }
}
