import java.security.MessageDigest;
import java.util.HexFormat;

public final class Planted {
    public static void main(String[] args) throws Exception {
        byte[] bytes = {1, 2, 3};
        System.out.println(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)));
    }
}
