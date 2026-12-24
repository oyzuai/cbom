package ex;

import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.net.ssl.SSLSocket;

/** Names that go through the program before they reach Java. */
public enum Names {
  ACCESS("HmacSHA384");

  private final String name;

  Names(String name) {
    this.name = name;
  }

  interface Digest {
    String name();
  }

  static class Strong implements Digest {
    public String name() {
      return "SHA3-256";
    }
  }

  static void use(Digest digest, SSLSocket socket) throws Exception {
    Mac.getInstance(ACCESS.name);
    MessageDigest.getInstance(digest.name());
    MessageDigest.getInstance(System.getProperty("digest", "SHA-224"));
    socket.setEnabledProtocols(new String[] {"TLSv1.3"});
  }

  public static void main(String[] args) throws Exception {
    use(new Strong(), null);
  }
}
