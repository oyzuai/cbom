package lib;

import java.security.MessageDigest;

/** A dependency that uses cryptography by itself. */
public class Library {
  public static byte[] digest(byte[] data) throws Exception {
    return MessageDigest.getInstance("SHA-384").digest(data);
  }
}
