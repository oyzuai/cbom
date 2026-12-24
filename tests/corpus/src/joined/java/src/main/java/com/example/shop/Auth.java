package com.example.shop;

import static com.example.shop.Names.SEAL;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.function.Supplier;
import javax.crypto.Cipher;
import javax.crypto.Mac;

/** Whatever a shop signs. {@code MessageDigest.getInstance("MD4")} is only a comment. */
public class Auth {
  private static final int BITS = 3072;
  private final Names.Digest digest = new Names.Digest("SHA-384", 48); // ships: yes

  public byte[] digest(byte[] text) throws GeneralSecurityException {
    return MessageDigest.getInstance(digest.name()).digest(text);
  }

  public Mac mac(boolean isLong) throws GeneralSecurityException {
    var kind = isLong ? Names.Mac.LONG : Names.Mac.SHORT;
    return Mac.getInstance(kind.algorithm());
  }

  /** The compiler puts the constant here. */
  public Cipher seal() throws GeneralSecurityException {
    return Cipher.getInstance(SEAL); // ships: yes
  }

  public List<KeyPair> keys() throws GeneralSecurityException {
    KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA"); // ships: yes
    rsa.initialize(BITS);
    KeyPairGenerator curve = KeyPairGenerator.getInstance("EC"); // ships: yes
    curve.initialize(new ECGenParameterSpec("secp384r1"));
    return List.of(rsa.generateKeyPair(), curve.generateKeyPair());
  }

  public String sign(int length) {
    String hash =
        switch (length) {
          case 32 -> "SHA256";
          case 64 -> {
            yield "SHA512";
          }
          default -> throw new IllegalArgumentException();
        };
    return signature(hash + "with", "RSA"); // ships: yes
  }

  private String signature(String hash, String key) {
    Supplier<Signature> later =
        () -> {
          try {
            return Signature.getInstance(hash + key);
          } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
          }
        };
    return later.get().getAlgorithm();
  }

  /** The compiler leaves out what can never run. */
  public void old() throws GeneralSecurityException {
    if (false) {
      MessageDigest.getInstance("MD5"); // ships: not-found
    }
  }
}
