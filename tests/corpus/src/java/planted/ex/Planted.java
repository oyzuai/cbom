package ex;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.net.ssl.SSLContext;
import org.bouncycastle.crypto.engines.ChaCha7539Engine;

/** Each kind of cryptography the Java reader should find, used once. */
public class Planted {
  /** The name reaches Java through a method of our own. */
  static MessageDigest digest(String name) throws Exception {
    return MessageDigest.getInstance(name);
  }

  static void ciphers() throws Exception {
    Cipher.getInstance("AES/GCM/NoPadding");
    Cipher.getInstance("DESede/CBC/PKCS5Padding");
    Cipher.getInstance("RC4");
    Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    System.out.println(new ChaCha7539Engine().getAlgorithmName());
  }

  static void keys() throws Exception {
    KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
    rsa.initialize(2048);
    KeyPairGenerator curve = KeyPairGenerator.getInstance("EC");
    curve.initialize(new ECGenParameterSpec("secp384r1"));
    KeyPairGenerator.getInstance("ML-DSA-65");
    KeyFactory.getInstance("Ed25519");
    KeyAgreement.getInstance("X25519");
  }

  public static void main(String[] args) throws Exception {
    ciphers();
    keys();
    MessageDigest.getInstance("MD5");
    digest("SHA-1");
    Signature.getInstance("SHA256withECDSA");
    Mac.getInstance("HmacSHA512");
    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    SSLContext.getInstance("TLSv1.2");
    MessageDigest.getInstance(args[0]);
  }
}
