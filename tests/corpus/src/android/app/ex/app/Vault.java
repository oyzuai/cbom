package ex.app;

import android.app.Activity;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import ex.Planted;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyGenerator;

/** Keys that stay in the phone's own store, and names that only Android's code form has. */
public class Vault extends Activity {
  /** Android's compiler writes this as the first value of the field, not as code. */
  static String checksum = "SHA3-512";

  /** So this array is made in one instruction. */
  static final String[] OLD = {"MD2", "MD4"};

  @Override
  protected void onCreate(Bundle state) {
    try {
      cipherKey();
      signingKey();
      openingKey();
      MessageDigest.getInstance(checksum);
      old(1);
      Planted.main(new String[] {getString(0x7f010000)});
    } catch (Exception failed) {
      throw new IllegalStateException(failed);
    }
  }

  static void cipherKey() throws Exception {
    KeyGenerator keys = KeyGenerator.getInstance("AES", "AndroidKeyStore");
    keys.init(
        new KeyGenParameterSpec.Builder("vault", 3)
            .setBlockModes("CCM")
            .setEncryptionPaddings("NoPadding")
            .setKeySize(256)
            .build());
    keys.generateKey();
  }

  static void signingKey() throws Exception {
    KeyPairGenerator keys = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
    keys.initialize(
        new KeyGenParameterSpec.Builder("signer", 4)
            .setDigests("SHA-512", "NONE")
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp521r1"))
            .build());
    keys.generateKeyPair();
  }

  /** Android wants a mode for this one too, which means nothing for RSA. */
  static void openingKey() throws Exception {
    KeyPairGenerator keys = KeyPairGenerator.getInstance("RSA", "AndroidKeyStore");
    keys.initialize(
        new KeyGenParameterSpec.Builder("opener", 2)
            .setBlockModes("ECB")
            .setEncryptionPaddings("OAEPPadding")
            .setKeySize(4096)
            .build());
    keys.generateKeyPair();
  }

  static MessageDigest old(int which) throws Exception {
    return MessageDigest.getInstance(OLD[which]);
  }
}
