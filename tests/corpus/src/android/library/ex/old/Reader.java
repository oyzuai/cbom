package ex.old;

import org.bouncycastle.crypto.digests.MD5Digest;
import org.bouncycastle.crypto.engines.DESEngine;
import org.bouncycastle.crypto.params.KeyParameter;

/** Uses a library whose classes get other names, and are partly put into this one. */
public class Reader {
  public static void main(String[] files) {
    byte[] block = new byte[8];
    DESEngine cipher = new DESEngine();
    cipher.init(false, new KeyParameter(files[0].getBytes()));
    cipher.processBlock(block, 0, block, 0);
    MD5Digest digest = new MD5Digest();
    digest.update(block, 0, block.length);
    digest.doFinal(new byte[digest.getDigestSize()], 0);
  }
}
