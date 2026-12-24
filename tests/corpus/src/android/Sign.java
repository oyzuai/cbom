import com.android.apksig.ApkSigner;
import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;

/** Signs an apk: input, output, and a PKCS #12 store with the password "x". */
class Sign {
  public static void main(String[] args) throws Exception {
    KeyStore store = KeyStore.getInstance("PKCS12");
    store.load(new FileInputStream(args[2]), "x".toCharArray());
    String alias = store.aliases().nextElement();
    PrivateKey key = (PrivateKey) store.getKey(alias, "x".toCharArray());
    X509Certificate certificate = (X509Certificate) store.getCertificate(alias);
    var signer = new ApkSigner.SignerConfig.Builder("app", key, List.of(certificate)).build();
    new ApkSigner.Builder(List.of(signer))
        .setInputApk(new File(args[0]))
        .setOutputApk(new File(args[1]))
        .setV1SigningEnabled(false)
        .setV2SigningEnabled(true)
        .setV3SigningEnabled(true)
        .build()
        .sign();
  }
}
