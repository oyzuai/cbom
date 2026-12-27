package fixture;

import java.security.KeyStore;
import java.security.Signature;
import javax.crypto.KEM;
import org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec;
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;
import org.bouncycastle.pqc.jcajce.spec.XMSSParameterSpec;

final class NewAlgorithms {
    static Object[] choices() throws Exception {
        return new Object[] {
            Signature.getInstance("SLH-DSA-SHAKE-192s", "BC"),
            KyberParameterSpec.kyber768,
            KEM.getInstance("X25519MLKEM768"),
            FalconParameterSpec.falcon_512,
            XMSSParameterSpec.SHA2_16_256,
            KeyStore.getInstance("AndroidKeyStore")
        };
    }
}
