package fixture;

import com.google.crypto.tink.aead.PredefinedAeadParameters;
import org.bouncycastle.openssl.PEMParser;

final class Parameters {
    Object eax = PredefinedAeadParameters.AES256_EAX;
    Object ctr = PredefinedAeadParameters.AES128_CTR_HMAC_SHA256;
    Class<?> parser = PEMParser.class;
}
