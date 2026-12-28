package fixture;

import com.jcraft.jsch.Session;
import com.password4j.HashBuilder;
import org.jasypt.util.password.StrongPasswordEncryptor;

final class Calls {
    Object password(HashBuilder hash) {
        return hash.withBcrypt();
    }

    String encode(StrongPasswordEncryptor encoder, String password) {
        return encoder.encryptPassword(password);
    }

    void connect(Session session) throws Exception {
        session.connect();
    }
}
