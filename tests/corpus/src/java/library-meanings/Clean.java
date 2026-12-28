package fixture;

import fixture.crypto.CipherStore;
import java.util.HashMap;

final class Clean {
    Object save(CipherStore store) {
        return new HashMap<>().put("value", store);
    }
}
