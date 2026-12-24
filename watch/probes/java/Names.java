import java.security.Provider;
import java.security.Security;
import java.util.Map;

/** Every algorithm that this Java has, by the kind of thing that it is asked for as. */
public class Names {
    public static void main(String[] arguments) {
        for (Provider provider : Security.getProviders()) {
            for (Provider.Service service : provider.getServices()) {
                String modes = service.getAttribute("SupportedModes");
                System.out.println("name\t" + service.getType() + "\t" + service.getAlgorithm()
                        + "\t" + (modes == null ? "" : modes));
            }
            for (Map.Entry<Object, Object> entry : provider.entrySet()) {
                String[] parts = entry.getKey().toString().split("\\.", 4);
                if (parts.length == 4 && parts[0].equals("Alg") && parts[1].equals("Alias")) {
                    System.out.println("name\t" + parts[2] + "\t" + parts[3] + "\t");
                }
            }
        }
    }
}
