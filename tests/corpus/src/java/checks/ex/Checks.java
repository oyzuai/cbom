package ex;

import io.vertx.core.net.NetClientOptions;
import java.net.URI;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;

/**
 * Connections with and without a check of the certificate. What each line has behind it is the
 * answer for it, from the source and from the program.
 */
public class Checks {
    private static final HostnameVerifier NONE = (host, session) -> true; // check: hostname-off

    /** Trusts everyone. */
    static class Everyone implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String type) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type)
                throws CertificateException {} // check: off

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    /** Leaves it to another one. */
    static class Other extends Everyone {
        private final X509TrustManager next;
        private final boolean all;

        Other(X509TrustManager next, boolean all) {
            this.next = next;
            this.all = all;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type)
                throws CertificateException {
            if (chain.length == 0) {
                throw new CertificateException("nothing");
            }
            next.checkServerTrusted(chain, type);
        }
    }

    /** Only if it is asked to. */
    static class Some extends Other {
        private final X509TrustManager mine;
        private final boolean insecure;

        Some(X509TrustManager mine, boolean insecure) {
            super(mine, insecure);
            this.mine = mine;
            this.insecure = insecure;
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type)
                throws CertificateException {
            if (insecure) { // check: maybe
                return;
            }
            mine.checkServerTrusted(chain, type);
        }
    }

    /** Tells of it, and goes on. */
    static class Loud extends Everyone {
        @Override
        public void checkServerTrusted(X509Certificate[] chain, String type) {
            System.out.println("trusting " + chain[0].getSubjectX500Principal()); // check: off
        }
    }

    static class Hosts implements HostnameVerifier {
        private final HostnameVerifier next = HttpsURLConnection.getDefaultHostnameVerifier();

        @Override
        public boolean verify(String host, SSLSession session) {
            return next.verify(host, session);
        }
    }

    static NetClientOptions options(boolean insecure) {
        return new NetClientOptions()
                .setVerifyHost(false) // check: hostname-off
                .setTrustAll(insecure); // check: maybe
    }

    static NetClientOptions good() {
        return new NetClientOptions().setVerifyHost(true).setTrustAll(false);
    }

    public static void main(String[] arguments) throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        X509TrustManager first = new Other(new Everyone(), true);
        TrustManager[] all = {
            new Some(first, arguments.length > 1), new Loud(), new Everyone(),
        };
        context.init(null, all, null);
        HttpsURLConnection connection =
                (HttpsURLConnection) URI.create("https://a.example").toURL().openConnection();
        connection.setSSLSocketFactory(context.getSocketFactory());
        connection.setHostnameVerifier(NONE);
        connection.setHostnameVerifier(new Hosts());
        connection.setHostnameVerifier(NoopHostnameVerifier.INSTANCE); // check: hostname-off
        connection.setHostnameVerifier(
                new HostnameVerifier() {
                    @Override
                    public boolean verify(String host, SSLSession session) {
                        return true; // check: hostname-off
                    }
                });
        String property = "jdk.internal.httpclient.disableHostnameVerification";
        System.setProperty(property, "true"); // check: hostname-off
        System.out.println(options(arguments.length > 2) + " " + good());
    }
}
