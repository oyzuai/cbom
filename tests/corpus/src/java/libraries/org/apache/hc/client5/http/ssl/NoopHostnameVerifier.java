package org.apache.hc.client5.http.ssl;

/** Only to compile with, as it is called in Apache's library. */
public class NoopHostnameVerifier implements javax.net.ssl.HostnameVerifier {
    public static final NoopHostnameVerifier INSTANCE = new NoopHostnameVerifier();

    @Override
    public boolean verify(String host, javax.net.ssl.SSLSession session) {
        return true;
    }
}
