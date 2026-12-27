package ex.net;

import java.io.IOException;
import okhttp3.HttpUrl;
import okhttp3.OkHttpClient;
import okhttp3.Request;

/** Asks a server with OkHttp, which the shrinker gives other names. */
public class Fetch {
    static final OkHttpClient CLIENT = new OkHttpClient();

    public static void main(String[] arguments) throws IOException {
        System.out.println(text() + address() + plain() + told(arguments[0]));
    }

    static int text() throws IOException {
        return send(new Request.Builder().url("https://a.example.com/x").build());
    }

    static int address() throws IOException {
        HttpUrl base = HttpUrl.get("https://b.example.com/");
        return send(new Request.Builder().url(base.newBuilder().addPathSegment("y").build()).build());
    }

    /** Without TLS. */
    static int plain() throws IOException {
        return send(new Request.Builder().url("http://c.example.com/z").build());
    }

    static int told(String address) throws IOException {
        return send(new Request.Builder().url(address).build());
    }

    static int send(Request request) throws IOException {
        return CLIENT.newCall(request).execute().code();
    }
}
