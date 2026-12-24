import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** A client that chooses nothing. */
public class Client {
    public static void main(String[] arguments) throws Exception {
        int port = Integer.parseInt(arguments[0]);
        try (SSLSocket socket = (SSLSocket) SSLSocketFactory.getDefault().createSocket("127.0.0.1", port)) {
            socket.startHandshake();
        }
    }
}
