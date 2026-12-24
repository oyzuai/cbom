package io.vertx.core.net;

/** Only to compile with, as it is called in Vert.x. */
public class NetClientOptions {
    public native NetClientOptions setTrustAll(boolean all);

    public native NetClientOptions setVerifyHost(boolean verify);
}
