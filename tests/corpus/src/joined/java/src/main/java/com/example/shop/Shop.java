package com.example.shop;

import java.io.IOException;
import java.net.Socket;
import java.net.URL;
import java.security.AlgorithmParameterGenerator;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocketFactory;

/** What uses cryptography without choosing any, or only the parts around it. */
final class Shop {
  private Shop() {}

  static Socket client(String host) throws IOException {
    return SSLSocketFactory.getDefault().createSocket(host, 443); // ships: yes
  }

  static Object server(int port) throws IOException {
    var factory = SSLServerSocketFactory.getDefault(); // ships: yes
    return factory.createServerSocket(port);
  }

  static Object context() throws GeneralSecurityException {
    return SSLContext.getDefault().getSocketFactory(); // ships: yes
  }

  static int page(URL url) throws IOException {
    var page = (HttpsURLConnection) url.openConnection();
    return page.getResponseCode(); // ships: yes
  }

  static Object random() throws GeneralSecurityException {
    return SecureRandom.getInstance("SHA1PRNG"); // ships: yes
  }

  static Object bySystem() throws GeneralSecurityException {
    return SecureRandom.getInstance("NativePRNG");
  }

  static Object group() throws GeneralSecurityException {
    return AlgorithmParameterGenerator.getInstance("DSA"); // ships: yes
  }

  static Object tag() throws GeneralSecurityException {
    return AlgorithmParameters.getInstance("GCM"); // ships: yes
  }
}
