package com.example.shop;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

/** What opens addresses, and names no cryptography at all. */
final class Pages {
  private static final String BASE = "https://shop.example.com";

  private Pages() {}

  static InputStream front() throws IOException {
    return new URL("https://shop.example.com/").openStream(); // ships: yes
  }

  static String item(int number) throws IOException, InterruptedException {
    var address = URI.create(BASE + "/items/" + number);
    var request = HttpRequest.newBuilder(address).build(); // ships: yes
    var client = HttpClient.newHttpClient();
    return client.send(request, HttpResponse.BodyHandlers.ofString()).body();
  }

  static InputStream help(String host) throws IOException {
    return open("https://" + host + "/help"); // ships: yes
  }

  private static InputStream open(String address) throws IOException {
    var page = new URL(address).openConnection();
    return page.getInputStream();
  }

  static InputStream inTheOpen(String host) throws IOException {
    return new URL("http://" + host + "/").openStream();
  }

  static InputStream fromHere(File file) throws IOException {
    return file.toURI().toURL().openStream();
  }

  static InputStream fromInside() throws IOException {
    return Pages.class.getResource("logo.svg").openStream();
  }

  static URI onlyNamed() {
    return URI.create("https://shop.example.com/schema");
  }
}
