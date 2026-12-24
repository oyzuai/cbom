package com.example.shop;

import javax.crypto.Cipher;

class AuthTest {
  void opens() throws Exception {
    Cipher.getInstance("DESede/CBC/PKCS5Padding"); // ships: not-found
  }
}
