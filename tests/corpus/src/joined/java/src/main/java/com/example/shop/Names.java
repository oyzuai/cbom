package com.example.shop;

/** Names that others use. */
interface Names {
  String MODE = "GCM";
  String SEAL = "AES/" + MODE + "/NoPadding";

  /** Each kind of signature has its own. */
  interface Kind {
    String algorithm();
  }

  enum Mac implements Kind {
    SHORT("HmacSHA256"), // ships: yes
    LONG("HmacSHA512"); // ships: yes

    private final String algorithm;

    Mac(String algorithm) {
      this.algorithm = algorithm;
    }

    @Override
    public String algorithm() {
      return algorithm;
    }
  }

  record Digest(String name, int length) {}
}
