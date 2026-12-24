package ex;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKeyFactory;

/** One method for every class of Java's cryptography, as some libraries have it. */
public class Registry {
  interface Maker<T> {
    T make(String name) throws Exception;
  }

  static final Map<Class<?>, Maker<?>> MAKERS =
      Map.of(
          Cipher.class, new Ciphers(),
          KeyGenerator.class, new Keys(),
          KeyPairGenerator.class, new Pairs(),
          KeyFactory.class, new Factories());

  static class Ciphers implements Maker<Cipher> {
    public Cipher make(String name) throws Exception {
      return Cipher.getInstance(name);
    }
  }

  static class Keys implements Maker<KeyGenerator> {
    public KeyGenerator make(String name) throws Exception {
      return KeyGenerator.getInstance(name);
    }
  }

  static class Pairs implements Maker<KeyPairGenerator> {
    public KeyPairGenerator make(String name) throws Exception {
      return KeyPairGenerator.getInstance(name);
    }
  }

  static class Factories implements Maker<KeyFactory> {
    public KeyFactory make(String name) throws Exception {
      return KeyFactory.getInstance(name);
    }
  }

  static <T extends CharSequence> T checked(T name) {
    if (name.length() == 0) {
      throw new IllegalArgumentException();
    }
    return name;
  }

  static Object get(Class<?> kind, String name) throws Exception {
    return MAKERS.get(kind).make(checked(name));
  }

  public static void main(String[] args) throws Exception {
    get(KeyGenerator.class, "AES");
    get(KeyFactory.class, "DSA");
    SecretKeyFactory.getInstance("PBKDF2With" + args[0]);
  }
}
