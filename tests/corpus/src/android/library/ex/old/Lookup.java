package ex.old;

/** Asks for an algorithm without a call that says so. */
public class Lookup {
  public static void main(String[] names) throws Exception {
    Class<?> known = Class.forName("javax.crypto." + names[0]);
    known.getMethod("getInstance", String.class).invoke(null, "RC2/ECB/NoPadding");
    // These get no name, or none that is of an algorithm.
    Class.forName(names[1]).getMethod("getInstance").invoke(null);
    Class.forName("ex.Shop").getMethod("getInstance", String.class).invoke(null, "main");
    Class.forName(names[2]).getMethod(names[3], String.class).invoke(null, "main"); // Nobody can tell.
  }
}
