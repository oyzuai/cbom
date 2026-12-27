package fixture;

final class Clean {
    static String getInstance(String name) {
        return name;
    }

    static String name() {
        return Clean.getInstance("X25519MLKEM768");
    }
}
