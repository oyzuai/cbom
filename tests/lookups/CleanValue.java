class CleanValue {
    static Object named = new Object();
    Object f(CleanValue value) { return value.named; }
}
