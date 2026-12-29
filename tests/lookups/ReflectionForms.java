import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;
class ReflectionForms {
    Object a() throws Exception {
        var type = KyberParameterSpec.class;
        return type.getDeclaredField("kyber768");
    }
    Object b() { return KyberParameterSpec.class.getFields(); }
    Object c() { return KyberParameterSpec.class.getDeclaredFields(); }
}
