import java.util.Map;
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;
class CleanReflection {
    Object f() { return Map.of(KyberParameterSpec.class, "label"); }
    Object g() { return KyberParameterSpec.class.getName(); }
    Object h() { return String.class.getFields(); }
}
