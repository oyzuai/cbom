import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec
fun cleanMap() = mapOf(KyberParameterSpec::class to "label")
fun cleanJava() = KyberParameterSpec::class.java.name
fun cleanKClass() = KyberParameterSpec::class.qualifiedName
