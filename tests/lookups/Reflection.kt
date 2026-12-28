import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec as Params
import kotlin.reflect.full.staticProperties as properties
import kotlin.reflect.full.*
fun toJava() = Params::class.java.getDeclaredFields()
fun byClass() = Params::class.members
fun byAlias() = Params::class.properties
fun byWildcard() = Params::class.declaredMemberProperties
