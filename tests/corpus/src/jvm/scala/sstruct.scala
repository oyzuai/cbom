import scala.language.reflectiveCalls
object S { def f(s: { def setEnabledProtocols(a:Array[String]): Unit }) = s.setEnabledProtocols(Array("TLSv1")) }
