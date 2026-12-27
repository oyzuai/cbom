package samples

object ScalaTwo {
  lazy val algorithm: String = "MD5"

  def make(): () => java.security.MessageDigest = {
    val name = algorithm
    () => java.security.MessageDigest.getInstance(name)
  }
}
