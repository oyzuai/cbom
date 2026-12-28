package samples

object ScalaThree {
  def make(): java.security.MessageDigest = {
    val bits = 256
    java.security.MessageDigest.getInstance(s"SHA-$bits")
  }
}
