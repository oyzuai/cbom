package samples

class GroovyCall {
    static def make() {
        def target = java.security.MessageDigest
        def name = 'MD5'
        target.getInstance(name)
    }
}
