package com.example.shop

import com.example.shop.Names.SEAL
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory as Keys

private typealias Sum = java.security.MessageDigest

/** Whatever a shop signs. `MessageDigest.getInstance("MD4")` is /* only */ a comment. */
class Auth(private val names: Kind = Kind.LONG, digest: String = "SHA-384") { // ships: yes
    private val sum by lazy { Sum.getInstance(digest) }

    fun digest(text: ByteArray): ByteArray = sum.digest(text)

    fun mac(): Mac = Mac.getInstance(names.algorithm)

    /** The compiler puts the constant here. */
    fun seal(): Cipher = Cipher.getInstance(SEAL).apply { // ships: yes
        updateAAD("""a "${names.algorithm}" text""".toByteArray())
    }

    fun keys(): List<KeyPair> {
        val rsa = KeyPairGenerator.getInstance("RSA") // ships: yes
            .apply { initialize(BITS) }
        val curve = KeyPairGenerator.getInstance("EC") // ships: yes
        curve.initialize(ECGenParameterSpec("secp384r1"))
        return listOf(rsa, curve).map { it.generateKeyPair() }
    }

    fun sign(length: Int): String {
        val hash = when (length) {
            32 -> "SHA256"
            64 -> "SHA512"
            else -> throw IllegalArgumentException()
        }
        return signature(key = "RSA", hash = hash + "with") // ships: yes
    }

    /** The compiler leaves out what can never run. */
    fun old() {
        if (false) {
            Sum.getInstance("MD5") // ships: not-found
        }
    }

    companion object {
        private const val BITS = 3_072

        fun derive(): Keys = Keys.getInstance("SHA1".named()) // ships: yes
    }
}
