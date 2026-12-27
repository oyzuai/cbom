package com.example.shop

import java.security.Signature

/** Names that others use. */
internal object Names {
    private const val MODE = "GCM"
    const val SEAL = "AES/$MODE/NoPadding"
}

interface Named {
    val algorithm: String
}

enum class Kind(override val algorithm: String) : Named {
    SHORT("HmacSHA256"), // ships: yes
    LONG("HmacSHA512"), // ships: yes
}

/** A function for a type that isn't its own. */
internal fun String.named() = "PBKDF2WithHmac$this"

internal fun signature(hash: String, key: String): String {
    val later = { Signature.getInstance(hash + key) }
    return later().algorithm
}
