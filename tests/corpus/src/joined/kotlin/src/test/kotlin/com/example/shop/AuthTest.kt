package com.example.shop

import java.security.MessageDigest

class AuthTest {
    fun digests() {
        check(MessageDigest.getInstance("SHA-224").digestLength == 28) // ships: not-found
    }
}
