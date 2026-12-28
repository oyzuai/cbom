package fixture

import com.goterl.lazysodium.LazySodium
import com.password4j.HashBuilder

fun password(hash: HashBuilder) = hash.withArgon2()

fun digest(sodium: LazySodium, out: ByteArray, data: ByteArray) =
    sodium.cryptoHashSha512(out, data, data.size.toLong())
