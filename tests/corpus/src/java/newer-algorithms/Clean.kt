package fixture

private object FileScheme {
    const val AES256_GCM_HKDF_4KB = "SLH-DSA-SHAKE-192s"
}

fun label() = FileScheme.AES256_GCM_HKDF_4KB
