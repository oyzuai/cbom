package fixture

import java.security.Signature as Signatures
import androidx.security.crypto.EncryptedFile.FileEncryptionScheme as FileScheme
import androidx.security.crypto.MasterKey.KeyScheme as KeyScheme
import org.bouncycastle.pqc.jcajce.spec.FrodoParameterSpec.frodokem976shake as frodo

fun choices() = arrayOf(
    Signatures.getInstance("ML-DSA-65"),
    frodo,
    FileScheme.AES256_GCM_HKDF_4KB,
    KeyScheme.AES256_GCM
)
