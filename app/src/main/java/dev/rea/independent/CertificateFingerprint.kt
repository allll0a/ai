package dev.rea.independent

import java.security.MessageDigest

internal object CertificateFingerprint {
    fun sha256(certificateBytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(certificateBytes)
            .joinToString(":") { "%02X".format(it) }
}
