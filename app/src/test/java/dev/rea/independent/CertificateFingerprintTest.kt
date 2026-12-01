package dev.rea.independent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class CertificateFingerprintTest {
    @Test
    fun computesSha256FingerprintInColonSeparatedUppercaseHex() {
        assertEquals(
            "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:" +
                "B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD",
            CertificateFingerprint.sha256("abc".toByteArray())
        )
    }

    @Test
    fun fingerprintsDifferWhenCertificateBytesDiffer() {
        assertNotEquals(
            CertificateFingerprint.sha256(byteArrayOf(1, 2, 3)),
            CertificateFingerprint.sha256(byteArrayOf(1, 2, 4))
        )
    }
}
