package com.zapp.app.antisplit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.FileOutputStream
import java.security.KeyPairGenerator
import java.security.KeyStore

class X509CertBuilderTest {

    @Test
    fun generatesValidSelfSignedCertAndPkcs12AcceptedByKeytool() {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val pair = kpg.generateKeyPair()

        // Test GeneralizedTime (>= 2050) with 10000 days validity.
        val cert = X509CertBuilder.buildSelfSigned(
            keyPair = pair,
            subject = X509CertBuilder.SubjectInfo(
                commonName = "ZApp Test",
                orgUnit = "Dev",
                organization = "ZApp",
                locality = "Jakarta",
                state = "DKI",
                country = "ID"
            ),
            validityDays = 10000
        )
        cert.verify(pair.public)
        assertTrue(cert.subjectX500Principal.name.contains("CN=ZApp Test"))
        assertTrue(cert.subjectX500Principal.name.contains("C=ID"))

        val p12File = kotlin.io.path.createTempFile("zapp_p12_test_", ".p12").toFile()
        try {
            val ks = KeyStore.getInstance("PKCS12")
            ks.load(null, null)
            ks.setKeyEntry("mykey", pair.private, "secret123".toCharArray(), arrayOf(cert))
            FileOutputStream(p12File).use { ks.store(it, "secret123".toCharArray()) }

            val proc = ProcessBuilder(
                "keytool", "-list", "-v",
                "-keystore", p12File.absolutePath,
                "-storetype", "PKCS12",
                "-storepass", "secret123"
            ).redirectErrorStream(true).start()
            val out = proc.inputStream.bufferedReader().readText()
            val code = proc.waitFor()
            assertEquals("keytool output:\n$out", 0, code)
            assertTrue(out.contains("Alias name: mykey"))
            assertTrue(out.contains("CN=ZApp Test"))
        } finally {
            p12File.delete()
        }
    }
}
