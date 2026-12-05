package com.zapp.app.antisplit

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.security.KeyStore

class JksLoaderTest {

    @Test
    fun loadsRealJksKeystoreCreatedByKeytool() {
        val ksFile = kotlin.io.path.createTempFile("zapp_jks_test_", ".jks").toFile()
        ksFile.delete()
        try {
            val proc = ProcessBuilder(
                "keytool", "-genkeypair",
                "-keystore", ksFile.absolutePath,
                "-storetype", "JKS",
                "-alias", "antisplit",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-validity", "365",
                "-storepass", "antisplit123",
                "-keypass", "antisplit123",
                "-dname", "CN=Test, O=ZApp, C=ID"
            ).redirectErrorStream(true).start()
            val code = proc.waitFor()
            assertEquals("keytool exit code", 0, code)

            val jksBytes = ksFile.readBytes()
            assertTrue(JksLoader.isJks(jksBytes))

            val (privKey, chain) = JksLoader.load(
                bytes = jksBytes,
                requestedAlias = "antisplit",
                storePassword = "antisplit123".toCharArray(),
                keyPassword = "antisplit123".toCharArray()
            )

            val jvmKs = KeyStore.getInstance("JKS")
            ksFile.inputStream().use { jvmKs.load(it, "antisplit123".toCharArray()) }
            val expectedKey = jvmKs.getKey("antisplit", "antisplit123".toCharArray())
            val expectedCert = jvmKs.getCertificate("antisplit")

            assertArrayEquals(expectedKey.encoded, privKey.encoded)
            assertEquals(1, chain.size)
            assertArrayEquals(expectedCert.encoded, chain[0].encoded)

            // Verify wrong password fails cleanly.
            var failed = false
            try {
                JksLoader.load(jksBytes, "antisplit", "wrong".toCharArray(), "wrong".toCharArray())
            } catch (_: IOException) {
                failed = true
            }
            assertTrue(failed)
        } finally {
            ksFile.delete()
        }
    }
}
