package com.zapp.app.antisplit

import android.content.Context
import com.android.apksig.ApkSigner
import java.io.File
import java.io.IOException
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.X509Certificate

// Shared v1/v2/v3 APK signer backed by KeystoreStore and built-in testkey.
object ApkSigningHelper {

    fun signApk(
        context: Context,
        unsignedFile: File,
        outputFile: File,
        keystoreId: String,
        createdBy: String,
        onLog: (String) -> Unit
    ) {
        val (label, creds) = loadCredentials(context, keystoreId)
        val (privateKey, certs) = creds
        onLog("Signing APK ($label, v1 + v2 + v3)...")

        if (outputFile.exists() && outputFile.canonicalPath != unsignedFile.canonicalPath) {
            outputFile.delete()
        }

        val signerConfig = ApkSigner.SignerConfig.Builder("CERT", privateKey, certs).build()
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(unsignedFile)
            .setOutputApk(outputFile)
            .setCreatedBy(createdBy)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .build()
            .sign()
    }

    /** SHA-256 fingerprint (lowercase hex) of the signing certificate for [keystoreId]. */
    fun certificateSha256(context: Context, keystoreId: String): String? {
        return try {
            val (_, creds) = loadCredentials(context, keystoreId)
            val cert = creds.second.firstOrNull() ?: return null
            sha256Hex(cert.encoded)
        } catch (_: Exception) {
            null
        }
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            sb.append(HEX_DIGITS[v ushr 4]).append(HEX_DIGITS[v and 0xF])
        }
        return sb.toString()
    }

    private val HEX_DIGITS = "0123456789abcdef".toCharArray()

    private fun loadCredentials(
        context: Context,
        keystoreId: String
    ): Pair<String, Pair<PrivateKey, List<X509Certificate>>> {
        if (keystoreId.isEmpty()) {
            context.assets.open("testkey.p12").use { stream ->
                val ks = KeyStore.getInstance("PKCS12")
                val pass = "android".toCharArray()
                ks.load(stream, pass)
                return "Built-in ZApp Key" to extractKeyAndCerts(ks, "testkey", pass)
            }
        }

        val entry = KeystoreStore.findById(context, keystoreId)
            ?: throw IOException("Selected custom keystore no longer exists.")
        val ksFile = KeystoreStore.keystoreFile(context, entry.fileName)
        if (!ksFile.canRead()) {
            throw IOException("Keystore file missing: ${entry.name}")
        }
        val rawBytes = ksFile.readBytes()
        val storePass = entry.storePassword.toCharArray()
        val keyPass = entry.keyPassword.ifEmpty { entry.storePassword }.toCharArray()
        val creds = if (JksLoader.isJks(rawBytes)) {
            JksLoader.load(rawBytes, entry.alias, storePass, keyPass)
        } else {
            val ks = KeyStore.getInstance("PKCS12")
            rawBytes.inputStream().use { ks.load(it, storePass) }
            extractKeyAndCerts(ks, entry.alias, keyPass)
        }
        return "${entry.name} (${entry.alias})" to creds
    }

    private fun extractKeyAndCerts(
        ks: KeyStore,
        alias: String,
        keyPass: CharArray
    ): Pair<PrivateKey, List<X509Certificate>> {
        val key = ks.getKey(alias, keyPass) as? PrivateKey
            ?: throw IOException("Private key not found for alias: $alias")
        val chain = ks.getCertificateChain(alias)
            ?.mapNotNull { it as? X509Certificate }
            ?.takeIf { it.isNotEmpty() }
            ?: listOf(
                ks.getCertificate(alias) as? X509Certificate
                    ?: throw IOException("Certificate not found for alias: $alias")
            )
        return key to chain
    }
}
