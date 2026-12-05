package com.zapp.app.antisplit

import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.IOException
import java.security.DigestInputStream
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec

// Pure-JVM JKS (0xFEEDFEED) reader for Android devices that lack a JKS KeyStore provider.
object JksLoader {

    private const val MAGIC = 0xFEEDFEED.toInt()
    private const val TAG_PRIVATE_KEY = 1
    private const val TAG_TRUSTED_CERT = 2
    private const val SALT_LEN = 20
    private const val DIGEST_LEN = 20

    private data class JksEntry(
        val alias: String,
        val protectedKey: ByteArray,
        val chain: List<X509Certificate>
    )

    fun isJks(bytes: ByteArray): Boolean {
        if (bytes.size < 4) return false
        val magic = ((bytes[0].toInt() and 0xFF) shl 24) or
            ((bytes[1].toInt() and 0xFF) shl 16) or
            ((bytes[2].toInt() and 0xFF) shl 8) or
            (bytes[3].toInt() and 0xFF)
        return magic == MAGIC
    }

    fun load(
        bytes: ByteArray,
        requestedAlias: String,
        storePassword: CharArray,
        keyPassword: CharArray
    ): Pair<PrivateKey, List<X509Certificate>> {
        val entries = parseEntries(bytes, storePassword)
        if (entries.isEmpty()) {
            throw IOException("JKS keystore contains no private key entries.")
        }
        val targetAlias = requestedAlias.trim()
        val chosen = if (targetAlias.isEmpty()) {
            entries.first()
        } else {
            entries.firstOrNull { it.alias == targetAlias }
                ?: entries.firstOrNull { it.alias.equals(targetAlias, ignoreCase = true) }
                ?: throw IOException("Alias '$targetAlias' not found in keystore.")
        }
        val privateKey = decryptPrivateKey(chosen.protectedKey, keyPassword, chosen.alias)
        return privateKey to chosen.chain
    }

    private fun parseEntries(bytes: ByteArray, storePassword: CharArray): List<JksEntry> {
        val md = MessageDigest.getInstance("SHA-1")
        val pwBytes = utf16BeBytes(storePassword)
        md.update(pwBytes)
        pwBytes.fill(0)
        md.update("Mighty Aphrodite".toByteArray(Charsets.UTF_8))

        val bais = ByteArrayInputStream(bytes)
        val dis = DataInputStream(DigestInputStream(bais, md))

        val magic = dis.readInt()
        val version = dis.readInt()
        if (magic != MAGIC || (version != 1 && version != 2)) {
            throw IOException("Invalid JKS keystore header.")
        }

        val factories = HashMap<String, CertificateFactory>()
        var v1Factory: CertificateFactory? = null
        val count = dis.readInt()
        val result = ArrayList<JksEntry>()

        for (i in 0 until count) {
            when (val tag = dis.readInt()) {
                TAG_PRIVATE_KEY -> {
                    val alias = dis.readUTF()
                    dis.readLong()
                    val encLen = dis.readInt()
                    val encBytes = readExact(dis, encLen)
                    val certCount = dis.readInt()
                    val chain = ArrayList<X509Certificate>(certCount)
                    for (j in 0 until certCount) {
                        val cf = if (version == 2) {
                            val type = dis.readUTF()
                            factories.getOrPut(type) { CertificateFactory.getInstance(type) }
                        } else {
                            v1Factory ?: CertificateFactory.getInstance("X.509").also { v1Factory = it }
                        }
                        val certBytes = readExact(dis, dis.readInt())
                        val cert = cf.generateCertificate(ByteArrayInputStream(certBytes))
                        if (cert is X509Certificate) chain.add(cert)
                    }
                    if (chain.isNotEmpty()) {
                        result.add(JksEntry(alias, encBytes, chain))
                    }
                }
                TAG_TRUSTED_CERT -> {
                    dis.readUTF()
                    dis.readLong()
                    if (version == 2) dis.readUTF()
                    readExact(dis, dis.readInt())
                }
                else -> throw IOException("Unrecognized JKS entry tag: $tag")
            }
        }

        val computed = md.digest()
        val actual = readExact(dis, computed.size)
        if (!MessageDigest.isEqual(computed, actual)) {
            throw IOException("Keystore password verification failed.")
        }
        return result
    }

    private fun decryptPrivateKey(
        encryptedPrivateKeyInfo: ByteArray,
        keyPassword: CharArray,
        alias: String
    ): PrivateKey {
        val protectedKey = extractEncryptedOctetString(encryptedPrivateKeyInfo)
        if (protectedKey.size <= SALT_LEN + DIGEST_LEN) {
            throw IOException("Corrupted JKS private key data.")
        }

        val pwBytes = utf16BeBytes(keyPassword)
        val md = MessageDigest.getInstance("SHA-1")

        val salt = protectedKey.copyOfRange(0, SALT_LEN)
        val encrKeyLen = protectedKey.size - SALT_LEN - DIGEST_LEN
        val encrKey = protectedKey.copyOfRange(SALT_LEN, SALT_LEN + encrKeyLen)
        val storedDigest = protectedKey.copyOfRange(SALT_LEN + encrKeyLen, protectedKey.size)

        val xorKey = ByteArray(encrKeyLen)
        val rounds = (encrKeyLen + DIGEST_LEN - 1) / DIGEST_LEN
        var digest = salt
        var offset = 0
        for (i in 0 until rounds) {
            md.reset()
            md.update(pwBytes)
            md.update(digest)
            digest = md.digest()
            val copyLen = minOf(digest.size, xorKey.size - offset)
            System.arraycopy(digest, 0, xorKey, offset, copyLen)
            offset += copyLen
        }

        val plainKey = ByteArray(encrKeyLen)
        for (i in plainKey.indices) {
            plainKey[i] = (encrKey[i].toInt() xor xorKey[i].toInt()).toByte()
        }

        md.reset()
        md.update(pwBytes)
        pwBytes.fill(0)
        md.update(plainKey)
        val verify = md.digest()
        if (!MessageDigest.isEqual(verify, storedDigest)) {
            plainKey.fill(0)
            throw IOException("Incorrect key password for alias '$alias'.")
        }

        try {
            return parsePkcs8Key(plainKey)
        } finally {
            plainKey.fill(0)
        }
    }

    private fun extractEncryptedOctetString(der: ByteArray): ByteArray {
        var pos = 0
        if (der.getOrNull(pos)?.toInt()?.and(0xFF) != 0x30) {
            throw IOException("Invalid EncryptedPrivateKeyInfo header.")
        }
        pos++
        val seqLen = readDerLength(der, pos)
        pos = seqLen.nextPos

        // Skip AlgorithmIdentifier SEQUENCE.
        if (der.getOrNull(pos)?.toInt()?.and(0xFF) != 0x30) {
            throw IOException("Invalid EncryptedPrivateKeyInfo algorithm block.")
        }
        pos++
        val algLen = readDerLength(der, pos)
        pos = algLen.nextPos + algLen.length

        // Read encryptedData OCTET STRING.
        if (der.getOrNull(pos)?.toInt()?.and(0xFF) != 0x04) {
            throw IOException("Invalid EncryptedPrivateKeyInfo payload.")
        }
        pos++
        val dataLen = readDerLength(der, pos)
        val start = dataLen.nextPos
        val end = start + dataLen.length
        if (end > der.size) throw IOException("Truncated EncryptedPrivateKeyInfo payload.")
        return der.copyOfRange(start, end)
    }

    private data class DerLength(val length: Int, val nextPos: Int)

    private fun readDerLength(der: ByteArray, start: Int): DerLength {
        val first = der[start].toInt() and 0xFF
        if (first < 0x80) return DerLength(first, start + 1)
        val count = first and 0x7F
        if (count == 0 || count > 4 || start + 1 + count > der.size) {
            throw IOException("Invalid DER length.")
        }
        var len = 0
        for (i in 0 until count) {
            len = (len shl 8) or (der[start + 1 + i].toInt() and 0xFF)
        }
        return DerLength(len, start + 1 + count)
    }

    private fun parsePkcs8Key(plainKey: ByteArray): PrivateKey {
        val spec = PKCS8EncodedKeySpec(plainKey)
        val algorithms = listOf("RSA", "EC", "DSA")
        for (alg in algorithms) {
            try {
                return KeyFactory.getInstance(alg).generatePrivate(spec)
            } catch (_: Exception) {
            }
        }
        throw IOException("Unsupported private key algorithm in JKS keystore.")
    }

    private fun utf16BeBytes(chars: CharArray): ByteArray {
        val out = ByteArray(chars.size * 2)
        for (i in chars.indices) {
            val code = chars[i].code
            out[i * 2] = (code shr 8).toByte()
            out[i * 2 + 1] = code.toByte()
        }
        return out
    }

    private fun readExact(dis: DataInputStream, len: Int): ByteArray {
        if (len < 0 || len > 16 * 1024 * 1024) {
            throw IOException("Invalid JKS field length: $len")
        }
        val buf = ByteArray(len)
        dis.readFully(buf)
        return buf
    }
}
