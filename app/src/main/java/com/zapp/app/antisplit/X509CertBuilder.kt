package com.zapp.app.antisplit

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone

// Minimal pure-JVM DER builder for self-signed X.509 v3 certificates (SHA256withRSA).
object X509CertBuilder {

    data class SubjectInfo(
        val commonName: String,
        val orgUnit: String = "",
        val organization: String = "",
        val locality: String = "",
        val state: String = "",
        val country: String = ""
    )

    // OID 1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
    private val OID_SHA256_WITH_RSA = byteArrayOf(
        0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B
    )

    private val OID_CN = byteArrayOf(0x55, 0x04, 0x03)
    private val OID_C = byteArrayOf(0x55, 0x04, 0x06)
    private val OID_L = byteArrayOf(0x55, 0x04, 0x07)
    private val OID_ST = byteArrayOf(0x55, 0x04, 0x08)
    private val OID_O = byteArrayOf(0x55, 0x04, 0x0A)
    private val OID_OU = byteArrayOf(0x55, 0x04, 0x0B)

    fun buildSelfSigned(
        keyPair: KeyPair,
        subject: SubjectInfo,
        validityDays: Int,
        nowMillis: Long = System.currentTimeMillis()
    ): X509Certificate {
        val notBefore = Date(nowMillis - 60_000L)
        val notAfter = Date(nowMillis + validityDays.coerceAtLeast(1).toLong() * 86_400_000L)
        val serial = BigInteger(63, SecureRandom()).abs().max(BigInteger.ONE)

        val algId = tlv(0x30, tlv(0x06, OID_SHA256_WITH_RSA) + byteArrayOf(0x05, 0x00))
        val nameDer = encodeName(subject)
        val validityDer = tlv(0x30, encodeTime(notBefore) + encodeTime(notAfter))
        val versionDer = tlv(0xA0, tlv(0x02, byteArrayOf(0x02)))
        val serialDer = tlv(0x02, encodePositiveInteger(serial))

        val tbs = tlv(
            0x30,
            versionDer +
                serialDer +
                algId +
                nameDer +
                validityDer +
                nameDer +
                keyPair.public.encoded
        )

        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(keyPair.private)
        signer.update(tbs)
        val sigBytes = signer.sign()
        val sigBitString = tlv(0x03, byteArrayOf(0x00) + sigBytes)

        val certDer = tlv(0x30, tbs + algId + sigBitString)
        val cf = CertificateFactory.getInstance("X.509")
        return cf.generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
    }

    private fun encodeName(subject: SubjectInfo): ByteArray {
        val rdns = ByteArrayOutputStream()
        appendRdn(rdns, OID_CN, subject.commonName.ifBlank { "ZApp" }, printable = false)
        appendRdn(rdns, OID_OU, subject.orgUnit, printable = false)
        appendRdn(rdns, OID_O, subject.organization, printable = false)
        appendRdn(rdns, OID_L, subject.locality, printable = false)
        appendRdn(rdns, OID_ST, subject.state, printable = false)
        appendRdn(rdns, OID_C, subject.country, printable = true)
        return tlv(0x30, rdns.toByteArray())
    }

    private fun appendRdn(out: ByteArrayOutputStream, oid: ByteArray, value: String, printable: Boolean) {
        val trimmed = value.trim()
        if (trimmed.isEmpty()) return
        val valTag = if (printable) 0x13 else 0x0C
        val attr = tlv(0x30, tlv(0x06, oid) + tlv(valTag, trimmed.toByteArray(Charsets.UTF_8)))
        out.write(tlv(0x31, attr))
    }

    // RFC 5280: UTCTime through 2049, GeneralizedTime from 2050 onward.
    private fun encodeTime(date: Date): ByteArray {
        val utc = TimeZone.getTimeZone("UTC")
        val cal = Calendar.getInstance(utc, Locale.US).apply { time = date }
        val year = cal.get(Calendar.YEAR)
        return if (year in 1950..2049) {
            val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply { timeZone = utc }
            tlv(0x17, fmt.format(date).toByteArray(Charsets.US_ASCII))
        } else {
            val fmt = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US).apply { timeZone = utc }
            tlv(0x18, fmt.format(date).toByteArray(Charsets.US_ASCII))
        }
    }

    private fun encodePositiveInteger(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return if (raw.isNotEmpty() && (raw[0].toInt() and 0x80) != 0) {
            byteArrayOf(0x00) + raw
        } else {
            raw
        }
    }

    private fun tlv(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = content.size
        when {
            len < 0x80 -> out.write(len)
            len <= 0xFF -> {
                out.write(0x81)
                out.write(len)
            }
            len <= 0xFFFF -> {
                out.write(0x82)
                out.write(len shr 8)
                out.write(len and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write((len shr 16) and 0xFF)
                out.write((len shr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }
}
