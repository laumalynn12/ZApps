package com.zapp.app.antisplit

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID

data class UserKeystore(
    val id: String,
    val name: String,
    val fileName: String,
    val alias: String,
    val storePassword: String,
    val keyPassword: String,
    val commonName: String,
    val orgUnit: String,
    val organization: String,
    val locality: String,
    val state: String,
    val country: String,
    val validityDays: Int,
    val keySize: Int,
    val createdAt: Long,
    val expiresAt: Long
)

data class KeystoreCreateParams(
    val name: String,
    val alias: String,
    val storePassword: String,
    val keyPassword: String,
    val validityDays: Int,
    val keySize: Int,
    val commonName: String,
    val orgUnit: String,
    val organization: String,
    val locality: String,
    val state: String,
    val country: String
)

// Stores user-generated PKCS12 keystores inside app storage without requiring file import.
object KeystoreStore {

    private const val PREFS = "user_keystores"
    private const val KEY_LIST = "items"
    private const val DIR_NAME = "keystores"
    private val RANDOM_WORDS = listOf("nova", "neon", "pulse", "orbit", "prism", "flux", "apex", "echo")
    private val RANDOM_COUNTRIES = listOf("ID", "US", "SG", "JP", "DE", "GB")
    private val PASS_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

    fun list(context: Context): List<UserKeystore> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_LIST, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { i ->
                parseEntry(array.optJSONObject(i))
            }.filter { keystoreFile(context, it.fileName).isFile }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun findById(context: Context, id: String): UserKeystore? =
        list(context).firstOrNull { it.id == id }

    fun keystoreFile(context: Context, fileName: String): File =
        File(File(context.filesDir, DIR_NAME), fileName)

    fun generate(context: Context, params: KeystoreCreateParams): UserKeystore {
        val id = UUID.randomUUID().toString()
        val safeName = params.name.trim().ifEmpty { "key_${System.currentTimeMillis()}" }
        val alias = params.alias.trim().ifEmpty { "key0" }
        val storePass = params.storePassword
        val keyPass = params.keyPassword.ifEmpty { storePass }
        val days = params.validityDays.coerceIn(1, 36500)
        val keySize = if (params.keySize == 4096) 4096 else 2048

        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(keySize, SecureRandom())
        val pair = kpg.generateKeyPair()

        val now = System.currentTimeMillis()
        val cert = X509CertBuilder.buildSelfSigned(
            keyPair = pair,
            subject = X509CertBuilder.SubjectInfo(
                commonName = params.commonName.ifBlank { safeName },
                orgUnit = params.orgUnit,
                organization = params.organization,
                locality = params.locality,
                state = params.state,
                country = params.country.uppercase().take(2)
            ),
            validityDays = days,
            nowMillis = now
        )

        val fileName = "${id}.p12"
        val dest = keystoreFile(context, fileName)
        dest.parentFile?.mkdirs()

        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry(alias, pair.private, keyPass.toCharArray(), arrayOf(cert))
        FileOutputStream(dest).use { out ->
            ks.store(out, storePass.toCharArray())
        }

        val entry = UserKeystore(
            id = id,
            name = safeName,
            fileName = fileName,
            alias = alias,
            storePassword = storePass,
            keyPassword = keyPass,
            commonName = params.commonName.ifBlank { safeName },
            orgUnit = params.orgUnit.trim(),
            organization = params.organization.trim(),
            locality = params.locality.trim(),
            state = params.state.trim(),
            country = params.country.trim().uppercase().take(2),
            validityDays = days,
            keySize = keySize,
            createdAt = now,
            expiresAt = now + days.toLong() * 86_400_000L
        )
        val updated = list(context).toMutableList().apply { add(0, entry) }
        saveList(context, updated)
        return entry
    }

    fun delete(context: Context, id: String) {
        val current = list(context)
        val target = current.firstOrNull { it.id == id } ?: return
        keystoreFile(context, target.fileName).delete()
        saveList(context, current.filterNot { it.id == id })
    }

    fun randomParams(): KeystoreCreateParams {
        val rng = SecureRandom()
        val word = RANDOM_WORDS[rng.nextInt(RANDOM_WORDS.size)]
        val num = 100 + rng.nextInt(900)
        val pass = buildString {
            repeat(12) { append(PASS_CHARS[rng.nextInt(PASS_CHARS.length)]) }
        }
        val country = RANDOM_COUNTRIES[rng.nextInt(RANDOM_COUNTRIES.size)]
        return KeystoreCreateParams(
            name = "${word}_$num",
            alias = "key_$word",
            storePassword = pass,
            keyPassword = "",
            validityDays = 10000,
            keySize = 2048,
            commonName = "ZApp ${word.replaceFirstChar { it.uppercase() }}",
            orgUnit = "Mobile",
            organization = "ZApp Studio",
            locality = "Jakarta",
            state = "DKI",
            country = country
        )
    }

    private fun saveList(context: Context, items: List<UserKeystore>) {
        val array = JSONArray()
        for (item in items) {
            array.put(
                JSONObject()
                    .put("id", item.id)
                    .put("name", item.name)
                    .put("fileName", item.fileName)
                    .put("alias", item.alias)
                    .put("storePassword", item.storePassword)
                    .put("keyPassword", item.keyPassword)
                    .put("commonName", item.commonName)
                    .put("orgUnit", item.orgUnit)
                    .put("organization", item.organization)
                    .put("locality", item.locality)
                    .put("state", item.state)
                    .put("country", item.country)
                    .put("validityDays", item.validityDays)
                    .put("keySize", item.keySize)
                    .put("createdAt", item.createdAt)
                    .put("expiresAt", item.expiresAt)
            )
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_LIST, array.toString())
            .apply()
    }

    private fun parseEntry(obj: JSONObject?): UserKeystore? {
        if (obj == null) return null
        return try {
            UserKeystore(
                id = obj.getString("id"),
                name = obj.getString("name"),
                fileName = obj.getString("fileName"),
                alias = obj.getString("alias"),
                storePassword = obj.getString("storePassword"),
                keyPassword = obj.getString("keyPassword"),
                commonName = obj.optString("commonName", ""),
                orgUnit = obj.optString("orgUnit", ""),
                organization = obj.optString("organization", ""),
                locality = obj.optString("locality", ""),
                state = obj.optString("state", ""),
                country = obj.optString("country", ""),
                validityDays = obj.optInt("validityDays", 10000),
                keySize = obj.optInt("keySize", 2048),
                createdAt = obj.optLong("createdAt", 0L),
                expiresAt = obj.optLong("expiresAt", 0L)
            )
        } catch (_: Exception) {
            null
        }
    }
}
