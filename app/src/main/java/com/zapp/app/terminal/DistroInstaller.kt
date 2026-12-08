package com.zapp.app.terminal

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.apache.commons.compress.archivers.tar.TarArchiveEntry
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FilterInputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean

sealed class InstallPhase {
    data object Idle : InstallPhase()

    data class Downloading(
        val percent: Int,
        val receivedMb: Double,
        val totalMb: Double,
        val speedMbps: Double = 0.0,
        val etaSeconds: Long? = null,
    ) : InstallPhase()

    data object Verifying : InstallPhase()

    data class Extracting(
        val entry: String,
        val count: Int,
        val extractedMb: Double = 0.0,
        val percentFromCompressedBytes: Int = 0,
    ) : InstallPhase()

    data object Finalizing : InstallPhase()
    data object Done : InstallPhase()
    data class Failed(val message: String) : InstallPhase()
    data object Cancelled : InstallPhase()
}

class InstallCancelledException : Exception("Installation cancelled")

fun File.deleteRecursivelySafe() {
    if (!exists()) return
    walkBottomUp().forEach { file ->
        if (!file.delete()) {
            file.setWritable(true)
            file.setExecutable(true)
            file.delete()
        }
    }
}

// Download resume not implemented yet.
class DistroInstaller(
    private val context: Context,
    private val distro: Distro,
) {

    private val cancelled = AtomicBoolean(false)

    fun cancel() {
        cancelled.set(true)
    }

    suspend fun install(onProgress: (InstallPhase) -> Unit): Unit = withContext(Dispatchers.IO) {
        try {
            if (ProotConfig.tarballUrl(distro) == null ||
                ProotConfig.tarballSha256(distro) == null
            ) {
                throw IllegalStateException(
                    "Distro ${distro.name} ${distro.version} is not available for download yet"
                )
            }
            if (ProotConfig.isInstalled(context, distro)) {
                onProgress(InstallPhase.Done)
                return@withContext
            }
            downloadTarball(onProgress)
            val staging = ProotConfig.stagingDir(context, distro)
            staging.deleteRecursivelySafe()
            extractRootfs(staging, onProgress)
            preserveUserData(ProotConfig.rootfsDir(context, distro), staging)
            activateStaging(staging)
            finalizeRootfs(onProgress)
            ProotConfig.invalidateInstalledCache(distro)
            onProgress(InstallPhase.Done)
        } catch (e: InstallCancelledException) {
            ProotConfig.tarballFile(context, distro).delete()
            ProotConfig.stagingDir(context, distro).deleteRecursivelySafe()
            onProgress(InstallPhase.Cancelled)
        } catch (e: Exception) {
            ProotConfig.tarballFile(context, distro).delete()
            ProotConfig.stagingDir(context, distro).deleteRecursivelySafe()
            onProgress(InstallPhase.Failed(e.message ?: "Installation failed"))
        }
    }

    fun uninstall() {
        ProotConfig.invalidateInstalledCache(distro)
        ProotConfig.rootfsDir(context, distro).deleteRecursivelySafe()
        ProotConfig.stagingDir(context, distro).deleteRecursivelySafe()
        File(
            ProotConfig.rootfsDir(context, distro).parentFile,
            "${distro.rootfsDirName}.bak",
        ).deleteRecursivelySafe()
        ProotConfig.tarballFile(context, distro).delete()
    }


    private fun downloadTarball(onProgress: (InstallPhase) -> Unit) {
        val tarball = ProotConfig.tarballFile(context, distro)
        if (tarball.exists() && verifySha256(tarball)) return
        val tmp = File(tarball.parentFile, tarball.name + ".tmp")
        val url = ProotConfig.tarballUrl(distro)
            ?: throw IllegalStateException("No download URL for ${distro.id}")
        val connection = openFollowingRedirects(URL(url))
        val total = connection.contentLengthLong
        val startedAt = System.currentTimeMillis()
        try {
            FileOutputStream(tmp).use { out ->
                val buffer = ByteArray(64 * 1024)
                connection.inputStream.use { input ->
                    var received = 0L
                    var lastPercent = -1
                    var lastProgressAt = 0L
                    while (true) {
                        if (cancelled.get()) throw InstallCancelledException()
                        val read = input.read(buffer)
                        if (read == -1) break
                        out.write(buffer, 0, read)
                        received += read
                        if (total > 0) {
                            val nowMs = System.currentTimeMillis()
                            val percent = ((received * 100) / total).toInt().coerceIn(0, 100)
                            if (percent != lastPercent && (nowMs - lastProgressAt >= 150 || percent >= 100)) {
                                lastPercent = percent
                                lastProgressAt = nowMs
                                val elapsedSec =
                                    ((System.currentTimeMillis() - startedAt) / 1000.0)
                                        .coerceAtLeast(0.001)
                                val speedMbps = (received / (1024.0 * 1024.0)) / elapsedSec
                                val remainingMb = (total - received) / (1024.0 * 1024.0)
                                val eta = if (speedMbps > 0) {
                                    (remainingMb / speedMbps).toLong()
                                } else {
                                    null
                                }
                                onProgress(
                                    InstallPhase.Downloading(
                                        percent = percent,
                                        receivedMb = received / (1024.0 * 1024.0),
                                        totalMb = total / (1024.0 * 1024.0),
                                        speedMbps = speedMbps,
                                        etaSeconds = eta,
                                    )
                                )
                            }
                        }
                    }
                }
            }
        } finally {
            connection.disconnect()
        }
        onProgress(InstallPhase.Verifying)
        if (!verifySha256(tmp)) {
            tmp.delete()
            throw IllegalStateException("Checksum mismatch, please retry")
        }
        if (!tmp.renameTo(tarball)) throw IllegalStateException("Unable to finalize download")
    }

    private fun openFollowingRedirects(url: URL): HttpURLConnection {
        var current = url
        repeat(5) {
            val connection = current.openConnection() as HttpURLConnection
            connection.instanceFollowRedirects = true
            connection.connectTimeout = 30_000
            connection.readTimeout = 60_000
            connection.setRequestProperty("User-Agent", "ZApp/1.0")
            val status = connection.responseCode
            if (status in 301..303 || status == 307 || status == 308) {
                val location = connection.getHeaderField("Location")
                    ?: throw IllegalStateException("Redirect without location")
                connection.disconnect()
                current = URL(current, location)
                return@repeat
            }
            if (status != 200) throw IllegalStateException("Download failed with HTTP $status")
            return connection
        }
        throw IllegalStateException("Too many redirects")
    }

    private fun verifySha256(file: File): Boolean {
        val expected = ProotConfig.tarballSha256(distro) ?: return false
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read == -1) break
                digest.update(buffer, 0, read)
            }
        }
        val hex = digest.digest().joinToString("") { "%02x".format(it) }
        return hex.equals(expected, ignoreCase = true)
    }


    private fun extractRootfs(rootfs: File, onProgress: (InstallPhase) -> Unit) {
        rootfs.mkdirs()
        val tarball = ProotConfig.tarballFile(context, distro)
        val tarballSize = tarball.length().coerceAtLeast(1L)
        val pendingLinks = mutableListOf<Triple<File, String, Boolean>>() // target, linkName, isSymlink
        var count = 0
        var extractedBytes = 0L
        var lastProgressAt = 0L
        var lastParent: String? = null
        val buffer = ByteArray(64 * 1024)
        val counting = CountingInputStream(FileInputStream(tarball))
        val buffered = BufferedInputStream(counting, 256 * 1024)
        val decompressed = if (tarball.name.endsWith(".tar.xz")) {
            XZCompressorInputStream(buffered)
        } else {
            GzipCompressorInputStream(buffered)
        }
        TarArchiveInputStream(decompressed).use { tar ->
            while (true) {
                if (cancelled.get()) throw InstallCancelledException()
                val entry = tar.nextEntry ?: break
                val name = stripComponents(normalizeEntryName(entry.name) ?: continue) ?: continue
                if (name == "dev" || name.startsWith("dev/")) continue
                if (name == "proc" || name.startsWith("proc/")) continue
                if (name == "sys" || name.startsWith("sys/")) continue
                // Normalized names cannot escape; links are created after extraction.
                val target = File(rootfs, name)
                when {
                    entry.isDirectory -> target.mkdirs()
                    entry.isSymbolicLink -> {
                        pendingLinks += Triple(target, entry.linkName, true)
                    }
                    entry.isLink -> {
                        val linkName = stripComponents(
                            normalizeEntryName(entry.linkName) ?: continue
                        ) ?: continue
                        pendingLinks += Triple(target, linkName, false)
                    }
                    else -> {
                        val parent = target.parent
                        if (parent != lastParent) {
                            target.parentFile?.mkdirs()
                            lastParent = parent
                        }
                        FileOutputStream(target).use { out ->
                            while (true) {
                                val read = tar.read(buffer)
                                if (read == -1) break
                                out.write(buffer, 0, read)
                                extractedBytes += read
                            }
                        }
                        applyPermissions(target, entry)
                    }
                }
                count++
                val nowMs = System.currentTimeMillis()
                if (nowMs - lastProgressAt >= 150) {
                    lastProgressAt = nowMs
                    val compressedPercent =
                        ((counting.bytesRead * 100) / tarballSize).toInt().coerceIn(0, 100)
                    onProgress(
                        InstallPhase.Extracting(
                            entry = name,
                            count = count,
                            extractedMb = extractedBytes / (1024.0 * 1024.0),
                            percentFromCompressedBytes = compressedPercent,
                        )
                    )
                }
            }
        }
        for ((target, linkName, isSymlink) in pendingLinks) {
            target.parentFile?.mkdirs()
            target.delete()
            if (isSymlink) {
                runCatching {
                    java.nio.file.Files.createSymbolicLink(
                        target.toPath(),
                        java.nio.file.Paths.get(linkName),
                    )
                }
            } else {
                val source = File(rootfs, linkName)
                if (!java.nio.file.Files.exists(source.toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS)) continue
                if (!runCatching {
                        java.nio.file.Files.createLink(target.toPath(), source.toPath())
                    }.isSuccess
                ) {
                    runCatching { source.copyTo(target, overwrite = true) }
                }
            }
        }
        if (!File(rootfs, "etc").isDirectory) {
            throw IllegalStateException("Rootfs structure is invalid")
        }
        if (!ProotConfig.guestPathExists(rootfs, distro.shellPath)) {
            throw IllegalStateException("Rootfs is missing its shell (${distro.shellPath})")
        }
    }

    private fun normalizeEntryName(name: String): String? {
        var cleaned = name.replace('\\', '/')
        while (cleaned.startsWith("./")) cleaned = cleaned.substring(2)
        cleaned = cleaned.trimStart('/').trimEnd('/')
        if (cleaned.isBlank() || cleaned == ".") return null
        if (cleaned.split('/').any { it == ".." }) return null
        return cleaned
    }

    private fun stripComponents(name: String): String? {
        if (distro.stripComponents <= 0) return name
        val parts = name.split('/')
        if (parts.size <= distro.stripComponents) return null
        return parts.drop(distro.stripComponents).joinToString("/")
    }

    private fun applyPermissions(target: File, entry: TarArchiveEntry) {
        if (entry.mode and 0b001_001_001 != 0) {
            target.setExecutable(true, false)
        }
    }

    private fun preserveUserData(previous: File, fresh: File) {
        if (!previous.isDirectory) return
        for (relative in listOf("root", "home", "usr/local")) {
            val from = File(previous, relative)
            if (!from.isDirectory) continue
            runCatching {
                from.copyRecursively(File(fresh, relative), overwrite = true)
            }
        }
    }

    private fun activateStaging(staging: File) {
        val rootfs = ProotConfig.rootfsDir(context, distro)
        val backup = File(rootfs.parentFile, "${distro.rootfsDirName}.bak")
        backup.deleteRecursivelySafe()
        if (rootfs.exists() && !rootfs.renameTo(backup)) {
            throw IllegalStateException("Unable to stage previous install")
        }
        if (!staging.renameTo(rootfs)) {
            runCatching { backup.renameTo(rootfs) }
            throw IllegalStateException("Unable to activate install")
        }
        backup.deleteRecursivelySafe()
    }


    private fun finalizeRootfs(onProgress: (InstallPhase) -> Unit) {
        onProgress(InstallPhase.Finalizing)
        val rootfs = ProotConfig.rootfsDir(context, distro)

        writeGuestFile(File(rootfs, "etc/resolv.conf"), 
            "nameserver 8.8.8.8\nnameserver 8.8.4.4\nnameserver 1.1.1.1\n"
        )

        writeGuestFile(File(rootfs, "etc/hosts"), 
            """
            127.0.0.1   localhost.localdomain localhost
            ::1         localhost.localdomain localhost ip6-localhost ip6-loopback
            fe00::0     ip6-localnet
            ff00::0     ip6-mcastprefix
            ff02::1     ip6-allnodes
            ff02::2     ip6-allrouters
            ff02::3     ip6-allhosts
            """.trimIndent() + "\n"
        )

        writeGuestFile(File(rootfs, "etc/hostname"), "localhost\n")

        // APT-only config (Ubuntu/Debian). Alpine has no apt/dpkg.
        if (distro.packageManager == PackageManager.APT) {
            File(rootfs, "etc/environment").writeText(
                """
                PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                LANG=C.UTF-8
                TMPDIR=/tmp
                DEBIAN_FRONTEND=noninteractive
                """.trimIndent() + "\n"
            )
            File(rootfs, "etc/apt/apt.conf.d").mkdirs()
            File(rootfs, "etc/apt/apt.conf.d/99zapp").writeText(
                """
                APT::Sandbox::User "root";
                Acquire::Retries "3";
                Acquire::http::Pipeline-Depth "0";
                Acquire::ForceIPv4 "true";
                DPkg::Options {"--force-confdef";"--force-confold";};
                """.trimIndent() + "\n"
            )
            File(rootfs, "etc/dpkg/dpkg.cfg.d").mkdirs()
            File(rootfs, "etc/dpkg/dpkg.cfg.d/99zapp").writeText(
                "force-unsafe-io\nno-debsig\n"
            )
        }

        ProotConfig.writeShellProfile(context, distro)
        ProotConfig.prepareStorageMounts(context, distro)

        listOf("tmp", "root", "var/tmp")
            .forEach { path ->
                File(rootfs, path).apply {
                    mkdirs()
                    setWritable(true, false)
                    setExecutable(true, false)
                }
            }
        // APT cache dirs only exist / matter on APT distros.
        if (distro.packageManager == PackageManager.APT) {
            listOf("var/cache/apt/archives/partial", "var/lib/apt/lists/partial")
                .forEach { path ->
                    File(rootfs, path).apply {
                        mkdirs()
                        setWritable(true, false)
                        setExecutable(true, false)
                    }
                }
        }

        ProotConfig.registerAndroidIds(context, distro)

        // Missing asset fails the install here.
        val proc = File(rootfs, "proc")
        proc.mkdirs()
        val fakeEntries = mapOf(
            ".loadavg" to "fake_loadavg",
            ".stat" to "fake_stat",
            ".uptime" to "fake_uptime",
            ".version" to "fake_version",
            ".vmstat" to "fake_vmstat",
            ".sysctl_entry_cap_last_cap" to "fake_sysctl_entry_cap_last_cap",
        )
        for ((targetName, assetName) in fakeEntries) {
            val target = File(proc, targetName)
            try {
                context.assets.open("proot/$assetName").use { input ->
                    FileOutputStream(target).use { out -> input.copyTo(out) }
                }
            } catch (e: Exception) {
                throw IllegalStateException("Missing bundled asset proot/$assetName", e)
            }
            target.setReadable(true, false)
        }
        proc.setExecutable(true, false)
        proc.setReadable(true, false)
        proc.setWritable(true, false)

        File(rootfs, "sys").mkdirs()
        File(rootfs, "dev").mkdirs()

        File(rootfs, ProotConfig.InstallMarker).writeText(distro.version)
        ProotConfig.tarballFile(context, distro).delete()
    }

    private fun writeGuestFile(file: File, text: String) {
        if (java.nio.file.Files.isSymbolicLink(file.toPath())) file.delete()
        file.writeText(text)
    }

    private class CountingInputStream(input: InputStream) : FilterInputStream(input) {
        var bytesRead: Long = 0L
            private set

        override fun read(): Int {
            val b = super.read()
            if (b != -1) bytesRead++
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val n = super.read(b, off, len)
            if (n > 0) bytesRead += n
            return n
        }
    }
}
