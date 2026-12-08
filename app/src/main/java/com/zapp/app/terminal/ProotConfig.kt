package com.zapp.app.terminal

import android.content.Context
import android.os.Process
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption

object ProotConfig {

    const val FakeKernelVersion = "6.2.1-PRoot-Distro"
    const val InstallMarker = ".installed"

    private const val GuestPath =
        "/root/.local/bin:/root/.opencode/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

    private const val PrimaryStorage = "/storage/emulated/0"

    private val StorageBinds: List<String> by lazy {
        buildList {
            val primary = File(PrimaryStorage)
            if (primary.isDirectory) {
                add("$PrimaryStorage:$PrimaryStorage")
                add("$PrimaryStorage:/sdcard")
            }
            val external = File("/storage")
            if (external.isDirectory) add("/storage:/storage")
        }
    }

    @Volatile
    private var homeMigrated = false

    @Volatile
    private var tmpDirReady = false

    private val installedCache = java.util.concurrent.ConcurrentHashMap<String, Pair<Long, Boolean>>()

    fun homeDir(context: Context): File = File(context.filesDir, "home")

    fun ensureHomeDir(context: Context): File = homeDir(context).apply { mkdirs() }

    // One-time: files made in the old shared guest home go to the active distro.
    @Synchronized
    fun migrateSharedHomeToActiveDistro(context: Context) {
        if (homeMigrated) return
        val marker = File(context.filesDir, ".rootfs-home-migrated")
        if (marker.exists()) {
            homeMigrated = true
            return
        }
        val home = homeDir(context)
        if (!home.isDirectory) return
        val active = DistroCatalogue.byId(DistroPrefs.activeDistroId(context))
        val distro = active?.takeIf { isInstalled(context, it) }
            ?: DistroCatalogue.all.firstOrNull { isInstalled(context, it) }
            ?: return
        runCatching {
            val guestRoot = File(rootfsDir(context, distro), "root").apply { mkdirs() }
            copyMissing(home, guestRoot)
            marker.writeText(distro.id)
            homeMigrated = true
        }
    }

    private fun copyMissing(sourceDir: File, targetDir: File) {
        for (child in sourceDir.listFiles().orEmpty()) {
            val target = File(targetDir, child.name)
            val targetExists = Files.exists(target.toPath(), LinkOption.NOFOLLOW_LINKS)
            when {
                Files.isSymbolicLink(child.toPath()) -> if (!targetExists) runCatching {
                    Files.createSymbolicLink(
                        target.toPath(),
                        Files.readSymbolicLink(child.toPath()),
                    )
                }
                child.isDirectory -> {
                    if (!targetExists) target.mkdirs()
                    if (target.isDirectory && !Files.isSymbolicLink(target.toPath())) {
                        copyMissing(child, target)
                    }
                }
                child.isFile && !targetExists -> runCatching {
                    child.copyTo(target)
                    target.setExecutable(child.canExecute(), false)
                }
            }
        }
    }

    fun rootfsDir(context: Context, distro: Distro): File =
        File(File(context.filesDir, "distros"), distro.rootfsDirName)

    fun stagingDir(context: Context, distro: Distro): File =
        File(File(context.filesDir, "distros"), "${distro.rootfsDirName}.new")

    fun tarballFile(context: Context, distro: Distro): File {
        val ext = if (tarballUrl(distro)?.endsWith(".tar.xz") == true) "tar.xz" else "tar.gz"
        return File(context.cacheDir, "${distro.id}-rootfs.$ext")
    }

    fun isInstalled(context: Context, distro: Distro): Boolean {
        val rootfs = rootfsDir(context, distro)
        val marker = File(rootfs, InstallMarker)
        val stamp = marker.lastModified()
        installedCache[distro.id]?.let { (cachedStamp, cached) ->
            if (cachedStamp == stamp && stamp != 0L) return cached
        }
        val installed = marker.readTextOrNull() == distro.version &&
            File(rootfs, "etc").isDirectory &&
            guestPathExists(rootfs, distro.shellPath)
        installedCache[distro.id] = stamp to installed
        return installed
    }

    fun invalidateInstalledCache(distro: Distro) {
        installedCache.remove(distro.id)
    }

    // Resolve links inside the rootfs, not on the host.
    fun guestPathExists(rootfs: File, guestPath: String): Boolean {
        var parts = ArrayDeque(guestPath.split('/').filter { it.isNotEmpty() && it != "." })
        var current = rootfs
        var links = 0
        while (parts.isNotEmpty()) {
            val part = parts.removeFirst()
            if (part == "..") {
                if (current == rootfs) return false
                current = current.parentFile ?: return false
                continue
            }
            val next = File(current, part)
            if (!Files.exists(next.toPath(), LinkOption.NOFOLLOW_LINKS)) return false
            if (Files.isSymbolicLink(next.toPath())) {
                if (++links > 16) return false
                val target = runCatching { Files.readSymbolicLink(next.toPath()) }
                    .getOrNull() ?: return false
                val targetParts = target.toString().split('/')
                    .filter { it.isNotEmpty() && it != "." }
                if (target.isAbsolute) current = rootfs else current = next.parentFile ?: rootfs
                parts = ArrayDeque(targetParts + parts)
            } else {
                current = next
            }
        }
        return Files.exists(current.toPath(), LinkOption.NOFOLLOW_LINKS)
    }

    private fun File.readTextOrNull(): String? = runCatching { readText().trim() }.getOrNull()

    fun prootBinary(context: Context): String =
        File(context.applicationInfo.nativeLibraryDir, "libproot.so").absolutePath

    fun loaderBinary(context: Context): String =
        File(context.applicationInfo.nativeLibraryDir, "libloader.so").absolutePath

    fun isAvailable(context: Context): Boolean = File(prootBinary(context)).exists()

    fun isArm64(): Boolean =
        android.os.Build.SUPPORTED_ABIS.firstOrNull()?.startsWith("arm64") == true

    fun tarballUrl(distro: Distro): String? =
        if (isArm64()) distro.urlArm64 else distro.urlArm

    fun tarballSha256(distro: Distro): String? =
        if (isArm64()) distro.sha256Arm64 else distro.sha256Arm

    fun tmpDir(context: Context): File = File(context.cacheDir, "proot-tmp").apply {
        if (!tmpDirReady) {
            mkdirs()
            tmpDirReady = true
        }
    }

    fun prepareStorageMounts(context: Context, distro: Distro) {
        val rootfs = rootfsDir(context, distro)
        runCatching {
            File(rootfs, "storage/emulated/0").mkdirs()
            File(rootfs, "sdcard").mkdirs()
            File(rootfs, "root").mkdirs()
        }
    }

    fun prootArgs(
        context: Context,
        distro: Distro,
        cwd: String = "/root",
        bootCommand: String? = null,
    ): Array<String> {
        migrateSharedHomeToActiveDistro(context)
        val rootfs = rootfsDir(context, distro).absolutePath
        val extraBinds = StorageBinds.map { "--bind=$it" }
        return arrayOf(
            "proot",
            "-L",
            "--kernel-release=$FakeKernelVersion",
            "--link2symlink",
            "--sysvipc",
            "--kill-on-exit",
            "--rootfs=$rootfs",
            "--change-id=0:0",
            "--cwd=$cwd",
            "--bind=/dev",
            "--bind=/dev/urandom:/dev/random",
            "--bind=/proc",
            "--bind=/proc/self/fd:/dev/fd",
            "--bind=/proc/self/fd/0:/dev/stdin",
            "--bind=/proc/self/fd/1:/dev/stdout",
            "--bind=/proc/self/fd/2:/dev/stderr",
            "--bind=/sys",
            "--bind=$rootfs/proc/.loadavg:/proc/loadavg",
            "--bind=$rootfs/proc/.stat:/proc/stat",
            "--bind=$rootfs/proc/.uptime:/proc/uptime",
            "--bind=$rootfs/proc/.version:/proc/version",
            "--bind=$rootfs/proc/.vmstat:/proc/vmstat",
            "--bind=$rootfs/proc/.sysctl_entry_cap_last_cap:/proc/sys/kernel/cap_last_cap",
            *extraBinds.toTypedArray(),
            "/usr/bin/env",
            "-i",
            "HOME=/root",
            "USER=root",
            "LOGNAME=root",
            "LANG=C.UTF-8",
            "PATH=$GuestPath",
            "TERM=xterm-256color",
            "TMPDIR=/tmp",
            *bootShell(context, distro, bootCommand),
        )
    }

    fun shellPath(context: Context, distro: Distro): String {
        val rootfs = rootfsDir(context, distro)
        val zshrc = File(rootfs, "root/.zshrc")
        val zshEnabled = zshrc.exists() &&
            runCatching { zshrc.readText() }.getOrDefault("").contains("# >>> zapp-zsh >>>")
        return when {
            zshEnabled && guestPathExists(rootfs, "/usr/bin/zsh") -> "/usr/bin/zsh"
            zshEnabled && guestPathExists(rootfs, "/bin/zsh") -> "/bin/zsh"
            guestPathExists(rootfs, "/usr/bin/bash") -> "/usr/bin/bash"
            guestPathExists(rootfs, "/bin/bash") -> "/bin/bash"
            else -> distro.shellPath
        }
    }

    private fun bootShell(
        context: Context, distro: Distro, bootCommand: String?,
    ): Array<String> {
        val shell = shellPath(context, distro)
        return if (bootCommand == null) {
            arrayOf(shell, "-l")
        } else {
            arrayOf(shell, "-lc", "$bootCommand; exec $shell -l")
        }
    }

    fun prootEnv(context: Context): Array<String> = arrayOf(
        "TERM=xterm-256color",
        "HOME=${context.filesDir.absolutePath}",
        "PROOT_LOADER=${loaderBinary(context)}",
        "PROOT_TMP_DIR=${tmpDir(context).absolutePath}",
    )

    fun prootEnvMap(context: Context): Map<String, String> = mapOf(
        "TERM" to "xterm-256color",
        "HOME" to context.filesDir.absolutePath,
        "PROOT_LOADER" to loaderBinary(context),
        "PROOT_TMP_DIR" to tmpDir(context).absolutePath,
    )

    fun commandArgs(
        context: Context,
        distro: Distro,
        script: String,
        guestCwd: String,
        binds: List<String> = emptyList(),
        extraPath: List<String> = emptyList(),
    ): List<String> {
        migrateSharedHomeToActiveDistro(context)
        val rootfs = rootfsDir(context, distro).absolutePath
        val path = (extraPath + GuestPath.split(':')).joinToString(":")
        val args = mutableListOf(
            prootBinary(context),
            "-L",
            "--kernel-release=$FakeKernelVersion",
            "--link2symlink",
            "--sysvipc",
            "--kill-on-exit",
            "--rootfs=$rootfs",
            "--change-id=0:0",
            "--cwd=$guestCwd",
            "--bind=/dev",
            "--bind=/dev/urandom:/dev/random",
            "--bind=/proc",
            "--bind=/proc/self/fd:/dev/fd",
            "--bind=/proc/self/fd/0:/dev/stdin",
            "--bind=/proc/self/fd/1:/dev/stdout",
            "--bind=/proc/self/fd/2:/dev/stderr",
            "--bind=/sys",
            "--bind=$rootfs/proc/.loadavg:/proc/loadavg",
            "--bind=$rootfs/proc/.stat:/proc/stat",
            "--bind=$rootfs/proc/.uptime:/proc/uptime",
            "--bind=$rootfs/proc/.version:/proc/version",
            "--bind=$rootfs/proc/.vmstat:/proc/vmstat",
            "--bind=$rootfs/proc/.sysctl_entry_cap_last_cap:/proc/sys/kernel/cap_last_cap",
        )
        StorageBinds.forEach { args += "--bind=$it" }
        binds.forEach { args += "--bind=$it" }
        args += listOf(
            "/usr/bin/env",
            "-i",
            "HOME=/root",
            "USER=root",
            "LOGNAME=root",
            "LANG=C.UTF-8",
            "PATH=$path",
            "TERM=dumb",
            "TMPDIR=/tmp",
            distro.shellPath,
            "-c",
            script,
        )
        return args
    }

    fun rawArgs(
        context: Context,
        distro: Distro,
        command: List<String>,
        guestCwd: String,
        binds: List<String> = emptyList(),
        extraPath: List<String> = emptyList(),
        extraEnv: List<String> = emptyList(),
    ): List<String> {
        migrateSharedHomeToActiveDistro(context)
        val rootfs = rootfsDir(context, distro).absolutePath
        val path = (extraPath + GuestPath.split(':')).joinToString(":")
        val args = mutableListOf(
            prootBinary(context),
            "-L",
            "--kernel-release=$FakeKernelVersion",
            "--link2symlink",
            "--sysvipc",
            "--kill-on-exit",
            "--rootfs=$rootfs",
            "--change-id=0:0",
            "--cwd=$guestCwd",
            "--bind=/dev",
            "--bind=/dev/urandom:/dev/random",
            "--bind=/proc",
            "--bind=/proc/self/fd:/dev/fd",
            "--bind=/proc/self/fd/0:/dev/stdin",
            "--bind=/proc/self/fd/1:/dev/stdout",
            "--bind=/proc/self/fd/2:/dev/stderr",
            "--bind=/sys",
            "--bind=$rootfs/proc/.loadavg:/proc/loadavg",
            "--bind=$rootfs/proc/.stat:/proc/stat",
            "--bind=$rootfs/proc/.uptime:/proc/uptime",
            "--bind=$rootfs/proc/.version:/proc/version",
            "--bind=$rootfs/proc/.vmstat:/proc/vmstat",
            "--bind=$rootfs/proc/.sysctl_entry_cap_last_cap:/proc/sys/kernel/cap_last_cap",
        )
        StorageBinds.forEach { args += "--bind=$it" }
        binds.forEach { args += "--bind=$it" }
        args += listOf(
            "/usr/bin/env",
            "-i",
            "HOME=/root",
            "USER=root",
            "LOGNAME=root",
            "LANG=C.UTF-8",
            "PATH=$path",
            "TERM=dumb",
            "TMPDIR=/tmp",
        )
        args += extraEnv
        args += command
        return args
    }

    fun writeShellProfile(context: Context, distro: Distro) {
        val rootfs = rootfsDir(context, distro)
        if (!File(rootfs, "etc").isDirectory) return
        val isBash = guestPathExists(rootfs, "/usr/bin/bash") ||
            guestPathExists(rootfs, "/bin/bash")
        runCatching {
            File(rootfs, "etc/profile.d").mkdirs()
            val profileScript = buildString {
                appendLine("export PATH=$GuestPath:\$PATH")
                appendLine("export LANG=C.UTF-8")
                appendLine("export TMPDIR=/tmp")
                if (distro.packageManager == PackageManager.APT) {
                    appendLine("export DEBIAN_FRONTEND=noninteractive")
                }
                appendLine(
                    "export PS1='\\[\\033[01;32m\\]\\u@${distro.rootfsDirName}\\[\\033[00m\\]:\\[\\033[01;36m\\]\\w\\[\\033[00m\\]\$ '"
                )
                appendLine("alias ll='ls -alF'")
            }
            File(rootfs, "etc/profile.d/00-zapp.sh").apply {
                if (Files.isSymbolicLink(toPath())) delete()
                writeText(profileScript)
            }

            if (isBash) {
                val etcBashrc = File(rootfs, "etc/bash.bashrc")
                if (etcBashrc.exists()) {
                    val current = etcBashrc.readText()
                    if (!current.contains("00-zapp")) {
                        etcBashrc.appendText(
                            "\n[ -f /etc/profile.d/00-zapp.sh ] && . /etc/profile.d/00-zapp.sh # 00-zapp\n"
                        )
                    }
                }
                val bashrc = File(rootfs, "root/.bashrc")
                bashrc.parentFile?.mkdirs()
                if (!bashrc.exists()) {
                    bashrc.writeText(profileScript)
                } else {
                    val content = bashrc.readText()
                    if (!content.contains("00-zapp.sh") && !content.contains("@${distro.rootfsDirName}")) {
                        bashrc.appendText("\n[ -f /etc/profile.d/00-zapp.sh ] && . /etc/profile.d/00-zapp.sh\n")
                    }
                }
                val profile = File(rootfs, "root/.profile")
                if (!profile.exists()) {
                    profile.writeText(
                        "[ -n \"\$BASH_VERSION\" ] && [ -f ~/.bashrc ] && . ~/.bashrc\n"
                    )
                }
            }
        }
    }

    fun registerAndroidIds(context: Context, distro: Distro) {
        val rootfs = rootfsDir(context, distro)
        val uid = Process.myUid()
        val userName = "aid_app_$uid"
        val passwd = File(rootfs, "etc/passwd")
        val shadow = File(rootfs, "etc/shadow")
        val group = File(rootfs, "etc/group")
        val gshadow = File(rootfs, "etc/gshadow")
        runCatching {
            if (passwd.exists() && !passwd.readText().contains(userName)) {
                passwd.appendText("$userName:x:$uid:$uid:ZApp:/:/usr/sbin/nologin\n")
            }
            if (shadow.exists() && !shadow.readText().contains(userName)) {
                shadow.appendText("$userName:*:18446:0:99999:7:::\n")
            }
        }
        val existing = runCatching { group.readText() }.getOrDefault("")
        val lines = StringBuilder()
        val shadowLines = StringBuilder()
        for (gid in supplementaryGids()) {
            val name = "aid_$gid"
            if (existing.contains(":$gid:") || existing.contains("$name:")) continue
            lines.append("$name:x:$gid:root,$userName\n")
            shadowLines.append("$name:*::root,$userName\n")
        }
        runCatching {
            if (group.exists() && lines.isNotEmpty()) group.appendText(lines.toString())
            if (gshadow.exists() && shadowLines.isNotEmpty()) gshadow.appendText(shadowLines.toString())
        }
    }

    private fun supplementaryGids(): List<Int> {
        val gids = linkedSetOf(Process.myUid())
        runCatching {
            File("/proc/self/status").forEachLine { line ->
                when {
                    line.startsWith("Groups:") -> line.removePrefix("Groups:")
                    line.startsWith("Gid:") -> line.removePrefix("Gid:")
                    else -> null
                }?.trim()
                    ?.split(Regex("\\s+"))
                    ?.mapNotNull { it.toIntOrNull() }
                    ?.forEach { gids.add(it) }
            }
        }
        return gids.toList()
    }
}
