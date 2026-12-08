package com.zapp.app.terminal

enum class PackageManager { APT, APK }

data class Distro(
    val id: String,
    val name: String,
    val version: String,
    val urlArm64: String?,
    val urlArm: String?,
    val sha256Arm64: String?,
    val sha256Arm: String?,
    val downloadSizeMb: Double,
    val shellPath: String,
    val packageManager: PackageManager,
    val rootfsDirName: String,
) {
    val isDownloadable: Boolean get() = urlArm64 != null || urlArm != null
}

object DistroCatalogue {

    val UBUNTU_24_04 = Distro(
        id = "ubuntu",
        name = "Ubuntu",
        version = "noble-24.04.4",
        urlArm64 = "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.4-base-arm64.tar.gz",
        urlArm = "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/ubuntu-base-24.04.4-base-armhf.tar.gz",
        sha256Arm64 = "04207713ece899c3740823d33690441ad3a7f0ded1101aca744e2b0f37ac7ff2",
        sha256Arm = "991520b47f6586f38a78505cf016e300b6191bb8ff86a0723481ec23a37ab7f4",
        downloadSizeMb = 28.0, // cdimage listing 2026-02-10: arm64 28M, armhf 26M
        shellPath = "/usr/bin/bash",
        packageManager = PackageManager.APT,
        rootfsDirName = "ubuntu",
    )

    val ALPINE_3_21 = Distro(
        id = "alpine-3.21",
        name = "Alpine Linux",
        version = "3.21.10",
        urlArm64 = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.10-aarch64.tar.gz",
        urlArm = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/armhf/alpine-minirootfs-3.21.10-armhf.tar.gz",
        sha256Arm64 = "fc957a820e80660eec7c1dde2b619385f153f1c04d0eb537449eb6b6c24ba107",
        sha256Arm = "7949024afb358b02c48ca093153662c15bc53ddc15d2de838abc6f684ced3b8d",
        downloadSizeMb = 3.7, // aarch64 tarball is 3,831,092 bytes; armhf ~same
        shellPath = "/bin/sh", // BusyBox ash. No bash by default; `apk add bash` inside.
        packageManager = PackageManager.APK,
        rootfsDirName = "alpine-3.21",
    )

    val ALPINE_3_20 = Distro(
        id = "alpine-3.20",
        name = "Alpine Linux",
        version = "3.20.10",
        urlArm64 = "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/aarch64/alpine-minirootfs-3.20.10-aarch64.tar.gz",
        urlArm = "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/armhf/alpine-minirootfs-3.20.10-armhf.tar.gz",
        sha256Arm64 = "61ac877fdbcee6914731bc22a4ed5668ea3470f201f97a7078931c48b71bbeec",
        sha256Arm = "b9738f4265682f5bed90d8b2569a6de3f0fbc290542851888eff4800d8d09a11",
        downloadSizeMb = 4.0, // cdimage-style listing shows ~4M for aarch64
        shellPath = "/bin/sh",
        packageManager = PackageManager.APK,
        rootfsDirName = "alpine-3.20",
    )

    // Debian: no rootfs tarball yet, not installable.
    val DEBIAN_TODO = Distro(
        id = "debian",
        name = "Debian",
        version = "trixie-13",
        urlArm64 = null,
        urlArm = null,
        sha256Arm64 = null,
        sha256Arm = null,
        downloadSizeMb = 0.0,
        shellPath = "/usr/bin/bash",
        packageManager = PackageManager.APT,
        rootfsDirName = "debian",
    )

    val all: List<Distro> = listOf(UBUNTU_24_04, ALPINE_3_21, ALPINE_3_20, DEBIAN_TODO)

    fun byId(id: String): Distro? = all.firstOrNull { it.id == id }

    const val DEFAULT_ID = "ubuntu"
}
