package com.zapp.app.terminal

enum class PackageManager { APT, APK, XBPS }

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
    val stripComponents: Int = 0,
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

    val DEBIAN = Distro(
        id = "debian",
        name = "Debian",
        version = "13.8",
        urlArm64 = "https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts/657d5664bd8e7d6833fa48225b8110774cc17666/trixie/oci/blobs/rootfs.tar.gz",
        urlArm = "https://raw.githubusercontent.com/debuerreotype/docker-debian-artifacts/b0f3f8d58e227287884ef1a367c216e764de9de9/trixie/oci/blobs/rootfs.tar.gz",
        sha256Arm64 = "6bf9dd8e528e8b59aba65241842ec43567ab9ff163d6d444bb4701ece0f11093",
        sha256Arm = "dfa0232b027632cfcd6c75af294b9fb093493d5e9bedb208e40bbda0d946291d",
        downloadSizeMb = 49.8,
        shellPath = "/usr/bin/bash",
        packageManager = PackageManager.APT,
        rootfsDirName = "debian",
    )

    val KALI = Distro(
        id = "kali",
        name = "Kali Linux",
        version = "2026.3-minimal",
        urlArm64 = "https://kali.download/nethunter-images/kali-2026.3/rootfs/kali-nethunter-rootfs-minimal-arm64.tar.xz",
        urlArm = "https://kali.download/nethunter-images/kali-2026.3/rootfs/kali-nethunter-rootfs-minimal-armhf.tar.xz",
        sha256Arm64 = "96aeced81a857a987715a14417af05c2934e3e19052d6151c398a1c215448b60",
        sha256Arm = "a361dca67700a6a54bbd25a2e219903eddf0cfbfdce5008ed8b2aab63ded7a31",
        downloadSizeMb = 125.8,
        shellPath = "/usr/bin/bash",
        packageManager = PackageManager.APT,
        rootfsDirName = "kali",
        stripComponents = 1,
    )

    val VOID = Distro(
        id = "void",
        name = "Void Linux",
        version = "20250202",
        urlArm64 = "https://repo-default.voidlinux.org/live/current/void-aarch64-ROOTFS-20250202.tar.xz",
        urlArm = "https://repo-default.voidlinux.org/live/current/void-armv7l-ROOTFS-20250202.tar.xz",
        sha256Arm64 = "01a30f17ae06d4d5b322cd579ca971bc479e02cc284ec1e5a4255bea6bac3ce6",
        sha256Arm = "1b8911b43c0dc35ad56c158e06a277ccf0cabe94dcdde4d5a05771a48a621edc",
        downloadSizeMb = 45.8,
        shellPath = "/usr/bin/bash",
        packageManager = PackageManager.XBPS,
        rootfsDirName = "void",
    )

    val all: List<Distro> = listOf(UBUNTU_24_04, DEBIAN, ALPINE_3_21, ALPINE_3_20, KALI, VOID)

    fun byId(id: String): Distro? = all.firstOrNull { it.id == id }

    const val DEFAULT_ID = "ubuntu"
}
