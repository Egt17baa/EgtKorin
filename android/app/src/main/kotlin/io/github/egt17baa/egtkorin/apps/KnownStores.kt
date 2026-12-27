// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

/**
 * What Android recorded about who installed an app (CRY-016). [installer] is `installingPackageName`; the app that
 * asked for the install can set it. [initiator] and [initiatorSigner] are recorded by the system from the caller's uid
 * (null when none was recorded).
 * [installerIsSystem] says whether the installer package is a system app (`FLAG_SYSTEM` or
 * `FLAG_UPDATED_SYSTEM_APP`): false when there is no installer or it is not installed, null when that read failed.
 */
data class InstallSource(
    val installer: String?,
    val initiator: String?,
    val initiatorSigner: InstallerSigner?,
    val installerIsSystem: Boolean?,
)

/**
 * The initiator's signing certificates as the system recorded them: SHA-256, lowercase hex. With one signer, every
 * certificate of its rotation history (only the key's holder can put one there); with [multipleSigners], the
 * signers themselves.
 */
data class InstallerSigner(
    val digests: Set<String>,
    val multipleSigners: Boolean,
)

/**
 * Installers that count as a known store (spec Plan 5a §10), and the rule that decides when the recorded name may be
 * believed. Provenance of each name and pin in docs/android.md, "Antivirus de apps
 * (Plan 5a)". Anything else (no installer, the system package installer, a browser, a file manager, adb) is
 * [InstallOrigin.UNKNOWN].
 */
object KnownStores {
    const val GOOGLE_PLAY = "com.android.vending"

    val INSTALLERS: Set<String> =
        setOf(
            GOOGLE_PLAY,
            "org.fdroid.fdroid", // F-Droid
            "org.fdroid.basic", // F-Droid Basic
            "org.fdroid.fdroid.privileged", // F-Droid Privileged Extension
            "com.machiav3lli.fdroid", // Neo Store (F-Droid client)
            "com.looker.droidify", // Droid-ify (F-Droid client)
            "com.amazon.venezia", // Amazon Appstore
            "com.sec.android.app.samsungapps", // Samsung Galaxy Store
            "com.huawei.appmarket", // Huawei AppGallery
            "com.xiaomi.mipicks", // Xiaomi GetApps
            "com.xiaomi.market", // Xiaomi GetApps, older package name
        )

    /**
     * Signing certificates (SHA-256, lowercase hex) pinned per store, each read on the store's own site
     * (docs/android.md gives the URL and the date). Only stores with such a source; a store with several signers is
     * never pinned.
     */
    val SIGNERS: Map<String, Set<String>> =
        mapOf(
            "org.fdroid.fdroid" to setOf("43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab"),
            // Droid-ify, the build its own README lists (GitHub, Codeberg, IzzyOnDroid); not the F-Droid build.
            "com.looker.droidify" to setOf("ed8859c55af311162658b94af982b9f091dcd27628d4de3486d1217ebf3c9935"),
        )

    /**
     * `KNOWN_STORE` only when the name is a known store, the system recorded that same name as the initiator, and the
     * installer is trusted as a package: a system app, or signed by its pinned certificate. A failed read that the
     * decision needs gives `UNREADABLE`, never `KNOWN_STORE`. A system app is the device maker's and is decided before
     * this (InstalledApps).
     */
    fun originOf(source: InstallSource): InstallOrigin {
        val name = source.installer
        return when {
            name == null || name !in INSTALLERS -> InstallOrigin.UNKNOWN
            source.initiator != name -> InstallOrigin.UNKNOWN
            source.installerIsSystem == true -> InstallOrigin.KNOWN_STORE
            signedByPin(name, source.initiatorSigner) -> InstallOrigin.KNOWN_STORE
            source.installerIsSystem == null -> InstallOrigin.UNREADABLE
            else -> InstallOrigin.UNKNOWN
        }
    }

    /** Only Google Play believed as a known store ([originOf]); null: who installed it could not be read. */
    fun fromGooglePlay(
        origin: InstallOrigin,
        installer: String?,
    ): Boolean? =
        when (origin) {
            InstallOrigin.UNREADABLE -> null
            InstallOrigin.UNKNOWN -> false
            InstallOrigin.KNOWN_STORE -> installer == GOOGLE_PLAY
        }

    private fun signedByPin(
        name: String,
        signer: InstallerSigner?,
    ): Boolean {
        val pins = SIGNERS[name] ?: return false
        return signer != null && !signer.multipleSigners && signer.digests.any { it in pins }
    }
}
