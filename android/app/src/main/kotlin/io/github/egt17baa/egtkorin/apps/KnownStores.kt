// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import android.os.Build

/**
 * What Android recorded about who installed an app (CRY-016). [installer] is `installingPackageName` (API 30+) or
 * `getInstallerPackageName`; the app that asked for the install can set it. [initiator] and [initiatorSigner] are
 * recorded by the system from the caller's uid (API 30+ only; null before, or when none was recorded).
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
 * believed (director decisions 8, §1). Provenance of each name and pin in docs/android.md, "Antivirus de apps
 * (Plan 5a)". Anything else (no installer, the system package installer, a browser, a file manager, adb) is
 * [InstallOrigin.UNKNOWN].
 */
object KnownStores {
    val INSTALLERS: Set<String> =
        setOf(
            "com.android.vending", // Google Play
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
        )

    /**
     * `KNOWN_STORE` only when the name is a known store, on API 30+ the system recorded that same name as the
     * initiator, and the installer is trusted as a package: a system app, or (API 30+) signed by its pinned
     * certificate. A failed read that the decision needs gives `UNREADABLE`, never `KNOWN_STORE`. A system app is
     * the device maker's and is decided before this (InstalledApps).
     */
    fun originOf(
        source: InstallSource,
        sdk: Int,
    ): InstallOrigin {
        val name = source.installer
        val recorded = sdk >= Build.VERSION_CODES.R
        return when {
            name == null || name !in INSTALLERS -> InstallOrigin.UNKNOWN
            recorded && source.initiator != name -> InstallOrigin.UNKNOWN
            source.installerIsSystem == true -> InstallOrigin.KNOWN_STORE
            recorded && signedByPin(name, source.initiatorSigner) -> InstallOrigin.KNOWN_STORE
            source.installerIsSystem == null -> InstallOrigin.UNREADABLE
            else -> InstallOrigin.UNKNOWN
        }
    }

    private fun signedByPin(
        name: String,
        signer: InstallerSigner?,
    ): Boolean {
        val pins = SIGNERS[name] ?: return false
        return signer != null && !signer.multipleSigners && signer.digests.any { it in pins }
    }
}
