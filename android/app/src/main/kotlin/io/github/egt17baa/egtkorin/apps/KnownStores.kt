// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

/**
 * Installers that count as a known store (spec Plan 5a §10). Provenance of each name in docs/android.md,
 * "Antivirus de apps (Plan 5a)". Anything else (no installer, the system package installer, a browser, a file
 * manager, adb) is [InstallOrigin.UNKNOWN]. A wrong name here is harmless: it matches nothing.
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

    fun originOf(installer: String?): InstallOrigin =
        if (installer != null && installer in INSTALLERS) InstallOrigin.KNOWN_STORE else InstallOrigin.UNKNOWN
}
