// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class KnownStoresTest {
    @Test
    fun known_store_installers_are_known_origin() {
        val stores =
            listOf(
                "com.android.vending", // Google Play
                "org.fdroid.fdroid", // F-Droid
                "org.fdroid.basic", // F-Droid Basic
                "org.fdroid.fdroid.privileged", // F-Droid Privileged Extension
                "com.machiav3lli.fdroid", // Neo Store
                "com.looker.droidify", // Droid-ify
                "com.amazon.venezia", // Amazon Appstore
            )
        for (installer in stores) {
            assertEquals(installer, InstallOrigin.KNOWN_STORE, KnownStores.originOf(installer))
        }
    }

    @Test
    fun null_and_package_installer_are_unknown_origin() {
        val unknown =
            listOf(
                null, // adb, or no installer recorded
                "com.google.android.packageinstaller", // the system installer: an APK opened by hand
                "com.android.packageinstaller",
                "com.android.shell", // adb on some versions
                "com.android.chrome", // a browser
                "com.google.android.documentsui", // a file manager
                "",
                "COM.ANDROID.VENDING", // package names are case-sensitive
                "com.android.vending.fake",
            )
        for (installer in unknown) {
            assertEquals("$installer", InstallOrigin.UNKNOWN, KnownStores.originOf(installer))
        }
    }

    @Test
    fun known_store_includes_samsung_huawei_and_both_xiaomi_names() {
        assertTrue(
            KnownStores.INSTALLERS.containsAll(
                setOf(
                    "com.sec.android.app.samsungapps", // Samsung Galaxy Store
                    "com.huawei.appmarket", // Huawei AppGallery
                    "com.xiaomi.mipicks", // Xiaomi GetApps
                    "com.xiaomi.market", // Xiaomi GetApps (older name)
                ),
            ),
        )
    }

    @Test
    fun installers_are_exactly_the_pinned_table() {
        assertEquals(
            setOf(
                "com.android.vending",
                "org.fdroid.fdroid",
                "org.fdroid.basic",
                "org.fdroid.fdroid.privileged",
                "com.machiav3lli.fdroid",
                "com.looker.droidify",
                "com.amazon.venezia",
                "com.sec.android.app.samsungapps",
                "com.huawei.appmarket",
                "com.xiaomi.mipicks",
                "com.xiaomi.market",
            ),
            KnownStores.INSTALLERS,
        )
    }
}
