// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The installer-name rule of director decisions 8, §1 (CRY-016): a pure function of the install source and the API. */
class KnownStoresTest {
    private val play = "com.android.vending"
    private val fdroid = "org.fdroid.fdroid"
    private val packageInstaller = "com.google.android.packageinstaller"

    /** The F-Droid client's signing certificate, as f-droid.org publishes it (docs/android.md). */
    private val fdroidPin = "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab"
    private val otherSigner = "aa".repeat(32)

    /** A store installed as a system app, which installed the app itself (initiator = installer). */
    private fun systemStore(name: String) = InstallSource(name, name, null, installerIsSystem = true)

    /** A store that is an ordinary app, which installed the app itself, signed by [digests]. */
    private fun userStore(
        name: String,
        vararg digests: String,
        multiple: Boolean = false,
    ) = InstallSource(
        name,
        name,
        if (digests.isEmpty()) null else InstallerSigner(digests.toSet(), multiple),
        installerIsSystem = false,
    )

    private fun origin(
        source: InstallSource,
        sdk: Int,
    ) = KnownStores.originOf(source, sdk)

    @Test
    fun known_store_installers_are_known_origin() {
        // Every name of the table, not a copy of it: a name added later is checked too.
        for (installer in KnownStores.INSTALLERS) {
            for (sdk in listOf(API_26, API_29, API_30, API_35)) {
                assertEquals("$installer $sdk", InstallOrigin.KNOWN_STORE, origin(systemStore(installer), sdk))
            }
        }
    }

    @Test
    fun null_and_package_installer_are_unknown_origin() {
        val unknown =
            listOf(
                null, // adb, or no installer recorded
                packageInstaller, // the system installer: an APK opened by hand
                "com.android.packageinstaller",
                "com.android.shell", // adb on some versions
                "com.android.chrome", // a browser
                "com.google.android.documentsui", // a file manager
                "",
                "COM.ANDROID.VENDING", // package names are case-sensitive
                "com.android.vending.fake",
            )
        for (installer in unknown) {
            // Even a system app that installed it itself, and whatever it is signed with.
            val source = InstallSource(installer, installer, InstallerSigner(setOf(fdroidPin), false), true)
            for (sdk in listOf(API_26, API_35)) {
                assertEquals("$installer $sdk", InstallOrigin.UNKNOWN, origin(source, sdk))
            }
        }
    }

    @Test
    fun copied_installer_extra_on_api_30_is_unknown() {
        // Way 1 of the audit: EXTRA_INSTALLER_PACKAGE_NAME through the system installer. The system records the
        // system installer as the initiator, and Play is a system app.
        val copied = InstallSource(play, packageInstaller, null, installerIsSystem = true)

        assertEquals(InstallOrigin.UNKNOWN, origin(copied, API_30))
        assertEquals(InstallOrigin.UNKNOWN, origin(copied, API_35))
        // No initiator recorded at all is not the store either.
        assertEquals(InstallOrigin.UNKNOWN, origin(copied.copy(initiator = null), API_30))
        // The residual accepted in §1: API 26-29 records nothing of its own.
        assertEquals(InstallOrigin.KNOWN_STORE, origin(copied, API_29))
    }

    @Test
    fun non_system_package_with_a_store_name_is_unknown() {
        // Way 2: a dropper named like a store that is not on the phone installs the payload itself.
        for (name in listOf(play, "com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.looker.droidify")) {
            for (sdk in listOf(API_26, API_29, API_30, API_35)) {
                assertEquals("$name $sdk", InstallOrigin.UNKNOWN, origin(userStore(name, otherSigner), sdk))
            }
        }
    }

    @Test
    fun pm_install_with_a_store_name_is_unknown() {
        // Way 3: `adb shell pm install -i com.android.vending`: the shell is the initiator.
        val adb = InstallSource(play, "com.android.shell", null, installerIsSystem = true)

        assertEquals(InstallOrigin.UNKNOWN, origin(adb, API_30))
        assertEquals(InstallOrigin.UNKNOWN, origin(adb, API_35))
    }

    @Test
    fun play_as_system_app_is_known_on_api_26_and_30_plus() {
        for (sdk in listOf(API_26, API_29, API_30, API_35)) {
            assertEquals("$sdk", InstallOrigin.KNOWN_STORE, origin(systemStore(play), sdk))
        }
        // An updated system app counts the same: the read gives "system" for either flag.
        assertEquals(InstallOrigin.KNOWN_STORE, origin(systemStore(play).copy(initiatorSigner = null), API_30))
    }

    @Test
    fun maker_store_as_system_app_is_known() {
        for (name in listOf("com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.xiaomi.mipicks")) {
            assertEquals(name, InstallOrigin.KNOWN_STORE, origin(systemStore(name), API_26))
            assertEquals(name, InstallOrigin.KNOWN_STORE, origin(systemStore(name), API_35))
        }
    }

    @Test
    fun fdroid_not_system_on_api_29_is_unknown() {
        // Before API 30 nothing records the installer's signer: the pin cannot count.
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(fdroid, fdroidPin), API_29))
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(fdroid, fdroidPin), API_26))
    }

    @Test
    fun pinned_store_with_its_signer_is_known() {
        assertEquals(InstallOrigin.KNOWN_STORE, origin(userStore(fdroid, fdroidPin), API_30))
        assertEquals(InstallOrigin.KNOWN_STORE, origin(userStore(fdroid, fdroidPin), API_35))
    }

    @Test
    fun pinned_store_with_another_signer_is_unknown() {
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(fdroid, otherSigner), API_35))
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(fdroid), API_35)) // no signer recorded
        // The pin belongs to its name: another store, or a store with no pin, signed with it, is not trusted.
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore("org.fdroid.basic", fdroidPin), API_35))
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore("com.looker.droidify", fdroidPin), API_35))
        // Signed right, but the system says someone else asked for the install.
        val copied = userStore(fdroid, fdroidPin).copy(initiator = packageInstaller)
        assertEquals(InstallOrigin.UNKNOWN, origin(copied, API_35))
    }

    @Test
    fun several_signers_are_never_pinned() {
        val several = userStore(fdroid, fdroidPin, otherSigner, multiple = true)
        val severalOnlyThePin = userStore(fdroid, fdroidPin, multiple = true)

        assertEquals(InstallOrigin.UNKNOWN, origin(several, API_35))
        assertEquals(InstallOrigin.UNKNOWN, origin(severalOnlyThePin, API_35))
    }

    @Test
    fun rotated_history_that_contains_the_pin_is_known() {
        // One signer with a rotation history: any certificate of the history may match.
        assertEquals(InstallOrigin.KNOWN_STORE, origin(userStore(fdroid, fdroidPin, otherSigner), API_30))
        assertEquals(InstallOrigin.KNOWN_STORE, origin(userStore(fdroid, otherSigner, fdroidPin), API_35))
    }

    @Test
    fun failed_installer_read_is_unreadable() {
        // The store's own flags could not be read: neither "known" nor "unknown".
        val unread = InstallSource(play, play, null, installerIsSystem = null)

        assertEquals(InstallOrigin.UNREADABLE, origin(unread, API_26))
        assertEquals(InstallOrigin.UNREADABLE, origin(unread, API_35))
        // Unread flags change nothing when the name or the initiator already says "unknown".
        assertEquals(InstallOrigin.UNKNOWN, origin(unread.copy(installer = "com.android.chrome"), API_35))
        assertEquals(InstallOrigin.UNKNOWN, origin(unread.copy(initiator = packageInstaller), API_35))
        // A pinned signer that matches is enough on its own.
        val pinnedUnread = userStore(fdroid, fdroidPin).copy(installerIsSystem = null)
        assertEquals(InstallOrigin.KNOWN_STORE, origin(pinnedUnread, API_35))
        assertEquals(InstallOrigin.UNREADABLE, origin(pinnedUnread, API_29))
    }

    @Test
    fun pins_are_exactly_the_verified_table() {
        assertEquals(mapOf(fdroid to setOf(fdroidPin)), KnownStores.SIGNERS)
        assertTrue(KnownStores.INSTALLERS.containsAll(KnownStores.SIGNERS.keys))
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

    private companion object {
        const val API_26 = 26
        const val API_29 = 29
        const val API_30 = 30
        const val API_35 = 35
    }
}
