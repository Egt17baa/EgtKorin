// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The installer-name rule of director decisions 8, §1 (CRY-016): a pure function of the install source. */
class KnownStoresTest {
    private val play = "com.android.vending"
    private val fdroid = "org.fdroid.fdroid"
    private val packageInstaller = "com.google.android.packageinstaller"

    /** The F-Droid client's signing certificate, as f-droid.org publishes it (docs/android.md). */
    private val fdroidPin = "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab"
    private val otherSigner = "aa".repeat(32)

    /** Droid-ify's signing certificate, as its own README publishes it (docs/android.md). */
    private val droidifyPin = "ed8859c55af311162658b94af982b9f091dcd27628d4de3486d1217ebf3c9935"
    private val droidify = "com.looker.droidify"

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

    private fun origin(source: InstallSource) = KnownStores.originOf(source)

    @Test
    fun known_store_installers_are_known_origin() {
        // Every name of the table, not a copy of it: a name added later is checked too.
        for (installer in KnownStores.INSTALLERS) {
            assertEquals(installer, InstallOrigin.KNOWN_STORE, origin(systemStore(installer)))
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
            assertEquals("$installer", InstallOrigin.UNKNOWN, origin(source))
        }
    }

    @Test
    fun copied_installer_extra_is_unknown() {
        // Way 1 of the audit: EXTRA_INSTALLER_PACKAGE_NAME through the system installer. The system records the
        // system installer as the initiator, and Play is a system app.
        val copied = InstallSource(play, packageInstaller, null, installerIsSystem = true)

        assertEquals(InstallOrigin.UNKNOWN, origin(copied))
        // No initiator recorded at all is not the store either.
        assertEquals(InstallOrigin.UNKNOWN, origin(copied.copy(initiator = null)))
    }

    @Test
    fun non_system_package_with_a_store_name_is_unknown() {
        // Way 2: a dropper named like a store that is not on the phone installs the payload itself.
        for (name in listOf(play, "com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.looker.droidify")) {
            assertEquals(name, InstallOrigin.UNKNOWN, origin(userStore(name, otherSigner)))
        }
    }

    @Test
    fun pm_install_with_a_store_name_is_unknown() {
        // Way 3: `adb shell pm install -i com.android.vending`: the shell is the initiator.
        val adb = InstallSource(play, "com.android.shell", null, installerIsSystem = true)

        assertEquals(InstallOrigin.UNKNOWN, origin(adb))
    }

    @Test
    fun play_as_system_app_is_known() {
        assertEquals(InstallOrigin.KNOWN_STORE, origin(systemStore(play)))
        // An updated system app counts the same: the read gives "system" for either flag.
        assertEquals(InstallOrigin.KNOWN_STORE, origin(systemStore(play).copy(initiatorSigner = null)))
    }

    @Test
    fun maker_store_as_system_app_is_known() {
        for (name in listOf("com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.xiaomi.mipicks")) {
            assertEquals(name, InstallOrigin.KNOWN_STORE, origin(systemStore(name)))
        }
    }

    @Test
    fun pinned_store_with_its_signer_is_known() {
        assertEquals(InstallOrigin.KNOWN_STORE, origin(userStore(fdroid, fdroidPin)))
    }

    @Test
    fun pinned_store_with_another_signer_is_unknown() {
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(fdroid, otherSigner)))
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(fdroid))) // no signer recorded
        // The pin belongs to its name: another store, or a store with no pin, signed with it, is not trusted.
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore("org.fdroid.basic", fdroidPin)))
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore("com.looker.droidify", fdroidPin)))
        // Signed right, but the system says someone else asked for the install.
        val copied = userStore(fdroid, fdroidPin).copy(initiator = packageInstaller)
        assertEquals(InstallOrigin.UNKNOWN, origin(copied))
    }

    @Test
    fun several_signers_are_never_pinned() {
        val several = userStore(fdroid, fdroidPin, otherSigner, multiple = true)
        val severalOnlyThePin = userStore(fdroid, fdroidPin, multiple = true)

        assertEquals(InstallOrigin.UNKNOWN, origin(several))
        assertEquals(InstallOrigin.UNKNOWN, origin(severalOnlyThePin))
    }

    @Test
    fun rotated_history_that_contains_the_pin_is_known() {
        // One signer with a rotation history: any certificate of the history may match.
        assertEquals(InstallOrigin.KNOWN_STORE, origin(userStore(fdroid, fdroidPin, otherSigner)))
        assertEquals(InstallOrigin.KNOWN_STORE, origin(userStore(fdroid, otherSigner, fdroidPin)))
    }

    @Test
    fun failed_installer_read_is_unreadable() {
        // The store's own flags could not be read: neither "known" nor "unknown".
        val unread = InstallSource(play, play, null, installerIsSystem = null)

        assertEquals(InstallOrigin.UNREADABLE, origin(unread))
        // Unread flags change nothing when the name or the initiator already says "unknown".
        assertEquals(InstallOrigin.UNKNOWN, origin(unread.copy(installer = "com.android.chrome")))
        assertEquals(InstallOrigin.UNKNOWN, origin(unread.copy(initiator = packageInstaller)))
        // A pinned signer that matches is enough on its own.
        val pinnedUnread = userStore(fdroid, fdroidPin).copy(installerIsSystem = null)
        assertEquals(InstallOrigin.KNOWN_STORE, origin(pinnedUnread))
        // Unread flags and another signer: the decision needs the flags, so it is unreadable, not unknown.
        assertEquals(InstallOrigin.UNREADABLE, origin(userStore(fdroid, otherSigner).copy(installerIsSystem = null)))
    }

    @Test
    fun pins_are_exactly_the_verified_table() {
        assertEquals(mapOf(fdroid to setOf(fdroidPin), droidify to setOf(droidifyPin)), KnownStores.SIGNERS)
        assertTrue(KnownStores.INSTALLERS.containsAll(KnownStores.SIGNERS.keys))
    }

    @Test
    fun every_pin_is_64_lowercase_hex() {
        val hex = Regex("[0-9a-f]{64}")
        for ((store, pins) in KnownStores.SIGNERS) {
            assertTrue("$store has no pin", pins.isNotEmpty())
            for (pin in pins) assertTrue("$store: $pin", hex.matches(pin))
        }
    }

    @Test
    fun newly_pinned_store_known_on_api_29() {
        // The origin rule is a pure function of the install source, so API 29 reads the same: a pinned installer
        // that is not a system app, with the initiator equal to it and the matching signer, is a known store.
        assertEquals(InstallOrigin.KNOWN_STORE, origin(userStore(droidify, droidifyPin)))
        assertEquals(InstallOrigin.KNOWN_STORE, origin(userStore(droidify, otherSigner, droidifyPin)))
    }

    @Test
    fun pinned_store_with_other_signer_is_unknown() {
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(droidify, otherSigner)))
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(droidify, fdroidPin)))
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(droidify, droidifyPin, multiple = true)))
        assertEquals(InstallOrigin.UNKNOWN, origin(userStore(fdroid, droidifyPin)))
    }

    @Test
    fun unpinned_store_unchanged() {
        val unpinned = KnownStores.INSTALLERS - KnownStores.SIGNERS.keys
        assertTrue("org.fdroid.basic" in unpinned && "com.machiav3lli.fdroid" in unpinned)
        for (name in unpinned) {
            assertEquals(name, InstallOrigin.UNKNOWN, origin(userStore(name, fdroidPin, droidifyPin)))
            assertEquals(name, InstallOrigin.KNOWN_STORE, origin(systemStore(name)))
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
