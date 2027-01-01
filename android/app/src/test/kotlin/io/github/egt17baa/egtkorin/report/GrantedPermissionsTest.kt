// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.app.Application
import android.content.pm.PackageInfo
import android.content.pm.PermissionInfo
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog

/** Every permission granted to an app that Android calls dangerous, whoever defined it, and only those. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class GrantedPermissionsTest {
    private val pm = ApplicationProvider.getApplicationContext<Application>().packageManager
    private val permissions = AndroidGrantedPermissions(pm)

    @Suppress("DEPRECATION") // Its successors have no setter.
    private fun define(
        permission: String,
        protection: Int,
    ) = shadowOf(pm).addPermissionInfo(
        PermissionInfo().apply {
            name = permission
            packageName = "com.example.definer"
            protectionLevel = protection
        },
    )

    private fun install(granted: Map<String, Boolean>?) {
        val info = PackageInfo().apply { packageName = APP }
        info.requestedPermissions = granted?.keys?.toTypedArray()
        info.requestedPermissionsFlags =
            granted?.values?.map { if (it) PackageInfo.REQUESTED_PERMISSION_GRANTED else 0 }?.toIntArray()
        shadowOf(pm).installPackage(info)
    }

    @Test
    fun every_dangerous_permission_that_is_granted_is_named() {
        define("made.up.DANGEROUS", PermissionInfo.PROTECTION_DANGEROUS or PermissionInfo.PROTECTION_FLAG_INSTANT)
        define("android.permission.ACCESS_FINE_LOCATION", PermissionInfo.PROTECTION_DANGEROUS)
        define("made.up.NOT_GRANTED", PermissionInfo.PROTECTION_DANGEROUS)
        define("made.up.NORMAL", PermissionInfo.PROTECTION_NORMAL)
        define("made.up.SIGNATURE", PermissionInfo.PROTECTION_SIGNATURE)
        install(
            mapOf(
                "made.up.DANGEROUS" to true,
                "made.up.NOT_GRANTED" to false,
                "made.up.NORMAL" to true,
                "made.up.SIGNATURE" to true,
                // Not one of those that the score looks at.
                "android.permission.ACCESS_FINE_LOCATION" to true,
            ),
        )
        val dangerous = listOf("android.permission.ACCESS_FINE_LOCATION", "made.up.DANGEROUS")
        assertEquals(Granted(dangerous, emptyList()), permissions.of(APP))
    }

    @Test
    fun one_that_android_does_not_describe_is_named_as_not_read() {
        define("made.up.DANGEROUS", PermissionInfo.PROTECTION_DANGEROUS)
        install(mapOf("made.up.DANGEROUS" to true, "made.up.NOBODY_KNOWS" to true, "made.up.NOR_GRANTED" to false))
        assertEquals(Granted(listOf("made.up.DANGEROUS"), listOf("made.up.NOBODY_KNOWS")), permissions.of(APP))
    }

    @Test
    fun none_is_told_from_not_read() {
        install(null)
        assertEquals(Granted(emptyList(), emptyList()), permissions.of(APP))
        ShadowLog.clear()
        assertNull("not installed", permissions.of("com.example.absent"))
        val log = ShadowLog.getLogs().joinToString { it.msg + it.throwable?.stackTraceToString().orEmpty() }
        assertTrue(log, "app scan: package unreadable" in log)
        assertFalse(log, log.contains("report", ignoreCase = true) || "com.example" in log)
        // It names one and does not say whether it is granted.
        val odd = PackageInfo().apply { packageName = APP }
        odd.requestedPermissions = arrayOf("android.permission.CAMERA")
        shadowOf(pm).installPackage(odd)
        assertNull(permissions.of(APP))
    }

    /**
     * The text of the report says that these are not looked at. Their protection as the manifest of Android gives it
     * (SDK 37; Robolectric does not describe them): of signature, with other flags.
     */
    @Test
    fun the_accesses_that_the_text_leaves_out_are_not_dangerous() {
        val left =
            mapOf(
                "android.permission.MANAGE_EXTERNAL_STORAGE" to 0x442,
                "android.permission.PACKAGE_USAGE_STATS" to 0x1000072,
                "android.permission.REQUEST_INSTALL_PACKAGES" to 0x42,
            )
        left.forEach(::define)
        install(left.mapValues { true })
        assertEquals(Granted(emptyList(), emptyList()), permissions.of(APP))
    }

    private companion object {
        const val APP = "com.example.madeup"
    }
}
