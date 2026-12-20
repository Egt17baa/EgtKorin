// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/** The manifest asks for exactly the pinned permissions (Plan 4 and 5a) and exposes the filter components safely. */
class ManifestTest {
    private val manifest: Element by lazy {
        val file = File("src/main/AndroidManifest.xml") // Gradle runs unit tests in android/app
        assertTrue("missing ${file.absolutePath}", file.isFile)
        val factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        factory.newDocumentBuilder().parse(file).documentElement
    }

    private companion object {
        val COMPONENTS = listOf("activity", "activity-alias", "service", "receiver", "provider")
    }

    private fun Element.all(tag: String): List<Element> {
        val nodes = getElementsByTagName(tag)
        return (0 until nodes.length).map { nodes.item(it) as Element }
    }

    private fun component(
        tag: String,
        name: String,
    ): Element = manifest.all(tag).single { it.getAttribute("android:name") == name }

    @Test
    fun `permissions_are_exactly_plan_4_5a_and_5b - nothing else`() {
        val permissions = manifest.all("uses-permission").map { it.getAttribute("android:name") }.toSet()

        assertEquals(
            setOf(
                "android.permission.INTERNET",
                "android.permission.ACCESS_NETWORK_STATE",
                "android.permission.FOREGROUND_SERVICE",
                "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
                "android.permission.POST_NOTIFICATIONS",
                "android.permission.RECEIVE_BOOT_COMPLETED",
                "android.permission.QUERY_ALL_PACKAGES", // Plan 5a: the installed-app scan
                "android.permission.REQUEST_DELETE_PACKAGES", // Plan 5a: the system uninstall dialog
                "android.permission.MANAGE_EXTERNAL_STORAGE", // Plan 5b: «Acceso a todos los archivos»
                "android.permission.CAMERA", // Plan 5c Task 21b: the live QR scan, only in :scan
            ),
            permissions,
        )
    }

    /**
     * Spec Plan 5b §5.9 and the user's decision of 2026-12-11 (Android 14+ only): «Acceso a todos los archivos» and
     * nothing of Android 10 and older, so no READ_/WRITE_EXTERNAL_STORAGE (with or without maxSdkVersion) and no
     * requestLegacyExternalStorage.
     */
    @Test
    fun manifest_storage_permissions_and_legacy_flag() {
        val permissions = manifest.all("uses-permission")
        val manage =
            permissions.single { it.getAttribute("android:name") == "android.permission.MANAGE_EXTERNAL_STORAGE" }
        assertEquals("", manage.getAttribute("android:maxSdkVersion"))
        for (legacy in listOf("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE")) {
            val name = "android.permission.$legacy"
            val tags = listOf("uses-permission", "uses-permission-sdk-23")
            assertTrue(name, tags.flatMap { manifest.all(it) }.none { it.getAttribute("android:name") == name })
        }
        val application = manifest.all("application").single()
        assertFalse(application.hasAttribute("android:requestLegacyExternalStorage"))
        assertFalse(application.hasAttribute("android:preserveLegacyExternalStorage"))
    }

    @Test
    fun `vpn_service - bound only by the system, not exported, special use foreground service`() {
        val service = component("service", ".filter.EgtKorinVpnService")

        assertEquals("android.permission.BIND_VPN_SERVICE", service.getAttribute("android:permission"))
        assertEquals("false", service.getAttribute("android:exported"))
        assertEquals("specialUse", service.getAttribute("android:foregroundServiceType"))
        assertEquals("android.net.VpnService", service.all("action").single().getAttribute("android:name"))
        assertEquals(
            "android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE",
            service.all("property").single().getAttribute("android:name"),
        )
    }

    @Test
    fun `work_foreground_service - special use for the app scan, merged into WorkManager's own`() {
        val service = component("service", "androidx.work.impl.foreground.SystemForegroundService")

        assertEquals("merge", service.getAttribute("tools:node"))
        assertEquals("specialUse", service.getAttribute("android:foregroundServiceType"))
        val property = service.all("property").single()
        assertEquals("android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE", property.getAttribute("android:name"))
        assertEquals(
            "On-device scan of installed apps and stored files against a known-malware hash list",
            property.getAttribute("android:value"),
        )
    }

    @Test
    fun `analyzer_service_is_isolated_not_exported_in_own_process - Plan 5b`() {
        val service = component("service", ".analyzer.FileAnalyzerService")

        assertEquals("true", service.getAttribute("android:isolatedProcess"))
        assertEquals(":analyzer", service.getAttribute("android:process"))
        assertEquals("false", service.getAttribute("android:exported"))
        // Bound only by this app: no permission to hold, no intent filter, never a foreground service.
        assertEquals("", service.getAttribute("android:permission"))
        assertEquals("", service.getAttribute("android:foregroundServiceType"))
        assertEquals(0, service.getElementsByTagName("intent-filter").length)
        // Nothing else runs in the analyzer's process.
        val inAnalyzer =
            COMPONENTS.flatMap { manifest.all(it) }.filter { it.getAttribute("android:process") == ":analyzer" }
        assertEquals(listOf(service), inAnalyzer)
        assertEquals("", manifest.all("application").single().getAttribute("android:process"))
    }

    /** Plan 5b Task 19 (spec §5.4, §5.7): «Vigilancia de archivos», started only by this app. */
    @Test
    fun watch_service_is_special_use_not_exported() {
        val service = component("service", ".files.FileWatchService")

        assertEquals("false", service.getAttribute("android:exported"))
        assertEquals("specialUse", service.getAttribute("android:foregroundServiceType"))
        assertEquals("", service.getAttribute("android:permission"))
        assertEquals("", service.getAttribute("android:process"))
        assertEquals(0, service.getElementsByTagName("intent-filter").length)
        val property = service.all("property").single()
        assertEquals("android.app.PROPERTY_SPECIAL_USE_FGS_SUBTYPE", property.getAttribute("android:name"))
        assertEquals(
            "On-device watch of new downloads against a known-malware hash list",
            property.getAttribute("android:value"),
        )
    }

    @Test
    fun `receivers_not_exported - only this app and the system reach them`() {
        val actions = component("receiver", ".filter.NotificationActionReceiver")
        assertEquals("false", actions.getAttribute("android:exported"))
        val boot = component("receiver", ".filter.BootReceiver")
        assertEquals("false", boot.getAttribute("android:exported"))
        assertEquals(
            setOf("android.intent.action.BOOT_COMPLETED", "android.intent.action.MY_PACKAGE_REPLACED"),
            boot.all("action").map { it.getAttribute("android:name") }.toSet(),
        )
    }

    /** Audit K-1: the clock or the time zone changed reaches a receiver nobody else can send to. */
    @Test
    fun clock_change_receiver_not_exported() {
        val clock = component("receiver", ".files.ClockChangeReceiver")
        assertEquals("false", clock.getAttribute("android:exported"))
        assertEquals(
            setOf("android.intent.action.TIME_SET", "android.intent.action.TIMEZONE_CHANGED"),
            clock.all("action").map { it.getAttribute("android:name") }.toSet(),
        )
    }
}
