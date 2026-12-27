// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The mark directly under `<manifest>` read by Android itself ([ManifestMark]): the test APK, another package than the
 * app, has one there (`src/androidTest/AndroidManifest.xml`), with a value that is none of the known ones.
 */
@RunWith(AndroidJUnit4::class)
class ManifestMarkEndToEndTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val apps = AndroidInstalledApps(instrumentation.targetContext)

    private fun mark(name: String): MonitoringMark? = checkNotNull(apps.facts(name, apps.capabilities())).monitoring

    @Test
    fun a_mark_under_the_manifest_of_another_app_is_read() {
        assertEquals(MonitoringMark.OTHER, mark(instrumentation.context.packageName))
    }

    /** The app itself, one of the phone with the resources and overlays its maker gives it, and Android itself. */
    @Test
    fun apps_without_the_mark_declare_nothing() {
        for (name in listOf(instrumentation.targetContext.packageName, "com.android.settings", "android")) {
            assertEquals(name, MonitoringMark.NONE, mark(name))
        }
    }
}
