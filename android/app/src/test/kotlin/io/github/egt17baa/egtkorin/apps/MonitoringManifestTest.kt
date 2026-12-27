// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.os.Bundle
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * The mark an app writes directly under `<manifest>`, where Android does not take it to its metadata: it is read from
 * the compiled manifest of its base APK ([ManifestMark]). The APK files are real ones ([CompiledManifests]).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], shadows = [RealAppResources::class])
class MonitoringManifestTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val context: Application = RuntimeEnvironment.getApplication()
    private val apps = AndroidInstalledApps(context)

    private fun apk(
        manifest: String,
        resources: Boolean = false,
    ): String = CompiledManifests.apk(folder.newFile(), CompiledManifests.bytes(manifest), resources)

    /** What is read of the app with the APK [base], beside [others]: its splits, as any other file of its assets. */
    private fun mark(
        base: String,
        vararg others: String,
        name: String = CompiledManifests.NAME,
        metaData: Bundle? = null,
    ): MonitoringMark? {
        val info =
            PackageInfo().apply {
                packageName = name
                applicationInfo =
                    ApplicationInfo().apply {
                        packageName = name
                        sourceDir = base
                        publicSourceDir = base
                        splitNames = Array(others.size) { "s$it" }
                        splitSourceDirs = arrayOf(*others)
                        splitPublicSourceDirs = arrayOf(*others)
                        nonLocalizedLabel = name
                        this.metaData = metaData
                    }
            }
        shadowOf(context.packageManager).installPackage(info)
        return checkNotNull(apps.facts(name, apps.capabilities())).monitoring
    }

    @Test
    fun a_mark_under_the_manifest_is_read() = assertEquals(MonitoringMark.CHILD, mark(apk("child")))

    /** Neither one in an activity, nor another name, nor attributes that are not Android's. */
    @Test
    fun a_manifest_read_without_the_mark_declares_nothing() = assertEquals(MonitoringMark.NONE, mark(apk("plain")))

    @Test
    fun a_manifest_that_cannot_be_read_is_unknown() {
        assertEquals("no file", null, mark("/data/app/gone/base.apk"))
        assertEquals("no manifest", null, mark(CompiledManifests.apk(folder.newFile(), null)))
        val cut = CompiledManifests.bytes("child").copyOf(400)
        assertEquals("cut short", null, mark(CompiledManifests.apk(folder.newFile(), cut)))
    }

    @Test
    fun only_the_manifest_of_the_base_counts() {
        val others = arrayOf(apk("split"), apk("overlay"))
        assertEquals(MonitoringMark.NONE, mark(apk("plain"), *others))
        assertEquals(MonitoringMark.CHILD, mark(apk("child"), *others))
        assertEquals("the base is not the first", MonitoringMark.CHILD, mark(others[0], others[1], apk("child")))
    }

    @Test
    fun no_base_or_more_than_one_is_unknown() {
        assertEquals("only a split", null, mark(apk("split")))
        assertEquals("of another package", null, mark(apk("child"), name = "com.example.other"))
        assertEquals("two", null, mark(apk("child"), apk("plain")))
        assertEquals("two, the other way round", null, mark(apk("plain"), apk("child")))
    }

    @Test
    fun a_value_is_its_text() {
        assertEquals("empty", MonitoringMark.NONE, mark(apk("empty")))
        assertEquals("not a text", MonitoringMark.OTHER, mark(apk("flag")))
        assertEquals("two that differ", MonitoringMark.OTHER, mark(apk("two")))
    }

    @Test
    fun a_value_that_is_a_resource_is_resolved_or_is_another() {
        assertEquals(MonitoringMark.CHILD, mark(apk("resource", resources = true)))
        assertEquals("without its table", MonitoringMark.OTHER, mark(apk("resource")))
        assertEquals("only android:resource", MonitoringMark.OTHER, mark(apk("by_resource", resources = true)))
    }

    /** More files than are looked at: whether another one is of the base is not known. */
    @Test
    fun the_work_is_bounded() {
        val split = apk("split")
        val many = Array(ManifestMark.MAX_FILES) { split }
        assertEquals(null, mark(apk("child"), *many))
    }

    @Test
    fun the_mark_of_the_metadata_comes_first() {
        val metaData = Bundle().apply { putString("isMonitoringTool", "enterprise_management") }
        assertEquals(MonitoringMark.ENTERPRISE, mark(apk("child"), metaData = metaData))
    }
}
