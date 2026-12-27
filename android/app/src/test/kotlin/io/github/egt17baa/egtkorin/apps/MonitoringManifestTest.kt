// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.res.Resources
import android.os.Bundle
import android.util.TypedValue
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers
import java.io.IOException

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
        install(base, *others, name = name, metaData = metaData)
        return checkNotNull(apps.facts(name, apps.capabilities())).monitoring
    }

    private fun install(
        base: String,
        vararg others: String,
        name: String = CompiledManifests.NAME,
        metaData: Bundle? = null,
    ) {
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

    /** What is read of the app with the APK [base], and how many resources were resolved for it. */
    private fun markAndResolved(base: String): Pair<MonitoringMark?, Int> {
        install(base)
        val app = context.packageManager.getApplicationInfo(CompiledManifests.NAME, 0)
        val resources = CountingResources(context.packageManager.getResourcesForApplication(app))
        return ManifestMark.of(resources, CompiledManifests.NAME) to resources.resolved
    }

    /** Resolving one can be made slow by the app, so a name is never resolved: nor is it known then what it is. */
    @Test
    fun a_name_that_is_a_resource_is_unknown_and_never_resolved() {
        assertEquals("beside a mark", null, mark(apk("name_resource", resources = true)))
        assertEquals(null to 0, markAndResolved(apk("name_resource", resources = true)))
        val many = CompiledManifests.repeated("name_resource", MANY)
        assertEquals("many", null to 0, markAndResolved(CompiledManifests.apk(folder.newFile(), many, true)))
    }

    @Test
    fun only_one_value_that_is_a_resource_is_resolved() {
        assertEquals("one", MonitoringMark.CHILD to 1, markAndResolved(apk("resource", resources = true)))
        assertEquals("two", null to 1, markAndResolved(apk("two_resources", resources = true)))
        val many = CompiledManifests.repeated("resource", MANY)
        assertEquals("many", null to 1, markAndResolved(CompiledManifests.apk(folder.newFile(), many, true)))
    }

    /** Neither the values of other names nor the ones written as a text. */
    @Test
    fun a_value_that_is_a_text_has_no_limit() {
        val many = CompiledManifests.repeated("child", MANY)
        assertEquals(MonitoringMark.CHILD to 0, markAndResolved(CompiledManifests.apk(folder.newFile(), many)))
    }

    /** More files than are looked at: whether another one is of the base is not known. */
    @Test
    fun the_work_is_bounded() {
        val split = apk("split")
        val many = Array(ManifestMark.MAX_FILES) { split }
        assertEquals(null, mark(apk("child"), *many))
    }

    /** Files without a manifest do not end the search until there are [ManifestMark.MAX_MISSES] of them in a row. */
    @Test
    fun the_search_ends_after_some_files_without_a_manifest() {
        val none = CompiledManifests.apk(folder.newFile(), null)

        fun marks(misses: Int) = mark(apk("child"), *Array(misses) { none }, apk("plain"))
        assertEquals("goes on", null, marks(ManifestMark.MAX_MISSES - 1))
        assertEquals("has ended", MonitoringMark.CHILD, marks(ManifestMark.MAX_MISSES))
    }

    @Test
    fun a_manifest_with_too_many_tags_is_unknown() {
        install(apk("child"))
        val app = context.packageManager.getApplicationInfo(CompiledManifests.NAME, 0)
        val resources = context.packageManager.getResourcesForApplication(app)

        fun mark(maxEvents: Int) = ManifestMark.of(resources, CompiledManifests.NAME, maxEvents = maxEvents)
        // After the root: the start and the end of the mark and of the application, the end of the root and of all.
        assertEquals(MonitoringMark.CHILD, mark(6))
        assertEquals(null, mark(5))
        assertEquals(200_000, ManifestMark.MAX_EVENTS)
    }

    private fun metaData(value: String) = Bundle().apply { putString("isMonitoringTool", value) }

    /** Its base cannot be read: the metadata was enough. */
    @Test
    fun a_mark_of_the_metadata_that_is_not_child_needs_no_second_read() {
        val gone = "/data/app/gone/base.apk"
        assertEquals(MonitoringMark.ENTERPRISE, mark(gone, metaData = metaData("enterprise_management")))
        assertEquals(MonitoringMark.OTHER, mark(gone, metaData = metaData("other")))
    }

    @Test
    fun child_in_the_metadata_counts_only_with_the_manifest_read_and_not_against_it() {
        val child = metaData("child_monitoring")
        assertEquals("none there", MonitoringMark.CHILD, mark(apk("plain"), metaData = child))
        assertEquals("the same there", MonitoringMark.CHILD, mark(apk("child"), metaData = child))
        assertEquals("another there", MonitoringMark.OTHER, mark(apk("flag"), metaData = child))
        assertEquals("two there", MonitoringMark.OTHER, mark(apk("two"), metaData = child))
        assertEquals("no base", null, mark(apk("split"), metaData = child))
        assertEquals("no file", null, mark("/data/app/gone/base.apk", metaData = child))
    }

    /** The manifest [name] followed by zeros up to [size] bytes: read as if they were not there. */
    private fun padded(
        name: String,
        size: Long,
    ): String = CompiledManifests.apk(folder.newFile(), CompiledManifests.bytes(name).copyOf(size.toInt()))

    @Test
    fun a_manifest_too_big_is_not_opened() {
        val limit = 4L * 1024 * 1024
        assertEquals("at the limit", MonitoringMark.CHILD, mark(padded("child", limit)))
        assertEquals("over it", null, mark(padded("child", limit + 1)))
        assertEquals("a split at the limit", MonitoringMark.CHILD, mark(apk("child"), padded("split", limit)))
        assertEquals("a split over it", null, mark(apk("child"), padded("split", limit + 1)))
    }

    @Test
    fun a_file_whose_size_cannot_be_read_is_unknown() {
        assertThrows(IOException::class.java) { ManifestMark.fits(listOf(apk("child"), "/data/app/gone/split.apk")) }
        assertEquals("no file", null, mark(apk("child"), "/data/app/gone/split.apk"))
        val broken = folder.newFile().apply { writeText("not an archive") }.path
        assertEquals("not an archive", null, mark(apk("child"), broken))
    }

    @Test
    fun an_element_with_too_many_attributes_is_unknown() {
        assertEquals("64", MonitoringMark.CHILD, mark(apk("attributes_64")))
        assertEquals("65, not in the mark", null, mark(apk("attributes_65")))
        assertEquals("65 in the root", null, mark(apk("attributes_65_root")))
    }

    @Test
    fun the_same_file_listed_twice_counts_once() {
        val base = apk("child")
        assertEquals("the same file", MonitoringMark.CHILD, mark(base, base))
        assertEquals("another with the same content", null, mark(base, apk("child")))
        assertEquals("both", null, mark(base, base, apk("child")))
    }

    /** The package of Android itself: its file is already among those of every app. */
    @Test
    fun android_itself_declares_nothing() {
        val framework = ReflectionHelpers.callInstanceMethod<Array<Any>>(Resources.getSystem().assets, "getApkAssets")
        val path = ReflectionHelpers.callInstanceMethod<String>(framework.first(), "getAssetPath")
        assertEquals(MonitoringMark.NONE, mark(path, name = "android"))
    }

    private companion object {
        const val MANY = 5_000
    }
}

/** The ones of [real], counting those that are resolved. */
@Suppress("DEPRECATION") // The only constructor there is.
private class CountingResources(
    real: Resources,
) : Resources(real.assets, real.displayMetrics, real.configuration) {
    var resolved = 0
        private set

    override fun getValue(
        id: Int,
        outValue: TypedValue,
        resolveRefs: Boolean,
    ) {
        resolved++
        super.getValue(id, outValue, resolveRefs)
    }
}
