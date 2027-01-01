// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.app.Application
import android.net.Uri
import io.github.egt17baa.egtkorin.apps.AppScannerFixture
import io.github.egt17baa.egtkorin.apps.NativeScan
import io.github.egt17baa.egtkorin.apps.ScanEngine
import io.github.egt17baa.egtkorin.apps.ScanSession
import io.github.egt17baa.egtkorin.apps.StalkerwareMatch
import io.github.egt17baa.egtkorin.apps.StalkerwareMatcher
import io.github.egt17baa.egtkorin.apps.appFacts
import io.github.egt17baa.egtkorin.apps.hashOf
import io.github.egt17baa.egtkorin.apps.hex
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListFileNames
import io.github.egt17baa.egtkorin.lists.STALKERWARE_KIND
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.io.IOException

/** The report, with the rows that the scanner itself writes. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class, qualifiers = "es")
class ReportOfStoredRowsTest : AppScannerFixture() {
    @get:Rule
    val tmp = TemporaryFolder()

    private val listed = mutableSetOf<String>()
    private var answers = true
    private val list =
        ScanEngine {
            if (!answers) throw IOException("EIO")
            object : ScanSession {
                override fun hash(
                    paths: List<String>,
                    budgetMs: Long,
                ): NativeScan = error("no APK is read with this list")

                override fun match(hashes: List<ByteArray>) = BooleanArray(hashes.size) { hex(hashes[it]) in listed }

                override fun close() = Unit
            }
        }
    private val installed by lazy {
        val dir = tmp.newFolder()
        val source = """{"name":"Spy source","url":"https://example.org/s","license":"CC BY 4.0"}"""
        val entry = """{"kind":"stalkerware","file":"stalkerware-00.khs","sources":[$source]}"""
        File(dir, ListFileNames.MANIFEST).writeText("""{"format":1,"lists":[$entry]}""")
        val file = File(dir, "stalkerware-00.khs").apply { createNewFile() }
        val kind = STALKERWARE_KIND
        ActiveLists(LIST, mapOf(kind to file), named = setOf(kind), withheld = emptySet(), incomplete = emptySet())
    }

    private fun install(version: Long) {
        val paths = listOf("/data/app/$version/base.apk")
        val facts = appFacts(APP, version = version, updated = version, paths = paths, firstInstall = 1)
        apps.install(facts.copy(pairValues = listOf("0b".repeat(32))))
    }

    private suspend fun report(): String {
        var written = ""
        val facts = apps.installed.getValue(APP)
        val sources =
            ReportSources(
                scan = scanner()::scanPackages,
                row = results::get,
                read = { dataOf(facts.summary.versionCode) },
                lists = { installed },
                write = { _, bytes -> Saved.Done("").also { written = String(bytes) } },
                resources = RuntimeEnvironment.getApplication()::getResources,
                clock = { now },
                keep = {},
                release = {},
            )
        // In real time, as the scanner: the wait for an analysis must not end before it.
        val saver = coroutineScope { ReportSaver(sources, this).apply { save(APP, Uri.parse("content://docs/1")) } }
        assertEquals(
            Saved.Done(""),
            saver.state.value.ended[APP]
                ?.saved,
        )
        return written
    }

    private fun dataOf(version: Long) =
        ReportData(
            label = Read.Value("Made up"),
            packageName = APP,
            versionCode = Read.Value(version),
            versionName = Read.Value("1"),
            files = Read.Value(emptyList()),
            certificates = Read.Value(emptyList()),
            firstInstall = Read.Value(1),
            lastUpdate = Read.Value(version),
            installer = Read.Value(null),
            installerConfirmed = true,
            granted = Read.Value(emptyList()),
            grantedUnread = emptyList(),
            active = Read.Value(emptyList()),
            activeUnread = emptyList(),
            declaresVpn = Read.Value(false),
            analysedAt = Read.Failed,
            level = Read.Failed,
            reasons = Read.Failed,
            lists = emptyList(),
            phoneModel = "Phone",
            androidVersion = "15",
            appVersion = "1.0",
            madeAtMs = now,
        )

    private fun words(line: ReportLine) = ReportWordsForTests.ES.texts.getValue(line)

    private fun assertGiven(
        given: Boolean,
        text: String,
    ) {
        assertEquals(text, given, "Spy source" in text)
        assertEquals(text, !given, words(ReportLine.LEVEL_NOT_GIVEN) in text)
        assertEquals(text, !given, words(ReportLine.EARLIER_MATCH) in text)
    }

    @Test
    fun only_what_was_compared_is_given_as_of_now() =
        runBlocking<Unit> {
            second = StalkerwareMatcher(list) { LIST }
            listed += hashOf("/data/app/1/base.apk")
            install(version = 1)
            scanner().scanAll()
            assertGiven(true, report())

            answers = false
            install(version = 2)
            // A pass of its own, before the report.
            scanner().reconcile()
            assertEquals(2L, results.rows.getValue(APP).versionCode)
            assertGiven(false, report())
            assertGiven(false, report())

            // Compared, and in the list; then compared, and in none.
            answers = true
            listed += hashOf("/data/app/2/base.apk")
            assertGiven(true, report())
            listed.clear()
            results.rows[APP] = results.rows.getValue(APP).copy(stalkerwareListAtUnix = null)
            val clean = report()
            assertFalse(clean, "Spy source" in clean || words(ReportLine.LEVEL_NOT_GIVEN) in clean)
            assertTrue(clean, "Nivel en EgtKorin" in clean)
        }

    /** Updated, and compared by the analysis of the report with the list that the one before was compared with. */
    @Test
    fun an_update_that_is_in_the_list_is_given_as_of_now() =
        runBlocking<Unit> {
            second = StalkerwareMatcher(list) { LIST }
            listed += hashOf("/data/app/1/base.apk")
            listed += hashOf("/data/app/2/base.apk")
            install(version = 1)
            scanner().scanAll()
            val before = results.rows.getValue(APP)
            install(version = 2)
            val given = report()
            val now = results.rows.getValue(APP)
            assertEquals(StalkerwareMatch.FILE to LIST, before.stalkerwareMatch to before.stalkerwareListAtUnix)
            assertEquals(StalkerwareMatch.FILE to LIST, now.stalkerwareMatch to now.stalkerwareListAtUnix)
            assertEquals(1L to 2L, before.versionCode to now.versionCode)
            assertGiven(true, given)
        }

    private companion object {
        const val APP = "com.example.watch"
        const val LIST = 4_000_000L
    }
}
