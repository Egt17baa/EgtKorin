// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.lists.ListFileNames
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.ListsKeys
import io.github.egt17baa.egtkorin.lists.STALKERWARE_KIND
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.lists.testList
import io.github.egt17baa.egtkorin.ui.apps.scanRow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

/** The two lists as the app wires them: which file each comparison opens, and which one gives way. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class) // Not the app's own, which has its graph.
class AppGraphStalkerwareTest {
    private val contexts = ScanContexts()
    private val graph = AppGraph(RuntimeEnvironment.getApplication(), contexts)
    private val malware = testList("hashes", "m")
    private val second = testList(STALKERWARE_KIND, "s")

    @Before
    fun installBothLists() = install()

    private fun install(
        incomplete: Set<String>? = null,
        keys: String = ListsKeys.fingerprint(ListsKeys.PUBLIC_KEYS_HEX),
    ) {
        val stage = graph.listsStore.stageDir()
        for (list in listOf(malware, second)) File(stage, list.file).writeBytes(list.bytes)
        for (name in listOf(ListFileNames.MANIFEST, ListFileNames.SIGNATURE)) File(stage, name).writeText(name)
        graph.listsStore.commit(stage, NOW, keys, incomplete = incomplete)
        runBlocking { graph.settings.update { it.copy(appScanEnabled = true) } }
    }

    @After
    fun closeTheDatabase() = graph.db.close()

    /** A stored app whose file nobody lists, compared with the malware list of [hashesAt]. */
    private fun stored(
        hashesAt: Long,
        vararg pairs: String,
    ) = scanRow(NAME, files = listOf(ScannedFile("base.apk", "0a".repeat(32), known = false, issue = null)))
        .copy(hashesListAtUnix = hashesAt, pairValues = pairs.toList())
        .also { runBlocking { graph.db.appScans().upsert(it) } }

    private fun row(): AppScanResultEntity = runBlocking { graph.db.appScans().all() }.single()

    private fun namesOpened() = contexts.opened.map { it?.substringAfterLast('/') }

    /** Lists that the keys of this version did not verify are read by no engine and date no row. */
    @Test
    fun lists_of_another_key_set_count_for_nothing() {
        install(keys = "ab".repeat(32))
        stored(NOW)
        runBlocking {
            assertNull(graph.hashListAt().first())
            assertEquals(0, graph.appScanner.rematchStalkerware())
            graph.stalkerwareMatcher.match(listOf(ScanContexts.KNOWN))
        }
        assertEquals(emptyList<String?>(), namesOpened())
    }

    @Test
    fun stored_apps_are_compared_with_the_installed_list() {
        stored(NOW, ScanContexts.KNOWN)
        assertEquals(1, runBlocking { graph.appScanner.rematchStalkerware() })
        assertEquals(StalkerwareMatch.PAIR to NOW, row().run { stalkerwareMatch to stalkerwareListAtUnix })
        assertEquals(listOf(second.file), namesOpened())
        assertEquals("nothing left open", 0, contexts.alive)
        assertEquals(StalkerwareList(NOW), runBlocking { graph.stalkerwareList().first() })
    }

    /** With every other place taken, the malware list is opened where this one was. */
    @Test
    fun the_malware_list_takes_its_place_in_both_engines() {
        repeat(ScanContexts.MAX - 1) { contexts.nativeScanOpen("", null) }
        contexts.opened.clear()
        val matches = { runBlocking { graph.stalkerwareMatcher.match(listOf(ScanContexts.KNOWN)) } }

        assertNotNull(matches())
        assertNotNull("the files", runBlocking { graph.fileScanEngine.knownHashes(listOf(ScanContexts.KNOWN)) })
        graph.fileScanEngine.releaseContext()

        assertNotNull(matches())
        stored(NOW - 1)
        runBlocking { graph.appScanner.rematchHashes() }
        assertEquals("the apps", NOW, row().hashesListAtUnix)
        assertEquals(List(2) { listOf(second.file, malware.file) }.flatten(), namesOpened().take(ScanContexts.MAX))
        assertEquals(emptyList<String>(), contexts.faults)
    }

    /** The files ask the same matcher, for the same list, and their screens name that one. */
    @Test
    fun the_files_are_compared_with_the_installed_list() {
        val engine = graph.fileScanEngine
        assertEquals(NOW, engine.stalkerwareListAt())
        val answer = runBlocking { engine.stalkerwareMatch(listOf(ScanContexts.KNOWN, "0a".repeat(32))) }
        assertEquals(listOf(true, false), answer?.known)
        assertEquals(listOf(second.file), namesOpened())
        runBlocking { graph.stalkerwareMatcher.match(listOf(ScanContexts.KNOWN)) }
        assertEquals("one context for apps and files", 1, contexts.opened.size)
        engine.releaseContext()
        assertEquals(0, contexts.alive)
        assertEquals(NOW, runBlocking { graph.stalkerwareSources().first() }.listAt)
    }

    /** The quarantine asks the same matcher, for the same list, and lets it go. */
    @Test
    fun the_held_files_are_compared_with_the_installed_list() {
        val sources = graph.quarantineSources()
        assertEquals(NOW, runBlocking { sources.stalkerware.first() }.listAt)
        val answer = runBlocking { sources.stalkerwareMatch(listOf(ScanContexts.KNOWN, "0a".repeat(32))) }
        assertEquals(listOf(true, false), answer?.known)
        assertEquals(NOW, answer?.listAt)
        runBlocking { graph.stalkerwareMatcher.match(listOf(ScanContexts.KNOWN)) }
        assertEquals("never a second one", listOf(second.file), namesOpened())
        sources.releaseStalkerware()
        assertEquals(0, contexts.alive)
    }

    /** What a file says of the malware list is that list's own mark, whatever is missing in another. */
    @Test
    fun whether_the_malware_list_is_whole_is_its_own_mark() {
        val whole = { runBlocking { graph.hashListWhole().first() } }
        assertEquals("nobody says it", ListWhole.NOT_KNOWN, whole())
        install(incomplete = setOf("hashes"))
        assertEquals(ListWhole.INCOMPLETE, whole())
        install(incomplete = setOf(STALKERWARE_KIND))
        assertEquals(ListWhole.WHOLE, whole())
    }

    private companion object {
        const val NOW = 1_700_000_000L
        const val NAME = "com.example.spy"
    }
}
