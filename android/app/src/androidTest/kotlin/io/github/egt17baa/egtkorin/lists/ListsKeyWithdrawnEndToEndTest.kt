// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import android.net.VpnService
import android.os.Build
import android.os.Environment
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.check.argument
import io.github.egt17baa.egtkorin.check.shellBytes
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.files.ScanCause
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.Settings
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.time.Instant

/**
 * A real update of the app that withdraws a key of the lists (row GAP1-M2; docs/claves.md §1.9), script-driven: CI
 * installs an app made with a key and lists of its own (`-e e2eListsPhase withdrawn-a`), and over it the app of every
 * other test, which does not have that key and whose lists are older (`withdrawn-b`). No list is downloaded.
 */
@RunWith(AndroidJUnit4::class)
class ListsKeyWithdrawnEndToEndTest {
    private val context = checkNotNull(InstrumentationRegistry.getInstrumentation().targetContext)
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
    private val plain = File(downloads, "egtkorin-e2e-key-plain.txt")
    private val marked = File(downloads, "egtkorin-e2e-key-marked.txt")
    private val note = File(context.filesDir, "e2e-withdrawn-key.txt")

    /** The app that still has the key: its lists installed, and a file and an app of each kind compared with them. */
    @Test
    fun app_with_the_key_compares_with_its_lists() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_A` only", phase() == PHASE_A)
        val at = installed()
        listOf(plain, marked).forEach { it.writeText("EgtKorin e2e ${it.name}") }
        runBlocking {
            graph.settings.update { it.copy(filesEnabled = true, appScanEnabled = true, realtimeWatch = false) }
            graph.fileQueue.scanPaths(listOf(plain.path, marked.path), ScanCause.WATCH)
            graph.appScanner.scanPackages(listOf(TARGET, DECOY), force = true)
            // Marked by the lists of this key, which were the only ones to say so. Nothing else tries to move it.
            val file = checkNotNull(fileRow(marked)) { "no row for ${marked.name}" }
            val moved = file.copy(moveFailure = MoveFailure.OTHER, shortReads = NO_MORE_MOVES)
            graph.db.fileScans().upsert(moved.copy(verdict = FileVerdict.KNOWN_MALWARE, alertedKind = ALERTED))
            val app = checkNotNull(appRow(DECOY)) { "$DECOY was not scanned" }
            graph.db.appScans().upsert(app.copy(verdict = AppVerdict.KNOWN_MALWARE, alertedKind = ALERTED))
        }
        for (row in listOf(fileRow(plain), fileRow(marked))) assertEquals("$row", at, row?.hashesListAtUnix)
        for (row in listOf(appRow(TARGET), appRow(DECOY))) assertEquals("$row", at, row?.hashesListAtUnix)
        assertEquals(FileVerdict.NO_MATCH, fileRow(plain)?.verdict)
        assertNotEquals(AppVerdict.KNOWN_MALWARE, appRow(TARGET)?.verdict)
        note.writeText((listOf("$at") + ListsKeys.PUBLIC_KEYS_HEX).joinToString("\n"))
        passed("app_with_the_key_compares_with_its_lists", "lists of ${Instant.ofEpochSecond(at)}")
    }

    /**
     * The app without it: the lists of that key count no more, before anything is downloaded, and those it brings take
     * their place, though older. What they had left unmarked is compared again; what they had marked stays marked, with
     * a date that only a list not older may answer; and the filter starts with the lists of now.
     */
    @Test
    fun update_without_the_key_drops_its_lists_and_keeps_its_marks() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_B` only", phase() == PHASE_B)
        try {
            val said = note.readText().split("\n")
            val before = said.first().toLong()
            assertEquals("a key was not withdrawn", emptySet<String>(), said.drop(1).toSet() intersect keys())
            assertNotEquals("the lists of that key still count", before, graph.listsStore.trusted()?.generatedAtUnix)
            val now = installed()
            assertEquals("not the lists that the app brings", bundledAt(), now)
            assertTrue("the lists of now ($now) have to be older than those ($before)", now < before - 1)

            E2e.waitUntil("the file and the app without a mark compared again", STEP_MS, diagnose = ::rows) {
                // The row of a file half read has the date of the lists already, and no verdict yet.
                val file = fileRow(plain)?.takeIf { it.status == FileStatus.COMPLETE }
                file?.hashesListAtUnix == now && appRow(TARGET)?.hashesListAtUnix == now
            }
            assertEquals(FileVerdict.NO_MATCH, fileRow(plain)?.verdict)
            assertNotEquals(AppVerdict.KNOWN_MALWARE, appRow(TARGET)?.verdict)
            // Once more, with the lists of now: an older list takes no mark back.
            runBlocking {
                graph.fileQueue.rematchStored()
                graph.appScanner.rematchHashes()
            }
            assertEquals(rows(), FileVerdict.KNOWN_MALWARE, fileRow(marked)?.verdict)
            assertEquals(rows(), AppVerdict.KNOWN_MALWARE, appRow(DECOY)?.verdict)
            assertEquals(rows(), before - 1, fileRow(marked)?.hashesListAtUnix)
            assertEquals(rows(), before - 1, appRow(DECOY)?.hashesListAtUnix)
            startFilter()
            assertEquals("the lists of the filter", now, graph.listsStore.trusted()?.generatedAtUnix)
            passed(
                "update_without_the_key_drops_its_lists_and_keeps_its_marks",
                "${Instant.ofEpochSecond(before)} -> ${Instant.ofEpochSecond(now)}",
            )
        } finally {
            clean()
        }
    }

    /**
     * An update of the lists signed with the withdrawn key is rejected, though it is newer, and those installed stay;
     * one signed with a key of now goes in. In a store of the test's own, from folders that CI pushed.
     */
    @Test
    fun lists_signed_with_the_withdrawn_key_are_rejected_and_those_of_now_go_in() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_B` only", phase() == PHASE_B)
        val root = File(context.cacheDir, "e2e-key-lists").also { it.deleteRecursively() }
        try {
            val store = FileListsStore(root)
            val withdrawn = argument("e2eWithdrawnLists", "folder of the lists of the withdrawn key")
            val newer = argument("e2eNewerLists", "folder of newer lists of the key of now")
            val rejected = runBlocking { updater(store, withdrawn).runOnce() }
            assertEquals(UpdateResult.Failed(UpdateFailure.BAD_SIGNATURE), rejected)
            val kept = checkNotNull(store.trusted()) { "no lists are left" }
            assertEquals("the lists that were there", bundledAt(), kept.generatedAtUnix)
            assertTrue("they are whole", kept.files.values.all { it.isFile })

            val updated = runBlocking { updater(store, newer).runOnce() }
            val at = manifestAt(shellBytes("cat $newer/${ListFileNames.MANIFEST}"))
            assertEquals(UpdateResult.Updated(at), updated)
            assertTrue("they are newer", at > kept.generatedAtUnix)
            assertEquals(at, store.trusted()?.generatedAtUnix)
            val said = "$rejected, then $updated"
            passed("lists_signed_with_the_withdrawn_key_are_rejected_and_those_of_now_go_in", said)
        } finally {
            root.deleteRecursively()
        }
    }

    private fun updater(
        store: ListsStore,
        folder: String,
    ) = ListsUpdater(
        store = store,
        http = { name, maxBytes, out ->
            val bytes = shellBytes("cat $folder/$name")
            assertFalse("$name is not in $folder", bytes.isEmpty())
            if (bytes.size > maxBytes) throw TooLargeException(name)
            out.write(bytes)
        },
        native = KorinNative,
        clock = System::currentTimeMillis,
        bundled = graph.bundledLists,
    )

    /** The date of the lists in use, once they are those that this app brings or newer, verified with its keys. */
    private fun installed(): Long {
        runBlocking { graph.listsUpdater.installBundled() }
        val store = graph.listsStore
        assertEquals("verified with other keys", ListsKeys.fingerprint(keys().toList()), store.verifiedWithKeys())
        return checkNotNull(store.trusted()) { "no lists" }.generatedAtUnix
    }

    private fun keys(): Set<String> = ListsKeys.PUBLIC_KEYS_HEX.toSet()

    private fun bundledAt(): Long {
        val manifest = context.assets.open("lists/${ListFileNames.MANIFEST}").use { it.readBytes() }
        return manifestAt(manifest)
    }

    private fun manifestAt(manifest: ByteArray): Long =
        Instant.parse(JSONObject(manifest.toString(Charsets.UTF_8)).getString("generated_at")).epochSecond

    private fun startFilter() {
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        graph.filter.start()
        try {
            E2e.waitUntil("filter active", STEP_MS) { graph.filterStatus.state.value is FilterState.Active }
        } finally {
            graph.filter.stop()
            E2e.waitUntil("filter off", STEP_MS) { graph.filterStatus.state.value == FilterState.Off }
        }
    }

    private fun clean() {
        runBlocking {
            val asFirst = Settings().realtimeWatch
            graph.settings.update { it.copy(filesEnabled = false, appScanEnabled = false, realtimeWatch = asFirst) }
            graph.db.fileScans().delete(listOf(plain.path, marked.path))
            graph.db.appScans().delete(listOf(TARGET, DECOY))
        }
        graph.fileAlerts.cancelFile(marked.path)
        graph.appAlerts.cancel(DECOY)
        listOf(plain, marked, note).forEach { it.delete() }
    }

    private fun fileRow(file: File): FileScanResultEntity? = runBlocking { graph.db.fileScans().get(file.path) }

    private fun appRow(name: String): AppScanResultEntity? = runBlocking { graph.db.appScans().get(name) }

    private fun rows(): String {
        val files = listOf(plain, marked).map(::fileRow)
        return (files + listOf(TARGET, DECOY).map(::appRow)).joinToString("\n")
    }

    private fun phase(): String? = InstrumentationRegistry.getArguments().getString(PHASE_ARGUMENT)

    private fun passed(
        test: String,
        detail: String,
    ) = E2e.log("ListsKeyWithdrawnEndToEndTest passed $test: $detail (API ${Build.VERSION.SDK_INT})")

    private companion object {
        const val PHASE_ARGUMENT = "e2eListsPhase"
        const val PHASE_A = "withdrawn-a"
        const val PHASE_B = "withdrawn-b"
        const val TARGET = "io.github.egt17baa.egtkorin.e2etarget"
        const val DECOY = "io.github.egt17baa.e2edecoy"
        const val STEP_MS = 60_000L

        /** More tries than any row has left. */
        const val NO_MORE_MOVES = 100
        const val ALERTED = "KNOWN_MALWARE"
    }
}
