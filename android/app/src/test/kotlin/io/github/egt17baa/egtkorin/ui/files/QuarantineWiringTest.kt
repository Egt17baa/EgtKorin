// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performClick
import androidx.lifecycle.ViewModelProvider
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.Notices
import io.github.egt17baa.egtkorin.ui.QuarantineRoute
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.MessageDigest

/**
 * The quarantine's screen with the app's own graph, store and database: what a process that died left is recovered,
 * said, and closed for good. It fails if any of that is not wired.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-h2000dp")
class QuarantineWiringTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @get:Rule
    val rule = createAndroidComposeRule<ComponentActivity>()

    private val app get() = rule.activity.application as EgtKorinApplication
    private val graph get() = app.graph

    private fun row(
        id: String,
        file: File,
        state: QuarantineState,
        origin: QuarantineOrigin = QuarantineOrigin.PATH,
    ) = QuarantineEntity(
        id = id,
        storedName = "$id.q",
        originalName = file.name,
        originalDir = file.parent.takeIf { origin == QuarantineOrigin.PATH },
        origin = origin,
        addedMs = 1,
        reason = QuarantineReason.KNOWN_MALWARE,
        findings = emptyList(),
        sha256 = MessageDigest.getInstance("SHA-256").digest(file.readBytes()).joinToString("") { "%02x".format(it) },
        size = file.length(),
        state = state,
        restoreTarget = file.path.takeIf { state == QuarantineState.RESTORING },
        restoreDev = 1L.takeIf { state == QuarantineState.RESTORING },
        restoreIno = 1L.takeIf { state == QuarantineState.RESTORING },
        alertedKind = null,
    )

    private fun waitDrawn(text: String) =
        rule.waitUntil(WAIT_MS) {
            rule.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty()
        }

    private fun model() =
        ViewModelProvider(rule.activity, QuarantineViewModel.factory(graph::quarantineSources))[
            QuarantineViewModel::class.java,
        ]

    @Test
    fun what_a_dead_process_left_is_recovered_said_and_closed_for_good() {
        val restored = tmp.newFile("restored.apk").apply { writeText("whole") }
        val document = tmp.newFile("document.apk")
        // Told by the start-up recovery of a process that nobody opened (this sandbox's `Os.remove` stops a move's).
        File(app.noBackupFilesDir, "quarantine-notices").writeText("still-in-place moving.apk\n")
        val saveAs = File(app.noBackupFilesDir, "saveas").apply { mkdirs() }
        File(saveAs, "picked").writeText("written\ncontent://made.up.test/document/1\ndocument.apk")
        val dao = graph.db.quarantine()
        runBlocking {
            dao.upsert(row("restoring", restored, QuarantineState.RESTORING))
            dao.upsert(row("picked", document, QuarantineState.HELD, QuarantineOrigin.PICKED))
        }
        val vm = model()
        rule.setContent { AuroraTheme { QuarantineRoute(vm, null) {} } }
        waitDrawn("Puede que 2 restauraciones no terminaran")
        waitDrawn("«\u2068restored.apk\u2069», «\u2068document.apk\u2069»")
        waitDrawn("el archivo seguía en su sitio: «\u2068moving.apk\u2069».")
        assertEquals(QuarantineState.HELD, runBlocking { dao.get("restoring") }?.state)

        repeat(2) { closed ->
            rule.onAllNodesWithText("Cerrar").onFirst().performClick()
            rule.waitUntil(WAIT_MS) {
                rule.onAllNodesWithText("Cerrar").fetchSemanticsNodes().size == 1 - closed
            }
        }
        // Closed in the store too: the next process says nothing.
        rule.waitUntil(WAIT_MS) { graph.quarantineSources().notices() == Notices() }
        assertEquals("whole", restored.readText())
    }

    /** The app's own «Borrar» and any other caller of the app's quarantine: not while the notice cannot be stored. */
    @Test
    fun a_file_whose_document_could_not_be_told_is_not_deleted() {
        val document = tmp.newFile("document.apk")
        val inTheWay = File(app.noBackupFilesDir, "quarantine-notices.tmp").apply { mkdirs() }
        val saveAs = File(app.noBackupFilesDir, "saveas").apply { mkdirs() }
        File(saveAs, "picked").writeText("written\ncontent://made.up.test/document/1\ndocument.apk")
        runBlocking {
            graph.db.quarantine().upsert(row("picked", document, QuarantineState.HELD, QuarantineOrigin.PICKED))
            val sources = graph.quarantineSources()
            sources.settle()
            assertFalse(sources.delete("picked"))
            assertEquals(QuarantineState.HELD, graph.quarantine.row("picked")?.state)
            inTheWay.delete()
            sources.settle()
            assertFalse("told, and its entry gone", File(saveAs, "picked").exists())
            val told = sources.notices().leftBehind.files
            assertEquals(listOf("document.apk"), told.map { it.name })
            assertTrue("the document's URI tells it apart", "made.up.test" in told.single().key)
        }
    }

    private companion object {
        const val WAIT_MS = 20_000L
    }
}
