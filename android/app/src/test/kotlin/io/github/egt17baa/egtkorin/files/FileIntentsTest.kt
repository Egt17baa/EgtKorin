// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File

/**
 * Task 17 [N15]: what the file alerts deliver, and what an intent from anyone can make the app do: open a screen,
 * never a quarantine action.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileIntentsTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val context: Context = RuntimeEnvironment.getApplication()
    private val cutter = Cutter()
    private val qdao = FakeQuarantineDao(cutter)
    private val results = FakeFileScanDao(cutter)
    private val requests = FileScreenRequests()
    private val handler =
        FileRequestHandler(
            quarantineRow = qdao::get,
            fileRow = results::get,
            requests = requests,
            io = Dispatchers.Unconfined,
        )

    private fun saved(p: PendingIntent): Intent = shadowOf(p).savedIntent

    private fun held(
        id: String,
        state: QuarantineState = QuarantineState.HELD,
    ) = QuarantineEntity(
        id = id,
        storedName = "$id.q",
        originalName = "evil.apk",
        originalDir = DOWNLOAD,
        origin = QuarantineOrigin.PATH,
        addedMs = 1,
        reason = QuarantineReason.KNOWN_MALWARE,
        findings = emptyList(),
        sha256 = SHA,
        size = 10,
        state = state,
        restoreTarget = null,
        restoreDev = null,
        restoreIno = null,
        alertedKind = "MOVED",
    )

    private fun risk(path: String) =
        FileScanResultEntity(
            path = path,
            size = 10,
            mtimeMs = 20,
            sha256 = SHA,
            verdict = FileVerdict.RISK,
            status = FileStatus.COMPLETE,
            findings = emptyList(),
            issues = emptyList(),
            entries = 0,
            analyzerVersion = 7,
            hashesListAtUnix = 1,
            scannedAtMs = 1,
            moveFailure = null,
            alertedKind = "RISK",
        )

    private fun handle(intent: Intent?) = runBlocking { FileIntents.requestOf(intent)?.let { handler.handle(it) } }

    @Test
    fun move_action_is_explicit_immutable_and_requires_unlock() {
        val alerts = FileAlerts(context)
        alerts.createChannel()
        val path = "$DOWNLOAD/r.pdf"
        alerts.publish(risk(path), null)
        val manager = context.getSystemService(NotificationManager::class.java)
        val n = shadowOf(manager).getNotification(FileAlerts.pathTag(path), FileAlerts.ID)!!

        val move = n.actions.first { it.title.toString() == "Move to quarantine" }
        val pending = move.actionIntent
        val intent = saved(pending)
        assertTrue(shadowOf(pending).isBroadcast)
        assertTrue(pending.isImmutable)
        assertEquals(PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT, shadowOf(pending).flags)
        assertEquals(ComponentName(context, FileActionReceiver::class.java), intent.component)
        assertEquals(FileIntents.ACTION_MOVE, intent.action)
        assertEquals("egtkorin-file:${FileAlerts.pathTag(path)}", intent.dataString)
        assertEquals(FileMoveRequest(path, SHA), FileIntents.moveRequestOf(intent))
        n.actions.forEach { assertTrue(it.title.toString(), it.isAuthenticationRequired) }
        // The receiver is not exported: only this app's pending intents reach it.
        val info = context.packageManager.getReceiverInfo(ComponentName(context, FileActionReceiver::class.java), 0)
        assertFalse(info.exported)
    }

    @Test
    fun restore_and_delete_open_the_app_never_act() {
        for (p in listOf(FileIntents.restore(context, ID), FileIntents.delete(context, ID))) {
            val intent = saved(p)
            assertTrue(shadowOf(p).isActivity)
            assertTrue(p.isImmutable)
            assertEquals(ComponentName(context, MainActivity::class.java), intent.component)
            assertEquals(ID, intent.getStringExtra(FileIntents.EXTRA_ID))
            // The receiver never takes them.
            assertNull(FileIntents.moveRequestOf(Intent(intent).setComponent(null)))
        }
        val restore = FileIntents.requestOf(saved(FileIntents.restore(context, ID)))
        val delete = FileIntents.requestOf(saved(FileIntents.delete(context, ID)))
        assertEquals(FileAlertRequest.Quarantine(ID, QuarantineAsk.RESTORE), restore)
        assertEquals(FileAlertRequest.Quarantine(ID, QuarantineAsk.DELETE), delete)
    }

    @Test
    fun restore_or_delete_intent_with_valid_id_changes_no_row() {
        val dir = tmp.newFolder("quarantine")
        val copy = File(dir, "$ID.q").apply { writeText("held bytes") }
        runBlocking { qdao.upsert(held(ID)) }
        val before = qdao.rows.value

        handle(saved(FileIntents.restore(context, ID)))
        assertEquals(FileScreenRequest.QuarantineItem(ID, QuarantineAsk.RESTORE), requests.pending.value)
        handle(saved(FileIntents.delete(context, ID)))
        assertEquals(FileScreenRequest.QuarantineItem(ID, QuarantineAsk.DELETE), requests.pending.value)

        assertEquals(before, qdao.rows.value)
        assertTrue(copy.isFile)
        assertEquals("held bytes", copy.readText())
    }

    @Test
    fun unknown_id_intent_opens_list_and_reveals_nothing() {
        runBlocking { qdao.upsert(held(ID_MOVING, QuarantineState.MOVING)) }
        val forged =
            listOf(
                saved(FileIntents.restore(context, ID_UNKNOWN)),
                saved(FileIntents.delete(context, ID_MOVING)),
                // Not a UUID, and an id whose data does not agree with it.
                Intent(context, MainActivity::class.java)
                    .setAction(FileIntents.ACTION_QUARANTINE_DELETE)
                    .setData(Uri.parse("egtkorin-file:q:../x"))
                    .putExtra(FileIntents.EXTRA_ID, "../x"),
                Intent(saved(FileIntents.restore(context, ID))).putExtra(FileIntents.EXTRA_ID, ID_MOVING),
            )

        for (intent in forged) {
            requests.clear()
            handle(intent)
            assertEquals(intent.toString(), FileScreenRequest.QuarantineList, requests.pending.value)
        }
        // A file's details: only for a path with a stored row; otherwise the list, and nothing about the path.
        requests.clear()
        handle(saved(FileIntents.details(context, "$DOWNLOAD/none.pdf")))
        assertEquals(FileScreenRequest.FilesList, requests.pending.value)
        runBlocking { results.upsert(risk("$DOWNLOAD/r.pdf")) }
        handle(saved(FileIntents.details(context, "$DOWNLOAD/r.pdf")))
        assertEquals(FileScreenRequest.FileDetails("$DOWNLOAD/r.pdf"), requests.pending.value)
        // Not an alert intent at all: no request.
        assertNull(FileIntents.requestOf(Intent(Intent.ACTION_MAIN)))
        assertNull(FileIntents.requestOf(null))
    }

    @Test
    fun pending_intents_distinct_per_file() {
        val paths = listOf("$DOWNLOAD/a.pdf", "$DOWNLOAD/b.pdf", "$DOWNLOAD/ñ é/a.pdf")
        val intents =
            paths.flatMap { listOf(FileIntents.details(context, it), FileIntents.move(context, it, SHA)) } +
                listOf(ID, ID_UNKNOWN).flatMap {
                    listOf(
                        FileIntents.restore(context, it),
                        FileIntents.delete(context, it),
                        FileIntents.quarantineDetails(context, it),
                    )
                }
        val saved = intents.map(::saved)
        for (i in saved.indices) {
            for (j in saved.indices) {
                if (i != j) assertFalse("$i and $j share a record", saved[i].filterEquals(saved[j]))
            }
        }
        val tags = paths.map(FileAlerts::pathTag)
        assertEquals(tags.distinct(), tags)
        tags.forEach { assertTrue(it, Regex("f:[0-9a-f]{16}").matches(it)) }
        assertEquals("q:$ID", FileAlerts.quarantineTag(ID))
        // The path travels whole (Base64 URL without padding) and comes back as it was.
        for (p in paths) {
            assertEquals(FileAlertRequest.Details(p), FileIntents.requestOf(saved(FileIntents.details(context, p))))
            assertNotEquals(p, saved(FileIntents.details(context, p)).getStringExtra(FileIntents.EXTRA_PATH))
        }
    }

    private companion object {
        const val DOWNLOAD = "/storage/emulated/0/Download"
        const val ID = "0b6a1c7e-1111-4c1a-9e7a-000000000001"
        const val ID_UNKNOWN = "0b6a1c7e-1111-4c1a-9e7a-0000000000ff"
        const val ID_MOVING = "0b6a1c7e-1111-4c1a-9e7a-000000000002"
        val SHA = "a".repeat(64)
    }
}
