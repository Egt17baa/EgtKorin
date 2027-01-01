// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.Application
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.AlertAction
import io.github.egt17baa.egtkorin.apps.AlertLedger
import io.github.egt17baa.egtkorin.apps.AlertPort
import io.github.egt17baa.egtkorin.apps.AlertSweeper
import io.github.egt17baa.egtkorin.apps.AppAlertTags
import io.github.egt17baa.egtkorin.apps.AppAlerts
import io.github.egt17baa.egtkorin.apps.GatedLedger
import io.github.egt17baa.egtkorin.apps.LedgerEntry
import io.github.egt17baa.egtkorin.apps.Published
import io.github.egt17baa.egtkorin.apps.SweepReason
import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.data.RestoredFileEntity
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Task 17: the file alerts on the real notification objects, and their ledger in the alert sweep.
 * A plain `Application` (no app graph): the graph's start-up alert sweep runs on another thread and touches the
 * same notification state (it creates a missing alert channel), which made these tests depend on its timing.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
@Suppress("LargeClass") // One test per rule of spec Plan 5b §5.7 and §5.2, with their doubles.
class FileAlertsTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val manager = context.getSystemService(NotificationManager::class.java)
    private val real = AppAlerts.managerPort(context)
    private val calls = mutableListOf<String>()
    private val port =
        object : AlertPort {
            override fun notify(
                tag: String?,
                id: Int,
                notification: Notification,
            ) {
                calls += "notify $tag $id"
                real.notify(tag, id, notification)
            }

            override fun cancel(
                tag: String?,
                id: Int,
            ) {
                calls += "cancel $tag $id"
                real.cancel(tag, id)
            }

            override fun active(): List<StatusBarNotification> = real.active()
        }
    private val alerts = FileAlerts(context, port)
    private val cutter = Cutter()
    private val results = FakeFileScanDao(cutter)
    private val qdao = FakeQuarantineDao(cutter)
    private val restored = FakeRestoredFileDao(cutter)
    private var filesOn = true
    private val ledger = FileAlertLedger(results, qdao, restored, alerts) { filesOn }
    private val sweeper = AlertSweeper(listOf(ledger), port) { alerts.canPost() }

    @Before
    fun channel() {
        FileAlertTags.forgetMemory()
        alerts.createChannel()
    }

    // --- Doubles ---

    private fun fileRow(
        path: String,
        verdict: FileVerdict,
        sha: String = SHA_A,
        moveFailure: MoveFailure? = null,
        mark: String? = null,
    ) = FileScanResultEntity(
        path = path,
        size = 10,
        mtimeMs = 20,
        sha256 = sha,
        verdict = verdict,
        status = FileStatus.COMPLETE,
        findings = emptyList(),
        issues = emptyList(),
        entries = 0,
        analyzerVersion = 7,
        hashesListAtUnix = 1,
        scannedAtMs = 1,
        moveFailure = moveFailure,
        alertedKind = mark,
    )

    private fun risk(
        path: String,
        mark: String? = null,
    ) = fileRow(path, FileVerdict.RISK, mark = mark)

    private fun notMoved(
        path: String,
        why: MoveFailure = MoveFailure.NO_SPACE,
        mark: String? = null,
    ) = fileRow(path, FileVerdict.KNOWN_MALWARE, moveFailure = why, mark = mark)

    @Suppress("LongParameterList") // One row of the quarantine, each field a test may change.
    private fun held(
        id: String = ID_1,
        name: String = "evil.apk",
        dir: String? = "$DOWNLOAD/Sub",
        reason: QuarantineReason = QuarantineReason.KNOWN_MALWARE,
        state: QuarantineState = QuarantineState.HELD,
        mark: String? = null,
    ) = QuarantineEntity(
        id = id,
        storedName = "$id.q",
        originalName = name,
        originalDir = dir,
        origin = if (dir == null) QuarantineOrigin.PICKED else QuarantineOrigin.PATH,
        addedMs = 1,
        reason = reason,
        findings = emptyList(),
        sha256 = SHA_A,
        size = 10,
        state = state,
        restoreTarget = null,
        restoreDev = null,
        restoreIno = null,
        alertedKind = mark,
    )

    private fun store(vararg rows: FileScanResultEntity) = runBlocking { rows.forEach { results.upsert(it) } }

    private fun store(vararg rows: QuarantineEntity) = runBlocking { rows.forEach { qdao.upsert(it) } }

    /** The tag of the alert of [path] while it has one, and as it was once the alert was withdrawn. */
    private fun tagOf(path: String): String {
        FileAlertTags(context).get(path)?.let { tagsSeen[path] = it }
        return tagsSeen.getValue(path)
    }

    private val tagsSeen = mutableMapOf<String, String>()

    private fun pathAlert(path: String): Notification? {
        val tag = FileAlertTags(context).get(path) ?: tagsSeen[path] ?: return null
        tagsSeen[path] = tag
        return shadowOf(manager).getNotification(tag, FileAlerts.ID)
    }

    private fun heldAlert(id: String): Notification? {
        val tag = FileAlerts.quarantineTag(id)
        return shadowOf(manager).getNotification(tag, FileAlerts.ID)
    }

    private fun summary(): Notification? = shadowOf(manager).getNotification(null, FileAlerts.SUMMARY_ID)

    private fun Notification.title(): String = extras.getCharSequence(Notification.EXTRA_TITLE).toString()

    private fun Notification.texts(): String =
        listOfNotNull(
            extras.getCharSequence(Notification.EXTRA_TITLE),
            extras.getCharSequence(Notification.EXTRA_TEXT),
            extras.getCharSequence(Notification.EXTRA_BIG_TEXT),
            extras.getCharSequence(Notification.EXTRA_SUB_TEXT),
            tickerText,
        ).joinToString("\n")

    private fun Notification.actionTitles(): List<String> = actions.orEmpty().map { it.title.toString() }

    private fun Notification.isSummary(): Boolean = flags and Notification.FLAG_GROUP_SUMMARY != 0

    /** Rereview n3: a missing channel (never created, or its creation failed) is «cannot post», never «can». */
    @Test
    fun a_missing_channel_cannot_post() {
        // No app graph in this class: its start-up alert sweep reads canPost on another thread, and its own alerts
        // create a missing channel, so it could put the channel back between the delete and the assertions below.
        assertFalse(context is EgtKorinApplication)
        manager.deleteNotificationChannel(FileAlerts.CHANNEL)
        assertNull(manager.getNotificationChannel(FileAlerts.CHANNEL))
        assertFalse(alerts.canPost())

        alerts.createChannel()
        assertTrue(alerts.canPost())
    }

    /**
     * Review m3 of the D-apps follow-up (the mirror of `AppAlertsTest.post_creates_the_channel_if_missing`): a file
     * alerts object that has not created its channel yet creates a missing one inside [FileAlerts.canPost], as `post`
     * would. Without it, a channel whose creation failed at start-up would make every `canPost` false, `publish` would
     * return NOT_PERMITTED, never reach `post`, and every file alert would be lost until the process restarts.
     */
    @Test
    fun can_post_creates_the_channel_if_missing() {
        assertFalse(context is EgtKorinApplication)
        manager.deleteNotificationChannel(FileAlerts.CHANNEL)
        val fresh = FileAlerts(context, port)

        assertTrue(fresh.canPost())
        assertNotNull(manager.getNotificationChannel(FileAlerts.CHANNEL))
    }

    // --- What each alert says and offers (spec §5.7) ---

    @Test
    fun moved_alert_has_restore_delete_details_and_sounds() {
        val q = held()

        assertEquals(Published.POSTED, alerts.publish(null, q))

        val n = heldAlert(q.id)!!
        assertEquals(FileAlerts.CHANNEL, n.channelId)
        assertEquals("Known-malware match, moved to quarantine: evil.apk", n.title())
        assertTrue(n.texts(), "EgtKorin has set the file aside in its quarantine." in n.texts())
        assertEquals(listOf("Restore", "Delete", "See details"), n.actionTitles())
        // It sounds: the channel is high, the alert is not grouped and not muted by a group.
        assertEquals(NotificationManager.IMPORTANCE_HIGH, manager.getNotificationChannel(FileAlerts.CHANNEL).importance)
        assertNull(n.group)
        assertEquals(Notification.GROUP_ALERT_ALL, n.groupAlertBehavior)
        val (restore, delete, details) = n.actions.map { shadowOf(it.actionIntent).savedIntent }
        assertEquals(FileIntents.ACTION_QUARANTINE_RESTORE, restore.action)
        assertEquals(FileIntents.ACTION_QUARANTINE_DELETE, delete.action)
        assertEquals(FileIntents.ACTION_QUARANTINE_DETAILS, details.action)
        listOf(restore, delete, details).forEach { assertEquals(q.id, it.getStringExtra(FileIntents.EXTRA_ID)) }
    }

    @Test
    fun not_moved_alert_names_its_reason() {
        val expected =
            mapOf(
                MoveFailure.SD_READ_ONLY to
                    "It could not be moved: the storage is read-only (this can happen with a locked SD card). " +
                    "EgtKorin has not deleted it from where it was.",
                MoveFailure.NO_PERMISSION to
                    "It could not be moved: Android did not allow it. Check that EgtKorin has the “All files " +
                    "access” permission. EgtKorin has not deleted it from where it was.",
                MoveFailure.PROVIDER_REFUSED_DELETE to
                    "The app the file comes from does not allow deleting it, so it could not be moved. " +
                    "You can delete it from that app.",
                MoveFailure.NO_SPACE to
                    "It could not be moved: there is not enough space on the phone. EgtKorin has not deleted it " +
                    "from where it was.",
                // §10 (A6): a cause EgtKorin does not know is never named.
                MoveFailure.OTHER to "It could not be moved. The file may still be where it was.",
            )
        assertEquals(MoveFailure.entries.toSet(), expected.keys)
        for ((why, text) in expected) {
            val path = "$DOWNLOAD/${why.name}.apk"

            assertEquals(Published.POSTED, alerts.publish(notMoved(path, why), null))

            val n = pathAlert(path)!!
            assertEquals("Known-malware match; it could not be moved: ${why.name}.apk", n.title())
            assertTrue("$why: ${n.texts()}", text in n.texts())
            assertEquals(listOf("See details"), n.actionTitles())
            if (why != MoveFailure.NO_PERMISSION) assertFalse(n.texts(), "permission" in n.texts())
        }
    }

    @Test
    fun risk_first_of_batch_sounds_rest_silent_summary_silent() {
        runBlocking {
            alerts.batch {
                listOf("a", "b", "c").forEach { alerts.publish(risk("$DOWNLOAD/$it.pdf"), null) }
            }
        }

        val (a, b, c) = listOf("a", "b", "c").map { pathAlert("$DOWNLOAD/$it.pdf")!! }
        listOf(a, b, c).forEach { assertEquals(FileAlerts.GROUP_RISK, it.group) }
        assertEquals(Notification.GROUP_ALERT_ALL, a.groupAlertBehavior)
        assertEquals(Notification.GROUP_ALERT_SUMMARY, b.groupAlertBehavior)
        assertEquals(Notification.GROUP_ALERT_SUMMARY, c.groupAlertBehavior)
        assertEquals("EgtKorin alert about a file", a.title())
        assertEquals(listOf("See details"), a.actionTitles())
        val s = summary()!!
        assertTrue(s.isSummary())
        assertEquals(FileAlerts.GROUP_RISK, s.group)
        assertEquals(Notification.GROUP_ALERT_CHILDREN, s.groupAlertBehavior)
        assertTrue(s.flags and Notification.FLAG_ONLY_ALERT_ONCE != 0)
        assertEquals("3 files with risk", s.title())

        // Below two the summary goes.
        alerts.publish(fileRow("$DOWNLOAD/a.pdf", FileVerdict.NO_MATCH), null)
        assertEquals("2 files with risk", summary()!!.title())
        alerts.publish(fileRow("$DOWNLOAD/b.pdf", FileVerdict.NO_MATCH), null)
        assertNull(summary())
    }

    @Test
    fun risk_summary_counts_with_a_plural() {
        val one = context.resources.getQuantityString(R.plurals.files_alert_risk_summary, 1, 1)
        val two = context.resources.getQuantityString(R.plurals.files_alert_risk_summary, 2, 2)

        assertEquals("1 file with risk", one)
        assertEquals("2 files with risk", two)
    }

    @Test
    fun match_never_grouped() {
        runBlocking {
            alerts.batch {
                alerts.publish(risk("$DOWNLOAD/r.pdf"), null)
                alerts.publish(notMoved("$DOWNLOAD/n.apk"), null)
                alerts.publish(null, held())
            }
        }

        for (n in listOf(pathAlert("$DOWNLOAD/n.apk")!!, heldAlert(ID_1)!!)) {
            assertNull(n.group)
            assertEquals(Notification.GROUP_ALERT_ALL, n.groupAlertBehavior)
        }
    }

    private fun listed(
        path: String,
        mark: String? = null,
    ) = risk(path, mark).copy(findings = listOf("office_macro", "stalkerware_list_match").map { FileFinding(it, null) })

    /** Whoever sees the phone, or reads its notifications, learns neither the file nor what was found. */
    @Test
    fun list_match_alert_is_neutral() {
        val path = "$DOWNLOAD/Folder/holiday.apk"
        assertEquals(Published.POSTED, alerts.publish(listed(path), null))
        val n = pathAlert(path)!!
        assertEquals("EgtKorin alert about a file", n.title())
        assertEquals("Open EgtKorin to see the details.", n.extras.getCharSequence(Notification.EXTRA_TEXT).toString())
        assertEquals(listOf("See details"), n.actionTitles())
        assertNull(n.extras.getCharSequence(Notification.EXTRA_SUB_TEXT))
        assertEquals("as the rest of risks", FileAlerts.GROUP_RISK, n.group)
        // Everything another app that reads notifications gets, but what only EgtKorin can open.
        val outside =
            listOf(n, n.publicVersion)
                .flatMap { x -> x.extras.keySet().map { "$it=${x.extras.get(it)}" } + x.texts() }
                .plus(tagOf(path))
        for (word in listOf("holiday", "Folder", "stalker", "listed", "STALKERWARE", "spy", "office_macro")) {
            assertFalse(word, outside.any { word in it })
        }
    }

    /** One place for each file: what the list says replaces the alert of its other risk, and never adds one. */
    @Test
    fun a_file_has_one_alert_whatever_it_is_for() {
        val path = "$DOWNLOAD/a.docm"
        val other = listed(path).copy(findings = listOf(FileFinding("embedded_apk", null)))
        alerts.publish(other, null)
        alerts.publish(listed(path), null)
        assertEquals("EgtKorin alert about a file", pathAlert(path)!!.title())
        assertEquals(1, liveRisks())
        // Told for the list: the risk that is left, once the list takes its word back, is not news.
        store(other.copy(alertedKind = "STALKERWARE_LIST"))
        assertEquals(emptyList<LedgerEntry>(), runBlocking { ledger.pending() })
        // Told as a risk only: the list is.
        store(listed(path, mark = "RISK"))
        assertEquals(1, runBlocking { ledger.pending() }.size)
    }

    /** Only as the one thing found: with any other, or from an unknown one, the risk is told. */
    @Test
    fun a_risk_found_only_in_common_contents_asks_for_no_alert() {
        fun kind(vararg codes: String): FileAlertKind? {
            val found = codes.map { FileFinding(it, null) }
            return FileAlertKind.of(risk("$DOWNLOAD/a.pdf").copy(findings = found))
        }

        for (common in listOf("office_macro", "pdf_javascript")) {
            assertNull(common, kind(common))
            assertEquals(FileAlertKind.RISK, kind(common, "double_extension"))
            assertEquals(FileAlertKind.STALKERWARE_LIST, kind(common, "stalkerware_list_match"))
            val match = notMoved("$DOWNLOAD/a.pdf").copy(findings = listOf(FileFinding(common, null)))
            assertEquals("never of a known match", FileAlertKind.NOT_MOVED, FileAlertKind.of(match))
        }
        assertEquals(FileAlertKind.RISK, kind("office_macro", "pdf_javascript"))
        val rest = AnalyzerCodes.FINDINGS - setOf("office_macro", "pdf_javascript")
        for (code in rest) assertNotNull(code, kind(code))
        assertEquals("a code not known yet", FileAlertKind.RISK, kind("later"))
        assertEquals("none said", FileAlertKind.RISK, kind())
    }

    /** What an analysis that was cut short did not see is not known: no finding of it is the only one. */
    @Test
    fun a_risk_of_an_analysis_cut_short_always_asks_for_its_alert() {
        val limits =
            setOf(
                "no_hash_list",
                "hash_only_format",
                "large_media_hash_only",
                "large_waiting",
                "large_not_compared",
            )
        for (code in listOf("office_macro", "pdf_javascript")) {
            val row = risk("$DOWNLOAD/a.pdf").copy(findings = listOf(FileFinding(code, null)))
            for (issue in AnalyzerCodes.ISSUES + "later") {
                for (issues in listOf(listOf(issue), listOf("no_hash_list", issue))) {
                    val kind = FileAlertKind.of(row.copy(status = FileStatus.PARTIAL, issues = issues))
                    assertEquals("$code $issues", FileAlertKind.RISK.takeIf { issue !in limits }, kind)
                }
            }
        }
    }

    /** One posted by an earlier version goes with the next sweep, and its mark with it. */
    @Test
    fun an_alert_already_up_for_a_common_content_is_taken_down() {
        val path = "$DOWNLOAD/form.pdf"
        alerts.publish(risk(path), null)
        val row = risk(path, mark = "RISK").copy(findings = listOf(FileFinding("pdf_javascript", null)))
        store(row)
        val entry = runBlocking { ledger.pending() }.single()
        assertEquals(AlertAction.Retire, entry.action)
        assertEquals(Published.RETIRED, alerts.publish(row, null))
        assertNull(pathAlert(path))
    }

    @Test
    fun public_version_is_generic() {
        alerts.publish(risk("$DOWNLOAD/r.pdf"), null)
        alerts.publish(notMoved("$DOWNLOAD/n.apk"), null)
        alerts.publish(null, held())

        val channel = manager.getNotificationChannel(FileAlerts.CHANNEL)
        assertEquals("File alerts", channel.name.toString())
        assertEquals(Notification.VISIBILITY_PRIVATE, channel.lockscreenVisibility)
        for (n in listOf(pathAlert("$DOWNLOAD/r.pdf")!!, pathAlert("$DOWNLOAD/n.apk")!!, heldAlert(ID_1)!!)) {
            assertEquals(Notification.VISIBILITY_PRIVATE, n.visibility)
            val p = n.publicVersion!!
            assertEquals("EgtKorin", p.title())
            assertEquals("EgtKorin\nEgtKorin alert about a file", p.texts())
            assertTrue(p.actions.isNullOrEmpty())
        }
    }

    @Test
    fun name_cleaned_and_shown_with_folder_never_full_path() {
        val name = "fac‮tura" + "x".repeat(60) + ".pdf"
        val path = "$DOWNLOAD/Sub⁦dir/$name"

        alerts.publish(notMoved(path), null)
        alerts.publish(null, held(name = name, dir = "$DOWNLOAD/Sub⁦dir"))

        for (n in listOf(pathAlert(path)!!, heldAlert(ID_1)!!)) {
            val texts = n.texts()
            assertFalse(texts, '‮' in texts || '⁦' in texts)
            assertFalse(texts, "/storage" in texts || DOWNLOAD in texts)
            val shown = n.title().substringAfter(": ")
            assertEquals(40, shown.codePointCount(0, shown.length))
            assertTrue(shown, shown.startsWith("factura") && shown.endsWith("…"))
            assertEquals("Subdir", n.extras.getCharSequence(Notification.EXTRA_SUB_TEXT).toString())
        }
    }

    @Test
    fun restored_row_marks_are_file_alert_kind_names() {
        // Task 15 marks a restored file's row so nothing is posted for it [S10]: the marks are this enum's names.
        assertEquals(FileAlertKind.NOT_MOVED.name, Quarantine.RESTORED_MATCH_MARK)
        assertEquals("RISK", FileAlertKind.RISK.name)
    }

    // --- The ledger and the sweep (spec §5.2) ---

    @Test
    fun ledger_skips_restored_paths_and_pending_moves() {
        val restoredMatch = fileRow("$DOWNLOAD/back.apk", FileVerdict.KNOWN_MALWARE, mark = "RISK")
        val restoredRisk = risk("$DOWNLOAD/back.pdf")
        val pendingMove = fileRow("$DOWNLOAD/pending.apk", FileVerdict.KNOWN_MALWARE, mark = "RISK")
        // The same path restored with another content: this content is news.
        val otherContent = fileRow("$DOWNLOAD/new.pdf", FileVerdict.RISK, sha = SHA_B)
        val plain = risk("$DOWNLOAD/plain.pdf")
        store(restoredMatch, restoredRisk, pendingMove, otherContent, plain)
        runBlocking {
            restored.put(RestoredFileEntity(restoredMatch.path, SHA_A.uppercase(), 1, QuarantineReason.KNOWN_MALWARE))
            listOf(restoredRisk, otherContent).forEach {
                restored.put(RestoredFileEntity(it.path, SHA_A.uppercase(), 1, QuarantineReason.RISK_BY_USER))
            }
        }

        val pending = runBlocking { ledger.pending() }

        assertEquals(
            setOf(otherContent.path, plain.path).map(FileAlertLedger::fileKey).toSet(),
            pending.map { it.key }.toSet(),
        )
        assertTrue(pending.all { it.action == AlertAction.Post("RISK") && it.quietGroup })
    }

    @Test
    fun ledger_reads_restored_files_only_for_rows_that_could_alert() {
        // Review I1: a sweep runs at every pass; rows with nothing to post (no match, already posted) touch no other
        // table.
        val clean = (1..20).map { fileRow("$DOWNLOAD/clean-$it.pdf", FileVerdict.NO_MATCH) }
        val posted = risk("$DOWNLOAD/posted.pdf", mark = "RISK")
        val news = risk("$DOWNLOAD/news.pdf")
        store(*(clean + posted + news).toTypedArray())

        val pending = runBlocking { ledger.pending() }

        assertEquals(listOf(news.path), restored.gets)
        assertEquals(listOf(FileAlertLedger.fileKey(news.path)), pending.map { it.key })
    }

    @Test
    fun sweep_posts_pending_file_and_quarantine_alerts() {
        val r = risk("$DOWNLOAD/r.pdf")
        val n = notMoved("$DOWNLOAD/n.apk")
        store(r, n)
        val moving = held(id = ID_2, state = QuarantineState.MOVING)
        store(held(), moving, held(id = ID_3, reason = QuarantineReason.RISK_BY_USER))

        val posted = runBlocking { sweeper.sweep(SweepReason.APP_START) }

        assertEquals(3, posted)
        assertEquals("RISK", results.rows.value[r.path]!!.alertedKind)
        assertEquals("NOT_MOVED", results.rows.value[n.path]!!.alertedKind)
        assertEquals("MOVED", qdao.rows.value[ID_1]!!.alertedKind)
        assertNull(qdao.rows.value[ID_2]!!.alertedKind)
        assertNull(heldAlert(ID_2))
        assertNull(heldAlert(ID_3))
        // A sweep's risk alerts are silent; a match sounds.
        assertEquals(Notification.GROUP_ALERT_SUMMARY, pathAlert(r.path)!!.groupAlertBehavior)
        assertEquals(Notification.GROUP_ALERT_ALL, pathAlert(n.path)!!.groupAlertBehavior)
        assertEquals(Notification.GROUP_ALERT_ALL, heldAlert(ID_1)!!.groupAlertBehavior)

        // Posted and marked: a second sweep posts nothing, and a dismissed alert does not return.
        manager.cancel(tagOf(r.path), FileAlerts.ID)
        assertEquals(0, runBlocking { sweeper.sweep(SweepReason.APP_START) })
        assertNull(pathAlert(r.path))
    }

    /** A port that drops every alert, as Android does past its per-app limit without telling the caller. */
    private fun dropping(): AlertPort =
        object : AlertPort by port {
            override fun notify(
                tag: String?,
                id: Int,
                notification: Notification,
            ) {
                calls += "dropped $tag $id"
            }
        }

    /**
     * Item 19 (the files' side of general audit A-I6): an alert the system did not list after posting is not marked
     * as posted. It stays pending, and the next sweep posts it again.
     */
    @Test
    fun an_alert_the_system_did_not_show_is_not_marked_and_the_next_sweep_posts_it() {
        val r = risk("$DOWNLOAD/r.pdf")
        val n = notMoved("$DOWNLOAD/n.apk")
        store(r, n)
        store(held())
        val refused = FileAlerts(context, dropping())
        val lost = AlertSweeper(listOf(FileAlertLedger(results, qdao, restored, refused) { filesOn }), port) { true }

        assertEquals(0, runBlocking { lost.sweep(SweepReason.APP_START) })
        assertNull(results.rows.value[r.path]!!.alertedKind)
        assertNull(results.rows.value[n.path]!!.alertedKind)
        assertNull(qdao.rows.value[ID_1]!!.alertedKind)

        assertEquals(3, runBlocking { sweeper.sweep(SweepReason.APP_START) })
        assertEquals("RISK", results.rows.value[r.path]!!.alertedKind)
        assertNotNull(pathAlert(n.path))
        assertNotNull(heldAlert(ID_1))
    }

    /**
     * The slow path of a sweep's post: the system lists the alert only a moment after
     * `notify`, so the sweep that posted it writes no mark and leaves it pending. The next sweep finds it listed and
     * writes the mark without posting it again: one `notify`, the same notification, no second sound.
     */
    @Test
    fun an_alert_listed_late_is_marked_by_the_next_sweep_without_a_second_post() {
        val r = risk("$DOWNLOAD/r.pdf")
        store(r)
        val tag by lazy { tagOf(r.path) }
        var lagging = true
        val late =
            object : AlertPort by port {
                override fun active(): List<StatusBarNotification> =
                    port
                        .active()
                        .filter { !lagging || it.id != FileAlerts.ID }
            }
        // No confirmation scope: only the next sweep can find the alert listed.
        val slow = FileAlerts(context, late)
        val lagged = AlertSweeper(listOf(FileAlertLedger(results, qdao, restored, slow) { filesOn }), late) { true }

        assertEquals(0, runBlocking { lagged.sweep(SweepReason.APP_START) })
        val posted = checkNotNull(pathAlert(r.path)) { "the first sweep posted the alert" }
        assertNull("not listed yet: no mark", results.rows.value[r.path]!!.alertedKind)

        lagging = false
        assertEquals(1, runBlocking { lagged.sweep(SweepReason.PASS_START) })

        assertEquals("RISK", results.rows.value[r.path]!!.alertedKind)
        assertEquals(listOf("notify $tag ${FileAlerts.ID}"), calls.filter { it.startsWith("notify $tag ") })
        assertEquals("the same notification, not posted again", posted.`when`, pathAlert(r.path)?.`when`)
    }

    /** Only the alert just posted confirms itself: a live risk alert of the path does not confirm a dropped match. */
    @Test
    fun a_live_alert_of_another_kind_does_not_confirm_a_dropped_one() {
        val path = "$DOWNLOAD/n.apk"
        assertEquals(Published.POSTED, alerts.publish(risk(path), null))

        val refused = FileAlerts(context, dropping())
        assertEquals(Published.NOTHING, refused.publish(notMoved(path), null))
    }

    /**
     * The check never waits: an alert the system lists only later is not marked at once; the next publish of the same
     * alert finds it live and confirms it without posting it again (no second sound).
     */
    @Test
    fun an_alert_listed_late_is_confirmed_on_the_next_publish_without_a_repost() {
        var lagging = true
        val late =
            object : AlertPort by port {
                override fun active(): List<StatusBarNotification> {
                    val all = port.active()
                    return if (lagging) all.filter { it.id != FileAlerts.ID } else all
                }
            }
        val slow = FileAlerts(context, late)
        val path = "$DOWNLOAD/n.apk"

        assertEquals(Published.NOTHING, slow.publish(notMoved(path), null))
        lagging = false

        assertEquals(Published.POSTED, slow.publish(notMoved(path), null))
        assertEquals(1, calls.count { it == "notify ${tagOf(path)} ${FileAlerts.ID}" })
    }

    /** Review F-I3: a HASHED row (an analysis not finished) never withdraws a posted alert: unknown is no all-clear. */
    @Test
    fun a_hashed_row_never_retires_a_posted_alert() {
        val r = risk("$DOWNLOAD/r.pdf")
        store(r)
        runBlocking { sweeper.sweep(SweepReason.APP_START) }
        assertNotNull(pathAlert(r.path))
        val hashed =
            results.rows.value[r.path]!!.copy(verdict = FileVerdict.UNSCANNED, status = FileStatus.HASHED)
        store(hashed)

        runBlocking { sweeper.sweep(SweepReason.PASS_START) }

        assertNotNull(pathAlert(r.path))
        assertEquals("RISK", results.rows.value[r.path]!!.alertedKind)
    }

    /** A port that drops a new alert once [limit] notifications of the app are active, as Android does. */
    private fun capped(limit: Int): AlertPort =
        object : AlertPort by port {
            override fun notify(
                tag: String?,
                id: Int,
                notification: Notification,
            ) {
                val active = real.active()
                val replaces = active.any { it.tag == tag && it.id == id }
                if (replaces || active.size < limit) port.notify(tag, id, notification) else calls += "dropped $tag $id"
            }
        }

    private fun liveRisks(): Int =
        manager.activeNotifications.count {
            it.id == FileAlerts.ID && it.notification.group == FileAlerts.GROUP_RISK
        }

    /**
     * D-4: a flood of risk alerts cannot use up the app's notifications. At most a few are live, the rest are counted
     * by the summary, and a «moved» or «not moved» alert always finds room.
     */
    @Test
    fun a_flood_of_risk_alerts_leaves_room_for_a_moved_or_not_moved_file() {
        val other =
            Notification
                .Builder(context, FileAlerts.CHANNEL)
                .setSmallIcon(R.drawable.ic_notification)
                .build()
        repeat(OTHER_ALERTS) { manager.notify("other", it, other) }
        val full = FileAlerts(context, capped(ANDROID_LIMIT))

        runBlocking { full.batch { (1..FLOOD).forEach { full.publish(risk("$DOWNLOAD/r$it.pdf"), null) } } }
        assertTrue("${liveRisks()} risk alerts live", liveRisks() <= 5)
        assertEquals("$FLOOD files with risk", summary()!!.title())

        assertEquals(Published.POSTED, full.publish(null, held()))
        assertEquals(Published.POSTED, full.publish(notMoved("$DOWNLOAD/n.apk"), null))
        assertNotNull(heldAlert(ID_1))
        assertNotNull(pathAlert("$DOWNLOAD/n.apk"))
        assertEquals("$FLOOD files with risk", summary()!!.title())
        assertFalse(calls.toString(), calls.any { it.startsWith("dropped") })
    }

    /** A port whose list leaves out the file alerts while [lag] says so, as Android a moment after `notify`. */
    private fun lagging(lag: () -> Boolean): AlertPort =
        object : AlertPort by port {
            override fun active(): List<StatusBarNotification> {
                val all = port.active()
                return if (lag()) all.filter { it.id != FileAlerts.ID } else all
            }
        }

    private fun notifies(tag: String): Int = calls.count { it == "notify $tag ${FileAlerts.ID}" }

    /** What Android does with the intent an alert sends: the receiver or the activity reports it as seen. */
    private fun send(
        alerts: FileAlerts,
        intent: PendingIntent?,
    ) {
        assertNotNull("no intent to send", intent)
        val sent = shadowOf(intent).savedIntent
        val seen = FileIntents.seenOf(sent)
        assertNotNull("not read as seen: $sent", seen)
        alerts.seen(seen!!.first, seen.second)
    }

    /**
     * I-2: Android lists an alert a moment after `notify`. One the user swiped away before that is seen (its delete
     * intent), and the next publish does not post it again.
     */
    @Test
    fun an_alert_dismissed_before_it_was_listed_is_not_posted_again() {
        var lag = true
        val slow = FileAlerts(context, lagging { lag })
        val path = "$DOWNLOAD/n.apk"
        val tag by lazy { tagOf(path) }

        assertEquals(Published.NOTHING, slow.publish(notMoved(path), null))
        val shown = pathAlert(path)!!
        manager.cancel(tag, FileAlerts.ID)
        send(slow, shown.deleteIntent)
        lag = false

        assertEquals(Published.POSTED, slow.publish(notMoved(path), null))
        assertEquals(1, notifies(tag))
    }

    /** I-2: a tap on the alert (auto-cancelled) or on one of its actions also counts as seen. */
    @Test
    fun an_alert_tapped_or_acted_on_before_it_was_listed_is_not_posted_again() {
        var lag = true
        val slow = FileAlerts(context, lagging { lag })
        val path = "$DOWNLOAD/r.pdf"
        val moved = FileAlerts.quarantineTag(ID_1)
        val risky by lazy { tagOf(path) }

        assertEquals(Published.NOTHING, slow.publish(null, held()))
        assertEquals(Published.NOTHING, slow.publish(risk(path), null))
        val heldShown = heldAlert(ID_1)!!
        val riskShown = pathAlert(path)!!
        manager.cancel(moved, FileAlerts.ID)
        manager.cancel(risky, FileAlerts.ID)
        send(slow, heldShown.contentIntent)
        send(slow, riskShown.actions.single().actionIntent)
        lag = false

        assertEquals(Published.POSTED, slow.publish(null, held()))
        assertEquals(Published.POSTED, slow.publish(risk(path), null))
        assertEquals(1, notifies(moved))
        assertEquals(1, notifies(risky))
    }

    /**
     * Review I-3: a waiting alert stands only for the content it was posted for. A second known-malware file at the
     * same path, whose move fails too, is posted although the first one's alert was seen.
     */
    @Test
    fun new_content_at_the_same_path_is_posted_though_the_old_alert_was_seen() {
        var lag = true
        val slow = FileAlerts(context, lagging { lag })
        val path = "$DOWNLOAD/x.apk"
        val tag by lazy { tagOf(path) }

        assertEquals(Published.NOTHING, slow.publish(notMoved(path), null))
        val first = pathAlert(path)!!
        manager.cancel(tag, FileAlerts.ID)
        send(slow, first.deleteIntent)

        val second = fileRow(path, FileVerdict.KNOWN_MALWARE, sha = SHA_B, moveFailure = MoveFailure.NO_SPACE)
        assertEquals(Published.NOTHING, slow.publish(second, null))
        assertEquals(2, notifies(tag))
        lag = false
        assertEquals(Published.POSTED, slow.publish(second, null))
        assertEquals(2, notifies(tag))
    }

    /**
     * Review N4: the same content whose move failed for another reason is alerted again,
     * with the new reason, though the first alert was seen.
     */
    @Test
    fun a_new_move_failure_reason_is_posted_with_its_text() {
        var lag = true
        val slow = FileAlerts(context, lagging { lag })
        val path = "$DOWNLOAD/x.apk"
        val tag by lazy { tagOf(path) }
        assertEquals(Published.NOTHING, slow.publish(notMoved(path, MoveFailure.NO_SPACE), null))
        val first = pathAlert(path)!!
        send(slow, first.deleteIntent)

        assertEquals(Published.NOTHING, slow.publish(notMoved(path, MoveFailure.NO_PERMISSION), null))

        assertEquals(2, notifies(tag))
        val reason = context.getString(FileAlerts.moveFailureText(MoveFailure.NO_PERMISSION))
        assertTrue(pathAlert(path)!!.texts(), reason in pathAlert(path)!!.texts())
        lag = false
        assertEquals(Published.POSTED, slow.publish(notMoved(path, MoveFailure.NO_PERMISSION), null))
        assertEquals(2, notifies(tag))
    }

    /** Review I-3: a risk alert still shown for the old content does not stand for new content at its path. */
    @Test
    fun a_live_alert_for_old_content_does_not_confirm_new_content() {
        var lag = true
        val slow = FileAlerts(context, lagging { lag })
        val path = "$DOWNLOAD/r.pdf"
        val tag by lazy { tagOf(path) }

        assertEquals(Published.NOTHING, slow.publish(risk(path), null))
        lag = false

        assertEquals(Published.POSTED, slow.publish(fileRow(path, FileVerdict.RISK, sha = SHA_B), null))
        assertEquals(2, notifies(tag))
    }

    /**
     * Review m8: a «seen» that races a cancel never writes back to disk an entry the cancel removed (read back after a
     * restart, it would settle an alert never shown).
     */
    @Test
    fun a_seen_racing_a_cancel_leaves_nothing_on_disk() {
        val slow = FileAlerts(context, lagging { true })
        val path = "$DOWNLOAD/n.apk"
        val disk = context.getSharedPreferences("file_alerts_pending", Context.MODE_PRIVATE)
        repeat(RACES) {
            slow.publish(notMoved(path), null)
            val tag = tagOf(path)
            val (_, token) = FileIntents.seenOf(shadowOf(pathAlert(path)!!.deleteIntent).savedIntent)!!
            val running = CountDownLatch(1)
            val done = AtomicBoolean(false)
            val seer =
                Thread {
                    slow.seen(tag, token)
                    running.countDown()
                    while (!done.get()) slow.seen(tag, token)
                }
            seer.start()
            running.await()
            slow.cancelFile(path)
            done.set(true)
            seer.join()
            assertFalse("round $it", disk.contains(tag))
        }
    }

    /** I-2: «seen» needs the token of the alert posted: a forged or old one settles nothing. */
    @Test
    fun a_seen_with_another_token_does_not_settle_the_alert() {
        val slow = FileAlerts(context, lagging { true })
        val path = "$DOWNLOAD/n.apk"
        val tag by lazy { tagOf(path) }
        assertEquals(Published.NOTHING, slow.publish(notMoved(path), null))
        manager.cancel(tag, FileAlerts.ID)

        slow.seen(tag, "NOT_MOVED:00000000-0000-0000-0000-000000000000")
        slow.seen(AppAlertTags.newId(), "NOT_MOVED:x")

        assertEquals(Published.NOTHING, slow.publish(notMoved(path), null))
        assertEquals(2, notifies(tag))
    }

    /**
     * I-2: off the queue's path, the alert is looked for again a moment after `notify`. Listed then, a later tap that
     * removed it (no intent reaches the app) does not make the next publish post it again.
     */
    @Test
    fun an_alert_listed_a_moment_later_is_confirmed_off_the_scan_path() =
        runTest {
            var lag = true
            val slow = FileAlerts(context, lagging { lag }, backgroundScope)
            val path = "$DOWNLOAD/n.apk"
            val tag by lazy { tagOf(path) }

            assertEquals(Published.NOTHING, slow.publish(notMoved(path), null))
            lag = false
            advanceTimeBy(5_000)
            manager.cancel(tag, FileAlerts.ID)

            assertEquals(Published.POSTED, slow.publish(notMoved(path), null))
            assertEquals(1, notifies(tag))
        }

    /** I-2: an alert updated in place never sounds again. */
    @Test
    fun row_and_held_alerts_alert_only_once() {
        alerts.publish(notMoved("$DOWNLOAD/n.apk"), null)
        alerts.publish(risk("$DOWNLOAD/r.pdf"), null)
        alerts.publish(null, held())

        for (n in listOf(pathAlert("$DOWNLOAD/n.apk")!!, pathAlert("$DOWNLOAD/r.pdf")!!, heldAlert(ID_1)!!)) {
            assertTrue(n.flags and Notification.FLAG_ONLY_ALERT_ONCE != 0)
        }
    }

    /**
     * M-7: the alerts waiting for the system's list outlive the process. After a restart an alert still shown is
     * confirmed without posting it again.
     */
    @Test
    fun after_a_restart_a_waiting_alert_still_shown_is_not_posted_again() {
        val path = "$DOWNLOAD/n.apk"
        val tag by lazy { tagOf(path) }
        assertEquals(Published.NOTHING, FileAlerts(context, lagging { true }).publish(notMoved(path), null))

        val restarted = FileAlerts(context, port)
        assertEquals(Published.POSTED, restarted.publish(notMoved(path), null))
        assertEquals(1, notifies(tag))
    }

    /**
     * M-7: after a restart, a waiting alert that is no longer shown (swiped away or dropped, it cannot be told) is
     * posted again at most once, silently.
     */
    @Test
    fun after_a_restart_a_waiting_alert_gone_is_posted_again_once_and_silently() {
        val path = "$DOWNLOAD/n.apk"
        val tag by lazy { tagOf(path) }
        assertEquals(Published.NOTHING, FileAlerts(context, lagging { true }).publish(notMoved(path), null))
        manager.cancel(tag, FileAlerts.ID)

        val restarted = FileAlerts(context, port)
        assertEquals(Published.POSTED, restarted.publish(notMoved(path), null))

        assertEquals(2, notifies(tag))
        val again = pathAlert(path)!!
        assertNotNull(again.group)
        assertEquals(Notification.GROUP_ALERT_SUMMARY, again.groupAlertBehavior)
    }

    /** M-7: an alert seen before the process died is not posted again after the restart. */
    @Test
    fun after_a_restart_an_alert_seen_before_is_not_posted_again() {
        val path = "$DOWNLOAD/n.apk"
        val tag by lazy { tagOf(path) }
        val before = FileAlerts(context, lagging { true })
        assertEquals(Published.NOTHING, before.publish(notMoved(path), null))
        val shown = pathAlert(path)!!
        manager.cancel(tag, FileAlerts.ID)
        send(before, shown.deleteIntent)

        assertEquals(Published.POSTED, FileAlerts(context, port).publish(notMoved(path), null))
        assertEquals(1, notifies(tag))
    }

    @Test
    fun sweep_without_permission_marks_nothing() {
        store(risk("$DOWNLOAD/r.pdf"))
        shadowOf(manager).setNotificationsEnabled(false)

        assertEquals(0, runBlocking { sweeper.sweep(SweepReason.APP_START) })
        assertNull(results.rows.value["$DOWNLOAD/r.pdf"]!!.alertedKind)

        shadowOf(manager).setNotificationsEnabled(true)
        assertEquals(1, runBlocking { sweeper.sweep(SweepReason.PERMISSION_GRANTED) })
    }

    /** An alert whose file has no row, or a held file's that is not there, is nobody's. */
    @Test
    fun only_a_file_with_a_row_keeps_its_alert_alive() {
        store(risk("$DOWNLOAD/a.pdf"), risk("$DOWNLOAD/b.pdf"))
        store(held())
        runBlocking { sweeper.sweep(SweepReason.APP_START) }
        runBlocking { results.delete(listOf("$DOWNLOAD/b.pdf")) }

        val live = runBlocking { ledger.liveKeys() }
        assertEquals(setOf(FileAlertLedger.fileKey("$DOWNLOAD/a.pdf"), FileAlerts.quarantineTag(ID_1)), live)
    }

    @Test
    fun sweep_retires_alert_of_deleted_row() {
        val gone = risk("$DOWNLOAD/gone.pdf")
        val cleared = risk("$DOWNLOAD/cleared.pdf")
        store(gone, cleared)
        store(held())
        runBlocking { sweeper.sweep(SweepReason.APP_START) }
        assertNotNull(pathAlert(gone.path))
        assertNotNull(heldAlert(ID_1))

        // The process died after the rows went (a restore, a forgotten file), or a new scan found nothing.
        runBlocking {
            results.delete(listOf(gone.path))
            qdao.delete(ID_1)
            results.upsert(fileRow(cleared.path, FileVerdict.NO_MATCH, mark = "RISK"))
        }
        runBlocking { sweeper.sweep(SweepReason.APP_START) }

        assertNull(pathAlert(gone.path))
        assertNull(heldAlert(ID_1))
        assertNull(pathAlert(cleared.path))
        assertNull(results.rows.value[cleared.path]!!.alertedKind)
    }

    @Test
    fun file_ledger_is_not_swept_while_files_are_off() {
        store(risk("$DOWNLOAD/r.pdf"))
        filesOn = false
        // An alert this ledger owns, without a row: not cancelled while the module is off.
        alerts.publish(risk("$DOWNLOAD/orphan.pdf"), null)

        assertEquals(0, runBlocking { sweeper.sweep(SweepReason.APP_START) })
        assertNull(pathAlert("$DOWNLOAD/r.pdf"))
        assertNotNull(pathAlert("$DOWNLOAD/orphan.pdf"))

        filesOn = true
        assertEquals(1, runBlocking { sweeper.sweep(SweepReason.APP_START) })
        assertNull(pathAlert("$DOWNLOAD/orphan.pdf"))
    }

    @Test
    fun gated_ledger_reads_its_gate_fail_safe() {
        val inner =
            object : AlertLedger {
                var listed = 0

                override suspend fun pending(): List<LedgerEntry> {
                    listed++
                    return emptyList()
                }

                override suspend fun publish(
                    entry: LedgerEntry,
                    quiet: Boolean,
                ) = Published.NOTHING

                override suspend fun mark(
                    key: String,
                    kind: String?,
                ) = Unit

                override suspend fun liveKeys(): Set<String> = emptySet()

                override fun owns(n: StatusBarNotification): String? = null
            }
        val gates = ArrayDeque(listOf<() -> Boolean>({ false }, { error("settings unreadable") }, { true }))
        val gated = GatedLedger(inner) { gates.removeFirst()() }
        val sweep = AlertSweeper(listOf(gated), port) { true }

        repeat(3) { runBlocking { sweep.sweep(SweepReason.APP_START) } }

        assertEquals(1, inner.listed)
    }

    private companion object {
        const val DOWNLOAD = "/storage/emulated/0/Download"
        const val ID_1 = "0b6a1c7e-1111-4c1a-9e7a-000000000001"
        const val ID_2 = "0b6a1c7e-1111-4c1a-9e7a-000000000002"
        const val ID_3 = "0b6a1c7e-1111-4c1a-9e7a-000000000003"
        val SHA_A = "a".repeat(64)
        val SHA_B = "b".repeat(64)
        const val ANDROID_LIMIT = 50
        const val OTHER_ALERTS = 44
        const val FLOOD = 60
        const val RACES = 300
    }
}
