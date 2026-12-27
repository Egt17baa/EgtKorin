// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.net.Uri
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineState
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileNotFoundException
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/**
 * What a move of a picked document leaves to be told: one notice, kept before its provider is asked, until its answer
 * has been on the screen. The screen may close and the process may die at any step.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class MoveNoticesTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val cutter = Cutter()
    private val fs = FakeQuarantineFs(cutter)
    private val dao = FakeQuarantineDao(cutter)
    private val calls = FakeDocumentCalls()
    private val file by lazy { File(tmp.root, "nobackup/notices") }
    private var nextId = 0

    /** What each write of the notices left on the disk; and what happens right after one. */
    private val written = mutableListOf<List<String>>()
    private var afterWrite: () -> Unit = {}

    @After
    fun release() = calls.hang.countDown()

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource.Path): OpenedFile = error("not used")

            override suspend fun hash(file: OpenedFile): FileHash {
                val bytes = checkNotNull(file.temp).readBytes()
                return FileHash(true, sha(bytes), bytes.size.toLong(), null, true, 0, nameRuleRan = true)
            }

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome {
                val nothing = ParsedAnalysis("other", emptyList(), emptyList(), null, emptyList())
                return FileScanOutcome(hash, nothing, null, emptyList(), null)
            }

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
        }

    /** A process: what it keeps in memory is its own. */
    private inner class Process(
        budgetMs: Long = PickedScans.FILE_BUDGET_MS,
        hold: (() -> MoveResult)? = null,
    ) {
        val notices =
            QuarantineNotices(file) {
                written += if (file.exists()) file.readLines().map { it.substringBefore(' ') } else emptyList()
                afterWrite()
            }
        val quarantine =
            Quarantine(
                dir = File(tmp.root, "nobackup/quarantine"),
                dao = dao,
                restored = FakeRestoredFileDao(cutter),
                fs = fs,
                results = FakeFileScanDao(cutter),
                sharedRoots = { listOf(tmp.root) },
                access = StorageAccess { true },
                notices = notices,
                saveAsUnsettled = { false },
                clock = { 1_000L },
                ids = { "id${++nextId}" },
                restoredSuffix = { "restaurado" },
            )
        val scans =
            PickedScans(
                engine,
                ProviderGate(calls, File(tmp.root, "cache/picked")),
                { f, s, h, r, l -> hold?.invoke() ?: quarantine.moveAnswered(f, s, h, r, l) },
                {},
                { true },
                budgetMs,
                notices = notices,
            )

        /** Scanned, and moved with the screen open. */
        suspend fun move(uri: Uri): MoveAnswer {
            scans.scan(listOf(uri))
            return scans.moveTold(uri)
        }

        /** Scanned, and not moved: when it is moved, its provider says that it cannot delete it. */
        suspend fun notMoved(uri: Uri): MoveAnswer {
            scans.scan(listOf(uri))
            calls.deletable = { false }
            return scans.moveTold(uri).also { calls.deletable = { true } }
        }

        /** Scanned, and moved by a screen that closes while its provider is at [step]. */
        suspend fun closing(
            uri: Uri,
            step: () -> Unit,
        ) = runBlocking {
            scans.scan(listOf(uri))
            step()
            val move = async(Dispatchers.Default) { scans.moveTold(uri) }
            assertTrue(calls.entered.tryAcquire(WAIT_S, TimeUnit.SECONDS))
            assertEquals("not said while its provider is asked", told(), told(this@Process))
            move.cancel()
            calls.deleteHangs = false
            calls.openHangs = false
            calls.release()
            withTimeout(WAIT_S * 1_000) { move.join() }
        }
    }

    private fun document(
        n: Int = 1,
        name: String = "a$n.apk",
    ): Uri {
        val uri = Uri.parse("content://provider/document/$n")
        calls.documents[uri] = File(tmp.root, "doc$n").apply { writeText("content $n") }
        val before = calls.named
        calls.named = { if (it == uri) name else before(it) }
        return uri
    }

    /** The names told by [process]: those that may be left, and those not moved. */
    private fun told(process: Process): Pair<List<String>, List<String>> =
        process.notices.read().run { originalMaybeLeft.names to notMoved.names }

    private fun told(
        left: List<String> = emptyList(),
        notMoved: List<String> = emptyList(),
    ) = left to notMoved

    private val left = told(left = listOf("a1.apk"))
    private val notMoved = told(notMoved = listOf("a1.apk"))

    private fun fresh() {
        dao.rows.value = emptyMap()
        file.delete()
        written.clear()
    }

    // --- Each answer, with the screen closed and with it open ---

    private class Case(
        val what: String,
        val told: Pair<List<String>, List<String>>,
        val answered: Boolean = false,
        val failure: Exception? = null,
    )

    @Test
    fun an_answer_that_nobody_saw_leaves_its_one_notice() =
        runBlocking {
            val cases =
                listOf(
                    Case("deleted", told(), answered = true),
                    Case("not answered", left),
                    Case("«there is none»", left, failure = FileNotFoundException("made up")),
                    Case("refused", left, failure = SecurityException("made up")),
                )
            for (case in cases) {
                calls.deleteAnswer = case.answered
                calls.deleteFailure = case.failure
                fresh()
                val closed = Process()
                closed.closing(document()) { calls.deleteHangs = true }
                assertEquals("${case.what}, closed", case.told, told(closed))
                assertEquals("${case.what}, for the next process", case.told, told(Process()))

                fresh()
                val open = Process()
                val answer = open.move(document())
                assertEquals("${case.what}, not seen yet", case.told, told(open))
                answer.notice?.let { open.scans.shown(it) }
                assertEquals("${case.what}, seen", told(), told(Process()))
                assertEquals(case.what, case.told != told(), answer.notice != null)
            }
        }

    /** Its delete is not even asked: the notice says that it may still be there. */
    @Test
    fun a_document_that_changed_after_its_copy_leaves_that_it_may_be_there() =
        runBlocking {
            calls.marked = { now, n -> now.copy(modifiedMs = n.toLong()) }
            val process = Process()
            val answer = process.move(document())
            assertTrue(calls.deletes.isEmpty())
            assertEquals(left, told(Process()))
            assertEquals(NoticeKind.ORIGINAL_MAYBE_LEFT, answer.notice?.kind)
        }

    @Test
    fun a_provider_that_never_answers_leaves_that_the_document_may_be_there() =
        runBlocking {
            val process = Process(budgetMs = 500)
            val uri = document()
            process.scans.scan(listOf(uri))
            calls.deleteHangs = true
            val move = async(Dispatchers.Default) { process.scans.moveTold(uri) }
            assertTrue(calls.entered.tryAcquire(WAIT_S, TimeUnit.SECONDS))
            move.cancel()
            withTimeout(WAIT_S * 1_000) { move.join() }
            assertEquals(left, told(process))
            assertEquals(
                "the copy is held",
                QuarantineState.HELD,
                dao.rows.value
                    .getValue("id1")
                    .state,
            )
        }

    /** The notice kept before the provider is asked is the one that stays: the disk is written once. */
    @Test
    fun a_refused_delete_leaves_the_notice_that_was_there() =
        runBlocking {
            calls.deleteAnswer = false
            Process().move(document())
            assertEquals(listOf(listOf("original-maybe-left")), written)
        }

    // --- The process dies ---

    @Test
    fun a_death_once_the_copy_is_held_leaves_the_notice() =
        runBlocking {
            val uri = document()
            cutter.cutAt = "row HELD"
            assertTrue(runCatching { Process().move(uri) }.exceptionOrNull() is Cut)
            cutter.disarm()
            assertTrue("never asked", calls.deletes.isEmpty())
            assertEquals(left, told(Process()))
            repeat(2) { Process().quarantine.recover() }
            assertEquals("once", left, told(Process()))
        }

    @Test
    fun a_death_before_the_copy_is_held_is_told_once_by_the_recovery() =
        runBlocking {
            for (kept in listOf(false, true)) {
                fresh()
                val uri = document()
                if (kept) afterWrite = { throw Cut("the notice was kept") } else cutter.cutAt = "rename"
                assertTrue("$kept", runCatching { Process().move(uri) }.exceptionOrNull() is Cut)
                cutter.disarm()
                afterWrite = {}
                val row = {
                    dao.rows.value.values
                        .single()
                }
                assertEquals("$kept", QuarantineState.MOVING, row().state)
                assertEquals("$kept", if (kept) left else told(), told(Process()))

                repeat(2) { Process().quarantine.recover() }

                assertEquals("$kept", QuarantineState.HELD, row().state)
                assertEquals("$kept: one notice", left, told(Process()))
                assertTrue("the document is still there", uri in calls.documents)
            }
        }

    /** The recovery that cannot keep it leaves the row for the next one: never held in silence. */
    @Test
    fun a_recovery_that_cannot_keep_the_notice_waits() =
        runBlocking {
            cutter.cutAt = "rename"
            assertTrue(runCatching { Process().move(document()) }.isFailure)
            cutter.disarm()
            assertTrue(File(file, "in the way").mkdirs())
            Process().quarantine.recover()
            assertEquals(
                QuarantineState.MOVING,
                dao.rows.value
                    .getValue("id1")
                    .state,
            )
            assertTrue(file.deleteRecursively())
            Process().quarantine.recover()
            assertEquals(
                QuarantineState.HELD,
                dao.rows.value
                    .getValue("id1")
                    .state,
            )
            assertEquals(left, told(Process()))
        }

    /** A row whose copy is gone holds nothing: neither does its notice say that it does. */
    @Test
    fun a_row_without_its_copy_takes_its_notice_with_it() =
        runBlocking {
            afterWrite = { throw Cut("the notice was kept") }
            assertTrue(runCatching { Process().move(document()) }.isFailure)
            afterWrite = {}
            assertTrue(File(tmp.root, "nobackup/quarantine/id1.q").delete())
            Process().quarantine.recover()
            assertTrue(dao.rows.value.isEmpty())
            assertEquals(told(), told(Process()))
        }

    /** There is nothing to hold nor to tell: notices that cannot be read never keep such a row for ever. */
    @Test
    fun a_row_without_its_copy_goes_though_the_notices_cannot_be_read() =
        runBlocking {
            cutter.cutAt = "rename"
            assertTrue(runCatching { Process().move(document()) }.isFailure)
            cutter.disarm()
            assertTrue(File(tmp.root, "nobackup/quarantine/id1.q").delete())
            assertTrue(File(file, "in the way").mkdirs())
            Process().quarantine.recover()
            assertTrue(dao.rows.value.isEmpty())
        }

    @Test
    fun without_the_notice_kept_the_provider_is_never_asked() =
        runBlocking {
            assertTrue(File(file, "in the way").mkdirs())
            val uri = document()
            val answer = Process().move(uri)
            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), answer.result)
            assertTrue("never asked", calls.deletes.isEmpty())
            assertTrue(uri in calls.documents)
            assertTrue("nothing is held", dao.rows.value.isEmpty())
            val copies = File(tmp.root, "nobackup/quarantine").listFiles().orEmpty()
            assertTrue("${copies.toList()}", copies.isEmpty())
        }

    // --- Before the copy is held ---

    @Test
    fun a_screen_that_closes_before_the_copy_is_held_leaves_that_it_was_not_moved() =
        runBlocking {
            val reading = Process()
            reading.closing(document()) { calls.openHangs = true }
            assertEquals("while the document was read", notMoved, told(reading))
            assertTrue(dao.rows.value.isEmpty())

            fresh()
            val tapped = Process()
            val uri = document()
            tapped.scans.scan(listOf(uri))
            async(Dispatchers.Unconfined, CoroutineStart.UNDISPATCHED) {
                coroutineContext.cancel()
                tapped.scans.moveTold(uri)
            }.join()
            assertEquals("right after the tap", notMoved, told(tapped))
            assertTrue("never asked", calls.deletes.isEmpty())
        }

    /** The quarantine is busy with another file, and the screen closes while this one waits for its turn. */
    @Test
    fun a_screen_that_closes_in_the_wait_for_the_quarantine_leaves_that_it_was_not_moved() =
        runBlocking {
            val process = Process()
            val other = document(2)
            val uri = document(1)
            process.scans.scan(listOf(uri))
            cutter.pauseAt = "row MOVING"
            cutter.pauseMs = 1_500
            // One quarantine for both, as in the app.
            val shared =
                PickedScans(
                    engine,
                    ProviderGate(calls, File(tmp.root, "cache/second")),
                    process.quarantine::moveAnswered,
                    {},
                    { true },
                    notices = process.notices,
                )
            shared.scan(listOf(other))
            val first = async(Dispatchers.Default) { shared.moveTold(other) }
            withTimeout(WAIT_S * 1_000) { cutter.paused.await() }
            val opens = calls.opens.size
            val waiting = async(Dispatchers.Default) { process.scans.moveTold(uri) }
            while (calls.opens.size == opens) Thread.sleep(5)
            Thread.sleep(300)
            waiting.cancel()
            waiting.join()
            assertTrue(first.await().result is MoveResult.Moved)
            assertEquals(notMoved, told(process))
            assertTrue(uri in calls.documents)
        }

    @Test
    fun what_was_not_moved_is_kept_until_it_is_seen() =
        runBlocking {
            for (why in listOf("not deletable", "changed", "a call left inside")) {
                fresh()
                val process = Process()
                val uri = document()
                process.scans.scan(listOf(uri))
                when (why) {
                    "changed" -> calls.documents.getValue(uri).writeText("something else")
                    "not deletable" -> calls.deletable = { false }
                    else -> calls.inside += uri
                }
                val answer = process.scans.moveTold(uri)
                calls.deletable = { true }
                calls.inside.clear()
                assertEquals(why, why == "changed", answer.result == MoveResult.Changed)
                assertEquals(why, notMoved, told(process))
                process.scans.shown(checkNotNull(answer.notice))
                assertEquals(why, told(), told(process))
            }
        }

    /** Nobody knows what a hold that threw left: nothing is said of it. */
    @Test
    fun a_hold_that_throws_is_not_said_to_have_moved_nothing() =
        runBlocking {
            val process = Process(hold = { error("made up") })
            assertEquals(MoveAnswer(null), process.move(document()))
            assertEquals(told(), told(process))
        }

    /** The same with the screen closed meanwhile. */
    @Test
    fun a_hold_that_throws_after_the_screen_closed_says_nothing_either() =
        runBlocking {
            lateinit var screen: Job
            val process =
                Process(hold = {
                    screen.cancel()
                    error("made up")
                })
            val uri = document()
            process.scans.scan(listOf(uri))
            screen = launch(Dispatchers.Default, CoroutineStart.LAZY) { process.scans.moveTold(uri) }
            screen.join()
            assertEquals(told(), told(process))
        }

    @Test
    fun what_no_card_offered_is_not_told() =
        runBlocking {
            calls.deletable = { false }
            val process = Process()
            assertNull(process.move(document()).notice)
            assertEquals(told(), told(process))
        }

    // --- The same document again ---

    @Test
    fun the_same_document_moved_again_takes_its_earlier_notice_away() =
        runBlocking {
            val uri = document()
            for (second in listOf("deleted", "not moved", "left")) {
                fresh()
                document()
                Process().notMoved(uri)
                assertEquals(notMoved, told(Process()))
                calls.deleteAnswer = second == "deleted"
                if (second == "not moved") Process().notMoved(uri) else Process().move(uri)
                val now = mapOf("deleted" to told(), "not moved" to notMoved, "left" to left).getValue(second)
                assertEquals(second, now, told(Process()))
            }
        }

    @Test
    fun a_closed_card_is_forgotten() =
        runBlocking {
            val process = Process()
            val answer = process.notMoved(document())
            process.notices.close(NoticeKind.NOT_MOVED, process.notices.read().notMoved)
            assertEquals(told(), told(process))
            process.scans.shown(checkNotNull(answer.notice))
            process.quarantine.recover()
            assertEquals(told(), told(Process()))
        }

    /** An older answer that comes to the screen late never takes away the notice of a newer move. */
    @Test
    fun an_older_answer_does_not_take_a_newer_notice_away() =
        runBlocking {
            val process = Process()
            val uri = document()
            val older = checkNotNull(process.notMoved(uri).notice)
            val newer = checkNotNull(process.notMoved(uri).notice)
            process.scans.shown(older)
            assertEquals(notMoved, told(process))
            process.scans.shown(newer)
            assertEquals(told(), told(process))
        }

    // --- Past the bound ---

    /** Past the bound a notice is only a number: that number goes down when it goes, or when it is changed. */
    @Test
    fun the_notice_past_the_bound_goes_too() =
        runBlocking {
            for (n in 1..QuarantineNotices.MAX_NAMED) {
                Process().notices.tell(NoticeKind.ORIGINAL_MAYBE_LEFT, "$n.apk", "row $n")
            }
            val process = Process()

            fun counts() = Process().notices.read().run { originalMaybeLeft.count to notMoved.count }
            process.move(document())
            assertEquals("deleted", 100 to 0, counts())

            val refused = process.notMoved(document())
            assertEquals("not moved", 100 to 1, counts())
            process.scans.shown(checkNotNull(refused.notice))
            assertEquals("seen", 100 to 0, counts())

            calls.deleteAnswer = false
            val kept = Process()
            val answer = kept.move(document())
            assertEquals("left", 101 to 0, counts())
            assertEquals(
                "only a number",
                1,
                kept.notices
                    .read()
                    .originalMaybeLeft.more,
            )
            Process().quarantine.recover()
            kept.scans.shown(checkNotNull(answer.notice))
            assertEquals("seen", 100 to 0, counts())
            kept.notices.close(NoticeKind.ORIGINAL_MAYBE_LEFT, kept.notices.read().originalMaybeLeft)
            assertFalse("the card goes, and nothing is kept", file.exists())
        }

    /** One that cannot be taken out of the disk now is not said by this process, and goes with its next write. */
    @Test
    fun a_notice_that_cannot_be_taken_away_is_not_said_again_here() {
        val notices = Process().notices
        notices.tell(NoticeKind.ORIGINAL_MAYBE_LEFT, "a.apk", "id")
        val aside = File(tmp.root, "aside")
        assertTrue(file.renameTo(aside) && File(file, "in the way").mkdirs())
        assertNotNull(runCatching { notices.withdraw(NoticeKind.ORIGINAL_MAYBE_LEFT, "id") }.exceptionOrNull())
        assertTrue(file.deleteRecursively() && aside.renameTo(file))
        assertEquals(0, notices.read().originalMaybeLeft.count)
        notices.tell(NoticeKind.LEFT_BEHIND, "b.apk", "b")
        assertEquals(Notices(leftBehind = notices.read().leftBehind), Process().notices.read())
    }

    private fun sha(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private companion object {
        const val WAIT_S = 10L
    }
}
