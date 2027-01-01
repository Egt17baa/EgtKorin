// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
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
 * The store (Room) refuses each write of a move, a restore and a delete, one by one, once or from then on; then the
 * person does something with the file that is in their folder, or nothing; then the quarantine recovers. There is
 * always a whole copy of the file, nothing of the person is ever deleted, and what was answered was true.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class QuarantineCrashTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val opened = mutableListOf<OpenedFile>()
    private var rounds = 0

    @After
    fun closeAll() = opened.forEach { it.close() }

    /** What the person does with the file in their folder between the failure and the recovery. */
    private enum class Person(
        val act: (File) -> Unit,
    ) {
        NOTHING({}),
        EDITS({ if (it.exists()) it.writeText(EDITED) }),
        ADDS({ if (it.exists()) it.appendText(" and more") }),
        SHORTENS({ if (it.exists()) it.writeText(it.readText().dropLast(1)) }),
        EMPTIES({ if (it.exists()) it.writeText("") }),
    }

    private inner class World {
        val cutter = Cutter()
        val fs = FakeQuarantineFs(cutter)
        val dao = FakeQuarantineDao(cutter)
        val shared: File = tmp.newFolder("storage${++rounds}")
        val dir = File(tmp.root, "nobackup$rounds/quarantine")
        val file = File(shared, "Download/a.apk").apply { parentFile!!.mkdirs() }.also { it.writeText(CONTENT) }
        var quarantine = process()

        /** Makes the disk fail too, for as long as the store refuses. */
        var failing: () -> Unit = {}

        fun process(id: String = ID) =
            Quarantine(
                dir = dir,
                dao = dao,
                restored = FakeRestoredFileDao(cutter),
                fs = fs,
                results = FakeFileScanDao(cutter),
                sharedRoots = { listOf(shared) },
                access = StorageAccess { true },
                notices = notices(),
                saveAsUnsettled = { false },
                clock = { 1L },
                ids = { id },
                restoredSuffix = { "restaurado" },
            )

        suspend fun move(): MoveResult {
            val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
            val open = OpenedFile(pfd, FakeQuarantineFs.identityOf(file), file.name, null).also { opened += it }
            return quarantine.move(
                open,
                FileSource.Path(file),
                sha(CONTENT),
                QuarantineReason.KNOWN_MALWARE,
                emptyList(),
            )
        }

        val stored = File(dir, "$ID.q")

        /** What the files of the person's folder hold. */
        fun outside(): List<String> = file.parentFile!!.listFiles()!!.map { it.readText() }

        fun heldWhole(): Boolean = stored.exists() && stored.readText() == CONTENT

        fun state(): QuarantineState? = dao.rows.value[ID]?.state

        /** The notices, as any process reads them: nothing of them is in memory. */
        fun notices() = QuarantineNotices(File(dir.parentFile, "notices")) {}

        /** What is kept to tell the person that it may be left in the folder. */
        val told get() = notices().read().leftBehind.names

        /** The files that are kept to be told in their place, after a move that did not end. */
        val toldInPlace get() = notices().read().stillInPlace.names
    }

    /** Runs [check] for each write of an operation, refused once or from then on, the disk [failing] or not. */
    private fun eachWrite(
        failing: World.() -> Unit,
        check: suspend (at: String, world: World, person: Person, n: Int, stays: Boolean) -> Unit,
    ) {
        val ways = listOf(false, true).flatMap { stays -> listOf(stays to false, stays to true) }
        for ((stays, fails) in ways) {
            for (person in Person.entries) {
                val refused =
                    generateSequence(1) { it + 1 }.takeWhile { n ->
                        val world = World()
                        world.failing = { if (fails) failing(world) }
                        val at = "write $n, stays $stays, disk fails $fails, $person"
                        runBlocking { check(at, world, person, n, stays) }
                        world.cutter.refusedName != null
                    }
                assertTrue(refused.count() > 1)
            }
        }
    }

    /** The answer of [operation] with its write [n] refused; null: it threw, and nothing was said of the file. */
    private suspend fun <T> World.refusing(
        n: Int,
        stays: Boolean,
        operation: suspend () -> T,
    ): T? {
        failing()
        cutter.refuseWrites(n, stays)
        val answer = runCatching { operation() }.getOrNull()
        cutter.refuseWrites(null)
        fs.deleteFailures.clear()
        fs.createFailures.clear()
        return answer
    }

    /** The recovery of the process still alive, then that of the next one. */
    private suspend fun World.recover() {
        quarantine.recover()
        process().recover()
        val state = state()
        assertTrue("$state", state == null || state == QuarantineState.HELD)
        if (state == QuarantineState.HELD) assertTrue("a held row has its file", stored.exists())
    }

    @Test
    fun a_move_whose_writes_are_refused_loses_nothing() =
        eachWrite({ fs.deleteFailures[file.path] = FsFailure.OTHER }) { at, world, person, n, stays ->
            val answer = world.refusing(n, stays) { world.move() }
            when (answer) {
                is MoveResult.Moved -> assertTrue(at, world.heldWhole() && !world.file.exists())
                is MoveResult.NotMoved, MoveResult.Changed -> assertEquals(at, CONTENT, world.file.readText())
                null -> Unit
            }
            val held = world.heldWhole()
            person.act(world.file)
            val now = world.outside()
            world.recover()
            // Without a held copy the file never left its folder: it is there as the person left it.
            if (held) assertTrue(at, world.heldWhole() || CONTENT in world.outside())
            if (!held || person != Person.NOTHING) assertEquals(at, now, world.outside())
            val inPlace = answer == null && now == listOf(CONTENT)
            // Told when it was seen there, though the person changed it since; never of one that was answered.
            if (inPlace) assertEquals("$at: said in its place", listOf("a.apk"), world.toldInPlace)
            if (answer != null) assertTrue("$at: answered", world.toldInPlace.isEmpty())
        }

    @Test
    fun a_restore_whose_writes_are_refused_loses_nothing() =
        eachWrite({ fs.createFailures[file.path] = FsFailure.OTHER }) { at, world, person, n, stays ->
            assertTrue(world.move() is MoveResult.Moved)
            val answer = world.refusing(n, stays) { world.quarantine.restore(ID) }
            when (answer) {
                is RestoreResult.Restored -> assertEquals(at, CONTENT, File(answer.path).readText())
                is RestoreResult.Kept -> assertTrue(at, world.heldWhole() && world.state() == QuarantineState.HELD)
                RestoreResult.NeedsSaveAs, null -> Unit
            }
            val committed = answer is RestoreResult.Restored
            if (answer is RestoreResult.Kept) assertTrue("$at: nothing half way is left", world.outside().isEmpty())
            person.act(world.file)
            val now = world.outside()
            world.recover()
            assertTrue(at, committed || world.heldWhole())
            assertEquals("$at: nothing outside is touched", now, world.outside())
            val left = !committed && now.isNotEmpty()
            assertEquals("$at: what is left is said", if (left) listOf(world.file.name) else emptyList(), world.told)
        }

    @Test
    fun a_delete_whose_writes_are_refused_says_the_truth() =
        eachWrite({ fs.deleteFailures[stored.path] = FsFailure.OTHER }) { at, world, _, n, stays ->
            assertTrue(world.move() is MoveResult.Moved)
            val answer = world.refusing(n, stays) { world.quarantine.delete(ID) }
            if (answer == true) assertFalse(at, world.stored.exists())
            if (answer == false) assertTrue(at, world.heldWhole() && world.state() == QuarantineState.HELD)
            world.recover()
        }

    /** A move cut before its copy was whole: its row, and the file still in its folder. */
    private suspend fun World.cutMove() {
        cutter.cutAt = "copyToPart"
        try {
            move()
            error("not cut")
        } catch (_: Cut) {
            cutter.disarm()
        }
        assertEquals(QuarantineState.MOVING, state())
    }

    /** The recovery at the start of the process, with no screen, tells it and ends the row; it is said until closed. */
    @Test
    fun a_cut_move_is_told_by_the_next_process_until_the_person_closes_it() =
        runBlocking {
            val world = World().apply { cutMove() }
            world.process().recover()
            assertNull(world.state())
            assertEquals(listOf("a.apk"), world.toldInPlace)
            world.process().recover()
            assertEquals("once", listOf("a.apk"), world.toldInPlace)
            world.notices().close(NoticeKind.STILL_IN_PLACE, world.notices().read().stillInPlace)
            assertTrue(world.toldInPlace.isEmpty())
            assertEquals(listOf(CONTENT), world.outside())
        }

    /** The process dies after the notice was stored and before the row changed: said once, never lost. */
    @Test
    fun a_death_between_the_notice_and_the_row_says_it_once() =
        runBlocking {
            val move = World().apply { cutMove() }
            move.cutter.refuseWrites(1, stays = true)
            move.process().recover()
            assertEquals("told first", listOf("a.apk"), move.toldInPlace)
            assertEquals(QuarantineState.MOVING, move.state())
            move.cutter.refuseWrites(null)
            move.recover()
            assertEquals(listOf("a.apk"), move.toldInPlace)
            assertNull(move.state())

            val restore = World().apply { cutRestore(CONTENT) }
            restore.cutter.refuseWrites(1, stays = true)
            restore.process().recover()
            assertEquals("told first", listOf("a.apk"), restore.told)
            assertEquals(QuarantineState.RESTORING, restore.state())
            // The person deletes it before the row changes: «may have been left» is still what is known.
            assertTrue(restore.file.delete())
            restore.cutter.refuseWrites(null)
            restore.recover()
            assertEquals(listOf("a.apk"), restore.told)
            assertEquals(QuarantineState.HELD, restore.state())
        }

    /** The notice cannot be stored: the row stays as it is, nothing outside is touched, the next one tries again. */
    @Test
    fun a_row_whose_notice_cannot_be_stored_stays_for_the_next_recovery() =
        runBlocking {
            val move = World().apply { cutMove() }
            val restore = World().apply { cutRestore(CONTENT) }
            for ((world, state) in listOf(move to QuarantineState.MOVING, restore to QuarantineState.RESTORING)) {
                val inTheWay = File(world.dir.parentFile, "notices.tmp").apply { mkdirs() }
                val next = world.process()
                next.recover()
                assertEquals(state, world.state())
                assertEquals(1, next.unfinished())
                assertEquals(Notices(), world.notices().read())
                assertEquals(listOf(CONTENT), world.outside())
                assertTrue(inTheWay.delete())
                next.recover()
                assertTrue(world.state() != state)
                assertEquals(listOf("a.apk"), world.told + world.toldInPlace)
            }
        }

    /** Edited, gone, on a card that is out, or moved by the queue meanwhile: it is not said to be in its place. */
    @Test
    fun a_file_that_was_not_seen_in_its_place_is_never_said_to_be_there() =
        runBlocking {
            // The copy was whole when the process died: it is the only one of those bytes, or may be.
            val changes =
                listOf<Pair<QuarantineState, suspend World.() -> Unit>>(
                    QuarantineState.HELD to { file.writeText(EDITED) },
                    QuarantineState.HELD to { assertTrue(file.delete()) },
                    QuarantineState.MOVING to { assertTrue(shared.renameTo(File(tmp.root, "out$rounds"))) },
                )
            for ((state, change) in changes) {
                val world = World().apply { cutMove() }
                world.change()
                world.process().recover()
                assertTrue(world.toldInPlace.isEmpty())
                assertEquals(state, world.state())
                val kept = world.dir.listFiles()!!.single()
                assertEquals(CONTENT, kept.readText())
            }
            val again = World().apply { cutMove() }
            again.quarantine = again.process("id2")
            assertEquals(MoveResult.Moved("id2"), again.move())
            assertEquals("told before it was moved", listOf("a.apk"), again.toldInPlace)
            val states =
                again.dao.rows.value
                    .mapValues { it.value.state }
            assertEquals("held once", mapOf("id2" to QuarantineState.HELD), states)
        }

    /** Two files of one name in two folders are two notices, though told again before their rows changed. */
    @Test
    fun two_files_of_the_same_name_in_two_folders_are_both_said() =
        runBlocking {
            val world = World()
            assertTrue(world.move() is MoveResult.Moved)
            val held = checkNotNull(world.dao.get(ID))
            val folders = listOf("Download", "Documents").map { File(world.shared, it).apply { mkdirs() } }
            repeat(2) {
                for (folder in folders) {
                    val file = File(folder, "a.apk").apply { writeText(CONTENT) }
                    val moving = held.copy(id = "m-$folder".replace('/', '-'), state = QuarantineState.MOVING)
                    world.dao.upsert(moving.copy(storedName = moving.id + ".q", originalDir = folder.path))
                    world.dao.upsert(
                        held.copy(
                            id = "r-$folder".replace('/', '-'),
                            state = QuarantineState.RESTORING,
                            restoreTarget = file.path,
                            restoreDev = 1,
                            restoreIno = 1,
                        ),
                    )
                }
                world.process().recover()
                assertEquals(listOf("a.apk", "a.apk"), world.toldInPlace)
                assertEquals(listOf("a.apk", "a.apk"), world.told)
            }
        }

    /** The recovery could not take the original away: the move is undone, and the file is where it was. */
    @Test
    fun a_move_that_the_recovery_undoes_is_said() =
        runBlocking {
            val world = World()
            assertTrue(world.move() is MoveResult.Moved)
            world.dao.upsert(checkNotNull(world.dao.get(ID)).copy(state = QuarantineState.MOVING))
            world.file.writeText(CONTENT)
            world.fs.deleteFailures[world.file.path] = FsFailure.READ_ONLY
            world.quarantine.recover()
            assertFalse(world.stored.exists())
            assertEquals(listOf("a.apk"), world.toldInPlace)
            assertEquals(listOf(CONTENT), world.outside())
            assertNull(world.state())
        }

    /** The same with a copy that cannot go either: no row is left to finish that move, and it is said all the same. */
    @Test
    fun a_move_undone_whose_copy_stays_is_never_finished_later() =
        runBlocking {
            val world = World()
            assertTrue(world.move() is MoveResult.Moved)
            world.dao.upsert(checkNotNull(world.dao.get(ID)).copy(state = QuarantineState.MOVING))
            world.file.writeText(CONTENT)
            world.fs.deleteFailures[world.file.path] = FsFailure.READ_ONLY
            world.fs.deleteFailures[world.stored.path] = FsFailure.OTHER
            world.quarantine.recover()
            assertNull(world.state())
            world.fs.deleteFailures.clear()
            world.recover()
            assertEquals(listOf("a.apk"), world.toldInPlace)
            assertEquals(listOf(CONTENT), world.outside())
        }

    /** The move threw, and by then the original is not there: «still where it was» is not answered without a look. */
    @Test
    fun a_move_that_threw_is_not_said_to_have_left_a_file_that_is_gone() =
        runBlocking {
            val world = World()
            world.cutter.failAt = "copyToPart"
            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), world.move())
            val gone = World()
            gone.cutter.failAt = "hash"
            gone.fs.afterHash = { gone.file.delete() }
            assertTrue("its copy was whole", gone.move() is MoveResult.Moved)
            assertTrue(gone.heldWhole())
            assertTrue("answered: not said again", world.toldInPlace.isEmpty())
        }

    /** The store refused everything for a while, in the same process: what is asked next starts by settling the row. */
    @Test
    fun what_was_left_half_way_is_settled_by_the_next_thing_asked() =
        runBlocking {
            val world = World()
            assertNull(world.refusing(2, true) { world.move() })
            assertEquals(QuarantineState.MOVING, world.state())
            assertTrue("its file is in the quarantine", world.quarantine.restore(ID) is RestoreResult.Restored)
            assertEquals(listOf(CONTENT), world.outside())

            val cut = World()
            assertTrue(cut.move() is MoveResult.Moved)
            assertNull(cut.refusing(2, true) { cut.quarantine.restore(ID) })
            assertEquals(QuarantineState.RESTORING, cut.state())
            assertTrue(cut.quarantine.restore(ID) is RestoreResult.Restored)
            assertEquals(listOf(CONTENT), cut.outside())
        }

    /** The copy of a restore that was cut is still in the folder: the next one says so, and never writes over it. */
    @Test
    fun a_restore_asked_again_never_overwrites_what_the_first_one_left() =
        runBlocking {
            for (left in listOf(CONTENT, CONTENT.take(4), "", EDITED)) {
                val world = World().apply { cutRestore(left) }
                assertEquals(1, world.quarantine.unfinished())
                val again = File(world.file.parentFile, "a (restaurado).apk")
                assertEquals(RestoreResult.Restored(again.path), world.quarantine.restore(ID))
                assertEquals(left, world.file.readText())
                assertEquals(CONTENT, again.readText())
                assertEquals(listOf("a.apk"), world.told)
                assertNull(world.state())
                assertEquals(0, world.quarantine.unfinished())
            }
        }

    /** «Borrar» after the recovery gave the row back: the file is deleted, and what is outside stays and is said. */
    @Test
    fun a_delete_of_a_file_whose_restore_was_cut_is_done_and_what_it_left_is_said() =
        runBlocking {
            val world = World().apply { cutRestore(CONTENT) }
            assertFalse("half way: it is not held", world.quarantine.delete(ID))
            world.quarantine.recover()
            assertTrue(world.quarantine.delete(ID))
            assertFalse(world.stored.exists())
            assertEquals(listOf(CONTENT), world.outside())
            assertEquals(listOf("a.apk"), world.told)
        }

    /** A delete that the person confirmed says nothing of a restore: what is asked of it is not answered with one. */
    @Test
    fun a_delete_left_half_way_is_never_told_as_a_restore() =
        runBlocking {
            val world = World()
            assertTrue(world.move() is MoveResult.Moved)
            assertNull(world.refusing(2, true) { world.quarantine.delete(ID) })
            assertEquals(QuarantineState.DELETING, world.state())
            assertEquals(RestoreResult.Kept(RestoreResult.Kept.NOT_HELD), world.quarantine.restore(ID))
            assertTrue("nothing left of it", world.outside().isEmpty() && world.state() == null)
        }

    /** A restore cut once its file was created and told apart, with [holds] in it. */
    private suspend fun World.cutRestore(holds: String) {
        assertTrue(move() is MoveResult.Moved)
        file.writeText(holds)
        val created = checkNotNull(FakeQuarantineFs.identityOf(file))
        val row = checkNotNull(dao.get(ID))
        dao.upsert(
            row.copy(
                state = QuarantineState.RESTORING,
                restoreTarget = file.path,
                restoreDev = created.dev,
                restoreIno = created.ino,
            ),
        )
    }

    /** Whole, cut, edited, shortened or empty: a recovery neither finishes the restore nor touches its file. */
    @Test
    fun a_recovery_leaves_the_file_of_a_cut_restore_as_it_is() =
        runBlocking {
            val holds = listOf(CONTENT, "", CONTENT.take(1), CONTENT.dropLast(1), EDITED, "$CONTENT and more", "x")
            for (left in holds) {
                val world = World().apply { cutRestore(left) }
                val next = world.process()
                next.recover()
                assertEquals(QuarantineState.HELD, world.state())
                assertNull(checkNotNull(world.dao.get(ID)).restoreTarget)
                assertEquals(listOf("a.apk"), world.told)
                assertEquals(listOf(left), world.outside())
                assertTrue(world.heldWhole())
            }
        }

    @Test
    fun a_file_that_is_known_not_to_be_there_is_not_said() =
        runBlocking {
            val gone = World().apply { cutRestore(CONTENT) }
            assertTrue(gone.file.delete())
            gone.process().recover()
            assertEquals("nothing to say: nothing to wait for", QuarantineState.HELD, gone.state())
            gone.recover()
            assertTrue(gone.told.isEmpty())

            // A card that is out, or a file that cannot be asked for: not known.
            val out = World().apply { cutRestore(CONTENT) }
            assertTrue(out.shared.renameTo(File(tmp.root, "out")))
            out.recover()
            assertEquals(listOf("a.apk"), out.told)
            val unread = World().apply { cutRestore(CONTENT) }
            unread.fs.unstatable += unread.file.path
            unread.recover()
            assertEquals(listOf("a.apk"), unread.told)
        }

    /** The name was taken by another file and the process died before its own was created: nothing of it is there. */
    @Test
    fun a_file_that_the_restore_never_wrote_is_not_said() =
        runBlocking {
            val world = World().apply { cutRestore(EDITED) }
            world.dao.upsert(checkNotNull(world.dao.get(ID)).copy(restoreDev = null, restoreIno = null))
            world.recover()
            assertEquals(listOf(EDITED), world.outside())
            assertTrue(world.told.isEmpty())
        }

    /** An editor truncates the file to write it again, and the recovery passes right then. */
    @Test
    fun an_editor_that_truncates_and_then_writes_keeps_its_file() =
        runBlocking {
            val world = World().apply { cutRestore(CONTENT) }
            world.file.outputStream().use { editor ->
                world.recover()
                editor.write(EDITED.toByteArray())
            }
            assertEquals(listOf(EDITED), world.outside())
            assertTrue(world.heldWhole())
        }

    /** One step of the restore fails, once: it is not restored, whatever would be read later, and nothing is left. */
    @Test
    fun a_restore_with_a_step_that_failed_is_never_finished() =
        runBlocking {
            for (step in FakeQuarantineFs.Step.entries) {
                val world = World()
                assertTrue(world.move() is MoveResult.Moved)
                world.fs.failsOnce = FakeQuarantineFs.Fails(step, world.file)
                val answer = world.quarantine.restore(ID)
                assertNull("$step was reached", world.fs.failsOnce)
                assertEquals("$step", RestoreResult.Kept(RestoreResult.Kept.OTHER), answer)
                assertEquals("$step", QuarantineState.HELD, world.state())
                assertTrue("$step", world.heldWhole())
                assertTrue("$step: it takes back what it wrote", world.outside().isEmpty())
                assertTrue("$step", world.told.isEmpty())
                assertEquals(RestoreResult.Restored(world.file.path), world.quarantine.restore(ID))
            }
        }

    /** The same, but the person writes into the file, or it cannot be deleted: both are kept, and it is said. */
    @Test
    fun a_failed_restore_leaves_what_the_person_changed_and_says_it() =
        runBlocking {
            val steps = listOf(FakeQuarantineFs.Step.SYNC, FakeQuarantineFs.Step.READ_BACK)
            for (step in steps) {
                for (person in Person.entries) {
                    val world = World()
                    assertTrue(world.move() is MoveResult.Moved)
                    world.fs.failsOnce = FakeQuarantineFs.Fails(step, world.file, person.act)
                    if (person == Person.NOTHING) world.fs.deleteFailures[world.file.path] = FsFailure.OTHER
                    val at = "$step, $person"
                    val answer = world.quarantine.restore(ID)
                    assertEquals(at, RestoreResult.Kept(RestoreResult.Kept.OTHER), answer)
                    val theirs = File(world.shared, "expected").apply { writeText(CONTENT) }.also(person.act)
                    assertEquals(at, listOf(theirs.readText()), world.outside())
                    assertTrue(at, world.heldWhole() && world.state() == QuarantineState.HELD)
                    assertEquals(at, listOf("a.apk"), world.told)
                }
            }
            // Before the call looks at what it left. Shorter with every byte written: nobody knows who cut it.
            val close = FakeQuarantineFs.Step.CLOSE
            val before = listOf(FakeQuarantineFs.Step.WRITE to EDITED, close to EDITED, close to CONTENT.dropLast(1))
            for ((step, theirs) in before + (close to "")) {
                val world = World()
                assertTrue(world.move() is MoveResult.Moved)
                world.fs.failsOnce = FakeQuarantineFs.Fails(step, world.file) { it.writeText(theirs) }
                assertTrue(world.quarantine.restore(ID) is RestoreResult.Kept)
                assertEquals("$step", listOf(theirs), world.outside())
                assertEquals("$step", listOf("a.apk"), world.told)
            }
        }

    /** The commit was stored although it threw: the restore is done, and its file is never taken back. */
    @Test
    fun a_commit_that_threw_once_stored_is_a_restore() =
        runBlocking {
            val world = World()
            assertTrue(world.move() is MoveResult.Moved)
            world.cutter.failAt = "row DELETING"
            assertEquals(RestoreResult.Restored(world.file.path), world.quarantine.restore(ID))
            assertEquals(listOf(CONTENT), world.outside())
            assertNull(world.state())
        }

    /** The person writes into the file while the restore looks at what it left: it stays. */
    @Test
    fun a_write_between_the_look_and_the_delete_keeps_the_file() =
        runBlocking {
            for (theirs in listOf("$CONTENT and more", CONTENT.dropLast(1), CONTENT.dropLast(1) + "!")) {
                val restore = World()
                assertTrue(restore.move() is MoveResult.Moved)
                restore.fs.failsOnce = FakeQuarantineFs.Fails(FakeQuarantineFs.Step.READ_BACK, restore.file)
                restore.fs.afterCompare = { it.writeText(theirs) }
                assertTrue(restore.quarantine.restore(ID) is RestoreResult.Kept)
                assertEquals(listOf(theirs), restore.outside())
                assertTrue(restore.heldWhole())
                assertEquals(listOf("a.apk"), restore.told)
            }
            // The same of an original whose move is finished by the recovery.
            val world = World()
            assertTrue(world.move() is MoveResult.Moved)
            world.dao.upsert(checkNotNull(world.dao.get(ID)).copy(state = QuarantineState.MOVING))
            world.file.writeText(CONTENT)
            world.fs.afterHash = { if (it == world.file) it.writeText(EDITED) }
            world.recover()
            assertEquals(listOf(EDITED), world.outside())
            assertTrue(world.heldWhole())
        }

    private companion object {
        const val ID = "id1"
        const val CONTENT = "the whole of the file of a person"
        const val EDITED = "what the person wrote since then"

        fun sha(s: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(s.toByteArray())
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
