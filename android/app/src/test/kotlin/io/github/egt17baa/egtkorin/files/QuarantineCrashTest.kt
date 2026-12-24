// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.ParcelFileDescriptor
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
    }

    private inner class World {
        val cutter = Cutter()
        val fs = FakeQuarantineFs(cutter)
        val dao = FakeQuarantineDao(cutter)
        val shared: File = tmp.newFolder("storage${++rounds}")
        val dir = File(tmp.root, "nobackup$rounds/quarantine")
        val file = File(shared, "Download/a.apk").apply { parentFile!!.mkdirs() }.also { it.writeText(CONTENT) }
        val quarantine = process()

        /** Makes the disk fail too, for as long as the store refuses. */
        var failing: () -> Unit = {}

        fun process() =
            Quarantine(
                dir = dir,
                dao = dao,
                restored = FakeRestoredFileDao(cutter),
                fs = fs,
                results = FakeFileScanDao(cutter),
                sharedRoots = { listOf(shared) },
                clock = { 1L },
                ids = { ID },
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

    /** The recoveries of the process still alive and of the next one. */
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
            assertTrue(at, committed || world.heldWhole() || CONTENT in world.outside())
            if (person != Person.NOTHING) assertEquals(at, now, world.outside())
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

    /** The copy was whole when the store failed: asking again ends that restore, and is not told «not restored». */
    @Test
    fun a_restore_ended_by_the_next_one_is_not_said_to_have_failed() =
        runBlocking {
            val world = World()
            assertTrue(world.move() is MoveResult.Moved)
            assertNull(world.refusing(3, true) { world.quarantine.restore(ID) })
            assertEquals(1, world.quarantine.unfinished())
            assertTrue(runCatching { world.quarantine.restore(ID) }.isFailure)
            assertEquals("once, whole", listOf(CONTENT), world.outside())
            assertNull(world.state())
            assertEquals(0, world.quarantine.unfinished())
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

    @Test
    fun a_cut_restore_is_settled_by_what_its_file_holds() =
        runBlocking {
            for (part in listOf("", CONTENT.take(1), CONTENT.dropLast(1))) {
                val world = World().apply { cutRestore(part) }
                world.recover()
                assertTrue("a beginning goes: $part", world.outside().isEmpty())
                assertTrue(world.heldWhole())
            }
            for (theirs in listOf(EDITED, "$CONTENT and more", CONTENT.dropLast(1) + "!", "x")) {
                val world = World().apply { cutRestore(theirs) }
                world.recover()
                assertEquals("both are kept", listOf(theirs), world.outside())
                assertTrue(world.heldWhole())
            }
            val whole = World().apply { cutRestore(CONTENT) }
            whole.recover()
            assertEquals("finished, not undone", listOf(CONTENT), whole.outside())
            assertFalse(whole.stored.exists())

            val unread = World().apply { cutRestore(CONTENT.take(1)) }
            unread.fs.incomparable += unread.file.path
            unread.recover()
            assertEquals("not readable: it stays", listOf(CONTENT.take(1)), unread.outside())
            assertTrue(unread.heldWhole())
        }

    /** The person writes into the file right after it was looked at: with more bytes, or as many at another time. */
    @Test
    fun a_write_between_the_look_and_the_delete_keeps_the_file() =
        runBlocking {
            val part = CONTENT.take(4)
            for (theirs in listOf("$part and more", "mine")) {
                val world = World().apply { cutRestore(part) }
                world.file.setLastModified(1_000_000L)
                world.fs.afterCompare = { it.writeText(theirs) }
                world.recover()
                assertEquals(listOf(theirs), world.outside())
                assertTrue(world.heldWhole())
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
