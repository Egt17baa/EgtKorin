// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.OsConstants
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.MoveFailure
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineOrigin
import io.github.egt17baa.egtkorin.data.QuarantineReason
import io.github.egt17baa.egtkorin.data.QuarantineState
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileInputStream
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.security.MessageDigest

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
@Suppress("LargeClass") // One test per rule of the quarantine (spec Plan 5b §5.6), kept together with their fakes.
class QuarantineTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var cutter: Cutter
    private lateinit var fs: FakeQuarantineFs
    private lateinit var dao: FakeQuarantineDao
    private lateinit var restored: FakeRestoredFileDao
    private lateinit var results: FakeFileScanDao
    private lateinit var shared: File
    private lateinit var qdir: File

    /** The volumes of now, and the access to all files. */
    private var roots: () -> List<File> = { listOf(shared) }
    private var granted: () -> Boolean = { true }

    /** The paths whose every look fails in the general check, beside the one that fails in its turn. */
    private var lies: (File) -> Boolean = { false }
    private var nextId = 0
    private var round = 0
    private val opened = mutableListOf<OpenedFile>()

    @Before
    fun setUp() = fresh()

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    /** A new world: empty shared storage, quarantine folder and tables. */
    private fun fresh() {
        round++
        cutter = Cutter()
        fs = FakeQuarantineFs(cutter)
        dao = FakeQuarantineDao(cutter)
        restored = FakeRestoredFileDao(cutter)
        results = FakeFileScanDao(cutter)
        shared = tmp.newFolder("storage$round")
        qdir = File(tmp.root, "nobackup$round/quarantine")
        fs.own = qdir
        roots = { listOf(shared) }
        granted = { true }
        lies = { false }
    }

    private fun quarantine(
        files: QuarantineFs = fs,
        onRestored: (String) -> Unit = {},
        onMoveEnded: () -> Unit = {},
        index: (String) -> Unit = {},
        mayLook: (String) -> Boolean = { true },
    ) = Quarantine(
        dir = qdir,
        dao = dao,
        restored = restored,
        fs = files,
        results = results,
        sharedRoots = { roots() },
        access = StorageAccess { granted() },
        notices = notices(),
        saveAsUnsettled = { false },
        clock = { NOW },
        ids = { "id${++nextId}" },
        restoredSuffix = { "restaurado" },
        onRestored = onRestored,
        onMoveEnded = onMoveEnded,
        index = index,
        mayLook = mayLook,
    )

    private fun file(
        rel: String,
        content: String = CONTENT,
    ): File = File(shared, rel).apply { parentFile!!.mkdirs() }.also { it.writeText(content) }

    private fun open(
        f: File,
        name: String = f.name,
    ): OpenedFile =
        OpenedFile(
            ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY),
            FakeQuarantineFs.identityOf(f),
            name,
            null,
        ).also { opened += it }

    private suspend fun movePath(
        f: File,
        sha: String = sha(f.readText()),
        reason: QuarantineReason = QuarantineReason.KNOWN_MALWARE,
        findings: List<FileFinding> = emptyList(),
        q: Quarantine = quarantine(),
    ): MoveResult = q.move(open(f), FileSource.Path(f), sha, reason, findings)

    /**
     * A picked document as `PickedScans` hands it over: its private copy ([OpenedFile.temp], as `ProviderGate.stage`
     * makes it) outside shared storage; the provider's document is never read nor deleted by the quarantine.
     */
    private suspend fun movePicked(q: Quarantine = quarantine()): Pair<MoveResult, Uri> {
        val bytes = File(tmp.root, "staged$round").apply { writeText(CONTENT) }
        val uri = Uri.parse("content://provider/document/$round")
        val staged =
            OpenedFile(
                ParcelFileDescriptor.open(bytes, ParcelFileDescriptor.MODE_READ_ONLY),
                null,
                "evil.apk",
                bytes,
            ).also { opened += it }
        val result = q.move(staged, FileSource.Picked(uri), sha(CONTENT), QuarantineReason.KNOWN_MALWARE, emptyList())
        return result to uri
    }

    private fun providers() = ForeignProviders(ApplicationProvider.getApplicationContext<Context>().contentResolver)

    /** What is kept to be told, as any process reads it. */
    private fun notices() = QuarantineNotices(File(tmp.root, "nobackup$round/notices")) {}

    private fun rows(): Collection<QuarantineEntity> = dao.rows.value.values

    private fun qFiles(): List<File> = qdir.listFiles()?.toList().orEmpty()

    private fun stored(row: QuarantineEntity) = File(qdir, row.storedName)

    private fun assertNothingInQuarantine() {
        assertTrue("rows: ${rows()}", rows().isEmpty())
        assertTrue("files: ${qFiles()}", qFiles().isEmpty())
    }

    /** After recovery: only HELD rows, each with its `.q`, no `.part`, no `.q` without a row. */
    private fun assertSettled() {
        assertTrue("rows: ${rows()}", rows().all { it.state == QuarantineState.HELD })
        assertTrue("parts: ${qFiles()}", qFiles().none { it.name.endsWith(".part") })
        assertEquals(rows().map { it.storedName }.toSet(), qFiles().map { it.name }.toSet())
    }

    private fun copiesInQuarantine(): Int = rows().count { stored(it).exists() && stored(it).readText() == CONTENT }

    // --- Moving ---

    @Test
    fun `move_path_cut_after_each_step_recovers - exactly one copy, the original or the q`() =
        runBlocking {
            var n = 1
            while (true) {
                fresh()
                val f = file("Download/evil.apk")
                cutter.cutAfter = n
                val done =
                    try {
                        assertTrue(movePath(f) is MoveResult.Moved)
                        true
                    } catch (_: Cut) {
                        false
                    }
                cutter.disarm()
                val wasMoving = rows().any { it.state == QuarantineState.MOVING }
                val next = quarantine()
                next.recover()
                assertSettled()
                val atPath = if (f.exists() && f.readText() == CONTENT) 1 else 0
                val told = if (wasMoving && atPath == 1) listOf(f.name) else emptyList()
                assertEquals("cut after step $n: said in its place", told, notices().read().stillInPlace.names)
                assertEquals("cut after step $n (${cutter.steps.getOrNull(n - 1)})", 1, atPath + copiesInQuarantine())
                if (done) break
                n++
            }
            assertTrue("steps: $n", n > 6)
        }

    @Test
    fun `move_picked_cut_after_each_step_recovers - at most one copy, never a pending row`() =
        runBlocking {
            var n = 1
            while (true) {
                fresh()
                cutter.cutAfter = n
                val done =
                    try {
                        assertTrue(movePicked().first is MoveResult.Moved)
                        true
                    } catch (_: Cut) {
                        false
                    }
                cutter.disarm()
                quarantine().recover()
                assertSettled()
                // The document stays with its provider until PickedScans asks it to delete it: one copy at most here.
                assertTrue("cut after step $n", copiesInQuarantine() <= 1)
                if (done) {
                    assertEquals(1, copiesInQuarantine())
                    break
                }
                n++
            }
            assertTrue("steps: $n", n > 4)
        }

    @Test
    fun `copy_hash_mismatch_is_changed_not_moved`() =
        runBlocking {
            val f = file("Download/evil.apk")
            assertEquals(MoveResult.Changed, movePath(f, sha = sha("what was analysed")))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()
        }

    @Test
    fun `original_replaced_after_analysis_is_changed_not_deleted`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val opened = open(f)
            val sha = sha(CONTENT)
            check(f.delete())
            f.writeText("a new file under the same name")
            val r = quarantine().move(opened, FileSource.Path(f), sha, QuarantineReason.KNOWN_MALWARE, emptyList())
            assertEquals(MoveResult.Changed, r)
            assertEquals("a new file under the same name", f.readText())
            assertNothingInQuarantine()
        }

    /** Audit C1: only the original's times changed since it was opened (a `setLastModified` loop): moved. */
    @Test
    fun `original_whose_times_alone_changed_is_moved`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val opened = open(f)
            check(f.setLastModified(f.lastModified() - 3_600_000L))
            val q = quarantine()
            val r = q.move(opened, FileSource.Path(f), sha(CONTENT), QuarantineReason.KNOWN_MALWARE, emptyList())
            assertTrue("$r", r is MoveResult.Moved)
            assertFalse(f.exists())
            assertEquals(1, copiesInQuarantine())
        }

    /** Audit C1, control: the same file rewritten in place after the copy (other bytes, same size) is not deleted. */
    @Test
    fun `original_rewritten_in_place_after_the_copy_is_changed_not_deleted`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val opened = open(f)
            val other = CONTENT.reversed()
            fs.beforeIdentity = {
                if (it == f && f.readText() != other) {
                    f.writeText(other)
                    check(f.setLastModified(f.lastModified() - 3_600_000L))
                }
            }
            val q = quarantine()
            val r = q.move(opened, FileSource.Path(f), sha(CONTENT), QuarantineReason.KNOWN_MALWARE, emptyList())
            assertEquals(MoveResult.Changed, r)
            assertEquals(other, f.readText())
            assertNothingInQuarantine()
        }

    @Test
    fun `disk_full_during_copy_keeps_original_and_reports_no_space`() =
        runBlocking {
            val f = file("Download/evil.apk")
            fs.free = CONTENT.length + SPACE_MARGIN - 1
            assertEquals(MoveResult.NotMoved(MoveFailure.NO_SPACE), movePath(f))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()

            fs.free = Long.MAX_VALUE
            fs.copyFailure = FsFailure.NO_SPACE
            assertEquals(MoveResult.NotMoved(MoveFailure.NO_SPACE), movePath(f))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine() // review point 4: no `.part` left behind
        }

    @Test
    fun `sd_read_only_reports_sd_card - and a refused delete reports the permission`() =
        runBlocking {
            val f = file("Download/evil.apk")
            fs.deleteFailures[f.path] = FsFailure.READ_ONLY
            assertEquals(MoveResult.NotMoved(MoveFailure.SD_READ_ONLY), movePath(f))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()

            fs.deleteFailures[f.path] = FsFailure.NO_PERMISSION
            assertEquals(MoveResult.NotMoved(MoveFailure.NO_PERMISSION), movePath(f))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()
        }

    /**
     * A delete that throws may have been done: with the original gone, or another file under its name, the copy is the
     * only one left and stays held. Only a path that still names the original gives the copy up.
     */
    @Test
    fun a_delete_that_throws_keeps_the_copy_unless_the_original_is_there() =
        runBlocking {
            val ends: Map<String, (File) -> Unit> =
                mapOf(
                    "gone" to { assertTrue(it.delete()) },
                    "another in its place" to {
                        val other = File(it.path + ".new").apply { writeText("another") }
                        assertTrue(other.renameTo(it))
                    },
                )
            for ((what, end) in ends) {
                val f = file("Download/evil.apk")
                fs.deleteFailsAfter[f.path] = end
                val moved = movePath(f)
                assertTrue("$what: $moved", moved is MoveResult.Moved)
                assertEquals(what, QuarantineState.HELD, rows().single().state)
                assertEquals("$what: the only copy", 1, copiesInQuarantine())
                fresh()
            }

            val f = file("Download/evil.apk")
            fs.deleteFailsAfter[f.path] = {}
            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), movePath(f))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()
        }

    @Test
    fun `a_picked_document_is_held_only_from_its_private_copy`() =
        runBlocking {
            // Another app's descriptor (no private copy) is never read under the quarantine's lock (Task 24 I1).
            val bytes = File(tmp.root, "provider").apply { writeText(CONTENT) }
            val foreign = open(bytes, "evil.apk")
            val uri = Uri.parse("content://provider/document/foreign")
            val reason = QuarantineReason.KNOWN_MALWARE
            val result = quarantine().move(foreign, FileSource.Picked(uri), sha(CONTENT), reason, listOf())
            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), result)
            assertNothingInQuarantine()

            val (held, _) = movePicked()
            assertTrue("held from its copy: $held", held is MoveResult.Moved)
            assertEquals(1, copiesInQuarantine())
        }

    @Test
    fun `stored_name_has_no_original_extension`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            val row = dao.get(id)!!
            assertEquals("$id.q", row.storedName)
            assertEquals("evil.apk", row.originalName)
            assertEquals(f.parent, row.originalDir)
            assertEquals(QuarantineOrigin.PATH, row.origin)
            assertEquals(CONTENT.length.toLong(), row.size)
            assertEquals(sha(CONTENT), row.sha256)
            assertEquals(listOf("$id.q"), qFiles().map { it.name })
            assertFalse(f.exists())
        }

    @Test
    fun `copy_after_hash_reads_from_offset_zero - the descriptor left at the end by a double hash`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val o = open(f)
            val input = FileInputStream(o.pfd.fileDescriptor)
            repeat(2) { check(input.readBytes().size >= 0) } // reads to the end and moves the shared offset there
            assertEquals(CONTENT.length.toLong(), input.channel.position())
            val r = quarantine().move(o, FileSource.Path(f), sha(CONTENT), QuarantineReason.KNOWN_MALWARE, emptyList())
            val id = (r as MoveResult.Moved).id
            assertEquals(CONTENT, stored(dao.get(id)!!).readText())
        }

    @Test
    fun `usage_counts_files_and_bytes`() =
        runBlocking {
            val q = quarantine()
            assertEquals(QuarantineUsage.EMPTY, q.usage.first())
            movePath(file("Download/a.apk", "aaaa"), q = q)
            movePath(file("Download/b.zip", "bbbbbbbbbb"), q = q)
            assertEquals(QuarantineUsage(2, 14), q.usage.first())
        }

    // --- Restoring ---

    @Test
    fun `restore_recreates_missing_folder`() =
        runBlocking {
            val f = file("Download/Sub/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            check(f.parentFile!!.delete())
            assertEquals(RestoreResult.Restored(f.path), quarantine().restore(id))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()
        }

    @Test
    fun `restore_name_taken_uses_restaurado_then_2`() =
        runBlocking {
            val f = file("Download/name.ext")
            val id = (movePath(f) as MoveResult.Moved).id
            file("Download/name.ext", "x")
            file("Download/name (restaurado).ext", "y")
            val r = quarantine().restore(id)
            val target = File(f.parentFile, "name (restaurado 2).ext")
            assertEquals(RestoreResult.Restored(target.path), r)
            assertEquals(CONTENT, target.readText())
            assertEquals("x", f.readText())
            assertEquals("y", File(f.parentFile, "name (restaurado).ext").readText())
        }

    @Test
    fun `restore_never_overwrites_when_name_appears_meanwhile`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            fs.beforeCreate = { if (it.name == "evil.apk") it.writeText("foreign") }
            val r = quarantine().restore(id)
            val target = File(f.parentFile, "evil (restaurado).apk")
            assertEquals(RestoreResult.Restored(target.path), r)
            assertEquals("foreign", f.readText())
            assertEquals(CONTENT, target.readText())
        }

    @Test
    fun `restore_all_names_taken_keeps_it_in_quarantine`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            fs.beforeCreate = { it.writeText("foreign") }
            assertEquals(RestoreResult.Kept(RestoreResult.Kept.NAMES_EXHAUSTED), quarantine().restore(id))
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertEquals(CONTENT, stored(dao.get(id)!!).readText())
            assertTrue(f.parentFile!!.listFiles()!!.all { it.readText() == "foreign" })
        }

    @Test
    fun `restore_cut_after_each_step_recovers - restored whole, or held and what it left is told`() =
        runBlocking {
            var n = 1
            while (true) {
                fresh()
                val f = file("Download/evil.apk")
                val id = (movePath(f) as MoveResult.Moved).id
                val before = cutter.count
                cutter.cutAfter = before + n
                val done =
                    try {
                        assertEquals(RestoreResult.Restored(f.path), quarantine().restore(id))
                        true
                    } catch (_: Cut) {
                        false
                    }
                cutter.disarm()
                val left = f.parentFile!!.listFiles()!!.associate { it.name to it.readText() }
                val next = quarantine()
                next.recover()
                assertSettled()
                val at = "cut after restore step $n: $left"
                val now = f.parentFile!!.listFiles()!!.associate { it.name to it.readText() }
                assertEquals("$at: a recovery touches nothing outside", left, now)
                assertTrue(at, left.values.all { it == CONTENT || it.isEmpty() })
                if (copiesInQuarantine() == 0) {
                    assertEquals(at, mapOf(f.name to CONTENT), now)
                    assertNotNull(at, restored.get(f.path))
                    assertNotNull(at, results.get(f.path))
                    assertEquals(at, 0, notices().read().leftBehind.count)
                } else {
                    assertEquals(at, left.keys.toList(), notices().read().leftBehind.names)
                }
                if (done) break
                n++
            }
            assertTrue("steps: $n", n > 6)
        }

    @Test
    fun `restore_cut_before_create_never_deletes_a_foreign_file`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            cutter.cutAt = "row RESTORING"
            try {
                quarantine().restore(id)
                error("not cut")
            } catch (_: Cut) {
                cutter.disarm()
            }
            assertEquals(f.path, dao.get(id)!!.restoreTarget)
            f.writeText("another writer took the name")
            quarantine().recover()
            assertEquals("another writer took the name", f.readText())
            val row = dao.get(id)!!
            assertEquals(QuarantineState.HELD, row.state)
            assertNull(row.restoreTarget)
            assertEquals(CONTENT, stored(row).readText())
        }

    @Test
    fun `restore_cut_after_create_leaves_only_an_empty_file`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            cutter.cutAt = "createExclusive"
            try {
                quarantine().restore(id)
                error("not cut")
            } catch (_: Cut) {
                cutter.disarm()
            }
            quarantine().recover()
            assertEquals(listOf(f.name), notices().read().leftBehind.names)
            assertTrue(f.exists())
            assertEquals(0L, f.length())
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertEquals(CONTENT, stored(dao.get(id)!!).readText())
            // The next restore never overwrites that empty file: it takes another name.
            val next = File(f.parentFile, "evil (restaurado).apk")
            assertEquals(RestoreResult.Restored(next.path), quarantine().restore(id))
            assertEquals(0L, f.length())
            assertEquals(CONTENT, next.readText())
        }

    @Test
    fun `restore_rejects_slash_dot_dotdot_and_outside_shared_storage`() =
        runBlocking {
            val outside = tmp.newFolder("outside")
            Files.createSymbolicLink(File(shared, "link").toPath(), outside.toPath())
            val download = File(shared, "Download").apply { mkdirs() }
            val cases =
                listOf(
                    "a/b" to download.path,
                    "." to download.path,
                    ".." to download.path,
                    "" to download.path,
                    "a\u0000b" to download.path,
                    "evil.apk" to outside.path,
                    "evil.apk" to "${shared.path}/../outside",
                    "evil.apk" to File(shared, "link").path,
                    "evil.apk" to "Download",
                )
            for ((name, dir) in cases) {
                val row = held(name, dir)
                val r = quarantine().restore(row.id)
                assertEquals("$name in $dir", RestoreResult.Kept(RestoreResult.Kept.FOLDER_UNAVAILABLE), r)
                assertEquals(QuarantineState.HELD, dao.get(row.id)!!.state)
                assertEquals(CONTENT, stored(row).readText())
            }
            assertTrue(outside.listFiles()!!.isEmpty())
            assertTrue(download.listFiles()!!.isEmpty())
            assertTrue(restored.rows.isEmpty())
        }

    @Test
    fun `unavailable_folder_keeps_in_quarantine_with_reason`() =
        runBlocking {
            val f = file("Card/Sub/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            check(f.parentFile!!.delete())
            fs.unmakeable += f.parent!!
            assertEquals(RestoreResult.Kept(RestoreResult.Kept.FOLDER_UNAVAILABLE), quarantine().restore(id))
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertEquals(CONTENT, stored(dao.get(id)!!).readText())

            fs.unmakeable.clear()
            fs.createFailures[f.path] = FsFailure.NO_PERMISSION
            assertEquals(RestoreResult.Kept(RestoreResult.Kept.NO_PERMISSION), quarantine().restore(id))
            val row = dao.get(id)!!
            assertEquals(QuarantineState.HELD, row.state)
            assertNull(row.restoreTarget)
            assertEquals(CONTENT, stored(row).readText())
            assertFalse(f.exists())
        }

    @Test
    fun `restore_with_a_copy_that_no_longer_hashes_keeps_it`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            stored(dao.get(id)!!).writeText("damaged")
            assertEquals(RestoreResult.Kept(RestoreResult.Kept.HASH_MISMATCH), quarantine().restore(id))
            assertFalse(f.exists())
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
        }

    @Test
    fun `restored_match_recorded_in_restored_files`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            assertEquals(RestoreResult.Restored(f.path), quarantine().restore(id))
            val rec = restored.get(f.path)!!
            assertEquals(sha(CONTENT), rec.sha256)
            assertEquals(NOW, rec.restoredMs)
            // AND-P12: bound to the restored file, its whole identity.
            val stamp = FakeQuarantineFs.identityOf(f)!!
            assertEquals(QuarantineReason.KNOWN_MALWARE, rec.reason)
            assertEquals(
                listOf(stamp.dev, stamp.ino, stamp.size, stamp.mtimeNs, stamp.ctimeNs),
                listOf(rec.dev, rec.ino, rec.size, rec.mtimeNs, rec.ctimeNs),
            )
        }

    /**
     * Audit M2 and §4: the result row of a restore never carries a made-up stamp (no `stat`: size and mtime -1) and no
     * identity (the file was just written: it is read again once, never skipped by a stamp taken in its racy window).
     */
    @Test
    fun `restored_row_without_a_stat_has_no_made_up_stamp`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            // The restored file's hash is checked, then its `stat` fails.
            fs.afterHash = { if (it == f) fs.unstatable += f.path }
            assertEquals(RestoreResult.Restored(f.path), quarantine().restore(id))
            val row = results.get(f.path)!!
            assertEquals(-1L, row.size)
            assertEquals(-1L, row.mtimeMs)
            assertNull(row.dev)
            assertNull(row.ctimeNs)
            assertNull(restored.get(f.path)!!.dev)
        }

    /** Android does not show other apps a file written by its path until it indexes it: asked once it is committed. */
    @Test
    fun `a_committed_restore_asks_once_to_be_indexed_and_no_other_does`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            val asked = mutableListOf<String>()
            val index: (String) -> Unit = {
                assertEquals("whole already", CONTENT, File(it).readText())
                assertEquals("committed", QuarantineState.DELETING, runBlocking { dao.get(id) }?.state)
                asked += it
            }
            File(qdir, "$id.q").let { q ->
                q.writeText("other bytes")
                val kept = quarantine(index = index).restore(id)
                assertEquals(RestoreResult.Kept(RestoreResult.Kept.HASH_MISMATCH), kept)
                assertEquals("nothing was restored", emptyList<String>(), asked)
                q.writeText(CONTENT)
            }

            assertEquals(RestoreResult.Restored(f.path), quarantine(index = index).restore(id))

            assertEquals(listOf(f.path), asked)
        }

    /** A process that died right after the commit: the next one finishes the restore, and asks too. */
    @Test
    fun `a_restore_finished_at_start_up_asks_to_be_indexed`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            f.writeText(CONTENT)
            dao.upsert(dao.get(id)!!.copy(state = QuarantineState.DELETING, restoreTarget = f.path))
            val asked = mutableListOf<String>()

            quarantine(index = { asked += it }).recover()

            assertEquals(listOf(f.path), asked)
            assertNull(dao.get(id))
        }

    /** What a cut restore left outside is told, so other apps must show it; nothing left: nothing asked. */
    @Test
    fun `what_a_cut_restore_left_outside_asks_to_be_indexed`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            val cut = dao.get(id)!!.copy(state = QuarantineState.RESTORING, restoreTarget = f.path)
            val asked = mutableListOf<String>()

            dao.upsert(cut)
            quarantine(index = { asked += it }).recover()
            assertEquals("nothing left outside", emptyList<String>(), asked)
            assertEquals(QuarantineState.HELD, dao.get(id)?.state)

            f.writeText("half")
            val left = FakeQuarantineFs.identityOf(f)!!
            dao.upsert(cut.copy(restoreDev = left.dev, restoreIno = left.ino))
            quarantine(index = {
                asked += it
                error("no index")
            }).recover()
            assertEquals(listOf(f.path), asked)
            assertEquals("a failed index changes nothing", QuarantineState.HELD, dao.get(id)?.state)
            assertEquals("half", f.readText())
        }

    /** A delete that the person confirmed restores nothing. */
    @Test
    fun `a_delete_does_not_ask_to_index`() =
        runBlocking {
            val id = (movePath(file("Download/evil.apk")) as MoveResult.Moved).id
            val asked = mutableListOf<String>()
            assertTrue(quarantine(index = { asked += it }).delete(id))
            assertEquals(emptyList<String>(), asked)
        }

    @Test
    fun `an_index_that_fails_changes_nothing`() =
        runBlocking {
            val offers = mutableListOf<String>()
            val failing = quarantine(onRestored = { offers += it }, index = { error("no index") })
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            assertEquals(RestoreResult.Restored(f.path), failing.restore(id))
            assertNull(dao.get(id))

            val again = (movePath(f) as MoveResult.Moved).id
            f.writeText(CONTENT)
            dao.upsert(dao.get(again)!!.copy(state = QuarantineState.DELETING, restoreTarget = f.path))
            failing.recover()
            assertNull(dao.get(again))
            assertEquals(listOf(f.path, f.path), offers)
        }

    /** A restore writes only what it knows, and asks for one read of the file at commit. */
    @Test
    fun `restore_writes_row_with_restored_stamp_and_mark`() =
        runBlocking {
            val match = file("Download/evil.apk")
            val matchId = (movePath(match) as MoveResult.Moved).id
            val findings = listOf(FileFinding("embedded_apk", "word/a.apk"))
            val risk = file("Download/doc.docm", "macro")
            val riskMove = movePath(risk, reason = QuarantineReason.RISK_BY_USER, findings = findings)
            val riskId = (riskMove as MoveResult.Moved).id
            val listed = file("Download/listed.apk", "listed")
            val said = listOf(FileFinding("stalkerware_list_match", null))
            val listedMove = movePath(listed, reason = QuarantineReason.RISK_BY_USER, findings = said)
            quarantine().restore((listedMove as MoveResult.Moved).id)

            val offers = mutableListOf<String>()
            quarantine(onRestored = { offers += it }).restore(matchId)
            quarantine(onRestored = { offers += it }).restore(riskId)
            assertEquals("each restore asks for one read", listOf(match.path, risk.path), offers)

            val m = results.get(match.path)!!
            val stamp = FakeQuarantineFs.identityOf(match)!!
            assertEquals(FileVerdict.KNOWN_MALWARE, m.verdict)
            assertEquals("not analysed: the restore does not know", FileStatus.HASHED, m.status)
            assertEquals(stamp.size, m.size)
            assertEquals(stamp.mtimeMs, m.mtimeMs)
            assertNull("read again once: never skipped by the stamp of a file just written", m.ctimeNs)
            assertEquals(sha(CONTENT), m.sha256)
            assertEquals("no analyzer claimed", FileScanRules.NO_ANALYZER, m.analyzerVersion)
            assertNull("no list claimed", m.hashesListAtUnix)
            assertEquals(0, m.entries)
            assertTrue(FileScanRules.unread(m))
            assertEquals(NOW, m.scannedAtMs)
            assertNull(m.moveFailure)
            assertEquals("NOT_MOVED", m.alertedKind)

            val r = results.get(risk.path)!!
            assertEquals(FileVerdict.RISK, r.verdict)
            assertEquals(findings, r.findings)
            assertEquals(FakeQuarantineFs.identityOf(risk)!!.size, r.size)
            assertEquals("RISK", r.alertedKind)
            assertEquals("told already, as what it was", "STALKERWARE_LIST", results.get(listed.path)!!.alertedKind)
            assertEquals(FileStatus.HASHED, r.status)
            assertNull(r.hashesListAtUnix)
            assertTrue(FileScanRules.unread(r))
        }

    @Test
    fun `picked_restore_needs_save_as`() =
        runBlocking {
            val (result, _) = movePicked()
            val id = (result as MoveResult.Moved).id
            val row = dao.get(id)!!
            assertEquals(QuarantineOrigin.PICKED, row.origin)
            assertNull(row.originalDir)
            assertEquals("evil.apk", row.originalName)

            assertEquals(RestoreResult.NeedsSaveAs, quarantine().restore(id))
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertEquals(CONTENT, stored(row).readText())

            val doc = document()
            assertTrue(quarantine().restoreTo(id, doc) is RestoreResult.Restored)
            assertEquals(CONTENT, fs.documentFiles.getValue(doc).readText())
            assertNothingInQuarantine()
            // §5.6: a document saved where the user chose has no known path: not recorded, not in the shield.
            assertTrue(restored.rows.isEmpty())
            assertTrue(results.rows.value.isEmpty())
        }

    // --- Deleting and recovery ---

    @Test
    fun `delete_cut_recovers - a confirmed delete always ends deleted`() =
        runBlocking {
            var n = 1
            while (true) {
                fresh()
                val id = (movePath(file("Download/evil.apk")) as MoveResult.Moved).id
                cutter.cutAfter = cutter.count + n
                val done =
                    try {
                        assertTrue(quarantine().delete(id))
                        true
                    } catch (_: Cut) {
                        false
                    }
                cutter.disarm()
                quarantine().recover()
                assertNothingInQuarantine()
                if (done) break
                n++
            }
            assertTrue("steps: $n", n >= 3)
        }

    @Test
    fun `delete_of_an_unknown_id_deletes_nothing`() =
        runBlocking {
            val id = (movePath(file("Download/evil.apk")) as MoveResult.Moved).id
            assertFalse(quarantine().delete("nope"))
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertEquals(1, qFiles().size)
        }

    /**
     * Task 16 m6 (carried in Task 19): a process died with a whole copy and the original still there (`MOVING`). In the
     * next process a pass moves the same file before the start-up recovery ran: the move settles the old row first, so
     * the file is held once, never twice (two `HELD` rows and two alerts for one file).
     */
    @Test
    fun `move_settles_a_dead_process_moving_row_first - one held row per file`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            dao.upsert(dao.get(id)!!.copy(state = QuarantineState.MOVING))
            file("Download/evil.apk") // the death came before the original went
            val next = quarantine() // a new process: its start-up recovery has not run yet

            movePath(f, q = next)
            next.recover() // the start-up recovery, late

            assertEquals(1, rows().count { it.state == QuarantineState.HELD })
            assertFalse(f.exists())
            assertSettled()
        }

    @Test
    fun `orphan_part_deleted_on_recover`() =
        runBlocking {
            qdir.mkdirs()
            val orphan = File(qdir, "stray.part").apply { writeText("half") }
            val strayQ = File(qdir, "stray.q").apply { writeText("never deleted without confirmation") }
            assertTrue(quarantine().recover() >= 1)
            assertFalse(orphan.exists())
            assertTrue(strayQ.exists())
        }

    @Test
    fun `recover_keeps_a_copy_that_no_longer_hashes_when_the_original_is_gone`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            val row = dao.get(id)!!
            dao.upsert(row.copy(state = QuarantineState.MOVING))
            stored(row).writeText("damaged")
            quarantine().recover()
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertEquals("damaged", stored(row).readText())
        }

    // --- A move is said to be done only when it is known ---

    /** The card with the shared storage is pulled out. */
    private fun cardOut() = assertTrue(shared.renameTo(File(tmp.root, "out$round")))

    private fun cardIn() = assertTrue(File(tmp.root, "out$round").renameTo(shared))

    /** Every way in which the fake makes a look, a delete or the card fail is over. */
    private fun mend() {
        fs.deleteFailures.clear()
        fs.deleteFailsAfter.clear()
        fs.unstatable.clear()
        fs.unlisted.clear()
        fs.blind = { false }
        fs.absent = { false }
        fs.listed = { _, names -> names }
        fs.folderSync = { null }
        fs.beforeDelete = {}
        fs.beforeIdentity = {}
        roots = { listOf(shared) }
        granted = { true }
    }

    /** The one row waits, its copy is whole and nothing is told. */
    private suspend fun assertWaits(
        what: String,
        q: Quarantine = quarantine(),
    ) {
        assertEquals(what, listOf(QuarantineState.MOVING), rows().map { it.state })
        assertEquals("$what: its copy", 1, copiesInQuarantine())
        assertEquals("$what: unfinished", 1, q.unfinished())
        assertEquals("$what: nothing told", Notices(), notices().read())
    }

    /** The one row is held, with its copy, and nothing is told. */
    private fun assertHeldOnce(what: String) {
        assertEquals(what, listOf(QuarantineState.HELD), rows().map { it.state })
        assertEquals("$what: its copy", 1, copiesInQuarantine())
        assertEquals("$what: nothing told", Notices(), notices().read())
    }

    /** A process died with the copy of [f] whole and [f] still in its place. */
    private suspend fun diedBeforeTheDelete(rel: String = "Download/evil.apk"): File {
        val f = file(rel)
        val id = (movePath(f) as MoveResult.Moved).id
        dao.upsert(dao.get(id)!!.copy(state = QuarantineState.MOVING))
        return file(rel)
    }

    /** Fails if [move] gives any answer: whoever asked then says that it is not known. */
    private suspend fun assertNotKnown(
        what: String,
        move: suspend () -> MoveResult,
    ) {
        val answer = runCatching { move() }
        assertNull("$what: answered", answer.getOrNull())
    }

    /** The delete throws or finds nothing, and the original cannot be seen: not known, so the row waits. */
    @Test
    fun a_move_whose_original_cannot_be_seen_after_the_delete_waits_and_is_finished_later() =
        runBlocking {
            val ways: Map<String, (File) -> Unit> =
                mapOf(
                    "it throws, the card goes out" to { f -> fs.deleteFailsAfter[f.path] = { cardOut() } },
                    "it throws, the file has no identity" to { f ->
                        fs.deleteFailsAfter[f.path] = { fs.unstatable += f.path }
                    },
                    "it throws, no look answers" to { f ->
                        fs.deleteFailsAfter[f.path] = { fs.blind = { it == f } }
                    },
                    "it finds nothing, the card goes out" to { f ->
                        fs.beforeDelete = { if (it == f) cardOut() }
                    },
                )
            for ((what, way) in ways) {
                fresh()
                val f = file("Download/evil.apk")
                way(f)
                val q = quarantine()
                assertNotKnown(what) { movePath(f, q = q) }
                assertWaits(what, q)
                mend()
                if (!shared.exists()) cardIn()
                assertEquals("$what: the original is there", CONTENT, f.readText())
                q.recover()
                assertFalse("$what: the original is deleted", f.exists())
                assertHeldOnce(what)
            }
        }

    /** The same bytes are at the path under another inode, as after the storage service starts again. */
    @Test
    fun a_file_that_is_there_with_another_inode_is_never_said_to_be_moved() =
        runBlocking {
            val f = file("Download/evil.apk")
            fs.deleteFailsAfter[f.path] = {
                val same = File(it.path + ".new").apply { writeText(CONTENT) }
                assertTrue(same.renameTo(it))
            }
            val answer = runCatching { movePath(f) }.getOrNull()
            assertFalse("$answer", answer is MoveResult.Moved)
            assertEquals(CONTENT, f.readText())
            assertTrue("${rows()}", rows().none { it.state == QuarantineState.HELD })
        }

    @Test
    fun a_recovery_with_the_card_out_waits_for_it() =
        runBlocking {
            for (deleted in listOf(false, true)) {
                fresh()
                val f = diedBeforeTheDelete()
                cardOut()
                quarantine().recover()
                assertWaits("the card is out")
                cardIn()
                if (deleted) assertTrue(f.delete())
                quarantine().recover()
                assertFalse(f.exists())
                assertHeldOnce("the card is back, the original deleted meanwhile: $deleted")
            }
        }

    @Test
    fun a_recovery_whose_look_fails_at_the_delete_waits() =
        runBlocking {
            val ways: Map<String, (File) -> Unit> =
                mapOf(
                    "every look from the one before the delete" to { f ->
                        var looks = 0
                        fs.beforeIdentity = { if (it == f && ++looks == 2) fs.unstatable += f.path }
                    },
                    "only the look before the delete" to { f ->
                        var looks = 0
                        fs.beforeIdentity = {
                            if (it == f && ++looks == 2) fs.unstatable += f.path else fs.unstatable -= f.path
                        }
                    },
                    "the delete and the look after it" to { f ->
                        fs.deleteFailsAfter[f.path] = { fs.unstatable += f.path }
                    },
                )
            for ((what, way) in ways) {
                fresh()
                val f = diedBeforeTheDelete()
                way(f)
                quarantine().recover()
                assertWaits(what)
                mend()
                quarantine().recover()
                assertFalse("$what: the original is deleted", f.exists())
                assertHeldOnce(what)
            }
        }

    /** The delete is refused and only the dates are others: the file is there, so the move is undone and told. */
    @Test
    fun a_recovery_whose_original_only_changed_its_dates_does_not_hold_it() =
        runBlocking {
            val f = diedBeforeTheDelete()
            fs.deleteFailsAfter[f.path] = { check(it.setLastModified(it.lastModified() - 3_600_000L)) }
            quarantine().recover()
            assertTrue("${rows()}", rows().none { it.state == QuarantineState.HELD })
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()
            assertEquals(listOf(f.name), notices().read().stillInPlace.names)
        }

    /** The next move of a file whose row waits settles that row first, or does not begin: never two held rows. */
    @Test
    fun a_file_whose_row_waits_is_never_held_twice() =
        runBlocking {
            val f = file("Download/evil.apk")
            val q = quarantine()
            fs.deleteFailsAfter[f.path] = { cardOut() }
            assertNotKnown("the card goes out") { movePath(f, q = q) }
            mend()
            cardIn()
            runCatching { movePath(f, q = q) }
            quarantine().recover()
            assertFalse(f.exists())
            assertHeldOnce("moved again")

            // The recovery before the second move cannot see the file, and the move itself could.
            fresh()
            val again = diedBeforeTheDelete()
            var looks = 0
            fs.beforeIdentity = {
                if (it == again && ++looks == 1) fs.unstatable += again.path else fs.unstatable -= again.path
            }
            runCatching { movePath(again) }
            mend()
            quarantine().recover()
            assertFalse(again.exists())
            assertHeldOnce("not seen by the recovery")
        }

    /** With the volume there, a folder that the person deleted is a file that is gone: its copy is held. */
    @Test
    fun a_move_whose_folder_was_deleted_is_held() =
        runBlocking {
            for (folder in listOf("Download", "Download/a", "Download/a/b")) {
                fresh()
                diedBeforeTheDelete("Download/a/b/evil.apk")
                // Every volume of Android has this one.
                assertTrue(File(shared, "Android").mkdirs())
                assertTrue(File(shared, folder).deleteRecursively())
                quarantine().recover()
                assertHeldOnce("$folder deleted")
            }
        }

    /** The folder above is there and cannot be read, or the path is on no volume of now: not known. */
    @Test
    fun a_folder_that_cannot_be_read_is_not_a_folder_that_is_gone() =
        runBlocking {
            val f = diedBeforeTheDelete("Download/a/evil.apk")
            // `a` is a file now: it is there and has no list of names, as a folder that nobody may read.
            assertTrue(f.delete() && f.parentFile!!.delete())
            f.parentFile!!.writeText("not a folder")
            quarantine().recover()
            assertWaits("the folder has no list")

            fresh()
            val hidden = diedBeforeTheDelete("Download/a/evil.apk").parentFile!!
            fs.unlisted[hidden.path] = FakeQuarantineFs.identityOf(hidden)!!
            assertTrue(hidden.deleteRecursively())
            quarantine().recover()
            assertWaits("the folder is there, and the one above does not list it")

            fresh()
            diedBeforeTheDelete("Download/a/evil.apk")
            assertTrue(File(shared, "Download/a").deleteRecursively())
            val volume = shared
            shared = File(tmp.root, "another volume")
            quarantine().recover()
            assertWaits("on no volume")
            shared = volume
        }

    /** Waiting for a card, a row costs no read of its whole copy at each recovery. */
    @Test
    fun a_row_that_waits_does_not_read_its_copy() =
        runBlocking {
            diedBeforeTheDelete()
            cardOut()
            val read = mutableListOf<File>()
            fs.afterHash = { read += it }
            quarantine().recover()
            assertTrue("$read", read.none { it.name.endsWith(".q") })
        }

    /** Its list of names leaves [f] out, and says nothing of it. */
    private fun leaveOut(f: File) {
        fs.listed = { folder, names -> if (folder == f.parentFile) names - f.name else names }
    }

    /** A look that fails is not a look that says «not there», whatever the list of names says or does not say. */
    @Test
    fun a_look_that_fails_waits_whatever_the_list_says() =
        runBlocking {
            val lists: Map<String, (File) -> Unit> =
                mapOf(
                    "without the name" to { f -> leaveOut(f) },
                    "cut half way" to { f -> fs.listed = { d, names -> names.takeIf { d != f.parentFile } } },
                )
            for ((what, list) in lists) {
                for (live in listOf(true, false)) {
                    val at = "the list $what, live $live"
                    fresh()
                    val f = if (live) file("Download/evil.apk") else diedBeforeTheDelete()
                    val lie = {
                        fs.blind = { it == f }
                        list(f)
                    }
                    val q = quarantine()
                    if (live) {
                        fs.deleteFailsAfter[f.path] = { lie() }
                        assertNotKnown(at) { movePath(f, q = q) }
                    } else {
                        lie()
                        q.recover()
                    }
                    assertWaits(at, q)
                    mend()
                    assertEquals("$at: the original is there", CONTENT, f.readText())
                    q.recover()
                    assertFalse("$at: the original is deleted", f.exists())
                    assertHeldOnce(at)
                }
            }
        }

    /** The look says that nothing is there and the list was cut: only a list read whole counts. */
    @Test
    fun a_list_that_was_cut_does_not_say_that_the_file_is_gone() =
        runBlocking {
            for (cut in listOf("Download", "Download/a")) {
                fresh()
                val f = diedBeforeTheDelete("Download/a/evil.apk")
                fs.absent = { it.startsWith(File(shared, cut)) && it != File(shared, cut) }
                fs.listed = { d, names -> names.takeIf { d != File(shared, cut) } }
                quarantine().recover()
                assertWaits(cut)
                mend()
                quarantine().recover()
                assertFalse(f.exists())
                assertHeldOnce(cut)
            }
        }

    /** Without the access to all files, or with one lost meanwhile, a list of names may leave the file out. */
    @Test
    fun a_file_is_not_known_to_be_gone_without_the_access() =
        runBlocking {
            val ways: Map<String, () -> () -> Boolean> =
                mapOf(
                    "off" to { { false } },
                    "lost between the two questions" to {
                        var asked = 0
                        val once = { ++asked == 1 }
                        once
                    },
                    "not readable" to { { error("app op unreadable") } },
                )
            for ((what, way) in ways) {
                for (deleted in listOf(false, true)) {
                    fresh()
                    val f = diedBeforeTheDelete()
                    if (deleted) assertTrue(f.delete())
                    fs.absent = { it == f }
                    granted = way()
                    quarantine().recover()
                    assertWaits(what)
                    mend()
                    quarantine().recover()
                    assertFalse(f.exists())
                    assertHeldOnce("$what, granted again, the original deleted meanwhile: $deleted")
                }
            }
        }

    /** The folder left behind by a volume that is not one of now is listed without the file. */
    @Test
    fun a_file_on_no_volume_of_now_is_not_known_to_be_gone() =
        runBlocking {
            for (rel in listOf("evil.apk", "Download/evil.apk")) {
                fresh()
                val f = diedBeforeTheDelete(rel)
                file("other.txt")
                fs.absent = { it == f }
                roots = { listOf(File(tmp.root, "another volume")) }
                quarantine().recover()
                assertWaits(rel)
                mend()
                quarantine().recover()
                assertFalse(f.exists())
                assertHeldOnce(rel)
            }
        }

    /** The storage gives an empty volume, with nothing said to fail: every volume of Android has a folder. */
    @Test
    fun an_empty_volume_does_not_say_that_the_file_is_gone() =
        runBlocking {
            for (rel in listOf("evil.apk", "Download/evil.apk", "Download/a/b/evil.apk")) {
                fresh()
                val f = diedBeforeTheDelete(rel)
                fs.absent = { it.startsWith(shared) && it != shared }
                quarantine().recover()
                assertWaits(rel)
                mend()
                quarantine().recover()
                assertFalse(f.exists())
                assertHeldOnce(rel)
            }
        }

    /** Shared storage ignores the case of a name: one that differs only in it may be the file. */
    @Test
    fun a_name_with_other_capitals_is_not_a_file_that_is_gone() =
        runBlocking {
            val f = diedBeforeTheDelete()
            val other = File(f.parentFile, "EVIL.APK")
            assertTrue(f.renameTo(other))
            quarantine().recover()
            assertWaits("the name is there with other capitals")
            assertTrue(other.delete())
            quarantine().recover()
            assertHeldOnce("it is not there any more")
        }

    /** The delete did delete, and the look still answers as before: the copy is the only one left. */
    @Test
    fun a_copy_is_not_given_up_for_a_look_alone() =
        runBlocking {
            for (throws in listOf(true, false)) {
                fresh()
                val f = file("Download/evil.apk")
                val ghost: (File) -> Unit = {
                    fs.unlisted[it.path] = checkNotNull(FakeQuarantineFs.identityOf(it))
                    assertTrue(it.delete())
                }
                if (throws) {
                    fs.deleteFailsAfter[f.path] = ghost
                } else {
                    fs.beforeDelete = { if (it == f && it.exists()) ghost(it) }
                }
                val q = quarantine()
                assertNotKnown("throws $throws") { movePath(f, q = q) }
                assertWaits("throws $throws", q)
                mend()
                q.recover()
                assertHeldOnce("throws $throws")
            }
        }

    /** A copy that cannot be read is no reason to leave a file where it is for ever, if the file can be read. */
    @Test
    fun a_copy_that_cannot_be_read_is_undone_only_with_its_original_whole() =
        runBlocking {
            val f = diedBeforeTheDelete()
            fs.blind = { it.name.endsWith(".q") }
            val q = quarantine()
            q.recover()
            assertNothingInQuarantine()
            assertEquals(CONTENT, f.readText())
            assertEquals(listOf(f.name), notices().read().stillInPlace.names)
            mend()
            assertTrue(movePath(f, q = q) is MoveResult.Moved)
            assertFalse(f.exists())
            assertEquals(1, copiesInQuarantine())

            for (gone in listOf(false, true)) {
                fresh()
                val unseen = diedBeforeTheDelete()
                if (gone) assertTrue(unseen.delete())
                fs.blind = { it.name.endsWith(".q") || it == unseen }
                quarantine().recover()
                assertWaits("the original is not seen, gone $gone")
            }
        }

    /** The copy may be the only one left: it is not held unread, and its row goes only if it is known to be gone. */
    @Test
    fun a_copy_that_is_not_seen_keeps_its_row() =
        runBlocking {
            val ways: Map<String, () -> Unit> =
                mapOf(
                    "listed" to {},
                    "not listed" to { fs.listed = { d, names -> if (d == qdir) emptyList() else names } },
                    "the list cut" to { fs.listed = { d, names -> names.takeIf { d != qdir } } },
                )
            for ((what, way) in ways) {
                fresh()
                assertTrue(diedBeforeTheDelete().delete())
                fs.blind = { it.name.endsWith(".q") }
                way()
                quarantine().recover()
                assertWaits(what)
                mend()
                quarantine().recover()
                assertHeldOnce(what)
            }
        }

    /** What a cut restore left is told unless it is known not to be there; that asks for no volume and no access. */
    @Test
    fun what_a_restore_left_is_told_unless_it_is_known_to_be_gone() =
        runBlocking {
            val ways: Map<String, Pair<Boolean, (File) -> Unit>> =
                mapOf(
                    "known to be gone" to (false to {}),
                    "the access off, on no volume" to (
                        false to {
                            granted = { false }
                            roots = { emptyList() }
                        }
                    ),
                    "the look fails" to (true to { f -> fs.blind = { it == f } }),
                    "the list is cut" to (true to { fs.listed = { _, _ -> null } }),
                    "other capitals" to (true to { f -> File(f.parentFile, "EVIL.APK").writeText(CONTENT) }),
                    "the storage does not answer" to (true to { fs.folderSync = { OsConstants.EIO } }),
                )
            for ((what, way) in ways) {
                fresh()
                val f = file("evil.apk")
                val id = (movePath(f) as MoveResult.Moved).id
                val left = dao.get(id)!!.copy(state = QuarantineState.RESTORING, restoreTarget = f.path, restoreDev = 1)
                dao.upsert(left)
                way.second(f)
                quarantine().recover()
                assertEquals(what, QuarantineState.HELD, dao.get(id)!!.state)
                assertEquals(what, if (way.first) listOf(f.name) else emptyList(), notices().read().leftBehind.names)
            }
        }

    /** The storage stops answering right after the delete: what it said may not be on the card. */
    @Test
    fun a_delete_that_the_storage_does_not_confirm_waits() =
        runBlocking {
            for (errno in NOT_ANSWERING) {
                for (back in listOf(false, true)) {
                    for (live in listOf(true, false)) {
                        val at = "errno $errno, the file comes back $back, live $live"
                        fresh()
                        val f = if (live) file("Download/evil.apk") else diedBeforeTheDelete()
                        fs.folderSync = { d -> errno.takeIf { d == f.parentFile } }
                        val q = quarantine()
                        if (live) assertNotKnown(at) { movePath(f, q = q) } else q.recover()
                        assertWaits(at, q)
                        mend()
                        if (back) file("Download/evil.apk")
                        q.recover()
                        assertFalse(at, f.exists())
                        assertHeldOnce(at)
                    }
                }
            }
        }

    /**
     * The file system of the app, in a folder that is not its own: a delete is said only if its storage answered, or
     * does not sync folders. (`Os.remove` does nothing here: only what follows it is looked at.)
     */
    @Test
    fun a_delete_and_a_list_ask_the_storage_whether_it_answers() {
        val asked = mutableListOf<File>()
        val folder = tmp.newFolder("synced")

        fun failing(errno: Int?) =
            AndroidQuarantineFs(providers(), own = qdir) { d ->
                asked += d
                if (errno != null) throw ErrnoException("fsync", errno)
            }

        fun made() = File(folder, "a").apply { writeText("a") }
        for (errno in NOT_ANSWERING) {
            val thrown = runCatching { failing(errno).delete(made()) }.exceptionOrNull()
            assertTrue("$errno: $thrown", thrown is QuarantineFsException)
            assertNull("$errno", failing(errno).names(folder))
            val renamed = runCatching { failing(errno).rename(made(), File(folder, "b")) }.exceptionOrNull()
            assertTrue("$errno: $renamed", renamed is QuarantineFsException)
        }
        for (errno in listOf(null, OsConstants.EINVAL, OsConstants.EACCES, OsConstants.ENOSYS)) {
            assertTrue("$errno", failing(errno).delete(made()))
            assertEquals("$errno", listOf("a"), failing(errno).names(folder))
        }
        assertEquals(setOf(folder), asked.toSet())
        assertNull("cut half way", failing(null).names(CutFolder("a")))
        assertNull("not there", failing(null).names(File(folder, "none")))
    }

    /** In the quarantine's own folder a step is done only once the disk has it, or if it does not sync folders. */
    @Test
    fun in_its_own_folder_every_other_failure_stops_the_step() {
        val folder = tmp.newFolder("own")

        fun failing(errno: Int?) =
            AndroidQuarantineFs(providers(), own = folder) { if (errno != null) throw ErrnoException("fsync", errno) }

        fun made() = File(folder, "a").apply { writeText("a") }
        for (errno in NOT_CONFIRMED) {
            val deleted = runCatching { failing(errno).delete(made()) }.exceptionOrNull()
            assertTrue("$errno: $deleted", deleted is QuarantineFsException)
            assertNull("$errno", failing(errno).names(folder))
            val renamed = runCatching { failing(errno).rename(made(), File(folder, "b")) }.exceptionOrNull()
            assertTrue("$errno: $renamed", renamed is QuarantineFsException)
        }
        for (errno in listOf(null, OsConstants.EINVAL, OsConstants.ENOSYS, OsConstants.EOPNOTSUPP)) {
            assertTrue("$errno", failing(errno).delete(made()))
            failing(errno).rename(made(), File(folder, "b"))
            assertEquals("$errno", listOf("a"), failing(errno).names(folder))
        }
    }

    // --- The copy is on the disk before the original goes ---

    /** The app's own storage does not confirm the copy: the move stops there, and the original stays. */
    @Test
    fun a_copy_that_the_storage_does_not_confirm_never_costs_the_original() =
        runBlocking {
            for (errno in NOT_CONFIRMED) {
                fresh()
                val f = file("Download/evil.apk")
                fs.folderSync = { d -> errno.takeIf { d == qdir } }
                assertEquals("errno $errno", MoveResult.NotMoved(MoveFailure.OTHER), movePath(f))
                assertEquals("errno $errno", CONTENT, f.readText())
                mend()
                assertNothingInQuarantine()
            }
        }

    /** Nor does a recovery delete it while that storage does not answer: the row waits. */
    @Test
    fun a_recovery_keeps_the_original_while_the_copy_is_not_confirmed() =
        runBlocking {
            for (errno in NOT_CONFIRMED) {
                fresh()
                val f = diedBeforeTheDelete()
                fs.folderSync = { d -> errno.takeIf { d == qdir } }
                val q = quarantine()
                q.recover()
                assertEquals("errno $errno", CONTENT, f.readText())
                assertWaits("errno $errno", q)
                mend()
                q.recover()
                assertFalse(f.exists())
                assertHeldOnce("errno $errno")
            }
        }

    // --- A move that cannot end by itself has a way out ---

    /** What keeps a move from ending, whatever the recovery does: nobody knows whether the original is there. */
    private val stuckWays: Map<String, (File) -> Unit> =
        mapOf(
            "the card does not come back" to { _ -> cardOut() },
            "the original cannot be read" to { f -> fs.blind = { it == f } },
            "a folder has its name" to { f ->
                assertTrue(f.delete())
                assertTrue(f.mkdir())
            },
        )

    private suspend fun stuck(way: (File) -> Unit): Pair<Quarantine, QuarantineEntity> {
        fresh()
        way(diedBeforeTheDelete())
        val q = quarantine()
        q.recover()
        return q to q.stuck().single()
    }

    @Test
    fun a_stuck_move_can_end_with_its_copy_kept() =
        runBlocking {
            for ((what, way) in stuckWays) {
                val (q, row) = stuck(way)
                assertEquals(what, StuckEnd.HELD, q.keepStuck(row.id))
                assertHeldOnce(what)
                assertEquals(what, 0, q.unfinished())
                assertTrue(what, q.stuck().isEmpty())
            }
        }

    @Test
    fun a_stuck_move_can_end_with_its_copy_deleted_and_nothing_else() =
        runBlocking {
            for ((what, way) in stuckWays) {
                val (q, row) = stuck(way)
                val outside = shared.walk().count()
                assertEquals(what, StuckEnd.DELETED, q.deleteStuck(row.id))
                assertNothingInQuarantine()
                assertEquals("$what: nothing outside is touched", outside, shared.walk().count())
            }
        }

    /** The original is known to be gone by then: what is left is the only copy, and the warning did not say so. */
    @Test
    fun a_stuck_move_whose_original_is_gone_by_then_keeps_its_copy() =
        runBlocking {
            for (delete in listOf(true, false)) {
                val (q, row) = stuck { f -> fs.blind = { it == f } }
                mend()
                assertTrue(File(row.originalDir!!, row.originalName).delete())
                val end = if (delete) q.deleteStuck(row.id) else q.keepStuck(row.id)
                assertEquals(if (delete) StuckEnd.ONLY_COPY else StuckEnd.HELD, end)
                assertHeldOnce("settled, delete $delete")
                // No longer stuck: neither takes a row that is held, nor one that is gone.
                assertEquals(StuckEnd.HELD, q.deleteStuck(row.id))
                assertEquals(1, copiesInQuarantine())
                assertEquals(StuckEnd.GONE, q.deleteStuck("none"))
                assertEquals(StuckEnd.GONE, q.keepStuck("none"))
            }
        }

    /** It is known to be gone, and its copy cannot be held now: the person was not told that it is the only one. */
    @Test
    fun what_is_left_of_a_gone_original_is_not_deleted_because_it_cannot_be_held_now() =
        runBlocking {
            val ways =
                mapOf<String, (File) -> Unit>(
                    "the copy cannot be read" to { _ -> fs.blind = { it.parentFile == qdir } },
                    "its part cannot be read" to { copy ->
                        val part = File(qdir, copy.nameWithoutExtension + ".part")
                        assertTrue(copy.renameTo(part))
                        fs.blind = { it == part }
                    },
                    "the row cannot be ended" to { copy ->
                        val part = File(qdir, copy.nameWithoutExtension + ".part")
                        assertTrue(copy.renameTo(part))
                        fs.folderSync = { folder -> OsConstants.EIO.takeIf { folder == qdir && copy.exists() } }
                    },
                )
            for ((what, way) in ways) {
                val (q, row) = stuck { f -> fs.blind = { it == f } }
                mend()
                assertTrue(File(row.originalDir!!, row.originalName).delete())
                way(stored(row))
                assertEquals(what, StuckEnd.ONLY_COPY, q.deleteStuck(row.id))
                assertEquals("$what: ${qFiles()}", CONTENT, qdir.listFiles()!!.single().readText())
                mend()
                quarantine().recover()
                assertHeldOnce(what)
            }
        }

    /**
     * The original can be read again by then, in its place: what the person asked is done with the copy, and the
     * original is never deleted nor the copy given up for it. Both said so before they confirmed.
     */
    @Test
    fun what_the_person_asks_of_a_stuck_move_never_touches_the_original() =
        runBlocking {
            for (copy in listOf("good", "damaged", "a part that was cut")) {
                for (delete in listOf(true, false)) {
                    val at = "the copy is $copy, delete $delete"
                    val (q, row) = stuck { f -> fs.blind = { it == f } }
                    mend()
                    val f = File(row.originalDir!!, row.originalName)
                    val other = CONTENT.dropLast(1)
                    if (copy != "good") stored(row).writeText(other)
                    if (copy == "a part that was cut") stored(row).renameTo(File(qdir, row.id + ".part"))
                    val end = if (delete) q.deleteStuck(row.id) else q.keepStuck(row.id)
                    assertEquals(at, CONTENT, f.readText())
                    if (delete) {
                        assertEquals(at, StuckEnd.DELETED_IN_PLACE, end)
                        assertNothingInQuarantine()
                    } else {
                        assertEquals(at, if (copy == "good") StuckEnd.HELD else StuckEnd.HELD_DAMAGED, end)
                        assertEquals(at, if (copy == "good") CONTENT else other, stored(rows().single()).readText())
                        assertEquals(at, QuarantineState.HELD, rows().single().state)
                    }
                    assertEquals("$at: the answer says it", emptyList<String>(), notices().read().stillInPlace.names)
                    // Nor later: it is a held file as any other.
                    quarantine().recover()
                    assertEquals(at, CONTENT, f.readText())
                }
            }
        }

    /** Nothing to keep: neither a copy nor a part, or one that is empty or cannot be read. */
    @Test
    fun a_stuck_move_with_no_copy_has_nothing_to_keep() =
        runBlocking {
            for (left in listOf(null, "", CONTENT)) {
                val (q, row) = stuck { f -> fs.blind = { it == f } }
                assertTrue(stored(row).delete())
                val part = File(qdir, row.id + ".part")
                left?.let(part::writeText)
                val before = fs.blind
                if (left == CONTENT) fs.blind = { before(it) || it == part }
                assertEquals("$left", StuckEnd.WAITS, q.keepStuck(row.id))
                assertEquals(QuarantineState.MOVING, dao.get(row.id)!!.state)
            }
        }

    /** Of a picked file, its document may still be in its app: kept, it is told; deleted, there is nothing to tell. */
    @Test
    fun a_stuck_picked_file_is_kept_or_deleted_with_its_notice() =
        runBlocking {
            for (delete in listOf(true, false)) {
                fresh()
                val id = (movePicked().first as MoveResult.Moved).id
                dao.upsert(dao.get(id)!!.copy(state = QuarantineState.MOVING))
                fs.blind = { it.name.endsWith(".q") }
                val q = quarantine()
                q.recover()
                assertEquals(1, q.stuck().size)
                mend()
                val end = if (delete) q.deleteStuck(id) else q.keepStuck(id)
                assertEquals(if (delete) StuckEnd.DELETED else StuckEnd.HELD, end)
                assertEquals(if (delete) 0 else 1, copiesInQuarantine())
                assertEquals(if (delete) 0 else 1, notices().read().originalMaybeLeft.count)
            }
        }

    /** A copy that is not there is never kept, and one that cannot be deleted waits as it was. */
    @Test
    fun a_stuck_move_whose_end_fails_waits() =
        runBlocking {
            val (q, row) = stuck { f -> fs.blind = { it == f } }
            fs.deleteFailures[stored(row).path] = FsFailure.OTHER
            assertEquals(StuckEnd.WAITS, q.deleteStuck(row.id))
            fs.deleteFailures.clear()
            assertWaits("the copy is not deleted", q)
            fs.absent = { it == stored(row) }
            fs.folderSync = { d -> OsConstants.EIO.takeIf { d == qdir } }
            assertEquals(StuckEnd.WAITS, q.keepStuck(row.id))
            assertEquals(QuarantineState.MOVING, dao.get(row.id)!!.state)
        }

    /** What the move that did not end left as the file's result goes once the recovery ends it: it moved. */
    @Test
    fun a_move_that_the_recovery_ends_is_not_said_to_have_failed() =
        runBlocking {
            val f = diedBeforeTheDelete()
            val failed = FileScanQueueRows.match(f.path, sha(CONTENT)).copy(moveFailure = MoveFailure.OTHER)
            val other = failed.copy(path = f.path + ".other")
            results.upsert(failed)
            results.upsert(other)
            var ended = 0
            quarantine(onMoveEnded = { ended++ }).recover()
            assertHeldOnce("ended")
            assertEquals(setOf(other.path), results.rows.value.keys)
            assertEquals("its alert is looked at again", 1, ended)
        }

    /** Kept by the person, the original may still be there: its bad news stays. */
    @Test
    fun a_copy_kept_by_the_person_keeps_the_result_of_the_original() =
        runBlocking {
            val (q, row) = stuck { f -> fs.blind = { it == f } }
            val path = File(row.originalDir!!, row.originalName).path
            results.upsert(FileScanQueueRows.match(path, sha(CONTENT)))
            q.keepStuck(row.id)
            assertEquals(setOf(path), results.rows.value.keys)
        }

    /** One that cannot be read is not called damaged; one that was read and matched is not read whole again. */
    @Test
    fun a_held_copy_that_was_read_and_does_not_match_is_known() =
        runBlocking {
            val ids = listOf("a", "b", "c").map { (movePath(file("Download/$it.apk")) as MoveResult.Moved).id }
            val (good, cut, unreadable) = ids.map { dao.get(it)!! }
            stored(cut).writeText(CONTENT.dropLast(1))
            fs.blind = { it == stored(unreadable) }
            val read = mutableListOf<File>()
            fs.afterHash = { read += it }
            val q = quarantine()
            assertEquals(setOf(cut.id), q.damaged())
            assertEquals(1, read.count { it == stored(good) })
            assertEquals(setOf(cut.id), q.damaged())
            assertEquals("only once", 1, read.count { it == stored(good) })
            // Put right, or broken later: what it says is what there is.
            stored(cut).writeText(CONTENT)
            stored(good).writeText("x")
            assertEquals(setOf(good.id), q.damaged())
        }

    /** Its part was all that was left: kept without a word, it would seem a file that can be restored. */
    @Test
    fun a_damaged_copy_kept_says_so_and_one_that_cannot_be_read_does_not() =
        runBlocking {
            for (readable in listOf(true, false)) {
                val (q, row) = stuck { f -> fs.blind = { it == f } }
                stored(row).writeText("x")
                val before = fs.blind
                if (!readable) fs.blind = { before(it) || it == stored(row) }
                val end = q.keepStuck(row.id)
                assertEquals(if (readable) StuckEnd.HELD_DAMAGED else StuckEnd.HELD, end)
                assertEquals("x", stored(row).readText())
            }
        }

    /** A delete that the storage did not confirm may have left a held row with no copy: nothing to restore. */
    @Test
    fun a_held_row_whose_copy_is_gone_is_known() =
        runBlocking {
            val id = (movePath(file("Download/evil.apk")) as MoveResult.Moved).id
            val other = (movePath(file("Download/other.apk")) as MoveResult.Moved).id
            fs.folderSync = { d -> OsConstants.EIO.takeIf { d == qdir } }
            val q = quarantine()
            assertFalse(q.delete(id))
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertEquals(setOf(id), q.withoutCopy())
            mend()
            assertTrue("it can still be taken off the list", q.delete(id))
            assertEquals(emptySet<String>(), q.withoutCopy())
            assertEquals(QuarantineState.HELD, dao.get(other)!!.state)
        }

    // --- What the quarantine does to other files and to the phone's space ---

    /**
     * The file that a restore creates is told by its own descriptor: its path is not looked at before it is
     * written.
     */
    @Test
    fun a_restored_file_is_not_looked_at_by_its_path_before_it_is_written() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            val sizes = mutableListOf<Long>()
            fs.beforeIdentity = { if (it == f && f.exists()) sizes += f.length() }
            assertTrue(quarantine().restore(id) is RestoreResult.Restored)
            assertFalse("looked at while it was empty: $sizes", 0L in sizes)
            assertEquals(CONTENT, f.readText())
        }

    /** What is read back from the restored file says nothing against the copy. */
    @Test
    fun a_restored_file_that_reads_otherwise_is_not_blamed_on_the_copy() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            fs.failsOnce = FakeQuarantineFs.Fails(FakeQuarantineFs.Step.READ_BACK, f)
            assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), quarantine().restore(id))
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
        }

    /** A writer has the name of the original: a recovery does not open it, and settles the move later. */
    @Test
    fun a_recovery_does_not_open_an_original_that_is_being_written() =
        runBlocking {
            val f = diedBeforeTheDelete()
            val read = mutableListOf<File>()
            fs.afterHash = { read += it }
            val q = quarantine(mayLook = { it != f.path })
            q.recover()
            assertFalse("opened", f in read)
            assertWaits("the gate says no", q)
            quarantine().recover()
            assertHeldOnce("the gate says yes")
        }

    /** However long it is being written: what the person asks of the copy needs no look at the original. */
    @Test
    fun a_stuck_move_ends_as_asked_while_its_original_is_being_written() =
        runBlocking {
            for (delete in listOf(true, false)) {
                fresh()
                val f = diedBeforeTheDelete()
                val read = mutableListOf<File>()
                fs.afterHash = { read += it }
                val q = quarantine(mayLook = { it != f.path })
                q.recover()
                val row = q.stuck().single()
                val end = if (delete) q.deleteStuck(row.id) else q.keepStuck(row.id)
                assertEquals(if (delete) StuckEnd.DELETED else StuckEnd.HELD, end)
                assertFalse("opened", f in read)
                assertEquals(CONTENT, f.readText())
                assertEquals(if (delete) 0 else 1, copiesInQuarantine())
                assertEquals(0, q.unfinished())
            }
        }

    /** A move never leaves the phone with its storage low, by Android's own measure. */
    @Test
    fun a_move_that_would_leave_the_storage_low_is_not_made() =
        runBlocking {
            val f = file("Download/evil.apk")
            fs.free = 1L shl 40
            fs.allocatable = CONTENT.length - 1L
            assertEquals(MoveResult.NotMoved(MoveFailure.NO_SPACE), movePath(f))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()
            fs.allocatable = CONTENT.length.toLong()
            assertTrue(movePath(f) is MoveResult.Moved)
        }

    /** The original is gone, and whether the copy has its name cannot be told now: the part may be all there is. */
    @Test
    fun a_part_stays_while_it_is_not_known_that_its_copy_is_there() =
        runBlocking {
            val doubts =
                mapOf<String, (File) -> Unit>(
                    "the folder does not answer" to { _ ->
                        fs.folderSync = { folder -> OsConstants.EIO.takeIf { folder == qdir } }
                    },
                    "its list was cut" to { _ -> fs.listed = { folder, names -> names.takeIf { folder != qdir } } },
                    "the look at the copy fails" to { copy -> fs.unstatable += copy.path },
                )
            for ((what, way) in doubts) {
                val (q, row) = stuck { f -> fs.blind = { it == f } }
                mend()
                assertTrue(File(row.originalDir!!, row.originalName).delete())
                val part = File(qdir, row.id + ".part")
                assertTrue(stored(row).renameTo(part))
                way(stored(row))
                q.recover()
                assertEquals("$what: ${qFiles()}", CONTENT, part.takeIf { it.exists() }?.readText())
                mend()
                quarantine().recover()
                assertHeldOnce(what)
            }
        }

    /** The copy's name was lost in a power cut and the original had gone: what the part holds is all there is. */
    @Test
    fun a_part_that_is_the_only_copy_is_held() =
        runBlocking {
            val f = diedBeforeTheDelete()
            val row = rows().single()
            val part = File(qdir, row.id + ".part")
            assertTrue(stored(row).renameTo(part))
            assertTrue(f.delete())
            quarantine().recover()
            assertHeldOnce("the part is the copy")
            assertFalse(part.exists())
        }

    @Test
    fun a_whole_part_is_not_given_up_while_the_original_is_not_known() =
        runBlocking {
            diedBeforeTheDelete()
            val row = rows().single()
            val part = File(qdir, row.id + ".part")
            assertTrue(stored(row).renameTo(part))
            cardOut()
            val q = quarantine()
            q.recover()
            assertEquals(CONTENT, part.readText())
            assertEquals(QuarantineState.MOVING, dao.get(row.id)!!.state)
            assertEquals("the person may keep it", StuckEnd.HELD, q.keepStuck(row.id))
            assertHeldOnce("kept")
        }

    /** A power cut undid the name of a copy that was held, and its original had gone: the part is the only copy. */
    @Test
    fun the_part_of_a_held_file_gets_its_name_back() =
        runBlocking {
            val id = (movePath(file("Download/evil.apk")) as MoveResult.Moved).id
            val part = File(qdir, "$id.part")
            assertTrue(stored(rows().single()).renameTo(part))
            fs.folderSync = { d -> OsConstants.ENOSPC.takeIf { d == qdir } }
            assertEquals("not confirmed", 0, quarantine().recover())
            assertEquals(1, qFiles().size)
            mend()
            val q = quarantine()
            q.recover()
            assertHeldOnce("the part is the copy")
            assertEquals(emptySet<String>(), q.withoutCopy())
        }

    /** So does one that does not match: it may be all that is left. An empty one is nothing. */
    @Test
    fun the_part_of_a_held_file_that_does_not_match_is_kept_too() =
        runBlocking {
            for (left in listOf(CONTENT.dropLast(1), "")) {
                fresh()
                val id = (movePath(file("Download/evil.apk")) as MoveResult.Moved).id
                val q = stored(rows().single())
                assertTrue(q.delete())
                File(qdir, "$id.part").writeText(left)
                quarantine().recover()
                assertEquals(if (left.isEmpty()) emptyList() else listOf(q), qFiles())
                if (left.isNotEmpty()) assertEquals(left, q.readText())
                assertEquals(QuarantineState.HELD, rows().single().state)
            }
        }

    /** A part of a held file goes only beside a good copy: in any other doubt it stays. */
    @Test
    fun the_part_of_a_held_file_stays_in_any_doubt() =
        runBlocking {
            val doubts: Map<String, (File, File) -> Unit> =
                mapOf(
                    "the copy is damaged" to { q, _ -> q.writeText("other") },
                    "the copy is not read" to { q, _ -> fs.blind = { it == q } },
                    "the part is not read" to { q, part ->
                        assertTrue(q.delete())
                        fs.blind = { it == part }
                    },
                )
            for ((what, doubt) in doubts) {
                fresh()
                val id = (movePath(file("Download/evil.apk")) as MoveResult.Moved).id
                val part = File(qdir, "$id.part").apply { writeText(CONTENT) }
                doubt(stored(rows().single()), part)
                quarantine().recover()
                assertTrue(what, part.exists())
            }
            fresh()
            val id = (movePath(file("Download/evil.apk")) as MoveResult.Moved).id
            val part = File(qdir, "$id.part").apply { writeText(CONTENT) }
            quarantine().recover()
            assertFalse("beside a good copy it is not needed", part.exists())
            assertHeldOnce("a good copy")
        }

    /**
     * A part that is not the analysed bytes may still be all that is left: it goes only with the original seen whole
     * in its place, or with nothing in it. Nobody can tell one that was cut from one with a byte damaged.
     */
    @Test
    fun a_part_that_does_not_match_goes_only_beside_its_original() =
        runBlocking {
            for (left in listOf(CONTENT.dropLast(1), "")) {
                for (original in listOf("whole", "gone", "not known")) {
                    val at = "«$left», the original $original"
                    fresh()
                    val f = diedBeforeTheDelete()
                    val row = rows().single()
                    assertTrue(stored(row).delete())
                    val part = File(qdir, row.id + ".part").apply { writeText(left) }
                    if (original == "gone") assertTrue(f.delete())
                    if (original == "not known") cardOut()
                    quarantine().recover()
                    when {
                        left.isEmpty() || original == "whole" -> {
                            assertNothingInQuarantine()
                        }

                        original == "gone" -> {
                            assertEquals(at, QuarantineState.HELD, rows().single().state)
                            assertEquals(at, left, stored(row).readText())
                            val kept = RestoreResult.Kept(RestoreResult.Kept.HASH_MISMATCH)
                            assertEquals(at, kept, quarantine().restore(row.id))
                        }

                        else -> {
                            assertEquals(at, QuarantineState.MOVING, rows().single().state)
                            assertEquals(at, left, part.readText())
                        }
                    }
                }
            }
        }

    /** Only «does not exist» says it: a look that answers does not, nor one that fails for any other cause. */
    @Test
    fun only_a_look_that_says_so_is_of_a_name_that_is_missing() {
        for (errno in listOf(OsConstants.ENOENT, OsConstants.ENOTDIR)) {
            assertTrue("$errno", saysMissing { throw ErrnoException("stat", errno) })
        }
        for (errno in NOT_ANSWERING + OsConstants.EACCES + OsConstants.ENOMEM + OsConstants.ELOOP) {
            assertFalse("$errno", saysMissing { throw ErrnoException("stat", errno) })
        }
        assertFalse(saysMissing {})
    }

    /** The fake, but for the lists of names, which are the app's, with a real sync (`Os.open` opens no folder here). */
    private fun withTheListsOfTheApp(): QuarantineFs {
        val app =
            AndroidQuarantineFs(providers(), own = qdir) { d ->
                FileChannel.open(d.toPath()).use { it.force(true) }
            }
        return object : QuarantineFs by fs {
            override fun names(folder: File): List<String>? = app.names(folder)
        }
    }

    /** On a sound phone, wherever the file is, nothing is left waiting: live, and after a process that died. */
    @Test
    fun an_ordinary_move_never_waits() =
        runBlocking {
            val places =
                listOf(
                    "evil.apk",
                    "Download/evil.apk",
                    "Download/a/b/c/d/e/f/g/evil.apk",
                    "DOWNLOAD/.Mis cosas (1)/evil .copy/Evil X.APK",
                )
            for (rel in places) {
                for (card in listOf(false, true)) {
                    // The third: a file system that does not sync folders.
                    for (fsKind in listOf("syncs", "the app's lists", "no sync")) {
                        for (way in listOf("live", "died", "died, deleted", "deleted meanwhile")) {
                            val at = "$rel, card $card, $fsKind, $way"
                            fresh()
                            val internal = shared
                            assertTrue(File(internal, "Android").mkdirs())
                            if (card) {
                                shared = tmp.newFolder("card$round")
                                assertTrue(File(shared, "Android").mkdirs())
                            }
                            roots = { listOf(internal, shared) }
                            if (fsKind == "no sync") fs.folderSync = { OsConstants.EINVAL }
                            val files = if (fsKind == "the app's lists") withTheListsOfTheApp() else fs
                            val q = quarantine(files)
                            if (way.startsWith("died")) {
                                val f = diedBeforeTheDelete(rel)
                                if (way != "died") assertTrue(f.delete())
                                q.recover()
                            } else {
                                val f = file(rel)
                                if (way != "live") fs.beforeDelete = { if (it == f) it.delete() }
                                val moved = movePath(f, q = q)
                                assertTrue("$at: $moved", moved is MoveResult.Moved)
                            }
                            assertFalse(at, File(shared, rel).exists())
                            assertHeldOnce(at)
                            assertEquals(at, 0, q.unfinished())
                        }
                    }
                }
            }
        }

    /** The access is not asked for by a move whose delete says that it deleted. */
    @Test
    fun a_delete_that_says_so_needs_no_other_proof() =
        runBlocking {
            granted = { false }
            assertTrue(movePath(file("evil.apk")) is MoveResult.Moved)
            assertHeldOnce("the access off")
        }

    /** The ways of a delete in the general check: done, refused, with the card out, or on a storage that lies. */
    private fun deletes(): List<(File) -> Unit> =
        listOf(
            {},
            { f ->
                fs.deleteFailsAfter[f.path] = {
                    lies = { it == f }
                    leaveOut(f)
                }
            },
            { f ->
                fs.deleteFailsAfter[f.path] = {}
                fs.absent = { it == f && !granted() }
                fs.beforeDelete = { if (it == f) granted = { false } }
            },
            { f ->
                fs.deleteFailsAfter[f.path] = {
                    fs.absent = { it == f }
                    roots = { emptyList() }
                }
            },
            { f -> fs.deleteFailsAfter[f.path] = { fs.absent = { it.startsWith(shared) && it != shared } } },
            { f -> fs.folderSync = { d -> OsConstants.EIO.takeIf { d == f.parentFile } } },
            { f -> fs.deleteFailsAfter[f.path] = {} },
            { f -> fs.deleteFailsAfter[f.path] = { fs.unstatable += f.path } },
            { f -> fs.deleteFailsAfter[f.path] = { cardOut() } },
            { f -> fs.beforeDelete = { if (it == f && f.exists()) cardOut() } },
        )

    /**
     * Cuts after each step of a move, with the delete done, refused or finding the card out, or with a storage that
     * lies (a look that fails beside a list without the name, no access, no volume, an empty volume), and then a
     * recovery in which one look at the original fails, each one in its turn: a held row that nobody was told of never
     * has its analysed bytes still at its path, and once everything answers there is one copy in all.
     */
    @Test
    fun a_held_row_never_has_its_original_in_its_place() =
        runBlocking {
            val deletes = deletes()
            var worlds = 0
            for ((way, delete) in deletes.withIndex()) {
                for (cut in 1..MAX_CUT) {
                    for (blindAt in 0..MAX_LOOKS) {
                        fresh()
                        val f = file("Download/evil.apk")
                        var looks = 0
                        val blind: (File) -> Boolean = { lies(it) || (it == f && ++looks == blindAt) }
                        val at = "delete $way, cut $cut, look $blindAt"
                        delete(f)
                        // The look fails in the recovery; in the move itself too in the one cut that is never reached.
                        fs.blind = { if (cut == MAX_CUT) blind(it) else lies(it) }
                        if (cut != MAX_CUT) cutter.cutAfter = cut
                        try {
                            movePath(f)
                        } catch (_: Cut) {
                            // The process died here.
                        } catch (_: java.io.IOException) {
                            // Not known.
                        }
                        cutter.disarm()
                        assertTrue("$at: ${cutter.count} steps", cutter.count < MAX_CUT)
                        assertNoFalseHold(at, f)
                        looks = 0
                        fs.blind = blind
                        quarantine().recover()
                        assertNoFalseHold("$at, recovered", f)
                        mend()
                        if (!shared.exists()) cardIn()
                        assertNoFalseHold("$at, the card back", f)
                        quarantine().recover()
                        assertSettled()
                        assertNoFalseHold("$at, recovered again", f)
                        val atPath = if (f.exists()) 1 else 0
                        assertEquals(at, 1, atPath + copiesInQuarantine())
                        worlds++
                    }
                }
            }
            assertEquals(deletes.size * MAX_CUT * (MAX_LOOKS + 1), worlds)
        }

    private fun assertNoFalseHold(
        at: String,
        f: File,
    ) {
        val home = if (shared.exists()) f else File(File(tmp.root, "out$round"), f.relativeTo(shared).path)
        val there = home.exists() && home.readText() == CONTENT
        val untold = notices().read() == Notices()
        val held = rows().any { it.state == QuarantineState.HELD }
        assertFalse("$at: held, and its original is there", held && untold && there)
    }

    /** A «Guardar como» document the user just created: empty. */
    private fun document(): Uri {
        val uri = Uri.parse("content://cloud/document/saved$round")
        fs.documentFiles[uri] = File(tmp.root, "saved$round").apply { writeText("") }
        return uri
    }

    // --- Fix round 1 (review C1, I1, I2, I3) ---

    @Test
    fun `save_as_cut_after_each_step_recovers - the copy goes only once the document reads back whole`() =
        runBlocking {
            var n = 1
            while (true) {
                fresh()
                val id = (movePicked().first as MoveResult.Moved).id
                val doc = document()
                cutter.cutAfter = cutter.count + n
                val done =
                    try {
                        assertTrue(quarantine().restoreTo(id, doc) is RestoreResult.Restored)
                        true
                    } catch (_: Cut) {
                        false
                    }
                cutter.disarm()
                quarantine().recover()
                assertSettled()
                val saved = if (fs.documentFiles.getValue(doc).readText() == CONTENT) 1 else 0
                assertTrue("cut after save-as step $n", saved + copiesInQuarantine() >= 1)
                if (copiesInQuarantine() == 0) assertEquals(1, saved)
                if (done) {
                    assertNothingInQuarantine()
                    break
                }
                n++
            }
            assertTrue("steps: $n", n >= 4)
        }

    @Test
    fun `save_as_whose_commit_fails_keeps_the_copy_held`() =
        runBlocking {
            val id = (movePicked().first as MoveResult.Moved).id
            val doc = document()
            fs.documentWriteFailure = FsFailure.OTHER
            assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), quarantine().restoreTo(id, doc))
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertEquals(CONTENT, stored(dao.get(id)!!).readText())
        }

    @Test
    fun `save_as_that_reads_back_otherwise_keeps_the_copy_held`() =
        runBlocking {
            val id = (movePicked().first as MoveResult.Moved).id
            val doc = document()
            fs.documentReadBack = { sha("what the provider kept") }
            assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), quarantine().restoreTo(id, doc))
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertEquals(CONTENT, stored(dao.get(id)!!).readText())
        }

    @Test
    fun `restored_file_edited_after_a_cut_is_never_deleted`() =
        runBlocking {
            for (cut in listOf("restored put", "result upsert", "delete id1.q")) {
                fresh()
                nextId = 0
                val f = file("Download/evil.apk")
                val id = (movePath(f) as MoveResult.Moved).id
                cutter.cutAt = cut
                try {
                    quarantine().restore(id)
                    error("not cut at $cut")
                } catch (_: Cut) {
                    cutter.disarm()
                }
                f.appendText(" and the user's edits")
                quarantine().recover()
                assertEquals(cut, "$CONTENT and the user's edits", f.readText())
                assertNothingInQuarantine()
                assertEquals(cut, sha(CONTENT), restored.get(f.path)!!.sha256)
            }
        }

    @Test
    fun `restore_whose_copy_cannot_be_deleted_never_touches_the_restored_file`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val id = (movePath(f) as MoveResult.Moved).id
            val q = stored(dao.get(id)!!)
            fs.deleteFailures[q.path] = FsFailure.OTHER
            assertEquals(RestoreResult.Restored(f.path), quarantine().restore(id))
            f.appendText(" edited")
            quarantine().recover()
            assertEquals("$CONTENT edited", f.readText())
            fs.deleteFailures.clear()
            quarantine().recover()
            assertEquals("$CONTENT edited", f.readText())
            assertNothingInQuarantine()
        }

    @Test
    fun `unknown_failure_names_no_cause`() =
        runBlocking {
            val f = file("Download/evil.apk")
            fs.copyFailure = FsFailure.OTHER
            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), movePath(f))
            fs.copyFailure = null
            fs.deleteFailures[f.path] = FsFailure.OTHER
            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), movePath(f))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()

            fs.deleteFailures.clear()
            val id = (movePath(f) as MoveResult.Moved).id
            fs.createFailures[f.path] = FsFailure.OTHER
            assertEquals(RestoreResult.Kept(RestoreResult.Kept.OTHER), quarantine().restore(id))
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
        }

    @Test
    fun `non_io_failure_after_the_original_is_deleted_ends_held_in_line`() =
        runBlocking {
            val f = file("Download/evil.apk")
            cutter.failAt = "row HELD"
            val r = movePath(f)
            val id = (r as MoveResult.Moved).id
            assertEquals(QuarantineState.HELD, dao.get(id)!!.state)
            assertFalse(f.exists())
            assertEquals(CONTENT, stored(dao.get(id)!!).readText())
        }

    @Test
    fun `non_io_failure_before_the_original_goes_leaves_nothing_pending`() =
        runBlocking {
            val f = file("Download/evil.apk")
            cutter.failAt = "copyToPart"
            assertEquals(MoveResult.NotMoved(MoveFailure.OTHER), movePath(f))
            assertEquals(CONTENT, f.readText())
            assertNothingInQuarantine()
        }

    @Test
    fun `non_io_failure_mid_restore_is_settled_in_line`() =
        runBlocking {
            for (step in listOf("row RESTORING", "restored put")) {
                fresh()
                val f = file("Download/evil.apk")
                val id = (movePath(f) as MoveResult.Moved).id
                cutter.failAt = step
                val r = quarantine().restore(id)
                assertTrue("$step: $r", r is RestoreResult.Restored || r is RestoreResult.Kept)
                assertSettled()
                assertEquals(step, 1, (if (f.exists() && f.readText() == CONTENT) 1 else 0) + copiesInQuarantine())
            }
        }

    @Test
    fun `cancelled_caller_never_leaves_a_pending_row`() =
        runBlocking {
            val f = file("Download/evil.apk")
            val q = quarantine()
            cutter.pauseAt = "row HELD"
            val job = async(start = CoroutineStart.DEFAULT) { movePath(f, q = q) }
            cutter.paused.await()
            job.cancel()
            assertTrue(runCatching { job.await() }.isFailure)
            q.delete("none") // waits for the move's lock
            assertSettled()
            assertEquals(1, (if (f.exists()) 1 else 0) + copiesInQuarantine())
        }

    // --- Fix round 2 (re-review N1) ---

    @Test
    fun `save_as_committed_then_row_delete_failing_twice_is_restored_and_keeps_the_document`() =
        runBlocking {
            val id = (movePicked().first as MoveResult.Moved).id
            val doc = document()
            cutter.refuseAt = "row deleted"
            cutter.refusals = 2
            assertEquals(RestoreResult.Restored(""), quarantine().restoreTo(id, doc))
            assertEquals(CONTENT, fs.documentFiles.getValue(doc).readText())
            assertEquals(QuarantineState.DELETING, dao.get(id)!!.state)
            quarantine().recover()
            assertNothingInQuarantine()
            assertEquals(CONTENT, fs.documentFiles.getValue(doc).readText())
        }

    @Test
    fun `restore_committed_then_failing_twice_is_restored_and_keeps_the_file`() =
        runBlocking {
            for (step in listOf("row deleted", "restored put")) {
                fresh()
                val f = file("Download/evil.apk")
                val id = (movePath(f) as MoveResult.Moved).id
                if (step == "row deleted") {
                    cutter.refuseAt = step
                    cutter.refusals = 2
                } else {
                    cutter.failAt = step
                }
                assertEquals(step, RestoreResult.Restored(f.path), quarantine().restore(id))
                assertEquals(step, CONTENT, f.readText())
                quarantine().recover()
                assertNothingInQuarantine()
                assertEquals(step, CONTENT, f.readText())
            }
        }

    /** A HELD row written directly (names and folders no move would store), with its `.q`. */
    private suspend fun held(
        name: String,
        dir: String,
    ): QuarantineEntity {
        val id = "held${++nextId}"
        qdir.mkdirs()
        File(qdir, "$id.q").writeText(CONTENT)
        val row =
            QuarantineEntity(
                id = id,
                storedName = "$id.q",
                originalName = name,
                originalDir = dir,
                origin = QuarantineOrigin.PATH,
                addedMs = NOW,
                reason = QuarantineReason.KNOWN_MALWARE,
                findings = emptyList(),
                sha256 = sha(CONTENT),
                size = CONTENT.length.toLong(),
                state = QuarantineState.HELD,
                restoreTarget = null,
                restoreDev = null,
                restoreIno = null,
                alertedKind = null,
            )
        dao.upsert(row)
        return row
    }

    private companion object {
        const val CONTENT = "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"
        const val NOW = 5_000L

        /** More steps than a move has: its last «cut» is none. */
        const val MAX_CUT = 60

        /** What the sync of a folder says when its storage does not answer. */
        val NOT_ANSWERING = listOf(OsConstants.EIO, OsConstants.ENXIO, OsConstants.ENODEV, OsConstants.ENOTCONN)

        /** What leaves the quarantine's own folder not confirmed: those, and what any other folder lets pass. */
        val NOT_CONFIRMED =
            NOT_ANSWERING +
                listOf(OsConstants.ENOSPC, OsConstants.EROFS, OsConstants.EDQUOT) +
                listOf(OsConstants.EMFILE, OsConstants.EACCES)

        /** More looks at the original than a recovery makes. */
        const val MAX_LOOKS = 7
        const val SPACE_MARGIN = 16L * 1024 * 1024

        fun sha(s: String): String =
            MessageDigest
                .getInstance("SHA-256")
                .digest(s.toByteArray())
                .joinToString("") { "%02x".format(it) }
    }
}

/** Rows of the file table for the tests of the quarantine. */
internal object FileScanQueueRows {
    fun match(
        path: String,
        sha256: String,
    ) = FileScanResultEntity(
        path = path,
        size = 1,
        mtimeMs = 1,
        sha256 = sha256,
        verdict = FileVerdict.KNOWN_MALWARE,
        status = FileStatus.COMPLETE,
        findings = emptyList(),
        issues = emptyList(),
        entries = 0,
        analyzerVersion = 1,
        hashesListAtUnix = 1,
        scannedAtMs = 1,
        moveFailure = null,
        alertedKind = "NOT_MOVED",
    )
}
