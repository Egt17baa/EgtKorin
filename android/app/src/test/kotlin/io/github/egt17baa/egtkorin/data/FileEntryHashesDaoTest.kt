// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.data

import androidx.room.Room
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Lane D step 0 (route S): the table of a container's entry hashes. Stored only for a complete row
 * of the same content, bounded, read back only for that content, and gone with the row.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileEntryHashesDaoTest {
    private lateinit var db: AppDatabase
    private val sha = "ab".repeat(32)
    private val path = "/storage/emulated/0/Documents/a.zip"

    @Before
    fun open() {
        db =
            Room
                .inMemoryDatabaseBuilder(RuntimeEnvironment.getApplication(), AppDatabase::class.java)
                .allowMainThreadQueries()
                .build()
    }

    @After
    fun close() = db.close()

    private fun hex(i: Int): String = "%064x".format(i)

    private fun bytes(i: Int): ByteArray = EntryHashes.pack(listOf(hex(i)))!!

    @Test
    fun `stored_for_a_complete_row - read back sorted, distinct, as 32-byte hashes`() =
        runBlocking {
            db.fileScans().upsert(fileRow(path).copy(entries = 3))
            val dao = db.fileEntryHashes()

            assertTrue(dao.storeComplete(path, sha, listOf(hex(3), hex(1), hex(3).uppercase(), hex(2))))

            val read = dao.hashesOf(path, sha)!!
            assertEquals(3, read.size)
            for ((i, h) in read.withIndex()) assertArrayEquals(bytes(i + 1), h)
            assertEquals(EntryHashesUsage(1, 3L * EntryHashes.HASH_BYTES), dao.usage())
        }

    @Test
    fun `an_empty_entry_list_is_stored - told apart from no stored list`() =
        runBlocking {
            db.fileScans().upsert(fileRow(path))
            val dao = db.fileEntryHashes()
            assertNull("nothing stored yet", dao.hashesOf(path, sha))

            assertTrue(dao.storeComplete(path, sha, emptyList()))

            assertEquals(emptyList<ByteArray>(), dao.hashesOf(path, sha))
        }

    @Test
    fun `never_stored_without_a_complete_row_of_that_content - and a refusal clears what was there`() =
        runBlocking {
            val dao = db.fileEntryHashes()
            assertFalse("no row", dao.storeComplete(path, sha, listOf(hex(1))))

            db.fileScans().upsert(fileRow(path))
            assertTrue(dao.storeComplete(path, sha, listOf(hex(1))))
            assertFalse("another content", dao.storeComplete(path, "cd".repeat(32), listOf(hex(1))))
            assertNull("a refusal leaves nothing of the old list", dao.hashesOf(path, sha))

            for (status in listOf(FileStatus.PARTIAL, FileStatus.FAILED, FileStatus.HASHED)) {
                db.fileScans().upsert(fileRow(path).copy(status = status))
                assertFalse(status.name, dao.storeComplete(path, sha, listOf(hex(1))))
            }
            db.fileScans().upsert(fileRow(path).copy(sha256 = null))
            assertFalse("no hash", dao.storeComplete(path, sha, listOf(hex(1))))
            assertEquals(EntryHashesUsage(0, 0), dao.usage())
        }

    /**
     * Lane D-files, N-2 with b2: a declared limit (`hash_only_format` alone) reported every entry, so
     * its list is complete and stored; any other issue, an unknown code or a COMPLETE row that carries an issue is not.
     */
    @Test
    fun `a_declared_limit_row_stores_its_list - hash_only_format alone, nothing else`() =
        runBlocking {
            val dao = db.fileEntryHashes()
            val hashOnly = fileRow(path).copy(status = FileStatus.PARTIAL, issues = listOf("hash_only_format"))
            db.fileScans().upsert(hashOnly)
            assertTrue(dao.storeComplete(path, sha, listOf(hex(1))))

            val refused =
                listOf(
                    hashOnly.copy(issues = listOf("hash_only_format", "time_limit")),
                    hashOnly.copy(issues = listOf("result_limit")),
                    hashOnly.copy(issues = listOf("hash_only_format", "no_hash_list")),
                    hashOnly.copy(issues = listOf("a_code_this_app_does_not_know")),
                    // A read of 0 bytes reported nothing of the file.
                    hashOnly.copy(issues = listOf("read_empty")),
                    hashOnly.copy(issues = listOf("hash_only_format", "read_empty")),
                    hashOnly.copy(issues = emptyList()),
                    hashOnly.copy(status = FileStatus.FAILED),
                    hashOnly.copy(status = FileStatus.HASHED),
                    fileRow(path).copy(issues = listOf("time_limit")),
                )
            for (row in refused) {
                db.fileScans().upsert(row)
                assertFalse("${row.status} ${row.issues}", dao.storeComplete(path, sha, listOf(hex(1))))
                assertNull(dao.hashesOf(path, sha))
            }
        }

    /** N-2: the queue writes a row and its list in one transaction; a rewrite without a list leaves none. */
    @Test
    fun `writeRow_stores_the_row_and_its_list - a rewrite without one drops the old list`() =
        runBlocking {
            val dao = db.fileEntryHashes()
            val row = fileRow(path).copy(entries = 2)

            assertTrue(dao.writeRow(row, listOf(hex(1), hex(2))))
            assertEquals(row, db.fileScans().get(path))
            assertEquals(2, dao.hashesOf(path, sha)?.size)

            assertFalse(dao.writeRow(row.copy(scannedAtMs = 5), null))
            assertEquals(5L, db.fileScans().get(path)?.scannedAtMs)
            assertNull("an old list never stands in for a row written without one", dao.hashesOf(path, sha))

            assertTrue(dao.writeRow(row.copy(scannedAtMs = 6), listOf(hex(1))))
            assertEquals(1, dao.hashesOf(path, sha)?.size)

            // Step 1 of a scan (HASHED) keeps no list, whatever it is given; the row is written all the same.
            assertFalse(dao.writeRow(row.copy(status = FileStatus.HASHED), listOf(hex(1))))
            assertEquals(FileStatus.HASHED, db.fileScans().get(path)?.status)
            assertNull(dao.hashesOf(path, sha))
            assertEquals(EntryHashesUsage(0, 0), dao.usage())
        }

    /**
     * F7: the stored size of the entry hashes of archives of 3 000, 5 000 and 9 000
     * distinct entries, in the cell and on disk (a file database, journal TRUNCATE, so its length is its pages; free
     * pages of the rows written before are reused, so the growth can be a little under the cell). Over
     * [EntryHashes.MAX_HASHES] nothing is stored: that container waits for a read.
     */
    @Test
    fun `f7_stored_size_of_3000_5000_and_9000_entries`() =
        runBlocking {
            val app = RuntimeEnvironment.getApplication()
            val name = "f7-entry-hashes.db"
            app.deleteDatabase(name)
            val disk =
                Room
                    .databaseBuilder(app, AppDatabase::class.java, name)
                    .setJournalMode(androidx.room.RoomDatabase.JournalMode.TRUNCATE)
                    .allowMainThreadQueries()
                    .build()
            try {
                val file = app.getDatabasePath(name)
                val sizes =
                    listOf(3_000, 5_000, 9_000).map { n ->
                        val p = "/storage/emulated/0/Download/a$n.zip"
                        disk.fileScans().upsert(fileRow(p).copy(entries = n))
                        val before = file.length()
                        val stored = disk.fileEntryHashes().writeRow(fileRow(p).copy(entries = n), (1..n).map(::hex))
                        Triple(n, stored, file.length() - before)
                    }
                val usage = disk.fileEntryHashes().usage()
                println("F7 entry hashes: $sizes; cells: $usage")
                assertEquals(listOf(true, false, false), sizes.map { it.second })
                assertEquals(EntryHashesUsage(1, 3_000L * EntryHashes.HASH_BYTES), usage)
                assertTrue("3 000 entries on disk: ${sizes[0].third} B", sizes[0].third in 88_000L..120_000L)
                for (n in listOf(5_000, 9_000)) {
                    val p = "/storage/emulated/0/Download/a$n.zip"
                    assertNull("$n entries: nothing stored, read the file", disk.fileEntryHashes().hashesOf(p, sha))
                }
            } finally {
                disk.close()
                app.deleteDatabase(name)
            }
        }

    @Test
    fun `refused_when_a_hash_is_malformed_or_the_list_is_over_the_cap`() =
        runBlocking {
            db.fileScans().upsert(fileRow(path))
            val dao = db.fileEntryHashes()
            val fullWidthZero = "\uFF10" + hex(1).drop(1) // Character.digit reads it as 0: not ASCII hex
            for (bad in listOf("", "ab", "zz".repeat(32), hex(1) + "0", " " + hex(1).drop(1), fullWidthZero)) {
                assertFalse(bad, dao.storeComplete(path, sha, listOf(hex(1), bad)))
            }
            val atCap = (1..EntryHashes.MAX_HASHES).map(::hex)
            assertTrue(dao.storeComplete(path, sha, atCap))
            assertEquals(EntryHashes.MAX_HASHES, dao.hashesOf(path, sha)?.size)
            assertFalse(dao.storeComplete(path, sha, atCap + hex(0)))
            assertNull(dao.hashesOf(path, sha))
            val maxBytes = EntryHashes.MAX_HASHES * EntryHashes.HASH_BYTES
            assertTrue("bounded about 93 KB", maxBytes <= 96_000)
        }

    @Test
    fun `read_back_only_for_the_content_it_was_stored_for`() =
        runBlocking {
            db.fileScans().upsert(fileRow(path))
            val dao = db.fileEntryHashes()
            assertTrue(dao.storeComplete(path, sha, listOf(hex(1))))

            assertNull(dao.hashesOf(path, "cd".repeat(32)))
            assertNull(dao.hashesOf("/other", sha))
            // The row changes content by an UPDATE that is not a rewrite: the stored list no longer reads back.
            db.openHelper.writableDatabase.execSQL(
                "UPDATE file_scan_results SET sha256 = ? WHERE path = ?",
                arrayOf("cd".repeat(32), path),
            )
            assertNull(dao.hashesOf(path, sha))
            assertNull(dao.hashesOf(path, "cd".repeat(32)))
        }

    @Test
    fun `deleted_with_the_row - and when the row is written again`() =
        runBlocking {
            val dao = db.fileEntryHashes()
            db.fileScans().upsert(fileRow(path))
            db.fileScans().upsert(fileRow("/keep.zip"))
            assertTrue(dao.storeComplete(path, sha, listOf(hex(1))))
            assertTrue(dao.storeComplete("/keep.zip", sha, listOf(hex(2))))

            db.fileScans().delete(listOf(path))
            assertNull(dao.hashesOf(path, sha))
            assertEquals(1, dao.hashesOf("/keep.zip", sha)?.size)

            // A rewrite of the row (upsert replaces it) drops its list: whoever writes a row stores its list again.
            db.fileScans().upsert(fileRow("/keep.zip").copy(scannedAtMs = 10))
            assertNull(dao.hashesOf("/keep.zip", sha))
            assertEquals(EntryHashesUsage(0, 0), dao.usage())
        }

    @Test
    fun `stamping_the_row_keeps_its_list - the list date is an update, not a rewrite`() =
        runBlocking {
            val dao = db.fileEntryHashes()
            db.fileScans().upsert(fileRow(path))
            assertTrue(dao.storeComplete(path, sha, listOf(hex(1))))

            db.fileScans().setHashesListAt(path, sha, 200)
            db.fileScans().setAlerted(path, "RISK")

            assertEquals(1, dao.hashesOf(path, sha)?.size)
        }

    @Test
    fun `explicit_delete - one path only`() =
        runBlocking {
            val dao = db.fileEntryHashes()
            db.fileScans().upsert(fileRow(path))
            assertTrue(dao.storeComplete(path, sha, listOf(hex(1))))
            dao.delete(path)
            assertNull(dao.hashesOf(path, sha))
            assertEquals(sha, db.fileScans().get(path)?.sha256)
        }

    private fun large(
        status: FileStatus = FileStatus.PARTIAL,
        issues: List<String> = listOf("time_limit"),
    ) = fileRow(path).copy(size = EntryHashes.LARGE_FILE_BYTES + 1, status = status, issues = issues)

    /** A file read in pages keeps what it read: up to 10 000 hashes, of a partial file too, with where it is. */
    @Test
    fun `a_large_file_keeps_its_hashes_while_it_is_partial - and where it was`() =
        runBlocking {
            val dao = db.fileEntryHashes()
            val progress = LargeFileProgressEntity(path, 5, "9:z", 4, 12_000, 0, false, 1)
            val all = (1..EntryHashes.MAX_LARGE_HASHES).map(::hex)

            assertTrue(dao.writeRow(large(), all, progress))

            assertEquals(10_000, dao.hashesOf(path, sha)?.size)
            assertTrue("320 KB at most", dao.usage().bytes <= 320_000)
            assertEquals(progress, dao.progressOf(path))
            assertEquals(listOf(path), dao.halfRead())
            assertFalse("one more than the limit", dao.writeRow(large(), all + hex(0), progress))

            // Written again with nothing: the hashes and the place go, as with any other row.
            assertFalse(dao.writeRow(large(), null, null))
            assertNull(dao.hashesOf(path, sha))
            assertNull(dao.progressOf(path))

            for (status in listOf(FileStatus.FAILED, FileStatus.HASHED)) {
                assertFalse(status.name, dao.writeRow(large(status), listOf(hex(1)), null))
            }
            val ordinary = large().copy(size = EntryHashes.LARGE_FILE_BYTES)
            assertFalse("an ordinary partial file", dao.writeRow(ordinary, listOf(hex(1)), null))
            val complete = ordinary.copy(status = FileStatus.COMPLETE, issues = emptyList())
            assertFalse("an ordinary file's own limit", dao.writeRow(complete, all, null))
        }

    /** Before a page is asked for, only its place is written: the row and the hashes stay. */
    @Test
    fun `the_place_is_written_alone - never for a file with no row`() =
        runBlocking {
            val dao = db.fileEntryHashes()
            val begun = LargeFileProgressEntity(path, 5, "", 0, 0, 0, false, 0)
            val later = begun.copy(spentMs = 60_000)
            assertFalse(dao.setProgress(begun, later))
            assertTrue(dao.writeRow(large(), listOf(hex(1)), begun))
            assertTrue(dao.setProgress(begun, later))
            assertFalse("it is not there any more", dao.setProgress(begun, begun.copy(pages = 9)))
            assertEquals(later, dao.progressOf(path))
            assertEquals(1, dao.hashesOf(path, sha)?.size)
            assertEquals(large(), db.fileScans().get(path))

            dao.writeRow(large(), listOf(hex(1)), null)
            assertFalse("it waits for nothing", dao.setProgress(later, begun))
            assertNull(dao.progressOf(path))

            // The one that was begun goes first.
            dao.writeRow(large(), null, later)
            dao.writeRow(large().copy(path = "/a"), null, begun.copy(path = "/a"))
            assertEquals(listOf(path, "/a"), dao.halfRead())
        }

    @Test
    fun `unpack_refuses_a_corrupt_cell - a length that is not whole hashes or over the cap`() {
        assertNull(EntryHashes.unpack(ByteArray(31)))
        assertNull(EntryHashes.unpack(ByteArray((EntryHashes.MAX_LARGE_HASHES + 1) * EntryHashes.HASH_BYTES)))
        assertEquals(2, EntryHashes.unpack(ByteArray(64))?.size)
    }
}
