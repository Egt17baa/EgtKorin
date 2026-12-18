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
 * Lane D step 0 (decisions-7 §6.3, route S): the table of a container's entry hashes. Stored only for a complete row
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
            assertTrue("bounded about 93 KB (decisions-7 §6.3)", maxBytes <= 96_000)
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

    @Test
    fun `unpack_refuses_a_corrupt_cell - a length that is not whole hashes or over the cap`() {
        assertNull(EntryHashes.unpack(ByteArray(31)))
        assertNull(EntryHashes.unpack(ByteArray((EntryHashes.MAX_HASHES + 1) * EntryHashes.HASH_BYTES)))
        assertEquals(2, EntryHashes.unpack(ByteArray(64))?.size)
    }
}
