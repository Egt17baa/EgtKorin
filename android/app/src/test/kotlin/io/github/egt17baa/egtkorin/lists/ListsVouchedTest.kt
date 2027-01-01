// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.time.Instant

/**
 * After a change of keys the signature says whether the installed lists count, and not whether the phone could write it
 * down: with a full storage, lists that verify protect as before, and those of a revoked key never do.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ListsVouchedTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val signer = TestSigner()
    private val server = FakeReleaseServer()
    private val now = Instant.parse("2026-12-06T12:00:00Z").toEpochMilli()
    private val oldKeys = listOf("1a".repeat(32))
    private val newKeys = listOf("2b".repeat(32))
    private val both = oldKeys + newKeys
    private val release1 =
        TestRelease("2026-12-05T00:00:00Z", listOf(testList("ads", "ads"), testList("malware", "malware")), signer)
    private lateinit var root: File
    private lateinit var disk: FileListsStore

    /** The pointer cannot be written; the rest of the store works. */
    private var full = true
    private val store: ListsStore by lazy {
        object : ListsStore by disk {
            override fun markVerified(keys: String) = if (full) throw IOException("full") else disk.markVerified(keys)

            override fun repoint(
                generation: File,
                generatedAtUnix: Long,
                lists: List<String>,
                verifiedWithKeys: String,
                named: Set<String>?,
                withheld: Set<String>,
                incomplete: Set<String>?,
                carried: Map<String, Long>,
            ) = if (full) {
                throw IOException("full")
            } else {
                disk.repoint(generation, generatedAtUnix, lists, verifiedWithKeys, named, withheld, incomplete, carried)
            }
        }
    }

    /** What the filter was told, and how many files had been asked for by then. */
    private val told = mutableListOf<Pair<ActiveLists?, Int>>()

    @Before
    fun setUp() {
        root = tmp.newFolder("lists")
        disk = FileListsStore(root)
        server.files = release1.files()
        runBlocking { updater(disk, FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        assertNotNull(disk.trusted(oldKeys))
        server.requests.clear()
        told.clear()
    }

    @After
    fun tearDown() = server.close()

    private fun updater(
        into: ListsStore,
        engine: FakeEngine,
        keys: List<String>,
        onRevoked: OnListsRevoked = OnListsRevoked { },
    ) = ListsUpdater(
        into,
        server.downloader(),
        engine,
        { now },
        publicKeys = keys,
        onListsChanged = { told += it to server.requests.size },
        onRevoked = onRevoked,
    )

    @Test
    fun lists_that_verify_count_though_it_cannot_be_written_and_the_filter_is_told_first() {
        server.files = emptyMap()
        assertNull(store.trusted(both))

        val updater = updater(store, FakeEngine(signer, both), both)
        val result = runBlocking { updater.runOnce() }

        assertEquals("the run went on", UpdateResult.Failed(UpdateFailure.NETWORK), result)
        assertEquals(disk.active(), store.trusted(both))
        assertEquals("nothing was written", ListsKeys.fingerprint(oldKeys), disk.verifiedWithKeys())
        assertEquals("told once, before the download", listOf(disk.active() to 0), told)
        assertTrue(server.requests.isNotEmpty())
        assertNull("another process looks again", FileListsStore(root).trusted(both))
        assertNull("nor for other keys", store.trusted(newKeys))

        full = false
        runBlocking { updater.installBundled() }
        assertEquals(ListsKeys.fingerprint(both), disk.verifiedWithKeys())
        assertEquals("and no more", 1, told.size)
    }

    @Test
    fun lists_of_a_revoked_key_never_count_whatever_fails() {
        // They counted in this very process, until their key went.
        runBlocking { updater(store, FakeEngine(signer, both), both).installBundled() }
        assertNotNull(store.trusted(both))
        told.clear()
        val undeletable =
            object : ListsStore by store {
                override fun reset() = Unit
            }
        val broken = OnListsRevoked { throw IllegalStateException("database is locked") }
        for ((into, forget) in listOf(store to broken, undeletable to OnListsRevoked { })) {
            val updater = updater(into, FakeEngine(TestSigner(), newKeys), newKeys, forget)
            runBlocking { updater.installBundled() }
            assertNotNull("still on the disk", into.active())
            assertNull(into.trusted(newKeys))
            assertNull("nor for the keys of before, once it was refused", into.trusted(both))
            assertEquals(emptyList<Any>(), told)
        }
    }

    /** The manifest of a withheld kind's copy is of another signature: it is out, in memory as on the disk. */
    @Test
    fun a_kept_copy_that_does_not_verify_is_out_though_it_cannot_be_written() {
        val ads = listOf(testList("ads", "two"))
        val later = TestRelease("2026-12-06T00:00:00Z", ads, signer, withheld = listOf("malware"))
        server.files = later.files()
        runBlocking { updater(disk, FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        val copy = checkNotNull(disk.trusted(oldKeys)).kept.getValue("malware")
        File(copy.parentFile, "kept-malware.manifest.sig").writeBytes(ByteArray(64))

        runBlocking { updater(store, FakeEngine(signer, both), both).installBundled() }

        assertEquals("the pointer still names it", setOf("malware"), checkNotNull(disk.active()).kept.keys)
        val trusted = checkNotNull(store.trusted(both))
        assertEquals(emptyMap<String, File>(), trusted.kept)
        assertEquals(emptyMap<String, Long>(), trusted.keptAt)
        assertEquals(setOf("malware"), trusted.withheld)

        // A pointer of before, that does not say what came out incomplete: learning it brings no such copy back.
        File(root, "active").apply { writeText(toPointerV3(readText())) }
        var writes = 0
        val once =
            object : ListsStore by disk {
                @Suppress("LongParameterList")
                override fun repoint(
                    generation: File,
                    generatedAtUnix: Long,
                    lists: List<String>,
                    verifiedWithKeys: String,
                    named: Set<String>?,
                    withheld: Set<String>,
                    incomplete: Set<String>?,
                    carried: Map<String, Long>,
                ) {
                    if (writes++ == 0) throw IOException("full")
                    val at = generatedAtUnix
                    disk.repoint(generation, at, lists, verifiedWithKeys, named, withheld, incomplete, carried)
                }
            }
        runBlocking { updater(once, FakeEngine(signer, both), both).installBundled() }
        assertEquals(2, writes)
        assertEquals(ListsKeys.fingerprint(both), disk.verifiedWithKeys())
        assertEquals(emptyMap<String, File>(), checkNotNull(disk.active()).kept)
    }

    /** What was noted is of one generation: another one has to verify by itself. */
    @Test
    fun what_was_noted_of_a_generation_is_not_of_the_next() {
        runBlocking { updater(store, FakeEngine(signer, both), both).installBundled() }
        assertNotNull(store.trusted(both))
        server.files = TestRelease("2026-12-06T00:00:00Z", listOf(testList("ads", "two")), signer).files()
        runBlocking { updater(disk, FakeEngine(signer, oldKeys), oldKeys).runOnce() }
        assertEquals(2, disk.generations().size)

        assertNull(store.trusted(both))
    }

    /** Not even the generation is left: what it sealed is forgotten all the same. */
    @Test
    fun an_unreadable_pointer_with_no_generation_is_told_too() {
        disk.generations().forEach { it.deleteRecursively() }
        File(root, "active").writeText("garbage")
        val revoked = mutableListOf<Long?>()

        val outcome = disk.recoverPointer(FakeEngine(signer, both), both, { revoked += it }, ::readFileBounded)

        assertEquals(PointerRecovery.Reset, outcome)
        assertEquals(listOf<Long?>(null), revoked)
    }

    /** An engine that cannot read the manifest [failures] times. */
    private inner class Unreadable(
        var failures: Int,
    ) : FakeEngine(signer, both) {
        override fun nativeVerifyManifest(
            publicKeysHex: Array<String>,
            sig: ByteArray,
            manifest: ByteArray,
        ): String {
            if (failures-- > 0) throw KorinException("no memory", KorinErrorKind.MEMORY)
            return super.nativeVerifyManifest(publicKeysHex, sig, manifest)
        }
    }

    @Test
    fun a_manifest_that_cannot_be_read_counts_for_nothing_until_a_retry_reads_it() =
        runTest {
            val updater = updater(store, Unreadable(failures = 9), both)
            updater.installBundled()
            assertNull(store.trusted(both))
            assertEquals(now to UpdateResult.Failed(UpdateFailure.STORAGE), updater.lastResult.value)
            val job = launch { updater.retryWhileNotReady() }

            updater.lastResult.first { it == null }
            job.cancel()

            assertEquals(disk.active(), store.trusted(both))
            assertEquals("the filter is told", listOf(disk.active() to 0), told)
            val minutes = 1 + 2 + 4 + 8 + 16 + 32 + 60 + 60 + 60L
            assertEquals(minutes * 60_000, currentTime)
        }

    @Test
    fun with_everything_ready_there_is_no_retry() =
        runTest {
            val updater = updater(store, Unreadable(failures = 1), both)
            updater.installBundled()
            val job = launch { updater.retryWhileNotReady() }
            updater.lastResult.first { it == null }
            val at = currentTime
            testScheduler.advanceUntilIdle()
            assertEquals("nothing else is waited for", at, currentTime)
            job.cancel()
        }
}
