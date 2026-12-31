// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.NoFilterNative
import io.github.egt17baa.egtkorin.files.NativeFileScanEngine
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.rules.Timeout
import java.io.File
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** The registry of scan contexts, as the engine keeps it: four at most. It notes one closed while in use. */
internal class ScanContexts : NoFilterNative() {
    private var last = 0L
    private val live = mutableMapOf<Long, String?>()
    private val busy = mutableMapOf<Long, Int>()

    /** Every list opened, in order; the most contexts alive at once; and what the app did wrong. */
    val opened = mutableListOf<String?>()
    var most = 0
    val faults = mutableListOf<String>()

    /** Runs while a context opens, and while one matches, with its list. */
    @Volatile var onOpen: (String?) -> Unit = {}

    @Volatile var onMatch: (String?) -> Unit = {}

    @Volatile var available = true

    @Volatile var answer: (List<String>) -> BooleanArray = { hex -> BooleanArray(hex.size) { hex[it] in LISTED } }

    val alive: Int get() = synchronized(this) { live.size }

    override fun isEngineAvailable(): Boolean = available

    override fun nativeVerifyManifest(
        publicKeysHex: Array<String>,
        sig: ByteArray,
        manifest: ByteArray,
    ): String = error("not used")

    override fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    ) {
        if (!realCheck(sha256Hex, size, bytes)) throw KorinException("file hash does not match manifest")
    }

    override fun nativeScanOpen(
        trackersJson: String,
        hashesPath: String?,
    ): Long {
        // Looked at before the list is loaded and again after, as the engine does.
        room()
        onOpen(hashesPath)
        return synchronized(this) {
            room()
            opened += hashesPath
            live[++last] = hashesPath
            most = maxOf(most, live.size)
            last
        }
    }

    private fun room() {
        val taken = synchronized(this) { live.size }
        if (taken >= MAX) throw KorinException("too many scan contexts", KorinErrorKind.LIMIT)
    }

    override fun nativeMatchHashes(
        scan: Long,
        hashes: Array<ByteArray>,
    ): BooleanArray {
        val path =
            synchronized(this) {
                if (scan !in live) faults += "match on a closed context"
                busy.merge(scan, 1, Int::plus)
                live[scan]
            }
        try {
            onMatch(path)
            return answer(hashes.map { it.toHexString() })
        } finally {
            synchronized(this) { busy.merge(scan, -1, Int::plus) }
        }
    }

    override fun nativeScanClose(scan: Long) {
        synchronized(this) {
            if ((busy[scan] ?: 0) > 0) faults += "closed while it matched"
            if (live.remove(scan) == null && scan !in 1..last) faults += "unknown scan handle"
        }
    }

    companion object {
        const val MAX = 4

        val KNOWN = "0123456789abcdef".repeat(4)

        val LISTED = setOf(KNOWN)
    }
}

/** The second list is matched with one shared context, which gives way to those of the malware list. */
class StalkerwareMatcherTest {
    @get:Rule
    val tmp = TemporaryFolder()

    /** A lock that never opens fails its test instead of holding the whole run. */
    @get:Rule
    val limit: Timeout = Timeout.seconds(60)

    private val native = ScanContexts()
    private lateinit var malware: File
    private lateinit var second: File

    @Volatile private var listAt: Long? = 1L

    private val matcher by lazy { StalkerwareMatcher(NativeScanEngine(native, trackers()) { second }) { listAt } }

    @Before
    fun setUp() {
        malware = tmp.newFile("hashes.khs")
        second = tmp.newFile("second.khs")
    }

    private fun trackers() = TrackerSignatures { TRACKERS.byteInputStream() }

    private fun match(vararg hex: String) = runBlocking { matcher.match(hex.toList()) }

    /** The engine of the apps, as the graph builds it. */
    private fun apps() = NativeScanEngine(native, trackers(), matcher::givingWay) { malware }

    /** The engine of the files, as the graph builds it, with the list at [path]. */
    private fun files(path: () -> String): NativeFileScanEngine {
        val ids = { emptySet<String>() }
        return NativeFileScanEngine(native, { TRACKERS }, path, NoAnalyzer, ids, matcher::givingWay)
    }

    private object NoAnalyzer : Analyzer {
        override suspend fun analyzeAppFiles(
            fds: List<ParcelFileDescriptor>,
            budgetMs: Long,
            dexBudgetBytes: Long,
        ): AnalyzerOutcome = error("not used")

        override suspend fun analyzeFile(
            fd: ParcelFileDescriptor,
            budgetMs: Long,
        ): AnalyzerOutcome = error("not used")

        override fun release() = Unit

        override fun releaseIfIdle() = Unit
    }

    private fun CountDownLatch.met() = assertTrue("not reached", await(WAIT_S, TimeUnit.SECONDS))

    @Test
    fun answers_in_order_and_keeps_one_context_while_the_list_is_the_same() {
        val answer = checkNotNull(match(OTHER, ScanContexts.KNOWN, OTHER))
        assertEquals(listOf(false, true, false), answer.known)
        assertEquals(1L, answer.listAt)
        assertEquals(listOf(true), checkNotNull(match(ScanContexts.KNOWN)).known)
        assertEquals(listOf(second.absolutePath), native.opened)

        listAt = 2
        assertEquals(2L, checkNotNull(match(ScanContexts.KNOWN)).listAt)
        assertEquals("a new list, a new context", 2, native.opened.size)
        assertEquals("and the old one closed", 1, native.alive)

        matcher.release()
        matcher.release() // with none, nothing
        assertEquals(0, native.alive)
        assertNotNull(match(ScanContexts.KNOWN))
        assertEquals(emptyList<String>(), native.faults)
    }

    @Test
    fun at_most_four_contexts_with_apps_files_and_the_second_list() {
        val batch = apps().open()
        var path = "/lists/one.khs"
        val files = files { path }
        val using = CountDownLatch(1)
        val letGo = CountDownLatch(1)
        native.onMatch = {
            if (it == "/lists/one.khs") using.countDown().also { letGo.await(WAIT_S, TimeUnit.SECONDS) }
        }

        runBlocking(Dispatchers.IO) {
            val old = async { files.knownHashes(listOf(OTHER)) }
            using.met()
            path = "/lists/two.khs" // the one in use is retired, not closed
            assertNotNull(files.knownHashes(listOf(OTHER)))
            assertEquals(3, native.alive)

            native.onOpen = { Thread.sleep(SHORT_MS) } // long enough for all of them to ask for a context
            val answers = (1..20).map { async { matcher.match(listOf(ScanContexts.KNOWN, OTHER)) } }.awaitAll()

            assertEquals("none lost", 20, answers.count { it?.known == listOf(true, false) })
            assertEquals(4, native.most)
            letGo.countDown()
            assertEquals(listOf(false), old.await())
        }
        matcher.release()
        files.releaseContext()
        batch.close()
        assertEquals(0, native.alive)
        assertEquals(emptyList<String>(), native.faults)
    }

    @Test
    fun opening_the_malware_list_makes_the_second_give_way() {
        val held = (1..3).map { native.nativeScanOpen(TRACKERS, null) }
        assertNotNull(match(ScanContexts.KNOWN))
        assertEquals(4, native.alive)
        val session = apps().open()
        assertEquals("the second gave its place", 4, native.alive)
        assertNull("and now there is none for it", match(ScanContexts.KNOWN))

        session.close()
        assertNotNull(match(ScanContexts.KNOWN))
        val files = files { malware.absolutePath }
        assertEquals(listOf(false), runBlocking { files.knownHashes(listOf(OTHER)) })
        files.releaseContext()
        held.forEach(native::nativeScanClose)
        assertEquals(0, native.alive)
    }

    /** Two lists replaced while in use, and a comparison that asks for the place just as the malware list opens. */
    private fun placeIsKept(appsLast: Boolean) {
        var path = "/lists/one.khs"
        val files = files { path }
        val using = mapOf("/lists/one.khs" to CountDownLatch(1), "/lists/two.khs" to CountDownLatch(1))
        val letGo = CountDownLatch(1)
        native.onMatch = { list -> using[list]?.let { it.countDown().also { letGo.await(WAIT_S, TimeUnit.SECONDS) } } }
        val others = mutableListOf<Thread>()
        val comparing: (String?) -> Unit = { list ->
            if (list != second.absolutePath) others += thread { match(ScanContexts.KNOWN) }.also { it.join(SHORT_MS) }
        }

        runBlocking(Dispatchers.IO) {
            val old =
                using.map { (list, inUse) ->
                    path = list
                    async { files.knownHashes(listOf(OTHER)) }.also { inUse.met() }
                }
            path = malware.absolutePath
            val filesMatch = suspend { assertEquals("files", listOf(false), files.knownHashes(listOf(OTHER))) }
            if (appsLast) filesMatch()
            native.onOpen = comparing
            val batch = apps().open()
            if (!appsLast) filesMatch()
            assertEquals(4, native.alive)

            native.onOpen = {}
            letGo.countDown()
            old.awaitAll().forEach { assertEquals(listOf(false), it) }
            batch.close()
        }
        others.forEach { it.join() }
        assertTrue("it asked", others.isNotEmpty())
        files.releaseContext()
        matcher.release()
        assertEquals(0, native.alive)
        assertEquals(emptyList<String>(), native.faults)
    }

    @Test
    fun no_comparison_takes_the_place_the_apps_were_left() = placeIsKept(appsLast = true)

    @Test
    fun no_comparison_takes_the_place_the_files_were_left() = placeIsKept(appsLast = false)

    @Test
    fun release_waits_for_the_comparison_in_progress() {
        val using = CountDownLatch(1)
        val letGo = CountDownLatch(1)
        native.onMatch = { using.countDown().also { letGo.await(WAIT_S, TimeUnit.SECONDS) } }
        runBlocking(Dispatchers.IO) {
            val answer = async { matcher.match(listOf(ScanContexts.KNOWN)) }
            using.met()
            val releasing = thread { matcher.release() }
            releasing.join(SHORT_MS)
            assertTrue("it waits", releasing.isAlive)
            assertEquals(1, native.alive)
            letGo.countDown()
            assertEquals(listOf(true), answer.await()?.known)
            releasing.join()
        }
        assertEquals(0, native.alive)
        assertEquals(emptyList<String>(), native.faults)
    }

    @Test
    fun refused_context_is_not_compared() {
        val held = (1..4).map { native.nativeScanOpen(TRACKERS, null) }
        assertNull(match(ScanContexts.KNOWN))
        native.nativeScanClose(held.first())
        assertEquals("the next one tries again", listOf(true), match(ScanContexts.KNOWN)?.known)
    }

    @Test
    fun missing_list_is_not_compared() {
        listAt = null
        assertNull(match(ScanContexts.KNOWN))
        assertEquals("nothing opened without a list", emptyList<String?>(), native.opened)
        listAt = 1
        second.delete()
        assertNull(match(ScanContexts.KNOWN))
        second.writeText("x")
        native.available = false
        assertNull(match(ScanContexts.KNOWN))
        native.available = true
        assertNotNull(match(ScanContexts.KNOWN))
        listAt = null
        assertNull("the list went away", match(ScanContexts.KNOWN))
        assertEquals("and its context with it", 0, native.alive)
        val unreadable = StalkerwareMatcher({ error("not opened") }) { throw IOException("EIO") }
        assertNull(runBlocking { unreadable.match(listOf(ScanContexts.KNOWN)) })
    }

    @Test
    fun answer_of_another_size_is_not_compared() {
        for (size in listOf(0, 1, 3)) {
            native.answer = { BooleanArray(size) }
            assertNull("$size", match(ScanContexts.KNOWN, OTHER))
            assertEquals(0, native.alive)
        }
    }

    /** What the engine of the scans gives is not trusted either: the size is looked at here too. */
    @Test
    fun session_that_answers_another_size_is_not_compared() {
        val session =
            object : ScanSession {
                override fun hash(
                    paths: List<String>,
                    budgetMs: Long,
                ): NativeScan = error("not used")

                override fun match(hashes: List<ByteArray>) = BooleanArray(hashes.size + 1)

                override fun close() = Unit
            }
        assertNull(runBlocking { StalkerwareMatcher({ session }) { 1 }.match(listOf(ScanContexts.KNOWN)) })
    }

    @Test
    fun engine_that_is_not_linked_is_not_compared() {
        val unlinked = StalkerwareMatcher({ throw NoClassDefFoundError("no") }) { 1 }
        assertNull(runBlocking { unlinked.match(listOf(ScanContexts.KNOWN)) })
    }

    @Test
    fun match_that_fails_is_not_compared_and_starts_afresh() {
        for (failure in listOf(KorinException("unknown scan handle"), IOException("EIO"), UnsatisfiedLinkError("no"))) {
            native.onMatch = { throw failure }
            assertNull("$failure", match(ScanContexts.KNOWN))
            assertEquals("$failure", 0, native.alive)
            native.onMatch = {}
            assertNotNull("$failure", match(ScanContexts.KNOWN))
        }
    }

    @Test
    fun bad_hex_is_not_compared() {
        val bad =
            listOf(
                "",
                ScanContexts.KNOWN.uppercase(),
                ScanContexts.KNOWN.dropLast(1),
                ScanContexts.KNOWN + "0",
                ScanContexts.KNOWN.dropLast(1) + "g",
                "$ScanContexts.KNOWN\n",
            )
        for (hex in bad) assertNull(hex, match(OTHER, hex))
        assertNull("nothing to compare says nothing", match())
        assertEquals(emptyList<String?>(), native.opened)
    }

    @Test
    fun list_changing_during_the_match_keeps_the_old_date() {
        native.onOpen = { listAt = 2 }
        assertEquals(1L, match(ScanContexts.KNOWN)?.listAt)
        assertEquals(1, native.opened.size)
        assertEquals(2L, match(ScanContexts.KNOWN)?.listAt)
        assertEquals("opened again", 2, native.opened.size)
        assertEquals(1, native.alive)
    }

    @Test
    fun cancellation_closes_the_context_and_is_rethrown() {
        native.onMatch = { throw CancellationException("stop") }
        assertThrows(CancellationException::class.java) { match(ScanContexts.KNOWN) }
        assertEquals(0, native.alive)

        // The one who asked is cancelled while the engine matches.
        val using = CountDownLatch(1)
        val letGo = CountDownLatch(1)
        native.onMatch = { using.countDown().also { letGo.await(WAIT_S, TimeUnit.SECONDS) } }
        var answered = false
        runBlocking(Dispatchers.IO) {
            val job = launch { matcher.match(listOf(ScanContexts.KNOWN)).also { answered = true } }
            using.met()
            job.cancel()
            letGo.countDown()
            job.join()
        }
        assertEquals(false, answered)
        assertEquals(0, native.alive)
        assertEquals(emptyList<String>(), native.faults)
    }

    /** Whoever is cancelled while waiting for its turn takes nothing from the others. */
    @Test
    fun cancelled_while_it_waits_leaves_the_context_of_the_others() {
        val using = CountDownLatch(1)
        val letGo = CountDownLatch(1)
        native.onMatch = { using.countDown().also { letGo.await(WAIT_S, TimeUnit.SECONDS) } }
        runBlocking(Dispatchers.IO) {
            val first = async { matcher.match(listOf(ScanContexts.KNOWN)) }
            using.met()
            val waiting = launch { matcher.match(listOf(OTHER)) }
            delay(SHORT_MS)
            waiting.cancel()
            letGo.countDown()
            assertEquals(listOf(true), first.await()?.known)
            waiting.join()
        }
        assertEquals(1, native.alive)
        assertNotNull(match(ScanContexts.KNOWN))
        assertEquals("the same one", 1, native.opened.size)
    }

    private companion object {
        const val WAIT_S = 20L
        const val SHORT_MS = 200L
        const val TRACKERS = """{"format":1,"license":"Apache-2.0","trackers":[]}"""
        val OTHER = "fedcba9876543210".repeat(4)
    }
}
