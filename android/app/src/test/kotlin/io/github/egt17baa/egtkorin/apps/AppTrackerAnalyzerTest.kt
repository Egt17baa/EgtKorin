// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.os.IBinder
import android.os.IInterface
import android.os.Parcel
import android.os.ParcelFileDescriptor
import io.github.egt17baa.egtkorin.analyzer.ANALYZER_PROTOCOL
import io.github.egt17baa.egtkorin.analyzer.Analyzer
import io.github.egt17baa.egtkorin.analyzer.AnalyzerBinder
import io.github.egt17baa.egtkorin.analyzer.AnalyzerClient
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.analyzer.IFileAnalyzer
import io.github.egt17baa.egtkorin.core.ENGINE_ANALYZER_VERSION
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.NoFilterNative
import io.github.egt17baa.egtkorin.data.ScanStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileDescriptor
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * The tracker step over the isolated analyzer (Plan 5b Task 6): real read-only descriptors on temporary files, a
 * fake [Analyzer] (and, for «Pausar», the real [AnalyzerClient] over a fake binding), and a reply validator that
 * accepts the canonical JSON as the engine returns it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AppTrackerAnalyzerTest : AppScannerFixture() {
    private val temp = mutableListOf<File>()
    private val descriptors: MutableList<ParcelFileDescriptor> = Collections.synchronizedList(mutableListOf())
    private val pathOf: MutableMap<ParcelFileDescriptor, String> = Collections.synchronizedMap(mutableMapOf())

    /** The identity each path names now; a descriptor keeps the one its path had when it was opened. */
    private val identities = mutableMapOf<String, FileIdentity>()
    private val heldIdentity: MutableMap<ParcelFileDescriptor, FileIdentity?> =
        Collections.synchronizedMap(mutableMapOf())

    private val fakeIdentities =
        object : FileIdentities {
            override fun ofPath(path: String): FileIdentity? = identities[path]

            override fun ofDescriptor(fd: ParcelFileDescriptor): FileIdentity? = heldIdentity[fd]
        }

    private val parsed = mutableListOf<String>()
    private val native =
        object : NoFilterNative() {
            override fun isEngineAvailable(): Boolean = true

            override fun nativeVerifyManifest(
                publicKeysHex: Array<String>,
                sig: ByteArray,
                manifest: ByteArray,
            ): String = error("not used")

            override fun nativeCheckListFile(
                sha256Hex: String,
                size: Long,
                bytes: ByteArray,
            ) = error("not used")

            /** Stands for the engine's strict validation: anything but a JSON object is refused. */
            override fun nativeParseAnalysis(
                reply: ByteArray,
                kind: String,
            ): String {
                parsed += kind
                val text = String(reply)
                if (!text.startsWith("{")) throw KorinException("invalid reply JSON")
                return text
            }
        }

    @After
    fun cleanUp() {
        descriptors.forEach { if (!it.isClosed()) it.close() }
        temp.forEach { it.delete() }
    }

    private fun apks(count: Int): List<String> =
        List(count) { i ->
            val f = File.createTempFile("apk$i", ".apk").also { temp += it }
            identities[f.path] = FileIdentity(1, i.toLong() + 1, 0, 0)
            f.path
        }

    private fun open(path: String): ParcelFileDescriptor =
        ParcelFileDescriptor.open(File(path), ParcelFileDescriptor.MODE_READ_ONLY).also {
            descriptors += it
            pathOf[it] = path
            heldIdentity[it] = identities[path]
        }

    private fun ParcelFileDescriptor.isClosed(): Boolean =
        try {
            fd
            false
        } catch (_: IllegalStateException) {
            true
        }

    private fun step(
        analyzer: Analyzer,
        ids: () -> Set<String> = { setOf("ads", "crash") },
    ) = IsolatedTrackerAnalyzer(analyzer, native, ids, ::open, fakeIdentities)

    private fun reply(
        trackers: List<String> = emptyList(),
        issues: List<String> = emptyList(),
        dex: Long = 0,
    ): AnalyzerOutcome.Reply {
        val list = { l: List<String> -> l.joinToString(",", "[", "]") { "\"$it\"" } }
        val json =
            """{"v":1,"kind":"app","analyzer":$ENGINE_ANALYZER_VERSION,""" +
                """"trackers":${list(trackers)},"issues":${list(issues)},""" +
                """"dex_bytes":$dex}"""
        return AnalyzerOutcome.Reply(json.toByteArray())
    }

    /** One call of [FakeAnalyzer]: how many descriptors, the time and the DEX it was given. */
    private data class Call(
        val fds: Int,
        val budgetMs: Long,
        val dexBudget: Long,
    )

    private class FakeAnalyzer(
        private val answer: (Int) -> AnalyzerOutcome,
    ) : Analyzer {
        val calls = mutableListOf<Call>()
        var releases = 0

        override suspend fun analyzeFile(
            fd: ParcelFileDescriptor,
            budgetMs: Long,
        ): AnalyzerOutcome = error("not used")

        override suspend fun analyzeAppFiles(
            fds: List<ParcelFileDescriptor>,
            budgetMs: Long,
            dexBudgetBytes: Long,
        ): AnalyzerOutcome {
            calls += Call(fds.size, budgetMs, dexBudgetBytes)
            return answer(calls.size - 1)
        }

        override fun release() {
            releases++
        }
    }

    private fun analyze(
        step: AppTrackerAnalyzer,
        paths: List<String>,
        budget: AppBudget = AppBudget(clock = { 0L }),
    ): TrackerOutcome = step.open(paths).use { runBlocking { step.analyze(it, budget) } }

    @Test
    fun trackers_of_every_call_are_united_and_validated_as_app_replies() {
        val analyzer =
            FakeAnalyzer { i ->
                if (i == 0) reply(listOf("crash"), listOf("dex_invalid")) else reply(listOf("ads", "crash"))
            }
        val paths = apks(65)

        val outcome = analyze(step(analyzer), paths)

        assertEquals(TrackerOutcome.Done(listOf("ads", "crash"), listOf("dex_invalid")), outcome)
        assertEquals(listOf(64, 1), analyzer.calls.map { it.fds })
        assertEquals(listOf("app", "app"), parsed)
    }

    @Test
    fun dex_budget_spans_tracker_calls() {
        val first = 100L shl 20
        val analyzer =
            FakeAnalyzer { i ->
                when (i) {
                    0 -> reply(dex = first)

                    // The probe byte: one past what it was given, accepted; the budget stops at 0.
                    1 -> reply(issues = listOf("dex_too_large"), dex = AppBudget.DEX_BYTES - first + 1)

                    else -> reply(issues = listOf("dex_too_large"))
                }
            }
        val budget = AppBudget(clock = { 0L })

        val outcome = analyze(step(analyzer), apks(129), budget)

        assertEquals(TrackerOutcome.Done(emptyList(), listOf("dex_too_large")), outcome)
        assertEquals(
            listOf(AppBudget.DEX_BYTES, AppBudget.DEX_BYTES - first, 0L),
            analyzer.calls.map { it.dexBudget },
        )
        assertEquals(0L, budget.remainingDex())
    }

    @Test
    fun dex_bytes_over_what_was_asked_is_invalid_reply() {
        val analyzer = FakeAnalyzer { reply(dex = 1_000 + 2) }
        val budget = AppBudget(dexBytes = 1_000, clock = { 0L })

        assertEquals(TrackerOutcome.Failed(TrackerIssue.INVALID_REPLY), analyze(step(analyzer), apks(1), budget))
    }

    @Test
    fun tracker_id_not_in_signatures_is_invalid_reply() {
        val analyzer = FakeAnalyzer { reply(listOf("ads", "not-ours")) }

        assertEquals(TrackerOutcome.Failed(TrackerIssue.INVALID_REPLY), analyze(step(analyzer), apks(1)))
    }

    @Test
    fun reply_the_engine_refuses_is_invalid_reply() {
        val analyzer = FakeAnalyzer { AnalyzerOutcome.Reply("not json".toByteArray()) }

        assertEquals(TrackerOutcome.Failed(TrackerIssue.INVALID_REPLY), analyze(step(analyzer), apks(1)))
    }

    @Test
    fun signatures_that_cannot_be_read_check_no_reply() {
        val analyzer = FakeAnalyzer { reply() }
        val step = step(analyzer) { throw java.io.IOException("malformed trackers.json") }

        assertEquals(TrackerOutcome.Failed(TrackerIssue.INVALID_REPLY), analyze(step, apks(1)))
        assertTrue(analyzer.calls.isEmpty())
    }

    @Test
    fun analyzer_outcomes_are_the_step_issues() {
        val cases =
            mapOf(
                AnalyzerOutcome.Died to TrackerIssue.ANALYZER_DIED,
                AnalyzerOutcome.TimedOut to TrackerIssue.ANALYZER_TIMEOUT,
                AnalyzerOutcome.Unavailable to TrackerIssue.ANALYZER_UNAVAILABLE,
            )
        cases.forEach { (outcome, issue) ->
            assertEquals(TrackerOutcome.Failed(issue), analyze(step(FakeAnalyzer { outcome }), apks(1)))
        }
    }

    @Test
    fun exhausted_budget_records_time_limit_without_native_call() {
        var now = 0L
        val analyzer =
            FakeAnalyzer {
                now += 90_000 // The first call takes what was left.
                reply(listOf("ads"))
            }

        val none = FakeAnalyzer { error("never called with no time [S4]") }
        val spent = AppBudget(clock = { now }).also { now += 90_000 }
        assertEquals(TrackerOutcome.Done(emptyList(), listOf("time_limit")), analyze(step(none), apks(1), spent))
        assertTrue(none.calls.isEmpty())

        now = 0
        val outcome = analyze(step(analyzer), apks(65), AppBudget(clock = { now }))
        assertEquals(TrackerOutcome.Done(listOf("ads"), listOf("time_limit")), outcome)
        assertEquals("the second call had no time: not made", listOf(90_000L), analyzer.calls.map { it.budgetMs })
    }

    @Test
    fun a_file_that_cannot_be_opened_is_unreadable_and_nothing_stays_open() {
        val analyzer = FakeAnalyzer { reply() }
        val paths = apks(2) + "/nonexistent/egtkorin/split.apk"

        assertEquals(TrackerOutcome.Failed(TrackerIssue.UNREADABLE), analyze(step(analyzer), paths))
        assertTrue(analyzer.calls.isEmpty())
        assertEquals(2, descriptors.size)
        assertTrue("the ones opened before are closed", descriptors.all { it.isClosed() })
    }

    @Test
    fun a_file_changed_since_it_was_opened_is_unreadable_without_a_call() {
        // TOCTOU: the files are opened before the hash step; one path names another file by step 2.
        val analyzer = FakeAnalyzer { reply() }
        val step = step(analyzer)
        val paths = apks(2)
        val files = step.open(paths)
        identities[paths[1]] = FileIdentity(1, 99, 0, 0)

        val outcome = files.use { runBlocking { step.analyze(it, AppBudget(clock = { 0L })) } }

        assertEquals(TrackerOutcome.Failed(TrackerIssue.UNREADABLE), outcome)
        assertTrue(analyzer.calls.isEmpty())

        // An identity that cannot be read is not the same file either (fails closed).
        identities.remove(paths[1])
        assertEquals(TrackerOutcome.Failed(TrackerIssue.UNREADABLE), analyze(step, paths))
    }

    /** Both [paths]' file and its open descriptor now show [changed] (a write in place, on the same inode). */
    private fun writeInPlace(
        paths: List<String>,
        index: Int,
        changed: (FileIdentity) -> FileIdentity,
    ) {
        val path = paths[index]
        val now = changed(identities.getValue(path))
        identities[path] = now
        synchronized(pathOf) { pathOf.filterValues { it == path }.keys }.forEach { heldIdentity[it] = now }
    }

    /**
     * Engine M4: a write in place between the hash and the tracker step keeps the inode, and the path and the open
     * descriptor agree with each other; the identity taken when the file was opened (before the hash) no longer
     * matches, so the step is unreadable and nothing is called. A change only in the status-change time counts too.
     */
    @Test
    fun a_file_written_in_place_after_it_was_opened_is_unreadable_without_a_call() {
        val changes =
            listOf<(FileIdentity) -> FileIdentity>(
                { it.copy(size = it.size + 1) },
                { it.copy(modifiedNs = it.modifiedNs + 1) },
                { it.copy(changedNs = it.changedNs + 1) },
            )
        for (change in changes) {
            val analyzer = FakeAnalyzer { reply() }
            val step = step(analyzer)
            val paths = apks(2)
            val files = step.open(paths)
            writeInPlace(paths, 1, change)

            val outcome = files.use { runBlocking { step.analyze(it, AppBudget(clock = { 0L })) } }

            assertEquals(TrackerOutcome.Failed(TrackerIssue.UNREADABLE), outcome)
            assertTrue(analyzer.calls.isEmpty())
        }
    }

    /** Engine M4: a file that changes while the analyzer reads it gives no trackers: the step is unreadable. */
    @Test
    fun a_file_written_during_the_analysis_is_unreadable() {
        val paths = apks(2)
        val analyzer =
            FakeAnalyzer {
                writeInPlace(paths, 0) { id -> id.copy(changedNs = id.changedNs + 1) }
                reply(trackers = listOf("ads"))
            }

        assertEquals(TrackerOutcome.Failed(TrackerIssue.UNREADABLE), analyze(step(analyzer), paths))
        assertEquals(1, analyzer.calls.size)
    }

    @Test
    fun the_same_files_reach_the_analyzer() {
        val analyzer = FakeAnalyzer { reply() }

        assertEquals(TrackerOutcome.Done(emptyList(), emptyList()), analyze(step(analyzer), apks(3)))
        assertEquals(listOf(Call(3, AppBudget.TIME_MS, AppBudget.DEX_BYTES)), analyzer.calls)
    }

    @Test
    fun fds_closed_on_every_outcome() {
        val outcomes =
            listOf(
                reply(listOf("ads")),
                reply(listOf("not-ours")),
                AnalyzerOutcome.Reply("x".toByteArray()),
                AnalyzerOutcome.Died,
                AnalyzerOutcome.TimedOut,
                AnalyzerOutcome.Unavailable,
            )
        outcomes.forEach { outcome ->
            analyze(step(FakeAnalyzer { outcome }), apks(2))
        }
        // An analyzer that throws (a bug) still leaves nothing open: the caller closes in `use`.
        assertThrows(IllegalStateException::class.java) {
            analyze(step(FakeAnalyzer { throw IllegalStateException("bug") }), apks(2))
        }

        assertEquals(2 * (outcomes.size + 1), descriptors.size)
        assertTrue(descriptors.all { it.isClosed() })
    }

    @Test
    fun closed_files_are_never_sent() {
        val analyzer = FakeAnalyzer { reply() }
        val step = step(analyzer)
        val files = step.open(apks(1))
        files.close()
        files.close()

        val outcome = runBlocking { step.analyze(files, AppBudget(clock = { 0L })) }
        assertEquals(TrackerOutcome.Failed(TrackerIssue.UNREADABLE), outcome)
        assertTrue(analyzer.calls.isEmpty())
    }

    @Test
    fun release_lets_the_analyzer_go() {
        val analyzer = FakeAnalyzer { reply() }
        step(analyzer).release()
        assertEquals(1, analyzer.releases)
    }

    // ---- «Pausar» with the real client ----

    /** A service whose `analyzeAppFiles` blocks its call thread until [hang] opens. */
    private class HungService(
        private val inCall: CountDownLatch,
        val hang: CountDownLatch,
    ) : IFileAnalyzer {
        lateinit var binder: IBinder

        override fun protocolVersion(): Int = ANALYZER_PROTOCOL

        override fun analyzeFile(
            fd: ParcelFileDescriptor?,
            budgetMs: Long,
        ): ByteArray? = null

        override fun analyzeFilePage(
            fd: ParcelFileDescriptor?,
            cursor: String?,
            pageMs: Long,
            budgetMs: Long,
        ): ByteArray? = null

        override fun analyzeAppFiles(
            fds: Array<out ParcelFileDescriptor>?,
            budgetMs: Long,
            dexBudgetBytes: Long,
        ): ByteArray? {
            inCall.countDown()
            hang.await()
            return null
        }

        override fun decodeQr(
            fd: ParcelFileDescriptor?,
            budgetMs: Long,
        ): ByteArray? = null

        override fun asBinder(): IBinder = binder
    }

    private class LocalBinder(
        private val service: IInterface,
    ) : IBinder {
        override fun getInterfaceDescriptor(): String = "io.github.egt17baa.egtkorin.analyzer.IFileAnalyzer"

        override fun pingBinder(): Boolean = true

        override fun isBinderAlive(): Boolean = true

        override fun queryLocalInterface(descriptor: String): IInterface = service

        override fun dump(
            fd: FileDescriptor,
            args: Array<out String>?,
        ) = Unit

        override fun dumpAsync(
            fd: FileDescriptor,
            args: Array<out String>?,
        ) = Unit

        override fun transact(
            code: Int,
            data: Parcel,
            reply: Parcel?,
            flags: Int,
        ): Boolean = throw UnsupportedOperationException("local only")

        override fun linkToDeath(
            recipient: IBinder.DeathRecipient,
            flags: Int,
        ) = Unit

        override fun unlinkToDeath(
            recipient: IBinder.DeathRecipient,
            flags: Int,
        ): Boolean = true
    }

    private class HungBinding(
        private val service: HungService,
    ) : AnalyzerBinder {
        val binds = AtomicInteger()
        val unbinds = AtomicInteger()

        override fun bind(
            onConnected: (IBinder) -> Unit,
            onLost: () -> Unit,
        ): Boolean {
            binds.incrementAndGet()
            onConnected(LocalBinder(service).also { service.binder = it })
            return true
        }

        override fun unbind() {
            unbinds.incrementAndGet()
        }
    }

    /** The queue with the real client over [binding]; app "a" and "b" are real files. */
    private fun pausable(binding: HungBinding): Pair<AnalyzerClient, AppScanner> {
        val client = AnalyzerClient(binding, isReadOnly = { true })
        trackersOverride = step(client)
        listOf("a", "b").forEach { apps.install(appFacts(it, paths = apks(1))) }
        return client to scanner()
    }

    @Test
    fun pause_releases_analyzer_without_waiting() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val service = HungService(inCall, CountDownLatch(1))
            val binding = HungBinding(service)
            val (client, s) = pausable(binding)

            val tookMs =
                withContext(Dispatchers.Default) {
                    val run = launch { s.scanPackages(listOf("a", "b")) }
                    assertTrue("the analyzer is working on a", inCall.await(5, TimeUnit.SECONDS))
                    val start = System.nanoTime()
                    // «Pausar» (AppGraph.pauseAppScan): the run is cancelled and the analyzer released.
                    run.cancel()
                    client.release()
                    withTimeout(5_000) { run.join() }
                    (System.nanoTime() - start) / 1_000_000
                }

            assertTrue("paused in $tookMs ms, not after the budget", tookMs < 5_000)
            assertEquals("unbound", 1, binding.unbinds.get())
            assertEquals("the hung Binder call was not waited for", 1L, service.hang.count)
            assertEquals("a keeps its verdict, HASHED: put back", ScanStatus.HASHED, results.rows.getValue("a").status)
            assertFalse("the queue stopped", "b" in results.rows)
            assertTrue("a's files are closed", descriptors.all { it.isClosed() })
            service.hang.countDown()
        }

    @Test
    fun a_released_call_is_put_back_not_marked_not_analysable() =
        runBlocking {
            val inCall = CountDownLatch(1)
            val service = HungService(inCall, CountDownLatch(1))
            val binding = HungBinding(service)
            val (client, s) = pausable(binding)

            withContext(Dispatchers.Default) {
                val run = launch { s.scanPackages(listOf("a")) }
                assertTrue(inCall.await(5, TimeUnit.SECONDS))
                client.release() // Without a cancel: the call returns Unavailable at once.
                withTimeout(5_000) { run.join() }
            }

            val a = results.rows.getValue("a")
            assertEquals(ScanStatus.HASHED, a.status)
            assertEquals("no issue recorded", emptyList<String>(), a.trackerIssues)
            assertEquals(1, binding.unbinds.get())
            service.hang.countDown()
        }
}
