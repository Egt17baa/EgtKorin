// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import android.os.Debug
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.check.E2eBigLists
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.CAUTION_KINDS
import io.github.egt17baa.egtkorin.settings.FilterCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Soak and stress test of the real filter («que no falle»): the production [FilterRunner] drives the real
 * engine on a [FakeTun] for [DURATION_MS] while [SENDERS] closed-loop clients flood it (blocked, allowed,
 * unknown, IPv6 and large-answer queries) and a trickle of hostile packets arrives. Every [RELOAD_EVERY_S]
 * seconds the inputs change (another generation of the lists, the exceptions, a category) and the engine
 * reloads in place; between seconds 30 and 45 the default network "changes" (another resolver set).
 *
 * Pass: no restart (the tunnel is opened once, one native start, no pass-through, no fallback, no error,
 * every reload accepted), the native status reads Running at every tick, every query gets a well-formed
 * reply (blocked names always sinkholed, also across reloads), one block event per blocked query, and the
 * native and Java heaps do not grow between the first and the last third beyond [NATIVE_GROWTH_MAX] and
 * [JAVA_GROWTH_MAX]. Parameters and bounds: docs/android.md, "Pruebas en el emulador".
 *
 * The lists are the large ones CI pushes to the device (`-e e2eBigLists`; half as much again as the published ones):
 * the APK of the `emulator` job carries only small test lists (director §131.3).
 */
@RunWith(AndroidJUnit4::class)
class FilterSoakTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun filter_survives_a_dns_flood_with_reloads_and_a_network_change() {
        // In the foreground: Android 15+ may refuse the network to an app in the background (EPERM), and the
        // engine's upstream sockets belong to this process.
        ActivityScenario.launch(MainActivity::class.java).use { soak() }
    }

    private fun soak() {
        val stub = E2e.stubResolver()
        E2e.requireStubReachable(stub)
        val stores = listOf("soak-a", "soak-b").map { E2eBigLists(File(context.cacheDir, it)) }
        try {
            flooded(stub, stores.map(E2eBigLists::load))
        } finally {
            stores.forEach(E2eBigLists::delete)
        }
    }

    private fun flooded(
        stub: String,
        generations: List<ActiveLists>,
    ) {
        FakeTun().use { tun ->
            val native = CountingNative()
            val host = SoakHost(tun)
            val status = FilterStatus()
            val runner = FilterRunner(native, host, status, System::currentTimeMillis)
            val before = MemorySamples.settledNative()
            // The «Precaución» lists (Plan 5c Task 11) never reach the filter: they would only widen the bound.
            val listBytes =
                generations.maxOf { lists ->
                    lists.files
                        .filterKeys { it !in CAUTION_KINDS }
                        .values
                        .sumOf(File::length)
                }
            assertTrue("not lists of real size: $listBytes bytes", listBytes >= MIN_LIST_BYTES)
            val engineBase = KorinNative.nativeHeapLiveBytes()
            assertTrue(
                "libkorin_jni.so has no heap counter: the debug build must use cargo feature heap-stats",
                engineBase >= 0,
            )
            KorinNative.nativeHeapTakePeakBytes() // the peak counts from here
            runner.claim()
            runner.apply(inputsAt(0, stub, generations))
            assertTrue("filter did not start: ${status.state.value}", status.state.value is FilterState.Active)

            val stats = SoakStats()
            val run =
                try {
                    val memory = MemorySamples(engineBase, listBytes)
                    flood(tun, stats) { control(runner, stub, generations, memory) }.also { run ->
                        // The engine read every blocked query before the senders stopped: take the last events.
                        val report = { "$stats; ${run.summary()}; violations: ${stats.firstViolations()}" }
                        E2e.waitUntil("one block event per blocked query", EVENTS_WAIT_MS, diagnose = report) {
                            run.drainEvents(runner.filterHandle)
                            run.events >= stats.blockedSent.get()
                        }
                    }
                } finally {
                    runner.stop()
                }
            val after = MemorySamples.settledNative()

            E2e.log("soak: $stats; ${run.summary()}; reloads=${native.updates.get()}")
            val kib = MemorySamples.KIB
            E2e.log("soak native heap: before ${before / kib} KiB, after stop ${after / kib} KiB")
            assertNoRestart(native, host, run)
            assertTraffic(stats, run, tun)
            run.memory.assertStable()
            MemorySamples.assertReleased(before, after)
        }
    }

    /** Runs the senders while [control] runs on this thread; returns what [control] measured. */
    private fun flood(
        tun: FakeTun,
        stats: SoakStats,
        control: () -> SoakRun,
    ): SoakRun {
        val stop = AtomicBoolean(false)
        val threads =
            List(SENDERS) { Thread(SoakSender(tun, FIRST_PORT + it, stats, stop, ::blockedName), "soak-$it") } +
                Thread(MalformedSender(tun, stats, stop, blockedName(0)), "soak-malformed")
        threads.forEach(Thread::start)
        val run =
            try {
                control()
            } finally {
                stop.set(true)
                threads.forEach { it.join(DnsClient.REPLY_TIMEOUT_MS * 2) }
            }
        assertTrue("a sender thread did not stop", threads.none(Thread::isAlive))
        return run
    }

    /** The test thread: one tick a second, like the service's pump, plus reloads, events and samples. */
    private fun control(
        runner: FilterRunner,
        stub: String,
        generations: List<ActiveLists>,
        memory: MemorySamples,
    ): SoakRun {
        val run = SoakRun(memory)
        val start = SystemClock.elapsedRealtime()
        for (second in 1..DURATION_MS / 1_000) {
            SystemClock.sleep((start + second * 1_000L - SystemClock.elapsedRealtime()).coerceAtLeast(0))
            runner.tick()
            run.statuses += KorinNative.nativeFilterStatus(runner.filterHandle)
            run.drainEvents(runner.filterHandle)
            run.memory.notePeak(KorinNative.nativeHeapTakePeakBytes())
            // Sampled before this second's reload: the previous one is at least a second old, so a sample
            // never catches the moment when the new generation is loaded and the old one not yet dropped.
            if (second % SAMPLE_EVERY_S == 0L) run.memory.sample()
            if (second % RELOAD_EVERY_S == 0L) runner.apply(inputsAt(second, stub, generations))
        }
        return run
    }

    private fun assertNoRestart(
        native: CountingNative,
        host: SoakHost,
        run: SoakRun,
    ) {
        assertEquals("tunnel opened more than once (a restart)", 1, host.opens.get())
        assertEquals("native starts (restarts)", 1, native.starts.get())
        assertEquals("pass-through fallback", 0, native.passthroughStarts.get() + host.fallbacks.get())
        assertEquals("stopped by error / shut down", 0, host.errors.get() + host.shutdowns.get())
        assertEquals("reloads refused by the engine", 0, native.failedUpdates.get())
        assertTrue("too few reloads: ${native.updates.get()}", native.updates.get() >= MIN_RELOADS)
        assertTrue("native status not Running at every tick: ${run.statuses}", run.statuses.all { it == 0 })
    }

    private fun assertTraffic(
        stats: SoakStats,
        run: SoakRun,
        tun: FakeTun,
    ) {
        assertEquals("violations: ${stats.firstViolations()}", 0L, stats.violations)
        assertEquals("queries without any reply", 0L, stats.lost.get())
        assertTrue("not a flood: $stats", stats.queries.get() >= MIN_QUERIES)
        assertTrue("too much SERVFAIL: $stats", stats.servfail.get() * 100 <= stats.allowedSent.get())
        assertTrue("no hostile packets sent", stats.malformedSent.get() > 0)
        assertEquals("one block event per blocked query", stats.blockedSent.get(), run.events)
        assertEquals("fake tun reader failed", null, tun.readerFailure())
    }

    /** The inputs at [second]: lists, exceptions and categories cycle; 30..44 s is the other network. */
    private fun inputsAt(
        second: Long,
        stub: String,
        generations: List<ActiveLists>,
    ): FilterInputs {
        val step = second / RELOAD_EVERY_S
        val base = stubInputs(stub, generations[(step % 2).toInt()], listOf("soak-$step.example"))
        val all = FilterCategory.entries.toSet()
        val categories = if (step % 3 == 1L) all - FilterCategory.MALWARE else all
        val network =
            if (second in NETWORK_CHANGE) {
                base.network.copy(operatorDns = base.network.operatorDns + "10.0.2.3:${DnsWire.DNS_PORT}")
            } else {
                base.network
            }
        return base.copy(settings = base.settings.copy(categories = categories), network = network)
    }

    private companion object {
        const val DURATION_MS = 60_000L
        const val SENDERS = 6
        const val FIRST_PORT = 41_000
        const val RELOAD_EVERY_S = 5L
        const val SAMPLE_EVERY_S = 2L
        const val MIN_RELOADS = 10
        const val MIN_LIST_BYTES = 8L * 1024 * 1024
        const val BLOCKED_NAMES = 100_000

        /** Names of the large `ads` list (`scripts/make_big_test_lists.py`), by index. */
        fun blockedName(index: Int): String = "a${Math.floorMod(index, BLOCKED_NAMES)}.big.test"

        const val MIN_QUERIES = 3_000L
        const val EVENTS_WAIT_MS = 5_000L
        val NETWORK_CHANGE = 30L..44L
    }
}

/** Measurements of one soak run, taken on the test thread. */
class SoakRun(
    val memory: MemorySamples,
) {
    val statuses = mutableListOf<Int>()
    var events = 0L
        private set

    /** Takes the pending block events ([KorinNative.nativeFilterPollEvents]) and counts them, dropped ones included. */
    fun drainEvents(handle: Long) {
        if (handle == 0L) return
        val json = KorinNative.nativeFilterPollEvents(handle, MAX_EVENTS)
        events += EVENT.findAll(json).count()
        events += DROPPED
            .find(json)
            ?.groupValues
            ?.get(1)
            ?.toLong() ?: 0
    }

    fun summary(): String = "events=$events ticks=${statuses.size} ${memory.summary()}"

    private companion object {
        const val MAX_EVENTS = 1024
        val EVENT = Regex("\"domain\":")
        val DROPPED = Regex("\"dropped\":(\\d+)")
    }
}

/**
 * Memory over the run: the engine's own Rust heap (exact, from its counting allocator:
 * [KorinNative.nativeHeapLiveBytes] and the per-second peak of [KorinNative.nativeHeapTakePeakBytes]), the
 * process's native heap ([Debug.getNativeHeapAllocatedSize]) and the Java heap (after a GC).
 *
 * The process's native figure is not asserted while the flood runs: it also counts ART and the test's own
 * native use (JNI copies, sockets, threads) and swung between 22 and 360 MB on API 26 and 25 and 134 MB on
 * API 37 with no trend, returning to its starting level after the stop ([assertReleased], which stays).
 * The engine is held to fixed bounds instead:
 * - **peak** at most [engineBase] + 4 × [listBytes] + [ENGINE_RUNTIME_MAX] at every second, reloads included.
 *   A reload builds the new generation while the old one still serves (2 × lists), and loading one list
 *   holds its file bytes and its parsed table at once (at most one more × lists); 4 × leaves one more
 *   generation of margin. Everything else the engine allocates is capped by design: at most 512 queries in
 *   flight (`MAX_PENDING`), 1024 block events, a 64 KiB tun buffer and a 64 KiB upstream buffer, replies
 *   written out batch by batch (here at most ~1.7 KB each);
 * - **no growth**: the median live bytes of the last third at most [ENGINE_GROWTH_MAX] above the first's.
 */
class MemorySamples(
    private val engineBase: Long,
    private val listBytes: Long,
) {
    private val native = mutableListOf<Long>()
    private val java = mutableListOf<Long>()
    private val engine = mutableListOf<Long>()
    private var enginePeak = 0L

    fun sample() {
        val rt = Runtime.getRuntime()
        rt.gc()
        native += Debug.getNativeHeapAllocatedSize()
        java += rt.totalMemory() - rt.freeMemory()
        engine += KorinNative.nativeHeapLiveBytes()
    }

    fun notePeak(peak: Long) {
        enginePeak = maxOf(enginePeak, peak)
    }

    private val engineBound: Long get() = engineBase + 4 * listBytes + ENGINE_RUNTIME_MAX

    fun summary(): String =
        "engine peak ${enginePeak / KIB} KiB (bound ${engineBound / KIB} KiB, lists ${listBytes / KIB} KiB), " +
            "engine ${growth(engine) / KIB} KiB, java ${growth(java) / KIB} KiB (median, last - first third); " +
            "engine samples $engine; process native samples $native"

    fun assertStable() {
        assertTrue("too few memory samples: ${engine.size}", engine.size >= MIN_SAMPLES)
        assertTrue("engine heap over its bound: ${summary()}", enginePeak in 1..engineBound)
        assertTrue("engine heap grew: ${summary()}", growth(engine) <= ENGINE_GROWTH_MAX)
        assertTrue("Java heap grew: ${summary()} $java", growth(java) <= JAVA_GROWTH_MAX)
    }

    /** Median of the last third minus median of the first third. */
    private fun growth(samples: List<Long>): Long {
        if (samples.size < MIN_SAMPLES) return 0
        val third = samples.size / 3
        return median(samples.takeLast(third)) - median(samples.take(third))
    }

    private fun median(values: List<Long>): Long = values.sorted()[values.size / 2]

    companion object {
        const val KIB = 1024L
        const val MIN_SAMPLES = 9
        const val NATIVE_GROWTH_MAX = 16L * 1024 * 1024
        const val JAVA_GROWTH_MAX = 32L * 1024 * 1024
        const val ENGINE_RUNTIME_MAX = 8L * 1024 * 1024
        const val ENGINE_GROWTH_MAX = 4L * 1024 * 1024
        private const val SETTLE_SAMPLES = 3
        private const val SETTLE_MS = 500L

        /** The native heap with no engine running: the highest of a few samples after a GC (no lucky low). */
        fun settledNative(): Long =
            (1..SETTLE_SAMPLES).maxOf {
                Runtime.getRuntime().gc()
                SystemClock.sleep(SETTLE_MS)
                Debug.getNativeHeapAllocatedSize()
            }

        fun assertReleased(
            before: Long,
            after: Long,
        ) {
            assertTrue(
                "native heap not released after the stop: before ${before / KIB} KiB, after ${after / KIB} KiB",
                after - before <= NATIVE_GROWTH_MAX,
            )
        }
    }
}
