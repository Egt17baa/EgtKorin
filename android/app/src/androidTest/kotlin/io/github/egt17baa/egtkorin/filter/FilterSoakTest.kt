// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.filter

import android.os.Debug
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.AndroidAssetSource
import io.github.egt17baa.egtkorin.lists.BundledInstall
import io.github.egt17baa.egtkorin.lists.BundledLists
import io.github.egt17baa.egtkorin.lists.FileListsStore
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
        val generations = listOf(installBundled("soak-a"), installBundled("soak-b"))
        FakeTun().use { tun ->
            val native = CountingNative()
            val host = SoakHost(tun)
            val status = FilterStatus()
            val runner = FilterRunner(native, host, status, System::currentTimeMillis)
            val before = MemorySamples.settledNative()
            runner.claim()
            runner.apply(inputsAt(0, stub, generations))
            assertTrue("filter did not start: ${status.state.value}", status.state.value is FilterState.Active)

            val stats = SoakStats()
            val run =
                try {
                    flood(tun, stats) { control(runner, stub, generations) }.also { run ->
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
            List(SENDERS) { Thread(SoakSender(tun, FIRST_PORT + it, stats, stop), "soak-$it") } +
                Thread(MalformedSender(tun, stats, stop), "soak-malformed")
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
    ): SoakRun {
        val run = SoakRun()
        val start = SystemClock.elapsedRealtime()
        for (second in 1..DURATION_MS / 1_000) {
            SystemClock.sleep((start + second * 1_000L - SystemClock.elapsedRealtime()).coerceAtLeast(0))
            runner.tick()
            run.statuses += KorinNative.nativeFilterStatus(runner.filterHandle)
            run.drainEvents(runner.filterHandle)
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

    /** Installs the snapshot bundled in the APK into a fresh store under the cache directory. */
    private fun installBundled(dir: String): ActiveLists {
        val root = File(context.cacheDir, dir).apply { deleteRecursively() }
        val store = FileListsStore(root)
        val installed = BundledLists(AndroidAssetSource(context.assets), KorinNative).installInto(store)
        assertTrue("bundled snapshot not installed: $installed", installed is BundledInstall.Installed)
        return checkNotNull(store.active()) { "no active lists in $root" }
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
        const val MIN_QUERIES = 3_000L
        const val EVENTS_WAIT_MS = 5_000L
        val NETWORK_CHANGE = 30L..44L
    }
}

/** Measurements of one soak run, taken on the test thread. */
class SoakRun {
    val statuses = mutableListOf<Int>()
    val memory = MemorySamples()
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
 * Native heap ([Debug.getNativeHeapAllocatedSize]) and Java heap (after a GC) over the run.
 *
 * The native figure is noisy while the engine runs: on API 26 one run gave 22 MB to 357 MB with no trend
 * (the first 20 s alone spanned 22-322 MB, the last 20 s 22-346 MB), as every reload builds a new
 * generation and the allocator keeps freed blocks in per-thread caches that still count as allocated. So
 * the running check compares the lower quartile of the first and last thirds (a leak raises the floor;
 * transient peaks do not), and the decisive check is [assertReleased]: after the stop (engine thread
 * ended, its caches flushed) the native heap is back to its level before the start. A generation kept
 * alive after a reload, or anything else the engine leaks, stays allocated after the stop.
 */
class MemorySamples {
    private val native = mutableListOf<Long>()
    private val java = mutableListOf<Long>()

    fun sample() {
        val rt = Runtime.getRuntime()
        rt.gc()
        native += Debug.getNativeHeapAllocatedSize()
        java += rt.totalMemory() - rt.freeMemory()
    }

    fun summary(): String =
        "native ${growth(native, ::lowerQuartile) / KIB} KiB (lower quartile), " +
            "java ${growth(java, ::median) / KIB} KiB (median) (last - first third); native samples $native"

    fun assertStable() {
        assertTrue("too few memory samples: ${native.size}", native.size >= MIN_SAMPLES)
        assertTrue("native heap grew: ${summary()}", growth(native, ::lowerQuartile) <= NATIVE_GROWTH_MAX)
        assertTrue("Java heap grew: ${summary()} $java", growth(java, ::median) <= JAVA_GROWTH_MAX)
    }

    /** [statistic] of the last third minus [statistic] of the first third. */
    private fun growth(
        samples: List<Long>,
        statistic: (List<Long>) -> Long,
    ): Long {
        if (samples.size < MIN_SAMPLES) return 0
        val third = samples.size / 3
        return statistic(samples.takeLast(third)) - statistic(samples.take(third))
    }

    private fun median(values: List<Long>): Long = values.sorted()[values.size / 2]

    private fun lowerQuartile(values: List<Long>): Long = values.sorted()[values.size / 4]

    companion object {
        const val KIB = 1024L
        const val MIN_SAMPLES = 9
        const val NATIVE_GROWTH_MAX = 16L * 1024 * 1024
        const val JAVA_GROWTH_MAX = 32L * 1024 * 1024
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
