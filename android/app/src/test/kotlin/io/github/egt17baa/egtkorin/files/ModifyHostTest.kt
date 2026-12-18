// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.FileObserver
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File

/**
 * Director decisions-7 §33.1 (MODIFY, reading (c)) and §32.1, through the host as the app wires it, on the fake
 * observer: a name is looked up by the events the kernel gives, not by a timer. A `CREATE` with no `MODIFY` is an empty
 * file and nobody looks it up, also after its close; a `MODIFY` is first looked at a quiet time ([Q]) after the last
 * one, with no close needed (both droppers); a walk skips a name with a `MODIFY` inside [Q]; what the gate knows of a
 * name is forgotten when no watch can vouch for it (a run stopped, a drop, a lost folder), so a file written in that
 * gap is read.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ModifyHostTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private class Rig(
        val host: FileWatchHost,
        val observers: Map<File, (Int, String?) -> Unit>,
        val offers: List<Pair<String, Long>>,
        val looked: List<Pair<String, Long>>,
        val coverage: List<WatchCoverage>,
        val scope: CoroutineScope,
    ) {
        fun offersOf(f: File): List<Long> = offers.filter { it.first == f.path }.map { it.second }

        fun stop() {
            host.stop()
            scope.cancel()
        }
    }

    private fun TestScope.gate(): LookGate =
        LookGate(
            elapsedMs = { testScheduler.currentTime },
            wallMs = { LookGate.X_MS * 1_000 },
            folderMtimeMs = { 0L },
            eventsWait = false,
        )

    private fun TestScope.rig(
        download: File,
        looks: LookGate = gate(),
        depth: Int = 2,
    ): Rig {
        val observers = mutableMapOf<File, (Int, String?) -> Unit>()
        val offers = mutableListOf<Pair<String, Long>>()
        val looked = mutableListOf<Pair<String, Long>>()
        val context = backgroundScope.coroutineContext
        val scope = CoroutineScope(context + SupervisorJob(context[Job]))
        val access = StorageAccess { true }
        val roots = listOf(WatchedRoot(download, depth))
        val host =
            FileWatchHost.create(
                roots = roots,
                access = access,
                queue = { p ->
                    offers += p to testScheduler.currentTime
                    true
                },
                recovery = { offer ->
                    RecoveryScan(
                        roots = { roots },
                        results = FakeFileScanDao(Cutter()),
                        restored = FakeRestoredFileDao(Cutter()),
                        queue = offer,
                        access = access,
                        looks = looks,
                        look = { f ->
                            looked += f.path to testScheduler.currentTime
                            when {
                                f.isDirectory -> Looked(EntryType.FOLDER, null)
                                f.isFile -> Looked(EntryType.REGULAR, FakeQuarantineFs.identityOf(f))
                                else -> Looked(EntryType.GONE, null)
                            }
                        },
                    )
                },
                resolver = RuntimeEnvironment.getApplication().contentResolver,
                handler = Handler(Looper.getMainLooper()),
                parent = scope,
                observerFactory = { dir, onEvent ->
                    observers[dir] = onEvent
                    Stoppable {}
                },
                stamp = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null },
                quietMs = Q,
                looks = looks,
            )
        val seen = mutableListOf<WatchCoverage>()
        backgroundScope.launch { host.changes.collect { seen += it } }
        host.start()
        advanceTimeBy(Q * 4)
        runCurrent()
        return Rig(host, observers, offers, looked, seen, scope)
    }

    private fun TestScope.after(ms: Long) {
        advanceTimeBy(ms)
        runCurrent()
    }

    /**
     * §35.1: a `CREATE` with no `MODIFY` and no close is never looked up by the watch; a close always leads to a look
     * after the debounce, `MODIFY` heard or not (detection of a closed file never depends on `MODIFY`).
     */
    @Test
    fun a_create_with_no_modify_is_never_looked_up_and_its_close_always_is() =
        runTest {
            val download = tmp.newFolder("Download")
            val r = rig(download)
            val on = r.observers.getValue(download)
            val open = File(download, "open.bin").apply { createNewFile() }
            val closed = File(download, "closed.bin").apply { writeText(EICAR_PART) }
            on(FileObserver.CREATE, open.name)
            on(FileObserver.CREATE, closed.name)
            on(FileObserver.CLOSE_WRITE, closed.name)
            after(Q * 20)
            assertEquals(emptyList<Long>(), r.offersOf(open))
            assertEquals(emptyList<Pair<String, Long>>(), r.looked.filter { it.first == open.path })
            assertTrue("offers=${r.offers}", r.offersOf(closed).isNotEmpty())
            assertTrue("${r.coverage.last()}", r.coverage.last().complete)
            r.stop()
        }

    /** §35.1 (m-4): the 15-minute check does not look up an unwritten name either. */
    @Test
    fun the_periodic_check_does_not_look_up_an_unwritten_name() =
        runTest {
            val download = tmp.newFolder("Download")
            val looks = gate()
            val r = rig(download, looks)
            val open = File(download, "placeholder.bin").apply { createNewFile() }
            File(download, "other.bin").writeText("there for long")
            r.observers.getValue(download)(FileObserver.CREATE, open.name)
            after(Q * 4)
            val looked = mutableListOf<String>()
            val offered = mutableListOf<String>()
            backgroundScope.launch { periodic(download, looks, looked, offered).run() }
            after(Q * 4)
            assertTrue("the check ran: $looked", looked.isNotEmpty())
            assertEquals(emptyList<String>(), looked.filter { it == open.path })
            assertEquals(emptyList<String>(), offered.filter { it == open.path })
            r.stop()
        }

    /** The 15-minute check's recovery (AppGraph's `periodic = true`) on [download], sharing the watch's [looks]. */
    private fun periodic(
        download: File,
        looks: LookGate,
        looked: MutableList<String>,
        offered: MutableList<String>,
    ): RecoveryScan =
        RecoveryScan(
            roots = { listOf(WatchedRoot(download, 2)) },
            results = FakeFileScanDao(Cutter()),
            restored = FakeRestoredFileDao(Cutter()),
            queue = { p ->
                offered += p
                true
            },
            access = StorageAccess { true },
            looks = looks,
            periodic = true,
            look = { f ->
                looked += f.path
                when {
                    f.isDirectory -> Looked(EntryType.FOLDER, null)
                    f.isFile -> Looked(EntryType.REGULAR, FakeQuarantineFs.identityOf(f))
                    else -> Looked(EntryType.GONE, null)
                }
            },
        )

    /** The first dropper: created, nothing written for longer than X, then written and never closed. */
    @Test
    fun wait_then_write_is_offered_a_quiet_time_after_its_last_modify_with_no_close() =
        runTest {
            val download = tmp.newFolder("Download")
            val r = rig(download)
            val on = r.observers.getValue(download)
            val f = File(download, "late.com").apply { createNewFile() }
            on(FileObserver.CREATE, f.name)
            after(LookGate.X_MS + 1_000)
            repeat(3) {
                f.appendText(EICAR_PART)
                on(FileObserver.MODIFY, f.name)
                after(100)
            }
            val lastModify = testScheduler.currentTime - 100
            after(Q + TICK)
            val offered = r.offersOf(f)
            assertTrue("offers=$offered", offered.isNotEmpty())
            assertTrue("offers=$offered last=$lastModify", offered.first() <= lastModify + Q + TICK)
            r.stop()
        }

    /** The second dropper: written, closed never, read once; the payload appended after that read, still open. */
    @Test
    fun append_after_the_scan_is_offered_again_with_no_close() =
        runTest {
            val download = tmp.newFolder("Download")
            val r = rig(download)
            val on = r.observers.getValue(download)
            val f = File(download, "grow.com").apply { createNewFile() }
            on(FileObserver.CREATE, f.name)
            f.writeText("X")
            on(FileObserver.MODIFY, f.name)
            after(Q * 4)
            assertEquals("first offer", 1, r.offersOf(f).size)
            f.appendText(EICAR_PART)
            on(FileObserver.MODIFY, f.name)
            val lastModify = testScheduler.currentTime
            after(Q + TICK)
            val offered = r.offersOf(f)
            assertEquals("offers=$offered", 2, offered.size)
            assertTrue("offers=$offered last=$lastModify", offered[1] <= lastModify + Q + TICK)
            r.stop()
        }

    @Test
    fun a_walk_skips_a_name_modified_within_the_quiet_time_and_the_watch_still_offers_it() =
        runTest {
            val download = tmp.newFolder("Download")
            val r = rig(download)
            val on = r.observers.getValue(download)
            val f = File(download, "busy.bin").apply { createNewFile() }
            File(download, "other.bin").writeText("there for long")
            on(FileObserver.CREATE, f.name)
            val from = testScheduler.currentTime
            r.host.requestRecovery()
            // Written every second for 3 Q: the recovery runs Q after its request, inside the writes.
            repeat((3 * Q / 1_000).toInt()) {
                f.appendText("x")
                on(FileObserver.MODIFY, f.name)
                after(1_000)
            }
            val lastModify = testScheduler.currentTime - 1_000
            val byWalk = r.looked.filter { it.first == f.path && it.second < lastModify + Q }
            assertEquals("looked up by a walk inside its writes: $byWalk", emptyList<Pair<String, Long>>(), byWalk)
            assertTrue("a recovery ran: ${r.looked}", r.looked.any { it.second >= from })
            after(Q + TICK)
            assertTrue("offers=${r.offers}", r.offersOf(f).isNotEmpty())
            r.stop()
        }

    /**
     * §35.2 (I-1): after a real gap, an unwritten name is unvouched: no walk or recovery that is not periodic looks it
     * up, the watch reads behind while it is, and the 15-minute check's one look settles it (and reads what the gap
     * hid). [gap] makes the gap on the rig [r] and returns the rig the name is watched by afterwards.
     */
    private fun TestScope.unvouchedAfter(
        download: File,
        f: File,
        looks: LookGate,
        r: Rig,
        gap: TestScope.(Rig) -> Rig,
    ) {
        val now = gap(r)
        f.writeText(EICAR_PART)
        after(Q * 10)
        assertTrue("unvouched", looks.unvouched(f.path))
        val byRecovery = now.looked.filter { it.first == f.path }
        assertEquals("looked up by a recovery", emptyList<Pair<String, Long>>(), byRecovery)
        assertEquals("offered", emptyList<Long>(), now.offersOf(f))
        assertTrue("behind: ${now.coverage.last()}", now.coverage.last().behind)
        val looked = mutableListOf<String>()
        val offered = mutableListOf<String>()
        backgroundScope.launch { periodic(download, looks, looked, offered).run() }
        after(Q * 4)
        assertTrue("read by the 15-minute check: $offered", f.path in offered)
        assertFalse("settled", looks.unvouched(f.path))
        // The host's minute tick publishes the coverage as it reads now.
        after(TICK_MS)
        assertTrue("complete once settled: ${now.coverage.last()}", now.coverage.last().complete)
        now.stop()
    }

    @Test
    fun a_name_created_before_a_stop_is_unvouched_until_the_periodic_check_reads_it() =
        runTest {
            val download = tmp.newFolder("Download")
            val looks = gate()
            val first = rig(download, looks)
            val f = File(download, "gap.com").apply { createNewFile() }
            first.observers.getValue(download)(FileObserver.CREATE, f.name)
            after(Q * 4)
            unvouchedAfter(download, f, looks, first) { r ->
                r.stop()
                rig(download, looks)
            }
        }

    @Test
    fun a_name_created_before_a_burst_is_unvouched_until_the_periodic_check_reads_it() =
        runTest {
            val download = tmp.newFolder("Download")
            val looks = gate()
            val r = rig(download, looks)
            val f = File(download, "drop.com").apply { createNewFile() }
            r.observers.getValue(download)(FileObserver.CREATE, f.name)
            after(Q * 4)
            unvouchedAfter(download, f, looks, r) { rig ->
                // A drained full queue: events back to back, each its own name (the MODIFY of f lost in the overflow).
                val on = rig.observers.getValue(download)
                repeat(FileWatcher.BURST_EVENTS) { on(FileObserver.ATTRIB, "other-$it") }
                rig
            }
        }

    @Test
    fun a_name_created_in_a_folder_whose_watch_is_lost_is_unvouched_until_the_periodic_check_reads_it() =
        runTest {
            val download = tmp.newFolder("Download")
            val sub = File(download, "sub").apply { mkdirs() }
            val looks = gate()
            val r = rig(download, looks)
            val f = File(sub, "lost.com").apply { createNewFile() }
            r.observers.getValue(sub)(FileObserver.CREATE, f.name)
            after(Q * 4)
            unvouchedAfter(download, f, looks, r) { rig ->
                // The folder's watch ends (moved away and back: the folder is there, its watch is not).
                rig.observers.getValue(sub)(FileObserver.MOVE_SELF, null)
                rig
            }
        }

    /**
     * §36.4 m-1: an unvouched name whose folder was deleted unheard after the gap is forgotten by the next successful
     * listing that began after the gap and no longer has the folder; «Tiempo real» is back after the 15-minute check.
     */
    @Test
    fun an_unvouched_name_whose_folder_went_unheard_is_forgotten_by_the_next_listing_without_it() =
        runTest {
            val download = tmp.newFolder("Download")
            val sub = File(download, "sub").apply { mkdirs() }
            val deep = File(sub, "deep").apply { mkdirs() }
            val looks = gate()
            val r = rig(download, looks, depth = 3)
            val f = File(deep, "gone.com").apply { createNewFile() }
            r.observers.getValue(deep)(FileObserver.CREATE, f.name)
            after(Q * 4)
            // A drained full queue (a kernel gap): the unwritten name is unvouched.
            val on = r.observers.getValue(download)
            repeat(FileWatcher.BURST_EVENTS) { on(FileObserver.ATTRIB, "other-$it") }
            after(Q * 10)
            assertTrue("unvouched", looks.unvouched(f.path))
            assertTrue("behind: ${r.coverage.last()}", r.coverage.last().behind)
            // The folder goes, and nothing is heard of it.
            assertTrue(sub.deleteRecursively())
            val looked = mutableListOf<String>()
            val offered = mutableListOf<String>()
            backgroundScope.launch { periodic(download, looks, looked, offered).run() }
            after(Q * 4)
            assertFalse("forgotten by the listing without its folder", looks.unvouched(f.path))
            after(TICK_MS)
            assertTrue("complete once forgotten: ${r.coverage.last()}", r.coverage.last().complete)
            r.stop()
        }

    /**
     * §35.2.1 (I-1): more than [Debouncer.MAX_WAITING] waits is a debounce overflow, not a gap: every event was heard.
     * An unwritten name in another folder is not looked up by the overflow's recovery, and stays unwritten.
     */
    @Test
    fun a_debounce_overflow_does_not_make_an_unwritten_name_elsewhere_be_looked_up() =
        runTest {
            val download = tmp.newFolder("Download")
            val sub = File(download, "sub").apply { mkdirs() }
            val looks = gate()
            val r = rig(download, looks)
            val f = File(sub, "placeholder.bin").apply { createNewFile() }
            r.observers.getValue(sub)(FileObserver.CREATE, f.name)
            after(Q * 4)
            val on = r.observers.getValue(download)
            repeat(Debouncer.MAX_WAITING + 10) {
                File(download, "w-$it.bin").writeText("x")
                on(FileObserver.CREATE, "w-$it.bin")
                on(FileObserver.MODIFY, "w-$it.bin")
            }
            after(Q * 20)
            assertEquals("looked up", emptyList<Pair<String, Long>>(), r.looked.filter { it.first == f.path })
            assertEquals("offered", emptyList<Long>(), r.offersOf(f))
            assertTrue("still unwritten", looks.unwritten(f.path))
            assertFalse("not unvouched", looks.unvouched(f.path))
            r.stop()
        }

    private companion object {
        /** The debounce's quiet time, Q (= X, §33.1). */
        const val Q = LookGate.X_MS

        /** One step of the virtual clock past a bound. */
        const val TICK = 1L

        /** The host's tick, which publishes the coverage as it reads now. */
        const val TICK_MS = 60_000L

        const val EICAR_PART = "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR"
    }
}
