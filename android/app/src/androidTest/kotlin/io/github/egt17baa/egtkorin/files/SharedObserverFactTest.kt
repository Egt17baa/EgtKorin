// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.os.Build
import android.os.FileObserver
import android.os.SystemClock
import android.system.Os
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.Collections

/**
 * Director decisions-7 §30.2.1, a fact (tests only), in EgtKorin's process (where FileWatcher's observers live): two
 * `FileObserver`s on one folder; the second is stopped; a file is written. Does the first still hear it? Run by CI only
 * (`-e e2eLook observers`, scripts/realtime_matrix.sh), on every version of the matrix.
 *
 * - `onePath`: both observers on `/storage/emulated/0/<folder>`.
 * - `twoPaths`: the first there, the second on `/sdcard/<folder>`, the same folder under another path (`same_inode`
 *   says whether the two paths stat to one device and inode).
 *
 * The folder is a new one at the top of the shared storage, which EgtKorin's watch does not watch (only `Download`), so
 * no third observer of this process is on it. Each phase writes its own file and waits [HEAR_MS] for its CLOSE_WRITE:
 * `alone` (the first alone, a control), `both_first` and `both_second` (both started), `after_stop_first` (the second
 * stopped: the fact) and `fresh` (a third observer started afterwards, a control that the folder still raises events).
 * The line is `rt8 look observers paths=one|two …`; scripts/look_rows.py makes it a row. The test fails only when it
 * cannot run; «does not hear» is a fact for the director, not a failure.
 */
@RunWith(AndroidJUnit4::class)
class SharedObserverFactTest {
    private val args = InstrumentationRegistry.getArguments()

    @Test
    fun onePath() = fact("one") { it }

    @Test
    fun twoPaths() = fact("two") { File(SDCARD, it.name) }

    private fun fact(
        paths: String,
        second: (File) -> File,
    ) {
        assumeTrue("only when CI names it", args.getString(CASE_ARGUMENT) == CASE)
        val dir = File(PRIMARY, "egtkorin-observers-$paths-${System.nanoTime()}")
        check(dir.mkdir()) { "cannot make $dir" }
        val other = second(dir)
        val first = Heard(dir)
        val observers = mutableListOf(first)
        try {
            first.startWatching()
            val alone = phase(dir, "a0", first)
            val secondObserver = Heard(other).also { observers += it }
            secondObserver.startWatching()
            val both = write(dir, "b1")
            val bothFirst = first.waitFor(both)
            val bothSecond = secondObserver.waitFor(both)
            secondObserver.stopWatching()
            val afterStop = phase(dir, "c2", first)
            val fresh = Heard(dir).also { observers += it }
            fresh.startWatching()
            val freshHeard = phase(dir, "d3", fresh)
            E2e.log(
                "rt8 look observers paths=$paths sdk=${Build.VERSION.SDK_INT} first=${dir.path} second=${other.path} " +
                    "same_inode=${sameInode(dir, other)} alone=${yes(alone)} both_first=${yes(bothFirst)} " +
                    "both_second=${yes(bothSecond)} after_stop_first=${yes(afterStop)} fresh=${yes(freshHeard)}",
            )
        } finally {
            observers.forEach { it.stopWatching() }
            dir.deleteRecursively()
        }
    }

    private fun phase(
        dir: File,
        name: String,
        observer: Heard,
    ): Boolean = observer.waitFor(write(dir, name))

    private fun write(
        dir: File,
        name: String,
    ): String {
        File(dir, name).writeText(name)
        return name
    }

    private fun sameInode(
        a: File,
        b: File,
    ): String =
        runCatching {
            val x = Os.stat(a.path)
            val y = Os.stat(b.path)
            if (x.st_dev == y.st_dev && x.st_ino == y.st_ino) "yes" else "no"
        }.getOrElse { "unknown:${it.javaClass.simpleName}" }

    private fun yes(heard: Boolean) = if (heard) "yes" else "no"

    /** An observer that records the names it heard closed after a write. */
    private class Heard(
        dir: File,
    ) : FileObserver(dir, CLOSE_WRITE) {
        private val names = Collections.synchronizedSet(mutableSetOf<String>())

        override fun onEvent(
            event: Int,
            path: String?,
        ) {
            if (path != null) names += path
        }

        fun waitFor(name: String): Boolean {
            val end = SystemClock.elapsedRealtime() + HEAR_MS
            while (name !in names && SystemClock.elapsedRealtime() < end) SystemClock.sleep(POLL_MS)
            return name in names
        }
    }

    private companion object {
        const val CASE_ARGUMENT = "e2eLook"
        const val CASE = "observers"
        const val PRIMARY = "/storage/emulated/0"
        const val SDCARD = "/sdcard"
        const val HEAR_MS = 3_000L
        const val POLL_MS = 20L
    }
}
