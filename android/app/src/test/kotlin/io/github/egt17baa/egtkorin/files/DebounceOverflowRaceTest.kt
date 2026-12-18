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
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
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
 * Review NR3-2 (director decisions-7 §15.3; the reviewer's `ReviewRaceTest`): a debouncer overflow while a recovery
 * pass runs, after that pass listed the folder. That pass cannot have offered the dropped files, so it must not clear
 * «behind»: until a pass that started after the overflow has offered them, the watch never reads complete and caught
 * up.
 */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DebounceOverflowRaceTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var download: File
    private val observers = mutableMapOf<File, (Int, String?) -> Unit>()
    private val offered = mutableListOf<String>()
    private val states = mutableListOf<String>()
    private var armed = false
    private var files: List<File> = emptyList()
    private var pass = 0
    private lateinit var host: FileWatchHost
    private val stamp: (File) -> FileIdentity? = { f -> if (f.isFile) FakeQuarantineFs.identityOf(f) else null }

    /**
     * Each recovery pass's listing of `Download`: the armed one makes the debouncer overflow just after it listed; a
     * later one, before it offered the dropped files, records what the screen reads then.
     */
    private fun listDir(d: File): List<String>? {
        val names = d.list()?.toList()
        if (d != download) return names
        pass++
        if (armed) {
            armed = false
            files = (0..Debouncer.MAX_WAITING).map { File(download, "f$it.bin").apply { writeText("x$it") } }
            files.forEach { observers.getValue(download)(FileObserver.CLOSE_WRITE, it.name) }
        } else if (files.isNotEmpty()) {
            val c = runBlocking { host.changes.first() }
            val notOffered = files.count { it.path !in offered }
            states += "pass=$pass complete=${c.complete} behind=${c.behind} notOffered=$notOffered"
        }
        return names
    }

    @Test
    fun an_overflow_during_a_running_recovery_is_not_cleared_by_that_pass() =
        runTest {
            download = tmp.newFolder("Download")
            val background = backgroundScope.coroutineContext
            host = host(CoroutineScope(background + SupervisorJob(background[Job])))
            host.start()
            runCurrent()
            advanceTimeBy(5_000)
            runCurrent()
            armed = true
            host.requestRecovery()
            advanceTimeBy(60_000)
            runCurrent()

            assertTrue("a later pass ran: $states", states.isNotEmpty())
            assertTrue(
                "a pass that started before the overflow must not clear it: $states",
                states.none { it.contains("complete=true behind=false") && !it.endsWith("notOffered=0") },
            )
            assertTrue(files.all { it.path in offered })
            val end = runBlocking { host.changes.first() }
            assertTrue("caught up once the files are offered: $end", end.complete && !end.behind)
            host.stop()
        }

    private fun host(scope: CoroutineScope): FileWatchHost {
        val access = StorageAccess { true }
        return FileWatchHost.create(
            roots = listOf(WatchedRoot(download, 2)),
            access = access,
            queue = { path -> true.also { offered += path } },
            recovery = { offers ->
                RecoveryScan(
                    roots = { listOf(WatchedRoot(download, 2)) },
                    results = FakeFileScanDao(Cutter()),
                    restored = FakeRestoredFileDao(Cutter()),
                    queue = offers,
                    access = access,
                    stamp = stamp,
                    listDir = ::listDir,
                    looks = quietLooks(),
                )
            },
            resolver = RuntimeEnvironment.getApplication().contentResolver,
            handler = Handler(Looper.getMainLooper()),
            parent = scope,
            observerFactory = { dir, onEvent ->
                observers[dir] = onEvent
                Stoppable {}
            },
            stamp = stamp,
            quietMs = 1_000L,
        )
    }
}
