// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import io.github.egt17baa.egtkorin.TestHooks
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Director decisions-7 §40.2 (review I-2, R-106): every lookup by path is traced with its path under
 * [TestHooks.TRACING] (debug only), as `rt8 lookup <kind> path=<path>`, before it is made, so the matrix's held_empty
 * case counts each of them, not only the scans. The queue's open and the full pass's attributes have their own tests
 * (ModifyReadsEmptyTest, FullScanWalkerTest).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class LookupTraceTest {
    @get:Rule val tmp = TemporaryFolder()

    private fun traced(
        kind: String,
        f: File,
    ) = assertTrue("rt8 lookup $kind path=${f.path}", TestHooks.traced("rt8 lookup $kind path=${f.path}"))

    @Test
    fun a_stat_is_traced() {
        val f = File(tmp.root, "stat.bin")
        // The platform's `Os` is not there in a JVM test: the trace comes before the call.
        runCatching { FileStamps.read(f) }
        traced("stat", f)
    }

    @Test
    fun an_lstat_is_traced() {
        val f = File(tmp.root, "lstat.bin")
        runCatching { FileStamps.look(f) }
        traced("lstat", f)
    }

    @Test
    fun an_entrys_attributes_are_traced() {
        val f = File(tmp.root, "entry.bin")
        FileStamps.entry(f)
        traced("entry", f)
    }

    @Test
    fun the_watchs_type_of_a_listed_name_is_traced() {
        val download = tmp.newFolder("storage", "Download")
        val f = File(download, "typed.bin").apply { writeText("x") }
        FileWatcher(
            listOf(WatchedRoot(download, 2)),
            { _, _ -> Stoppable {} },
            {},
            StorageAccess { true },
            elapsedMs = { 0L },
            typeOf = { EntryType.REGULAR },
            looks = quietLooks(),
        ).start()
        traced("type", f)
    }

    @Test
    fun the_debouncers_stamp_is_traced() {
        val scope = TestScope()
        val f = File(tmp.root, "debounced.bin")
        val debouncer = Debouncer(scope, stamp = { null }, emit = {}, looks = quietLooks())
        debouncer.touch(f)
        scope.advanceUntilIdle()
        traced("deb", f)
    }

    /** §41.2 m-5: the offered paths' order reads each file's first bytes: an open by path, traced as `open`. */
    @Test
    fun the_pending_paths_sniff_is_traced_as_an_open() {
        val f = File(tmp.root, "sniffed.bin").apply { writeText("PK") }
        FilePriority.urgent(f.path)
        traced("open", f)
    }
}
