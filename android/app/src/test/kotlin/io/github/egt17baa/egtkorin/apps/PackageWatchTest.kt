// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.os.Looper
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** The one owner of the package receiver: one while the filter or the file watch runs, none otherwise. */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PackageWatchTest {
    private val context: Application = RuntimeEnvironment.getApplication()
    private val filter = Any()
    private val files = Any()

    /** What happened, in order: the collector's start and each event. */
    private val log = mutableListOf<String>()

    private fun TestScope.watch(collect: () -> Unit = { log += "collect ${receivers()}" }) =
        PackageWatch(context, backgroundScope, collect) { log += it.packageName }

    private fun receivers(): Int {
        val all = shadowOf(context).registeredReceivers
        return all.count { it.broadcastReceiver is PackageChangeReceiver }
    }

    private fun install(name: String) {
        context.sendBroadcast(Intent(Intent.ACTION_PACKAGE_ADDED, Uri.fromParts("package", name, null)))
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun events() = log.filterNot { it.startsWith("collect") }

    private fun TestScope.pass(ms: Long) {
        advanceTimeBy(ms)
        runCurrent()
    }

    @Test
    fun each_service_alone_hears_an_install_once_and_no_more_once_it_ended() =
        runTest {
            for (holder in listOf(filter, files)) {
                log.clear()
                val watch = watch()
                install("before")
                watch.hold(holder)
                install("during")
                watch.release(holder)
                pass(PackageWatch.HANDOVER_MS + 1)
                install("after")
                assertEquals(listOf("during"), events())
                assertEquals(0, receivers())
            }
        }

    @Test
    fun the_collector_starts_before_the_receiver() =
        runTest {
            watch().hold(files)
            assertEquals("collect 0", log.first())
            assertEquals(1, receivers())
        }

    @Test
    fun with_both_there_is_one_event() =
        runTest {
            val watch = watch()
            watch.hold(filter)
            watch.hold(files)
            watch.hold(files) // a second start of the same service
            install("one")
            assertEquals(listOf("one"), events())
            assertEquals(1, receivers())
        }

    /** The next one starts before the last one ends, or a while after it: nothing is lost nor heard twice. */
    @Test
    fun a_handover_in_either_order_has_no_gap_and_no_double() =
        runTest {
            for ((from, to) in listOf(filter to files, files to filter)) {
                for (overlaps in listOf(true, false)) {
                    log.clear()
                    val watch = watch()
                    watch.hold(from)
                    install("a")
                    if (overlaps) watch.hold(to)
                    watch.release(from)
                    pass(PackageWatch.HANDOVER_MS - 1)
                    install("b")
                    if (!overlaps) watch.hold(to)
                    pass(PackageWatch.HANDOVER_MS * 2)
                    install("c")
                    assertEquals("overlaps=$overlaps", listOf("a", "b", "c"), events())
                    assertEquals(1, receivers())
                    watch.release(to)
                    pass(PackageWatch.HANDOVER_MS + 1)
                    assertEquals(0, receivers())
                }
            }
        }

    @Test
    fun releasing_what_is_not_held_changes_nothing() =
        runTest {
            val watch = watch()
            watch.release(filter)
            watch.hold(files)
            watch.release(filter)
            pass(PackageWatch.HANDOVER_MS + 1)
            assertEquals(1, receivers())
        }

    @Test
    fun a_collector_that_fails_to_start_does_not_stop_the_service() =
        runTest {
            watch { error("no collector") }.hold(files)
            assertEquals(1, receivers())
        }
}
