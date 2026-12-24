// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Handler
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

    /** The application with [failures] registrations that Android refuses first. */
    private inner class Refusing(
        var failures: Int,
    ) : ContextWrapper(context) {
        var asked = 0

        override fun registerReceiver(
            receiver: BroadcastReceiver?,
            filter: IntentFilter?,
            permission: String?,
            scheduler: Handler?,
            flags: Int,
        ): Intent? {
            asked++
            check(failures-- <= 0) { "refused" }
            return super.registerReceiver(receiver, filter, permission, scheduler, flags)
        }
    }

    private fun TestScope.watch(on: Context) = PackageWatch(on, backgroundScope, {}) { log += it.packageName }

    @Test
    fun a_refused_registration_is_tried_again_while_a_service_runs() =
        runTest {
            val refusing = Refusing(failures = 2)
            val watch = watch(refusing)
            watch.hold(files)
            assertEquals(0, receivers())
            pass(PackageWatch.RETRY_MS[0] + 1)
            assertEquals(0, receivers())
            pass(PackageWatch.RETRY_MS[1] + 1)
            assertEquals(1, receivers())
            install("one")
            assertEquals(listOf("one"), events())
            pass(PackageWatch.RETRY_MS.sum())
            assertEquals("no more once it is in place", 3, refusing.asked)
        }

    @Test
    fun the_tries_are_few_wait_longer_each_time_and_start_again_with_the_next_service() =
        runTest {
            assertEquals(PackageWatch.RETRY_MS.sorted().distinct(), PackageWatch.RETRY_MS)
            val refusing = Refusing(failures = Int.MAX_VALUE)
            val watch = watch(refusing)
            watch.hold(files)
            pass(PackageWatch.RETRY_MS.sum() * 10)
            assertEquals(1 + PackageWatch.RETRY_MS.size, refusing.asked)
            refusing.failures = 0
            watch.hold(filter)
            assertEquals(1, receivers())
        }

    /** The second service starts the waits again: the first one's do not go on beside them. */
    @Test
    fun a_second_service_does_not_double_the_tries() =
        runTest {
            val refusing = Refusing(failures = Int.MAX_VALUE)
            val watch = watch(refusing)
            watch.hold(files)
            pass(PackageWatch.RETRY_MS[0] - 1)
            watch.hold(filter)
            assertEquals(2, refusing.asked)
            pass(PackageWatch.RETRY_MS[0] - 1)
            assertEquals("the first wait was cancelled", 2, refusing.asked)
            pass(PackageWatch.RETRY_MS.sum() * 10)
            assertEquals(2 + PackageWatch.RETRY_MS.size, refusing.asked)
        }

    @Test
    fun with_no_service_left_nothing_is_tried() =
        runTest {
            val refusing = Refusing(failures = 1)
            val watch = watch(refusing)
            watch.hold(files)
            watch.release(files)
            pass(PackageWatch.RETRY_MS.sum() + PackageWatch.HANDOVER_MS)
            assertEquals(1, refusing.asked)
            assertEquals(0, receivers())
        }

    @Test
    fun a_collector_that_fails_to_start_does_not_stop_the_service() =
        runTest {
            watch { error("no collector") }.hold(files)
            assertEquals(1, receivers())
        }
}
