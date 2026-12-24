// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.AppOpsManager
import android.app.Notification
import android.app.NotificationManager
import android.app.Service
import android.content.pm.ServiceInfo
import android.os.Environment
import android.os.FileObserver
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.provider.MediaStore
import androidx.work.WorkInfo
import androidx.work.WorkManager
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.TestWorkManager
import io.github.egt17baa.egtkorin.apps.PackageChangeReceiver
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowEnvironment
import java.io.File

/** «Vigilancia de archivos», the service and the watch it hosts (spec Plan 5b §5.4, §5.7; Task 19). */
@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileWatchServiceTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val app = RuntimeEnvironment.getApplication() as EgtKorinApplication
    private val graph get() = app.graph
    private val work: WorkManager get() = WorkManager.getInstance(app)

    @Before
    fun setUp() {
        // No SDK has real time until CI measured it (RealtimeSupport, director decisions 6 §14): the service is tested
        // with the debug build's `force-realtime` flag (the unit tests run on the debug variant), read when the graph
        // makes its watch.
        realtimeFlag.parentFile?.mkdirs()
        realtimeFlag.createNewFile()
        FileWorkerDouble.reset()
        TestWorkManager.ensure(app, FileWorkerDouble.Factory())
        work.cancelAllWork().result.get()
        work.pruneWork().result.get()
    }

    @After
    fun tearDown() {
        work.cancelAllWork().result.get()
        realtimeFlag.delete()
    }

    private val realtimeFlag get() = File(File(app.filesDir, "test-hooks"), "force-realtime")

    /** The file module on with «Acceso a todos los archivos»: with the filter off, the watch's owner is the service. */
    private fun moduleOnWithAccess() {
        ShadowEnvironment.addExternalDir("emulated")
        // Real time needs a folder to watch (audit C-2): nothing watched is never «Tiempo real».
        File(Environment.getExternalStorageDirectory(), "Download").mkdirs()
        val ops = app.getSystemService(AppOpsManager::class.java)
        val allowed = AppOpsManager.MODE_ALLOWED
        shadowOf(ops).setMode(OPSTR_MANAGE_EXTERNAL_STORAGE, Process.myUid(), app.packageName, allowed)
        runBlocking { graph.settings.update { it.copy(filesEnabled = true, realtimeWatch = true) } }
    }

    /** Runs the main looper until [done] (the coordinator decides on its own thread), at most a few seconds. */
    private fun until(done: () -> Boolean): Boolean {
        repeat(POLLS) {
            shadowOf(Looper.getMainLooper()).idle()
            if (done()) return true
            Thread.sleep(POLL_MS)
        }
        return done()
    }

    @Test
    fun foreground_notification_is_its_own_low_channel_special_use() {
        moduleOnWithAccess()
        val controller = Robolectric.buildService(FileWatchService::class.java).create()
        val service = controller.get()
        assertEquals(Service.START_STICKY, service.onStartCommand(null, 0, 1))
        val shadow = shadowOf(service)
        assertEquals(0x220000, shadow.lastForegroundNotificationId)
        val n = shadow.lastForegroundNotification
        assertEquals("file_watch", n.channelId)
        assertTrue(n.flags and Notification.FLAG_ONGOING_EVENT != 0)
        assertEquals(ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE, service.foregroundServiceType)
        val channel = app.getSystemService(NotificationManager::class.java).getNotificationChannel("file_watch")
        assertEquals(NotificationManager.IMPORTANCE_LOW, channel.importance)
        // It hosts the watch once in the foreground.
        assertTrue(until { graph.fileWatch.mode.value == WatchMode.REALTIME })
        controller.destroy()
    }

    /**
     * A process born from a restart, with no screen and the filter off: the service's own start is enough for an
     * install to reach the app scanner's collector, which subscribes before the receiver is there.
     */
    @Test
    fun an_install_is_heard_with_the_filter_off_and_no_screen() {
        moduleOnWithAccess()

        fun receivers() = shadowOf(app).registeredReceivers.count { it.broadcastReceiver is PackageChangeReceiver }
        assertEquals(0, receivers())
        assertEquals(0, graph.packageCollectors.value)
        val controller = Robolectric.buildService(FileWatchService::class.java).create()
        controller.get().onStartCommand(null, 0, 1)
        controller.get().onStartCommand(null, 0, 2)
        assertEquals(1, receivers())
        assertEquals(1, graph.packageCollectors.value)
        controller.destroy()
    }

    /**
     * Decisions-7 §30.1: the ongoing notification is true in every state the service runs. Each notice has its own
     * existing text: «Revisando…» only while a watcher of the service runs; an access that cannot be read says so.
     */
    @Test
    fun notification_text_follows_the_notice() {
        val expected =
            mapOf(
                ServiceNotice.WATCHING to R.string.watch_notification_text,
                ServiceNotice.ACCESS_UNKNOWN to R.string.files_access_unknown,
                ServiceNotice.STOPPED_PERIODIC_ON to R.string.files_watch_stopped_periodic_on_no_cause,
                ServiceNotice.STOPPED to R.string.files_watch_stopped,
            )
        assertEquals(ServiceNotice.entries.toSet(), expected.keys)
        for ((notice, text) in expected) {
            val n = FileWatchService.notification(app, notice)
            assertEquals(notice.name, app.getString(text), n.extras.getCharSequence(Notification.EXTRA_TEXT).toString())
            assertEquals(app.getString(R.string.watch_notification_title), n.extras.getString(Notification.EXTRA_TITLE))
        }
    }

    /**
     * §30.1: the service enters the foreground before it hosts the watch, so its first notification does not say
     * «Revisando…»; once its watcher runs, the notification says it.
     */
    @Test
    fun notification_says_reviewing_only_once_the_watch_runs() {
        moduleOnWithAccess()
        val service = Robolectric.buildService(FileWatchService::class.java).create().get()
        service.onStartCommand(null, 0, 1)
        val reviewing = app.getString(R.string.watch_notification_text)
        val first = shadowOf(service).lastForegroundNotification.extras.getCharSequence(Notification.EXTRA_TEXT)
        assertNotEquals(reviewing, first.toString())
        val manager = app.getSystemService(NotificationManager::class.java)
        assertTrue(
            until {
                val n = shadowOf(manager).getNotification(FileWatchService.NOTIFICATION_ID)
                n?.extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString() == reviewing
            },
        )
        assertEquals(ServiceNotice.WATCHING, graph.fileWatch.serviceNotice.value)
    }

    @Test
    fun stops_itself_when_the_watch_no_longer_wants_it() {
        moduleOnWithAccess()
        val service = Robolectric.buildService(FileWatchService::class.java).create().get()
        service.onStartCommand(null, 0, 1)
        service.onStartCommand(null, 0, 2)
        assertTrue(until { graph.fileWatch.serviceWanted.value == true })
        runBlocking { graph.settings.update { it.copy(realtimeWatch = false) } }
        assertTrue(until { shadowOf(service).isStoppedBySelf })
        assertEquals(2, shadowOf(service).stopSelfId) // the last start it saw
        assertTrue(shadowOf(service).isForegroundStopped)
    }

    /**
     * Review m-3 of lane 2: once the service stopped its foreground (the watch no longer wants it), a notice change
     * that comes after posts nothing: no ongoing notification is left behind without its service.
     */
    @Test
    fun no_notification_is_left_after_the_service_stops() {
        moduleOnWithAccess()
        val service = Robolectric.buildService(FileWatchService::class.java).create().get()
        service.onStartCommand(null, 0, 1)
        val manager = app.getSystemService(NotificationManager::class.java)
        assertTrue(until { graph.fileWatch.serviceNotice.value == ServiceNotice.WATCHING })
        // The switch goes off: the service is not wanted, and the notice changes in the same decision.
        runBlocking { graph.settings.update { it.copy(realtimeWatch = false) } }
        assertTrue(until { shadowOf(service).isStoppedBySelf })
        assertTrue(until { graph.fileWatch.serviceNotice.value == ServiceNotice.STOPPED_PERIODIC_ON })
        // A later change of the notice (the module off: no 15-minute check) reaches a service that already stopped.
        runBlocking { graph.settings.update { it.copy(filesEnabled = false) } }
        assertTrue(until { graph.fileWatch.serviceNotice.value == ServiceNotice.STOPPED })
        repeat(5) { shadowOf(Looper.getMainLooper()).idle() }
        assertEquals(null, shadowOf(manager).getNotification(FileWatchService.NOTIFICATION_ID))
    }

    @Test
    fun foreground_refused_reports_stopped_with_periodic_enqueued() {
        moduleOnWithAccess()
        val service = Robolectric.buildService(FileWatchService::class.java).create().get()
        shadowOf(service).setThrowInStartForeground(IllegalStateException("ForegroundServiceStartNotAllowedException"))
        assertEquals(Service.START_NOT_STICKY, service.onStartCommand(null, 0, 3))
        assertEquals(3, shadowOf(service).stopSelfId)
        assertTrue(until { graph.fileWatch.mode.value == WatchMode.STOPPED })
        assertEquals(WatchCoordinator.START_REFUSED, graph.fileWatch.stoppedReason.value)
        val periodic = work.getWorkInfosForUniqueWork(FileScanScheduler.PERIODIC_WORK).get()
        assertTrue(periodic.single().state in setOf(WorkInfo.State.ENQUEUED, WorkInfo.State.RUNNING))
    }

    @Test
    fun host_starts_watchers_and_recovery_and_stops_everything() =
        runTest {
            val download = tmp.newFolder("Download")
            File(download, "old.apk").writeText("there before the watch")
            val observers = mutableMapOf<File, (Int, String?) -> Unit>()
            val stopped = mutableListOf<File>()
            val offered = mutableListOf<String>()
            var accepts = true
            var prepared = 0
            val scope = hostScope()
            val access = StorageAccess { true }
            val host =
                FileWatchHost.create(
                    roots = listOf(WatchedRoot(download, 2)),
                    access = access,
                    queue = { path -> accepts.also { if (it) offered += path } },
                    recovery = { offers -> recoveryOver(download, offers, access) },
                    resolver = app.contentResolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    prepare = { prepared++ },
                    observerFactory = { dir, onEvent ->
                        observers[dir] = onEvent
                        Stoppable { stopped += dir }
                    },
                    stamp = ::stampOf,
                    quietMs = QUIET_MS,
                    looks = quietLooks(),
                )
            val coverage = host.start()
            assertEquals(listOf(download), coverage.watched)
            runCurrent()
            // The access read again, then a recovery scan: what came while nobody watched is found.
            assertEquals(1, prepared)
            assertEquals(listOf(File(download, "old.apk").path), offered)
            // A written file reaches the queue once stable.
            val new = File(download, "new.apk").apply { writeText("downloaded") }
            observers.getValue(download)(FileObserver.CLOSE_WRITE, new.name)
            advanceTimeBy(QUIET_MS * 3)
            runCurrent()
            assertEquals(new.path, offered.last())
            // A queue that cannot take it asks for a recovery scan, which finds it later.
            accepts = false
            val full = File(download, "full.apk").apply { writeText("too many waiting") }
            observers.getValue(download)(FileObserver.CLOSE_WRITE, full.name)
            advanceTimeBy(QUIET_MS * 2 + QUIET_MS / 2) // stable and refused; the recovery waits its quiet time
            runCurrent()
            assertFalse(full.path in offered)
            accepts = true
            advanceTimeBy(QUIET_MS)
            runCurrent()
            assertTrue(full.path in offered)
            // Stop: the observers go and nothing waiting runs afterwards.
            val late = File(download, "late.apk").apply { writeText("after stop") }
            observers.getValue(download)(FileObserver.CLOSE_WRITE, late.name)
            host.stop()
            assertEquals(listOf(download), stopped)
            advanceTimeBy(QUIET_MS * 5)
            runCurrent()
            assertFalse(late.path in offered)
            scope.cancel()
        }

    /**
     * Audit D-1: an offer the queue refused leaves the watch behind (shown, never «Tiempo real») until a recovery scan
     * has offered everything again without a refusal.
     */
    @Test
    fun refused_offer_leaves_the_watch_behind_until_a_recovery_takes_it() =
        runTest {
            val download = tmp.newFolder("Download")
            val observers = mutableMapOf<File, (Int, String?) -> Unit>()
            val offered = mutableListOf<String>()
            var accepts = true
            val scope = hostScope()
            val access = StorageAccess { true }
            val host =
                FileWatchHost.create(
                    roots = listOf(WatchedRoot(download, 2)),
                    access = access,
                    queue = { path -> accepts.also { if (it) offered += path } },
                    recovery = { offers -> recoveryOver(download, offers, access) },
                    resolver = app.contentResolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    observerFactory = { dir, onEvent ->
                        observers[dir] = onEvent
                        Stoppable {}
                    },
                    stamp = ::stampOf,
                    quietMs = QUIET_MS,
                    looks = quietLooks(),
                )
            host.start()
            runCurrent()
            val seen = mutableListOf<WatchCoverage>()
            val following = scope.launch { host.changes.collect { seen += it } }
            runCurrent()
            assertFalse(seen.last().behind)

            accepts = false
            val payload = File(download, "payload.apk").apply { writeText("refused") }
            observers.getValue(download)(FileObserver.CLOSE_WRITE, payload.name)
            advanceTimeBy(QUIET_MS * 2 + QUIET_MS / 2)
            runCurrent()
            assertTrue("a refused offer is not shown", seen.last().behind)

            accepts = true
            advanceTimeBy(QUIET_MS * 60)
            runCurrent()
            assertTrue(payload.path in offered)
            assertFalse(seen.last().behind)
            following.cancel()
            host.stop()
            scope.cancel()
        }

    /**
     * Audit D-3: while the queue refuses everything, recovery scans back off (bounded) instead of running back to back,
     * and they keep being tried until one offers everything.
     */
    @Test
    fun recoveries_back_off_while_the_queue_is_full() =
        runTest {
            val download = tmp.newFolder("Download")
            val observers = mutableMapOf<File, (Int, String?) -> Unit>()
            var accepts = false
            var runs = 0
            val scope = hostScope()
            val access = StorageAccess { true }
            val host =
                FileWatchHost.create(
                    roots = listOf(WatchedRoot(download, 2)),
                    access = access,
                    queue = { accepts },
                    recovery = { offers ->
                        RecoveryScan(
                            roots = {
                                runs++
                                listOf(WatchedRoot(download, 2))
                            },
                            results = FakeFileScanDao(Cutter()),
                            restored = FakeRestoredFileDao(Cutter()),
                            queue = offers,
                            access = access,
                            stamp = ::stampOf,
                            looks = quietLooks(),
                        )
                    },
                    resolver = app.contentResolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    observerFactory = { dir, onEvent ->
                        observers[dir] = onEvent
                        Stoppable {}
                    },
                    stamp = ::stampOf,
                    quietMs = QUIET_MS,
                    looks = quietLooks(),
                )
            host.start()
            runCurrent()
            repeat(100) {
                val f = File(download, "junk$it.txt").apply { writeText("x") }
                observers.getValue(download)(FileObserver.CLOSE_WRITE, f.name)
                advanceTimeBy(QUIET_MS / 2)
                runCurrent()
            }
            advanceTimeBy(QUIET_MS * 10)
            runCurrent()

            // 60 s of refusals: an exponential backoff from 1 s runs about seven recoveries, not one per request.
            assertTrue("$runs recoveries while the queue was full", runs in 2..10)
            accepts = true
            advanceTimeBy(FileWatchHost.MAX_BACKOFF_MS + QUIET_MS)
            runCurrent()
            val settled = runs
            advanceTimeBy(FileWatchHost.MAX_BACKOFF_MS * 2)
            runCurrent()
            assertEquals("recoveries go on once one offered everything", settled, runs)
            host.stop()
            scope.cancel()
        }

    /**
     * Director decisions-7 §11 (backstop): while the host runs, it re-walks its folders every 15 minutes by itself: a
     * folder that slipped in (no event) is watched within one period and its file is offered; a host whose re-walks
     * are not clean for two periods does not read complete.
     */
    @Test
    fun the_host_re_walks_by_itself_and_its_age_bounds_complete() =
        runTest {
            val download = tmp.newFolder("Download")
            val observers = mutableMapOf<File, (Int, String?) -> Unit>()
            val offered = mutableListOf<String>()
            var granted = true
            val scope = hostScope()
            val access = StorageAccess { granted }
            val host =
                FileWatchHost.create(
                    roots = listOf(WatchedRoot(download, 2)),
                    access = access,
                    queue = { path -> true.also { offered += path } },
                    recovery = { offers -> recoveryOver(download, offers, StorageAccess { true }) },
                    resolver = app.contentResolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    observerFactory = { dir, onEvent ->
                        observers[dir] = onEvent
                        Stoppable { observers.remove(dir) }
                    },
                    stamp = ::stampOf,
                    quietMs = QUIET_MS,
                    elapsedMs = { testScheduler.currentTime },
                    looks = quietLooks(),
                )
            host.start()
            runCurrent()
            val seen = mutableListOf<WatchCoverage>()
            val following = scope.launch { host.changes.collect { seen += it } }
            runCurrent()
            assertTrue(seen.last().complete)

            val slipped = File(download, "slipped").apply { mkdir() }
            val inside = File(slipped, "payload.apk").apply { writeText("written before any watch") }
            advanceTimeBy(FileWatcher.REWALK_PERIOD_MS + QUIET_MS * 5)
            runCurrent()
            assertTrue("watched within one period: ${observers.keys}", slipped in observers.keys)
            assertTrue(inside.path in offered)
            assertTrue(seen.last().complete)

            // No clean re-walk (access unreadable for the watcher) for over two periods: not complete.
            granted = false
            advanceTimeBy(FileWatcher.REWALK_PERIOD_MS * 3)
            runCurrent()
            assertFalse("no clean re-walk for two periods", seen.last().complete)
            following.cancel()
            host.stop()
            scope.cancel()
        }

    /**
     * Director decisions-7 §12.3: a MediaStore change in the Files collection asks for the recovery of every watched
     * root: a file saved into a messaging folder that raised no inotify event is offered.
     */
    @Test
    fun a_files_collection_change_recovers_every_watched_root() =
        runTest {
            val download = tmp.newFolder("Download")
            val docs = tmp.newFolder("WhatsApp", "Media", "WhatsApp Documents")
            val roots = listOf(WatchedRoot(download, 2), WatchedRoot(docs, 0))
            val offered = mutableListOf<String>()
            val scope = hostScope()
            val access = StorageAccess { true }
            val host =
                FileWatchHost.create(
                    roots = roots,
                    access = access,
                    queue = { path -> true.also { offered += path } },
                    recovery = { offers ->
                        RecoveryScan(
                            roots = { roots },
                            results = FakeFileScanDao(Cutter()),
                            restored = FakeRestoredFileDao(Cutter()),
                            queue = offers,
                            access = access,
                            stamp = ::stampOf,
                            looks = quietLooks(),
                        )
                    },
                    resolver = app.contentResolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    observerFactory = { _, _ -> Stoppable {} },
                    stamp = ::stampOf,
                    quietMs = QUIET_MS,
                    looks = quietLooks(),
                )
            host.start()
            advanceTimeBy(QUIET_MS * 5)
            runCurrent()
            val saved = File(docs, "invoice.apk").apply { writeText("saved with no inotify event") }

            app.contentResolver.notifyChange(MediaStore.Files.getContentUri(MediaStore.VOLUME_EXTERNAL, 7), null)
            shadowOf(Looper.getMainLooper()).idle()
            advanceTimeBy(QUIET_MS * 5)
            runCurrent()

            assertTrue("$offered", saved.path in offered)
            host.stop()
            scope.cancel()
        }

    /**
     * Matrix F-1: files past the debouncer's cap are dropped and left to a recovery scan: until a clean re-walk and a
     * recovery that offered them, the watch is not complete and is shown behind (never «Tiempo real»).
     */
    @Test
    fun a_debouncer_overflow_keeps_the_watch_incomplete_until_recovered() =
        runTest {
            val download = tmp.newFolder("Download")
            val observers = mutableMapOf<File, (Int, String?) -> Unit>()
            val offered = mutableListOf<String>()
            val scope = hostScope()
            val access = StorageAccess { true }
            val host =
                FileWatchHost.create(
                    roots = listOf(WatchedRoot(download, 2)),
                    access = access,
                    queue = { path -> true.also { offered += path } },
                    recovery = { offers -> recoveryOver(download, offers, access) },
                    resolver = app.contentResolver,
                    handler = Handler(Looper.getMainLooper()),
                    parent = scope,
                    observerFactory = { dir, onEvent ->
                        observers[dir] = onEvent
                        Stoppable {}
                    },
                    stamp = ::stampOf,
                    quietMs = QUIET_MS,
                    looks = quietLooks(),
                )
            host.start()
            runCurrent()
            val seen = mutableListOf<WatchCoverage>()
            scope.launch { host.changes.collect { seen += it } }
            runCurrent()
            assertTrue(seen.last().complete)

            val files = (0..Debouncer.MAX_WAITING).map { File(download, "f$it.bin").apply { writeText("x$it") } }
            files.forEach { observers.getValue(download)(FileObserver.CLOSE_WRITE, it.name) }
            runCurrent()
            assertFalse("a debouncer overflow must not read complete", seen.last().complete)
            assertTrue("dropped files wait for a recovery", seen.last().behind)

            advanceTimeBy(QUIET_MS * 60)
            runCurrent()
            assertTrue(files.all { it.path in offered })
            assertTrue(seen.last().complete)
            assertFalse(seen.last().behind)
            host.stop()
        }

    /**
     * The hosts' scope, in the test's background: the host's own re-walk never ends by itself, so a test that fails
     * before `stop` must not wait for it.
     */
    private fun TestScope.hostScope(): CoroutineScope =
        CoroutineScope(backgroundScope.coroutineContext + SupervisorJob(backgroundScope.coroutineContext[Job]))

    private fun stampOf(f: File): FileIdentity? = if (f.isFile) FakeQuarantineFs.identityOf(f) else null

    private fun recoveryOver(
        download: File,
        offers: FileOffers,
        access: StorageAccess,
    ) = RecoveryScan(
        roots = { listOf(WatchedRoot(download, 2)) },
        results = FakeFileScanDao(Cutter()),
        restored = FakeRestoredFileDao(Cutter()),
        queue = offers,
        access = access,
        stamp = ::stampOf,
        looks = quietLooks(),
    )

    private companion object {
        /** `AppOpsManager.OPSTR_MANAGE_EXTERNAL_STORAGE` is a system API: its public value. */
        const val OPSTR_MANAGE_EXTERNAL_STORAGE = "android:manage_external_storage"
        const val POLLS = 100
        const val POLL_MS = 50L
        const val QUIET_MS = 1_000L
    }
}
