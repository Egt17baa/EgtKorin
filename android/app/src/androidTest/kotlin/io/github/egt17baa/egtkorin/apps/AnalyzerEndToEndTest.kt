// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.Manifest
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.DeadObjectException
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.service.notification.StatusBarNotification
import androidx.room.Room
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.WorkManager
import io.github.egt17baa.egtkorin.AppGraph
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.analyzer.ANALYZER_PROTOCOL
import io.github.egt17baa.egtkorin.analyzer.AnalyzerBinder
import io.github.egt17baa.egtkorin.analyzer.AnalyzerClient
import io.github.egt17baa.egtkorin.analyzer.AnalyzerHangProbe
import io.github.egt17baa.egtkorin.analyzer.AnalyzerOutcome
import io.github.egt17baa.egtkorin.analyzer.AnalyzerWatchdog
import io.github.egt17baa.egtkorin.analyzer.FileAnalyzerService
import io.github.egt17baa.egtkorin.analyzer.IFileAnalyzer
import io.github.egt17baa.egtkorin.analyzer.ServiceAnalyzerBinder
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.E2e.FaultKind
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/**
 * The isolated analyzer on the emulator (spec Plan 5b §5.1 and §5.13, Task 7): the tracker step of the real
 * [AppScanner] in `:analyzer` (`FileAnalyzerService`, an isolated process), against the fabricated e2e target of
 * `AppScanEndToEndTest` and its two variants built by `scripts/build_e2e_target.sh`: the same APK with a top-level
 * entry `egtkorin-test-hook-crash` or `egtkorin-test-hook-hang`, which only the debug build's engine (cargo feature
 * `test-hooks`) answers, in the analyzer, with `abort()` or an endless wait. No real malware: the «malware» verdict
 * comes from the variant's own SHA-256, written by the test into a KHS1 list of its own.
 *
 * CI pushes the three APKs and passes their device paths (`-e e2eTargetApk`, `e2eTargetCrashApk`,
 * `e2eTargetHangApk`); the hang tests' budget comes from `-e analyzerBudgetMs` (default 5 000 ms). A test that
 * installs a variant installs the plain target again in its teardown. Every test that makes a process die on purpose
 * declares the fault first ([E2e.declareFault]); CI's fault check (scripts/e2e_faults.py) accepts exactly those.
 *
 * Three tests run only in their own CI step, chosen with `-e e2eAnalyzerPhase` (each is skipped without it):
 * - `kill-a`: [kill_between_write_and_alert_phase_a] arms the debug build's fault point `after-verdict-write`
 *   ([io.github.egt17baa.egtkorin.TestHooks]) and scans the target with its hash in the list: the app's process kills
 *   itself after the verdict is stored and before its alert is posted. The run ends «Process crashed», which CI
 *   accepts in this step only, with the declared `kill` of `main`.
 * - `kill-b`: [kill_between_write_and_alert_phase_b], in the next process: its start-up sweep posts the alert and
 *   writes `alertedKind`. It logs the «passed» lines of both phases.
 * - `permission`: [first_permission_read_posts_the_pending_alert], after CI revoked `POST_NOTIFICATIONS`: a verdict
 *   stored without permission is alerted on the process's first read that finds it allowed
 *   (`AppGraph.checkAlertPermission`, which `MainActivity.onResume` calls).
 *
 * Preconditions of every test (checked): the module is off and none of its work is pending, as
 * `AppScanWorkerEndToEndTest` leaves them (phase b starts with the module on, as phase a leaves it, and turns it off).
 * Each test logs one `AnalyzerEndToEndTest passed <name>:` line, and CI requires all of them (docs/android.md,
 * «Pruebas en el emulador»).
 */
@RunWith(AndroidJUnit4::class)
class AnalyzerEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph: AppGraph = (context.applicationContext as EgtKorinApplication).graph
    private val notifications = checkNotNull(context.getSystemService(NotificationManager::class.java))
    private val listFiles = mutableListOf<File>()
    private val opened = mutableListOf<ParcelFileDescriptor>()
    private val clients = mutableListOf<AnalyzerClient>()
    private var hashesFile: File? = null
    private var hashesAt: Long? = null
    private var memoryDb: AppDatabase? = null
    private var scenario: ActivityScenario<MainActivity>? = null
    private var filterStarted = false
    private var variantInstalled = false

    /** An alert of the target was seen: the teardown cancels it and waits until Android shows none (W-C M2). */
    private var alertPosted = false
    private lateinit var targetApk: String

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
        targetApk = apkArgument(TARGET_APK_ARGUMENT)
        val loaded = KorinNative.loader.ensureLoaded()
        assertTrue("libkorin_jni.so did not load: ${loaded.exceptionOrNull()}", loaded.isSuccess)
        assertTrue("$TARGET is not installed (CI installs it)", targetInstalled())
        // Only this test's clients may hold the analyzer: the app's own client lets it go, and no :analyzer of an
        // earlier test (or of a service restarted after its death) is left.
        graph.analyzer.release()
        awaitNoAnalyzer()
    }

    @After
    fun tearDown() {
        try {
            clients.forEach { it.release() }
            if (alertPosted) cancelAlertAndWait()
            if (filterStarted) {
                graph.filter.stop()
                E2e.waitUntil("filter off", STEP_TIMEOUT_MS, diagnose = ::diagnostics) {
                    graph.filterStatus.state.value == FilterState.Off
                }
            }
        } finally {
            scenario?.close()
            opened.forEach { fd ->
                try {
                    fd.close()
                } catch (_: IOException) {
                    // Already closed by the call that took it.
                }
            }
            memoryDb?.close()
            listFiles.forEach { it.delete() }
            if (variantInstalled) install(targetApk)
        }
    }

    // ---- the tracker step in the isolated process ----

    /**
     * Step 2 ran in `:analyzer`, an isolated uid that is not the app's, and found the target's tracker [S2]. The scan
     * lets the analyzer go when it ends (AppScanner's pass releases it: push run 48739766636 saw the process killed,
     * «isolated not needed», before the old check read `ps`). So the test holds a binding of its own from before the
     * scan: the scan binds to that same process, which is still there to be read after it, with the same pid.
     */
    @Test
    fun tracker_phase_runs_in_the_isolated_process() {
        requireModuleOffAndIdle()
        useHashList(otherSha256())
        awaitNoAnalyzer()
        val holder = DirectBinding(context)
        val (row, analyzer) =
            try {
                holder.connect()
                val before = AnalyzerHangProbe.analyzerProcesses(context)
                assertEquals("one :analyzer process once bound: $before", 1, before.size)
                val client = client(ServiceAnalyzerBinder(context))
                val db = memoryDb()
                val written = runBlocking { scanner(client, db).scanPackages(listOf(TARGET), force = false) }
                assertEquals("rows written", 1, written)
                val row = row(db, TARGET)
                E2e.log("$TEST tracker step: ${row.status}, trackers ${row.trackers}, issues ${row.trackerIssues}")
                assertEquals("step 2 complete: ${row.trackerIssues}", ScanStatus.COMPLETE, row.status)
                assertEquals(listOf(E2E_TRACKER), row.trackers)
                assertEquals(AppVerdict.LOW, row.verdict)
                // The scan answered from the process bound before it: no other one, and no restart.
                val after = AnalyzerHangProbe.analyzerProcesses(context)
                assertEquals("the :analyzer process the scan used: before $before, after $after", before, after)
                row to after.single()
            } finally {
                holder.unbind()
            }
        val appUid = context.applicationInfo.uid
        assertNotEquals("the analyzer runs under the app's uid", appUid, analyzer.uid)
        assertTrue("uid ${analyzer.uid} is not an isolated uid", Process.isIsolatedUid(analyzer.uid))
        assertFalse("this process (the app's) is not isolated", Process.isIsolated())
        awaitNoAnalyzer()
        passed(
            "tracker_phase_runs_in_the_isolated_process",
            "${row.status} ${row.trackers}; :analyzer pid ${analyzer.pid} isolated uid ${analyzer.uid}, " +
                "app uid $appUid",
        )
    }

    /**
     * One call round trip through `AnalyzerClient`'s default wiring (6e review Minor 1: `isReadOnly` is the device's
     * `fcntl` check): a writable descriptor is refused before any bind; the target's APK, read-only, gets a Reply (the
     * service's caller check passed: Task 3) that names `e2e-test`, which only the debug APK's own `trackers.json`
     * asset has (Gradle task mergeDebugTrackers), read inside the isolated process.
     */
    @Test
    fun analyzer_reads_trackers_asset() {
        requireModuleOffAndIdle()
        val binds = AtomicInteger()
        val client = client(CountingBinder(ServiceAnalyzerBinder(context), binds))

        val scratch = File.createTempFile("e2e-rw", ".apk", context.cacheDir).also { listFiles += it }
        val writable = open(scratch, ParcelFileDescriptor.MODE_READ_WRITE)
        val refused = runBlocking { client.analyzeAppFiles(listOf(writable), BUDGET_MS, AppBudget.DEX_BYTES) }
        assertEquals("a writable descriptor is refused", AnalyzerOutcome.Unavailable, refused)
        assertEquals("refused before binding", 0, binds.get())

        val apk = open(File(sourceDir(TARGET)), ParcelFileDescriptor.MODE_READ_ONLY)
        val outcome = runBlocking { client.analyzeAppFiles(listOf(apk), BUDGET_MS, AppBudget.DEX_BYTES) }
        assertTrue("a Reply, got $outcome", outcome is AnalyzerOutcome.Reply)
        assertEquals("one binding", 1, binds.get())
        val reply = JSONObject(KorinNative.nativeParseAnalysis((outcome as AnalyzerOutcome.Reply).bytes, "app"))
        val trackers = reply.getJSONArray("trackers")
        val ids = List(trackers.length()) { trackers.getString(it) }
        assertEquals("the trackers the analyzer read from its asset", listOf(E2E_TRACKER), ids)
        assertTrue(
            "this APK's asset has the e2e signature",
            E2E_TRACKER in TrackerSignatures { context.assets.open("trackers.json") }.entries().keys,
        )
        client.release()
        awaitNoAnalyzer()
        val dex = reply.getLong("dex_bytes")
        passed("analyzer_reads_trackers_asset", "RW refused unbound; Reply $ids, dex_bytes $dex")
    }

    // ---- the analyzer dies, hangs, or its watchdog fires ----

    /**
     * The crash variant, its own hash in the list, scanned with the DNS filter Active: the analyzer aborts in step 2;
     * the hash verdict (step 1) stays, the row is PARTIAL with `analyzer_died`, and the app's process and its filter
     * go on (spec Plan 5b §5.13 «el analizador se cae»).
     */
    @Test
    fun analyzer_crash_keeps_hash_verdict_and_filter_keeps_running() {
        requireModuleOffAndIdle()
        requireNotificationsAllowed()
        installVariant(apkArgument(CRASH_APK_ARGUMENT))
        useHashList(sha256Of(File(sourceDir(TARGET))))
        startFilter()
        val pid = Process.myPid()
        val db = memoryDb()
        val client = client(ServiceAnalyzerBinder(context))

        E2e.declareFault("analyzer", FaultKind.SIGNAL, 1, "the crash target's hook entry aborts the analyzer")
        assertEquals("rows written", 1, runBlocking { scanner(client, db).scanPackages(listOf(TARGET), force = false) })

        val row = row(db, TARGET)
        E2e.log("$TEST crash row: ${row.status} ${row.verdict}, trackers ${row.trackers}, issues ${row.trackerIssues}")
        assertEquals("the hash verdict stays", AppVerdict.KNOWN_MALWARE, row.verdict)
        assertEquals(ScanStatus.PARTIAL, row.status)
        assertTrue("analyzer_died: ${row.trackerIssues}", TrackerIssue.ANALYZER_DIED in row.trackerIssues)
        assertTrue("no tracker from a dead analyzer", row.trackers.isEmpty())
        // The filter is not touched by the analyzer's death: still Active a while later, in this same process.
        SystemClock.sleep(SETTLE_MS)
        val state = graph.filterStatus.state.value
        assertTrue("the filter left Active: $state", state is FilterState.Active)
        assertEquals("the app's process", listOf(pid.toString()), pidsOfApp())
        awaitAlert(TARGET)
        passed(
            "analyzer_crash_keeps_hash_verdict_and_filter_keeps_running",
            "KNOWN_MALWARE PARTIAL analyzer_died, filter Active",
        )
    }

    /**
     * The hang variant through the client with a short budget ([AnalyzerHangProbe]): TimedOut, never Died, and the
     * `:analyzer` pid gone at most 5 s later, killed by the unbind, not by the watchdog [B1].
     */
    @Test
    fun analyzer_hang_unbind_kills_isolated_process() {
        requireModuleOffAndIdle()
        installVariant(apkArgument(HANG_APK_ARGUMENT))
        val apk = open(File(sourceDir(TARGET)), ParcelFileDescriptor.MODE_READ_ONLY)
        val client = client(ServiceAnalyzerBinder(context))
        val probe = AnalyzerHangProbe(context, budgetMs())

        val result = probe.run { budget -> client.analyzeAppFiles(listOf(apk), budget, AppBudget.DEX_BYTES) }

        E2e.log("$TEST hang ${result.line()} (API ${Build.VERSION.SDK_INT}, ${Build.FINGERPRINT})")
        assertNotEquals("a hang is never Died: ${result.line()}", AnalyzerOutcome.Died, result.outcome)
        assertEquals("the client gave up: ${result.line()}", AnalyzerOutcome.TimedOut, result.outcome)
        assertNotNull("the :analyzer pid was never seen: ${result.line()}", result.pid)
        if (!result.passed) {
            fail(
                "[B1] unbinding did not end :analyzer within ${AnalyzerHangProbe.GONE_LIMIT_MS} ms of TimedOut on " +
                    "this image (for review: the watchdog would be the only kill): ${result.line()}",
            )
        }
        passed("analyzer_hang_unbind_kills_isolated_process", result.line())
    }

    /**
     * Task 3 M4: with no client to unbind it (a binding of the test's own that never lets go), a hung call is ended
     * by the analyzer's watchdog: its ticking thread kills the isolated process `budget + 15 + 15 s` after the call
     * started, at most one tick late. The call first checks the protocol, which opens the engine in that process.
     */
    @Test
    fun analyzer_watchdog_kills_a_hung_call_nothing_unbinds() {
        requireModuleOffAndIdle()
        installVariant(apkArgument(HANG_APK_ARGUMENT))
        awaitNoAnalyzer()
        val apk = open(File(sourceDir(TARGET)), ParcelFileDescriptor.MODE_READ_ONLY)
        val budget = budgetMs()
        val limit = AnalyzerWatchdog().limitMs(budget)
        val binding = DirectBinding(context)
        try {
            val service = binding.connect()
            assertEquals("protocol (the engine opened in :analyzer)", ANALYZER_PROTOCOL, service.protocolVersion())
            val pid = AnalyzerHangProbe.analyzerProcesses(context).single().pid
            E2e.declareFault("analyzer", FaultKind.KILL, 1, "the analyzer's watchdog kills its hung call")
            val thrown = AtomicReference<Throwable?>(null)
            val done = CountDownLatch(1)
            val start = SystemClock.elapsedRealtime()
            thread(isDaemon = true, name = "watchdog-probe") {
                try {
                    service.analyzeAppFiles(arrayOf(apk), budget, AppBudget.DEX_BYTES)
                } catch (e: Throwable) {
                    thrown.set(e)
                } finally {
                    done.countDown()
                }
            }
            val ended = done.await(limit + AnalyzerWatchdog.TICK_MS + WATCHDOG_SLACK_MS, TimeUnit.MILLISECONDS)
            val elapsed = SystemClock.elapsedRealtime() - start
            val line = "pid=$pid budgetMs=$budget limitMs=$limit endedAfterMs=$elapsed thrown=${thrown.get()}"
            E2e.log("$TEST watchdog $line")
            assertTrue("the hung call did not end by the watchdog's hour plus a tick: $line", ended)
            assertTrue("the call ended by the process's death: $line", thrown.get() is DeadObjectException)
            assertTrue("killed before the watchdog's hour: $line", elapsed >= limit - CLOCK_SLACK_MS)
            E2e.waitUntil("pid $pid gone", STEP_TIMEOUT_MS) {
                AnalyzerHangProbe.analyzerProcesses(context).none { it.pid == pid }
            }
            passed("analyzer_watchdog_kills_a_hung_call_nothing_unbinds", line)
        } finally {
            binding.unbind()
        }
    }

    // ---- killed between storing a verdict and alerting it (script-driven, two runs) ----

    /** Phase a: arms `after-verdict-write`; the scan stores KNOWN_MALWARE and the process dies before the alert. */
    @Test
    fun kill_between_write_and_alert_phase_a() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_KILL_A` only", phase() == PHASE_KILL_A)
        requireModuleOffAndIdle()
        requireNotificationsAllowed()
        prepareRealRowWithoutAlert()
        runBlocking { graph.settings.update { it.copy(appScanEnabled = true) } }
        useHashList(sha256Of(File(sourceDir(TARGET))))
        val hook = File(File(context.filesDir, HOOKS_DIR), AFTER_WRITE).also { it.parentFile?.mkdirs() }
        assertTrue("armed $hook", hook.createNewFile() || hook.exists())
        E2e.declareFault("main", FaultKind.KILL, 1, "after-verdict-write kills the app between the row and its alert")
        E2e.log("$TEST phase_a armed $AFTER_WRITE: scanning $TARGET (the process dies here)")
        runBlocking { scanner(client(ServiceAnalyzerBinder(context)), graph.db).scanPackages(listOf(TARGET), false) }
        fail("the process survived the armed point $AFTER_WRITE: ${row(graph.db, TARGET)}")
    }

    /** Phase b: the new process's start-up sweep (module on) posted the alert phase a could not, and marked it. */
    @Test
    fun kill_between_write_and_alert_phase_b() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_KILL_B` only", phase() == PHASE_KILL_B)
        try {
            requireNotificationsAllowed()
            assertFalse("phase a's point was used", File(File(context.filesDir, HOOKS_DIR), AFTER_WRITE).exists())
            val stored = row(graph.db, TARGET)
            assertEquals("phase a stored the verdict", AppVerdict.KNOWN_MALWARE, stored.verdict)
            passed(
                "kill_between_write_and_alert_phase_a",
                "${stored.status} ${stored.verdict} stored at ${stored.scannedAtMs}, the process died before its alert",
            )
            val alert = awaitAlert(TARGET)
            val mark = awaitMark(alert)
            passed(
                "kill_between_write_and_alert_phase_b",
                "start-up sweep posted the alert of $TARGET at ${alert.postTime}, alertedKind=$mark",
            )
        } finally {
            cleanRealRow()
        }
    }

    /**
     * Task 5 carry: a verdict stored while `POST_NOTIFICATIONS` is revoked leaves its mark pending; once granted, the
     * process's first read through `AppGraph.checkAlertPermission` (what `MainActivity.onResume` calls) sweeps and
     * posts it at once.
     */
    @Test
    fun first_permission_read_posts_the_pending_alert() {
        assumeTrue("CI step `-e $PHASE_ARGUMENT $PHASE_PERMISSION` only", phase() == PHASE_PERMISSION)
        requireModuleOffAndIdle()
        assertEquals(
            "CI revokes POST_NOTIFICATIONS before this run",
            PackageManager.PERMISSION_DENIED,
            context.checkSelfPermission(POST_NOTIFICATIONS),
        )
        try {
            prepareRealRowWithoutAlert()
            runBlocking { graph.settings.update { it.copy(appScanEnabled = true) } }
            useHashList(sha256Of(File(sourceDir(TARGET))))
            val scanner = scanner(client(ServiceAnalyzerBinder(context)), graph.db)
            runBlocking { scanner.scanPackages(listOf(TARGET), false) }
            val pending = row(graph.db, TARGET)
            assertEquals(AppVerdict.KNOWN_MALWARE, pending.verdict)
            assertNull("no mark without permission", pending.alertedKind)
            assertEquals("no alert without permission", emptyList<String>(), possibleAlerts().map { it.key })

            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, POST_NOTIFICATIONS)
            val grantedAt = SystemClock.elapsedRealtime()
            graph.checkAlertPermission()
            val alert = awaitAlert(TARGET)
            val afterMs = SystemClock.elapsedRealtime() - grantedAt
            val mark = awaitMark(alert)
            passed(
                "first_permission_read_posts_the_pending_alert",
                "alert of $TARGET $afterMs ms after the grant, alertedKind=$mark",
            )
        } finally {
            instrumentation.uiAutomation.grantRuntimePermission(context.packageName, POST_NOTIFICATIONS)
            cleanRealRow()
        }
    }

    // ---- helpers: the scanner, its list, the target ----

    private fun scanner(
        client: AnalyzerClient,
        db: AppDatabase,
    ) = AppScanner(
        apps = AndroidInstalledApps(context),
        engine =
            NativeScanEngine(KorinNative, TrackerSignatures { context.assets.open("trackers.json") }) { hashesFile },
        trackers =
            IsolatedTrackerAnalyzer(client, KorinNative) {
                TrackerSignatures { context.assets.open("trackers.json") }.entries().keys
            },
        budgets = { AppBudget(clock = SystemClock::elapsedRealtime) },
        results = db.appScans(),
        trusted = db.trustedApps(),
        settings = ModuleOn(),
        cursor = MemoryCursor(),
        root = NO_ROOT,
        hashesListAt = { hashesAt },
        alerts = graph.appAlerts,
        clock = System::currentTimeMillis,
        selfPackage = context.packageName,
    )

    private fun client(binder: AnalyzerBinder): AnalyzerClient = AnalyzerClient(binder).also { clients += it }

    private fun memoryDb(): AppDatabase =
        Room
            .inMemoryDatabaseBuilder(context, AppDatabase::class.java)
            .build()
            .also { memoryDb = it }

    private fun open(
        file: File,
        mode: Int,
    ): ParcelFileDescriptor = ParcelFileDescriptor.open(file, mode).also { opened += it }

    /** Writes a KHS1 list (docs/formats.md) holding [hex] and makes it the scanner's list. */
    private fun useHashList(vararg hex: String) {
        val hashes = hex.map(::bytesOf).sortedWith(UNSIGNED_ORDER)
        val buffer = ByteBuffer.allocate(KHS1_HEADER + SHA256_BYTES * hashes.size).order(ByteOrder.LITTLE_ENDIAN)
        buffer
            .put("KHS1".toByteArray(Charsets.US_ASCII))
            .putShort(1)
            .putShort(0)
            .putInt(hashes.size)
        hashes.forEach { buffer.put(it) }
        val file = File(context.cacheDir, "e2e-analyzer-hashes-${listFiles.size + 1}.khs")
        file.writeBytes(buffer.array())
        listFiles += file
        hashesFile = file
        hashesAt = LIST_TIME + listFiles.size
    }

    private fun row(
        db: AppDatabase,
        name: String,
    ): AppScanResultEntity = checkNotNull(runBlocking { db.appScans().get(name) }) { "no row for $name" }

    private fun sourceDir(name: String): String = context.packageManager.getApplicationInfo(name, 0).sourceDir

    private fun targetInstalled(): Boolean =
        try {
            context.packageManager.getApplicationInfo(TARGET, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }

    /** Installs a variant of the target over it (same package, same key); the teardown puts the plain one back. */
    private fun installVariant(apk: String) {
        variantInstalled = true
        install(apk)
    }

    private fun install(apk: String) {
        val out = E2e.shell("pm install -r $apk").trim()
        assertTrue("pm install $apk: $out", out.endsWith("Success"))
    }

    /** Phases and the permission test use the app's own database: no row of the target, no alert, before. */
    private fun prepareRealRowWithoutAlert() {
        runBlocking { graph.db.appScans().delete(listOf(TARGET)) }
        cancelAlertAndWait()
    }

    /** The real row of the target, its alert and the module back to how the class found them (module off). */
    private fun cleanRealRow() {
        runBlocking { graph.settings.update { it.copy(appScanEnabled = false) } }
        runBlocking { graph.db.appScans().delete(listOf(TARGET)) }
        cancelAlertAndWait()
    }

    /**
     * W-C M2 too: cancels the target's alert, and any whose app is not recorded, and waits (≤ 10 s) until Android
     * shows none of them.
     */
    private fun cancelAlertAndWait() {
        val recorded = AppAlertTags(context).get(TARGET)?.let { it.earlier + it.tag }.orEmpty()
        (recorded + possibleAlerts().map { it.tag }).toSet().forEach { notifications.cancel(it, AppAlerts.ID_BASE) }
        notifications.cancel(null, AppAlerts.SUMMARY_ID)
        E2e.waitUntil("no alert of $TARGET after the cancel", ALERT_TIMEOUT_MS, diagnose = ::diagnostics) {
            possibleAlerts().isEmpty()
        }
    }

    /** The target's alerts, and those whose app is not recorded: one of them may be the target's. */
    private fun possibleAlerts(): List<StatusBarNotification> {
        val tags = AppAlertTags(context)
        return notifications.activeNotifications.filter {
            it.id == AppAlerts.ID_BASE && it.tag?.let(tags::packageOf) in setOf(TARGET, null)
        }
    }

    /** The alert of the app [name]: its tag is random, and only the app's own record says whose it is. */
    private fun alertOf(name: String): StatusBarNotification? {
        val tags = AppAlertTags(context)
        return notifications.activeNotifications.firstOrNull {
            it.id == AppAlerts.ID_BASE && it.tag != null && tags.packageOf(it.tag) == name
        }
    }

    private fun awaitAlert(name: String): StatusBarNotification {
        E2e.waitUntil("the alert of $name", ALERT_TIMEOUT_MS, diagnose = ::diagnostics) { alertOf(name) != null }
        alertPosted = true
        return checkNotNull(alertOf(name))
    }

    /**
     * The stored mark of the target's [alert], already up, on either path of the product.
     * Fast: the sweep that posted it found it listed and marked it. Slow (`app alert: not listed by the system yet,
     * left pending`): the system listed it a moment after `notify`, the record stays pending and only the next publish
     * of that kind writes the mark (`AppAlerts.postOrConfirm`). The test then causes that publish, the product's own
     * sweep, and requires the mark and the same notification: same `postTime` and `when`, not posted again. On that
     * path, no mark or a second post is a product finding, never retried here.
     */
    private fun awaitMark(alert: StatusBarNotification): String {
        // Sweeps run one at a time: once this holds their lock, the sweep that posted the alert has ended.
        val fast =
            bounded("the alert sweeper's lock (the sweep that posted the alert)") {
                graph.alertSweeper.exclusive { storedMark() }
            }
        if (fast != null) {
            E2e.log("$TEST mark path=fast alertedKind=$fast postTime=${alert.postTime}")
            return fast
        }
        // Review H-7 m-2: no wait for the product's confirm delays first. The alert is listed (awaitAlert saw it) and
        // there was one post, so the next publish finds that token live whatever the delays did.
        bounded("the alert sweeper's next sweep (the product's next publish)") {
            graph.alertSweeper.sweep(SweepReason.PASS_START)
        }
        val mark = row(graph.db, TARGET).alertedKind
        val now = alertOf(TARGET)
        val line =
            "alertedKind=$mark postTime=${alert.postTime}->${now?.postTime} " +
                "when=${alert.notification.`when`}->${now?.notification?.`when`}"
        E2e.log("$TEST mark path=slow $line")
        val finding = "[product finding] slow path, after the next publish"
        assertNotNull("$finding: no mark: $line", mark)
        assertNotNull("$finding: the alert is gone: $line", now)
        assertEquals("$finding: posted again: $line", alert.postTime, now?.postTime)
        assertEquals("$finding: posted again: $line", alert.notification.`when`, now?.notification?.`when`)
        return checkNotNull(mark)
    }

    /** The target's stored mark, read with the database's own suspending call (cancellable inside [bounded]). */
    private suspend fun storedMark(): String? {
        val stored = graph.db.appScans().get(TARGET)
        return stored?.alertedKind
    }

    /**
     * Review H-7 I-1: [block] within the limit the mark wait had before ([ALERT_TIMEOUT_MS]); past it, a failure that
     * names [what], with the diagnostics. It runs off this thread, so a call that blocks (a hung binder or database
     * call) cannot hold the limit up.
     */
    private fun <T> bounded(
        what: String,
        block: suspend () -> T,
    ): T {
        val work = CoroutineScope(Dispatchers.IO).async { block() }
        return try {
            runBlocking { withTimeout(ALERT_TIMEOUT_MS) { work.await() } }
        } catch (e: TimeoutCancellationException) {
            work.cancel()
            throw AssertionError("timed out after $ALERT_TIMEOUT_MS ms waiting for $what; ${diagnostics()}", e)
        }
    }

    // ---- the module, the filter, the processes ----

    /** The module off and none of its work pending (what `AppScanWorkerEndToEndTest` leaves); asserted. */
    private fun requireModuleOffAndIdle() {
        val on =
            runBlocking {
                graph.settings.settings
                    .first()
                    .appScanEnabled
            }
        assertFalse("precondition: the app scan module is off", on)
        val work = WorkManager.getInstance(context)
        val pending =
            listOf(AppScanScheduler.PERIODIC_WORK, AppScanScheduler.FULL_WORK, AppScanScheduler.RECONCILE_WORK)
                .flatMap { name -> runBlocking { work.getWorkInfosForUniqueWorkFlow(name).first() } }
                .filter { !it.state.isFinished }
        assertTrue("precondition: no app scan work pending: $pending", pending.isEmpty())
    }

    private fun requireNotificationsAllowed() {
        assertEquals(
            "POST_NOTIFICATIONS not granted: `adb shell pm grant ${context.packageName} $POST_NOTIFICATIONS`",
            PackageManager.PERMISSION_GRANTED,
            context.checkSelfPermission(POST_NOTIFICATIONS),
        )
        assertTrue("notifications are turned off for the app", notifications.areNotificationsEnabled())
    }

    private fun startFilter() {
        E2e.shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        assertNull("VPN consent still needed after appops", VpnService.prepare(context))
        scenario = ActivityScenario.launch(MainActivity::class.java)
        filterStarted = true
        graph.filter.start()
        E2e.waitUntil("filter active", STEP_TIMEOUT_MS, diagnose = ::diagnostics) {
            graph.filterStatus.state.value is FilterState.Active
        }
    }

    private fun awaitNoAnalyzer() {
        E2e.waitUntil("no :analyzer process", STEP_TIMEOUT_MS, diagnose = ::diagnostics) {
            AnalyzerHangProbe.analyzerProcesses(context).isEmpty()
        }
    }

    private fun pidsOfApp(): List<String> =
        E2e
            .shell("pidof ${context.packageName}")
            .trim()
            .split(Regex("\\s+"))
            .filter { it.isNotEmpty() }

    private fun diagnostics(): String {
        val active =
            notifications.activeNotifications.joinToString { "${it.tag}/${it.id}/${it.notification.channelId}" }
        return "filter=${graph.filterStatus.state.value}; analyzer=${AnalyzerHangProbe.analyzerProcesses(context)}; " +
            "active notifications: $active"
    }

    // ---- fixed collaborators ----

    /** Counts the bindings the client asks for (the production binder does the rest). */
    private class CountingBinder(
        private val inner: AnalyzerBinder,
        private val binds: AtomicInteger,
    ) : AnalyzerBinder {
        override fun bind(
            onConnected: (IBinder) -> Unit,
            onLost: () -> Unit,
        ): Boolean {
            binds.incrementAndGet()
            return inner.bind(onConnected, onLost)
        }

        override fun unbind() = inner.unbind()
    }

    /** A binding of the test's own to `FileAnalyzerService`, held until [unbind] whatever the calls do. */
    private class DirectBinding(
        private val context: Context,
    ) : ServiceConnection {
        private val connected = CountDownLatch(1)
        private val service = AtomicReference<IBinder?>(null)
        private var bound = false

        fun connect(): IFileAnalyzer {
            val intent = Intent(context, FileAnalyzerService::class.java)
            bound = context.bindService(intent, this, Context.BIND_AUTO_CREATE)
            assertTrue("bindService refused", bound)
            assertTrue("the analyzer did not connect", connected.await(STEP_TIMEOUT_MS, TimeUnit.MILLISECONDS))
            return IFileAnalyzer.Stub.asInterface(checkNotNull(service.get()))
        }

        fun unbind() {
            if (bound) context.unbindService(this)
            bound = false
        }

        override fun onServiceConnected(
            name: ComponentName?,
            binder: IBinder?,
        ) {
            if (service.compareAndSet(null, binder)) connected.countDown()
        }

        override fun onServiceDisconnected(name: ComponentName?) = Unit
    }

    /** The module on, system apps as by default; never written. */
    private class ModuleOn : SettingsRepository {
        override val settings: Flow<Settings> = flowOf(Settings(appScanEnabled = true))

        override suspend fun update(transform: (Settings) -> Settings) = error("read only")
    }

    private class MemoryCursor : ScanCursorStore {
        private val state = MutableStateFlow(ScanCursor())

        override val cursor: Flow<ScanCursor> = state

        override suspend fun update(transform: (ScanCursor) -> ScanCursor) {
            state.value = transform(state.value)
        }
    }

    private companion object {
        const val TARGET = "io.github.egt17baa.egtkorin.e2etarget"
        const val E2E_TRACKER = "e2e-test"
        const val TARGET_APK_ARGUMENT = "e2eTargetApk"
        const val CRASH_APK_ARGUMENT = "e2eTargetCrashApk"
        const val HANG_APK_ARGUMENT = "e2eTargetHangApk"
        const val BUDGET_ARGUMENT = "analyzerBudgetMs"
        const val PHASE_ARGUMENT = "e2eAnalyzerPhase"
        const val PHASE_KILL_A = "kill-a"
        const val PHASE_KILL_B = "kill-b"
        const val PHASE_PERMISSION = "permission"
        const val HOOKS_DIR = "test-hooks"
        const val AFTER_WRITE = "after-verdict-write"
        const val POST_NOTIFICATIONS = Manifest.permission.POST_NOTIFICATIONS
        const val TEST = "AnalyzerEndToEndTest"
        const val PASSED = "$TEST passed"

        /** The hang tests' budget without the argument: short, so the client gives up at 20 s, the watchdog at 35 s. */
        const val DEFAULT_BUDGET_MS = 5_000L

        /** The budget of the calls that answer. */
        const val BUDGET_MS = AppBudget.TIME_MS
        const val STEP_TIMEOUT_MS = 60_000L
        const val ALERT_TIMEOUT_MS = 10_000L
        const val SETTLE_MS = 2_000L
        const val WATCHDOG_SLACK_MS = 10_000L
        const val CLOCK_SLACK_MS = 500L
        const val LIST_TIME = 1_800_000_000L
        const val KHS1_HEADER = 12
        const val SHA256_BYTES = 32

        val NO_ROOT = RootSignals({ false }, { false }, { null }, { null })

        val UNSIGNED_ORDER =
            Comparator<ByteArray> { a, b ->
                val at = a.indices.firstOrNull { a[it] != b[it] }
                if (at == null) a.size - b.size else (a[at].toInt() and 0xff) - (b[at].toInt() and 0xff)
            }

        fun phase(): String? = InstrumentationRegistry.getArguments().getString(PHASE_ARGUMENT)

        fun budgetMs(): Long {
            val value = InstrumentationRegistry.getArguments().getString(BUDGET_ARGUMENT) ?: return DEFAULT_BUDGET_MS
            val ms = value.toLongOrNull()
            if (ms == null || ms !in 1..AppBudget.TIME_MS) {
                fail("`-e $BUDGET_ARGUMENT` must be 1 to 90000 ms, got '$value'")
            }
            return checkNotNull(ms)
        }

        fun apkArgument(name: String): String {
            val value = InstrumentationRegistry.getArguments().getString(name).orEmpty()
            if (!value.startsWith("/") || !value.endsWith(".apk") || ' ' in value) {
                fail("run with `-e $name <device path of the APK>`, got '$value'")
            }
            return value
        }

        fun otherSha256(): String {
            val digest = MessageDigest.getInstance("SHA-256").digest("EgtKorin e2e: not the target".toByteArray())
            return hex(digest)
        }

        fun sha256Of(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            file.inputStream().use { input ->
                val buffer = ByteArray(1 shl 16)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    digest.update(buffer, 0, n)
                }
            }
            return hex(digest.digest())
        }

        fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

        fun bytesOf(hex: String): ByteArray {
            val pairs = hex.chunked(2)
            return ByteArray(pairs.size) { pairs[it].toInt(16).toByte() }
        }

        fun passed(
            test: String,
            detail: String,
        ) {
            E2e.log("$PASSED $test: $detail (API ${Build.VERSION.SDK_INT})")
        }
    }
}
