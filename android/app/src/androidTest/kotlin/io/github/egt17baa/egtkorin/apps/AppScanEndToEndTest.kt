// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.Manifest
import android.app.Activity
import android.app.ActivityOptions
import android.app.Application
import android.app.Notification
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.service.notification.StatusBarNotification
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.analyzer.AnalyzerClient
import io.github.egt17baa.egtkorin.analyzer.ServiceAnalyzerBinder
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger

/**
 * The installed-app antivirus end to end on the emulator (spec Plan 5a §8 «CI», Task 16): the production [AppScanner]
 * with the real engine, `PackageManager`, Room (in memory) and [AppAlerts] (real notifications), against a fabricated
 * APK built by `scripts/build_e2e_target.sh` and installed by CI. Its SHA-256 comes from CI (`-e e2eTargetSha256`) and
 * is written by the test into a KHS1 list of its own in `cacheDir`; the tracker signature is the test's own
 * (`e2e-test`, the target's `tracker/` package). No third-party prefix and no real malware. Without the argument, or
 * with the target not installed, every test fails (none is skipped). Each test logs one `EgtKorinE2E` line when it
 * passes, and CI requires all of them (docs/android.md, «Pruebas en el emulador»).
 *
 * The alerts of the tests' apps belong to the test that posted them: its teardown cancels them and waits until Android
 * shows none, and the next test's `@Before` asserts that none is active (it does not cancel). A failure of either names
 * every active alert with its `postTime` and `when` against the times of the previous teardown and of this start.
 */
@RunWith(AndroidJUnit4::class)
class AppScanEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val notifications = checkNotNull(context.getSystemService(NotificationManager::class.java))

    /** The test APK itself: a second installed app for the batch test, matched by its own hash. */
    private val testPackage = instrumentation.context.packageName

    private lateinit var db: AppDatabase
    private lateinit var targetSha256: String
    private lateinit var targetPath: String
    private val listFiles = mutableListOf<File>()
    private var hashesFile: File? = null
    private var hashesAt: Long? = null

    /** When this test started (wall clock, as `postTime` and `when` are). */
    private var startedAtMs = 0L

    @Before
    fun setUp() {
        startedAtMs = System.currentTimeMillis()
        E2e.log("$TEST start ${testName.methodName} at ${stamp(startedAtMs)}")
        // Nothing of the tests' apps may be active from an earlier test: asserted, never cancelled here.
        val stale = ownAlerts()
        if (stale.isNotEmpty()) {
            fail("alerts of the tests' apps active at the start of ${testName.methodName}:\n${timeline(stale)}")
        }
        targetSha256 = targetSha256Argument()
        val target =
            try {
                context.packageManager.getApplicationInfo(TARGET, 0)
            } catch (e: PackageManager.NameNotFoundException) {
                throw AssertionError("$TARGET is not installed: adb install the APK of scripts/build_e2e_target.sh", e)
            }
        assertNull("the target has no split APKs", target.splitSourceDirs)
        targetPath = target.sourceDir
        val loaded = KorinNative.loader.ensureLoaded()
        assertTrue("libkorin_jni.so did not load: ${loaded.exceptionOrNull()}", loaded.isSuccess)
        db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    }

    /**
     * Cancels the tests' alerts, then polls (every [CANCEL_POLL_MS]) until none of them has been active for a
     * continuous [QUIET_WINDOW_MS]; past [CANCEL_TIMEOUT_MS] after the cancel it fails ("an alert outlived its
     * cancel", with the active alerts and their post times). It logs one `EgtKorinE2E` line: whether an alert was seen
     * after the cancel and how long after it was last seen. What it saw is kept for the next test's message.
     */
    @After
    fun tearDown() {
        try {
            awaitCancelHeld()
        } finally {
            if (::db.isInitialized) db.close()
            listFiles.forEach { it.delete() }
        }
    }

    private fun awaitCancelHeld() {
        val test = testName.methodName
        val cancelAt = System.currentTimeMillis()
        cancelAlerts()
        var seen = emptyList<StatusBarNotification>()
        var lastSeenAt: Long? = null
        var quietSince: Long? = null
        while (true) {
            val active = ownAlerts()
            val now = System.currentTimeMillis()
            if (active.isNotEmpty()) {
                seen = active
                lastSeenAt = now
                quietSince = null
            } else if (quietSince == null) {
                quietSince = now
            }
            val quiet = quietSince != null && now - quietSince >= QUIET_WINDOW_MS
            val outlived = !quiet && now - cancelAt > CANCEL_TIMEOUT_MS
            if (quiet || outlived) {
                val after =
                    lastSeenAt?.let {
                        "seen after cancel: yes, last seen ${it - cancelAt} ms after it ${describe(seen)}"
                    }
                        ?: "seen after cancel: no"
                val held = if (quiet) "held from ${stamp(checkNotNull(quietSince))}" else "NOT held"
                lastTeardown = "$test: cancelled at ${stamp(cancelAt)}; $after; $held"
                E2e.log("$TEST cancel $lastTeardown (API ${Build.VERSION.SDK_INT}, ${Build.FINGERPRINT})")
                if (outlived) {
                    fail(
                        "an alert outlived its cancel: $test cancelled at ${stamp(cancelAt)}, still active after " +
                            "$CANCEL_TIMEOUT_MS ms:\n${timeline(active)}",
                    )
                }
                return
            }
            SystemClock.sleep(CANCEL_POLL_MS)
        }
    }

    @Test
    fun fabricated_apk_with_injected_hash_is_known_malware_and_alerts() {
        requireNotificationsAllowed()
        useHashList(targetSha256)
        assertEquals("rows written", 1, runBlocking { scanner().scanPackages(listOf(TARGET), force = false) })

        val row = row(TARGET)
        assertEquals(AppVerdict.KNOWN_MALWARE, row.verdict)
        assertTrackerStepRan(row)
        assertTrue("a full analysis", row.fullAnalysis)
        assertEquals("the engine's hash of the installed APK", listOf(targetSha256), row.files.map { it.sha256 })
        assertTrue("the file is known", row.files.single().known)
        assertKnownMalwareAlert(awaitAlert(TARGET), row)
        passed("fabricated_apk_with_injected_hash_is_known_malware_and_alerts", "KNOWN_MALWARE, alert on $CHANNEL")
    }

    @Test
    fun same_apk_without_hash_is_not_known() {
        useHashList(otherSha256())
        assertEquals("rows written", 1, runBlocking { scanner().scanPackages(listOf(TARGET), force = false) })

        val row = row(TARGET)
        assertTrackerStepRan(row)
        // No permission, no component: no rule of the risk score holds.
        assertEquals(AppVerdict.LOW, row.verdict)
        assertEquals("the same APK, so the same hash", listOf(targetSha256), row.files.map { it.sha256 })
        assertFalse("not in this list", row.files.single().known)
        assertEquals(hashesAt, row.hashesListAtUnix)
        SystemClock.sleep(NO_ALERT_GRACE_MS)
        assertNoAlert("no alert for an app the list does not name", TARGET)
        passed(
            "same_apk_without_hash_is_not_known",
            "${row.status} ${row.verdict}, trackers ${row.trackers}, issues ${row.trackerIssues}",
        )
    }

    @Test
    fun new_hash_list_rematch_turns_known_and_alerts() {
        requireNotificationsAllowed()
        val scanner = scanner()
        useHashList(otherSha256())
        runBlocking { scanner.scanPackages(listOf(TARGET), force = false) }
        val before = row(TARGET)
        assertEquals(AppVerdict.LOW, before.verdict)
        assertNoAlert("no alert before the new list", TARGET)

        // A newer list that holds the target's hash: the stored hash is matched again, no APK is read.
        useHashList(otherSha256(), targetSha256)
        assertEquals("rows that became known", 1, runBlocking { scanner.rematchHashes() })

        val after = row(TARGET)
        assertEquals(AppVerdict.KNOWN_MALWARE, after.verdict)
        assertEquals(hashesAt, after.hashesListAtUnix)
        assertEquals("matched from the stored hash, not scanned again", before.scannedAtMs, after.scannedAtMs)
        assertKnownMalwareAlert(awaitAlert(TARGET), after)
        passed("new_hash_list_rematch_turns_known_and_alerts", "LOW -> KNOWN_MALWARE on the new list")
    }

    /**
     * The details screen's «Desinstalar» (after its safety warning, when it shows one) leads to the system's uninstall
     * dialog: the intent resolves to it; nothing is tapped.
     */
    @Test
    fun uninstall_intent_resolves_to_system_dialog() {
        useHashList(targetSha256)
        runBlocking { scanner().scanPackages(listOf(TARGET), force = false) }
        assertEquals(AppVerdict.KNOWN_MALWARE, row(TARGET).verdict)
        assertEquals(
            "REQUEST_DELETE_PACKAGES (without it ACTION_DELETE opens nothing from targetSdk 28)",
            PackageManager.PERMISSION_GRANTED,
            context.checkSelfPermission(Manifest.permission.REQUEST_DELETE_PACKAGES),
        )

        val intent = AppIntents.uninstall(TARGET)
        assertEquals(Intent.ACTION_DELETE, intent.action)
        assertEquals("package:$TARGET", intent.dataString)
        val resolved = context.packageManager.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
        assertNotNull("ACTION_DELETE resolves to no activity", resolved)
        val activity = checkNotNull(resolved).activityInfo
        val component = "${activity.packageName}/${activity.name}"
        val system = activity.applicationInfo.flags and ApplicationInfo.FLAG_SYSTEM != 0
        assertTrue("$component is not a system app", system)
        assertNotEquals("a chooser, not the uninstall dialog: $component", "android", activity.packageName)
        assertNotEquals(context.packageName, activity.packageName)
        passed("uninstall_intent_resolves_to_system_dialog", component)
    }

    @Test
    fun hostile_path_throws_korin_exception_and_process_survives() {
        useHashList(targetSha256)
        engine().open().use { session ->
            assertKorinError("path must be absolute") { session.hash(listOf("base.apk"), HASH_BUDGET_MS) }
            val dotted = listOf("../../data/app/base.apk")
            assertKorinError("path must be absolute") { session.hash(dotted, HASH_BUDGET_MS) }
            assertKorinError("path too long") { session.hash(listOf("/" + "a".repeat(MAX_PATH_BYTES)), HASH_BUDGET_MS) }
            assertKorinError("need 1 to 64 paths") { session.hash(List(MAX_PATHS + 1) { targetPath }, HASH_BUDGET_MS) }
            // A file that cannot be read is a result, not an exception.
            val missing = File(context.cacheDir, "e2e-missing.apk").absolutePath
            assertEquals(
                "unreadable",
                session
                    .hash(listOf(missing), HASH_BUDGET_MS)
                    .files
                    .single()
                    .issue,
            )
            // The same session still scans the real APK.
            val scan = session.hash(listOf(targetPath), HASH_BUDGET_MS)
            assertEquals(targetSha256, scan.files.single().sha256)
            assertTrue(scan.files.single().known)
        }
        val handle = KorinNative.nativeScanOpen(TRACKERS_JSON, checkNotNull(hashesFile).absolutePath)
        KorinNative.nativeScanClose(handle)
        assertKorinError("need 1 to 64 paths") { KorinNative.nativeHashApp(handle, emptyArray(), HASH_BUDGET_MS) }
        assertKorinError("unknown scan handle") {
            KorinNative.nativeHashApp(handle, arrayOf(targetPath), HASH_BUDGET_MS)
        }
        val oneHash = arrayOf(ByteArray(SHA256_BYTES))
        assertKorinError("unknown scan handle") { KorinNative.nativeMatchHashes(handle, oneHash) }
        assertEquals("the process and the engine are still alive", "0.1.0", KorinNative.nativeVersion())
        passed("hostile_path_throws_korin_exception_and_process_survives", "every call threw KorinException")
    }

    /** The engine's SHA-256 against its known answer, with the library loaded from this APK on this image. */
    @Test
    fun sha256_self_check_passes_on_this_image() {
        assertTrue("sha256SelfCheck failed on ${Build.SUPPORTED_ABIS.firstOrNull()}", sha256SelfCheck(KorinNative))
        passed("sha256_self_check_passes_on_this_image", "ABI ${Build.SUPPORTED_ABIS.firstOrNull()}")
    }

    /**
     * A notification's plain tap ([AppIntents.openApp], shared by the status, summary and danger notifications) with
     * `MainActivity` open reaches that activity (`onNewIntent` replaces its intent) and creates no second one.
     */
    @Test
    fun notification_tap_reuses_the_open_activity() {
        wakeAndUnlock()
        val app = context.applicationContext as Application
        val created = AtomicInteger()
        val counter = CreationCounter(created)
        app.registerActivityLifecycleCallbacks(counter)
        var activity: Activity? = null
        try {
            val launch =
                Intent(context, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                    .putExtra(LAUNCH_MARK, true)
            activity = instrumentation.startActivitySync(launch)
            instrumentation.waitForIdleSync()
            assertEquals("MainActivity created by the launch", 1, created.get())

            AppIntents.openApp(context).send(context, 0, null, null, null, null, tapOptions())
            val opened = checkNotNull(activity)
            E2e.waitUntil("the tap to reach a MainActivity", TAP_TIMEOUT_MS) {
                created.get() > 1 || !hasLaunchMark(opened)
            }
            instrumentation.waitForIdleSync()
            // A second instance started late would show here.
            SystemClock.sleep(TAP_SETTLE_MS)
            assertEquals("MainActivity instances created (one launch, one tap)", 1, created.get())
            assertFalse("the tap's intent was delivered to the open activity", hasLaunchMark(opened))
        } finally {
            activity?.let { open -> instrumentation.runOnMainSync { open.finish() } }
            app.unregisterActivityLifecycleCallbacks(counter)
        }
        passed("notification_tap_reuses_the_open_activity", "one MainActivity after the tap")
    }

    /** Two known matches in one background run ([AppAlerts.batch]): each has its own alert, and one of them sounds. */
    @Test
    fun second_known_match_during_a_batch_also_alerts() {
        requireNotificationsAllowed()
        val testApk = instrumentation.context.applicationInfo.sourceDir
        useHashList(targetSha256, sha256Of(File(testApk)))
        // A clock that stands still: on a slow emulator a minute without a sound would let the second one sound too.
        val alerts = AppAlerts(context, AppAlerts.managerPort(context), clock = { 0L })
        val scanner = scanner(alerts)
        val written = runBlocking { alerts.batch { scanner.scanPackages(listOf(TARGET, testPackage), force = false) } }
        assertEquals("rows written", 2, written)

        val posted =
            listOf(TARGET, testPackage).map { name ->
                val row = row(name)
                assertEquals("$name verdict", AppVerdict.KNOWN_MALWARE, row.verdict)
                val alert = awaitAlert(name)
                assertKnownMalwareAlert(alert, row)
                assertEquals("$name: the one group", AppAlerts.GROUP, alert.notification.group)
                alert.notification
            }
        val sounding = posted.count { it.groupAlertBehavior != Notification.GROUP_ALERT_SUMMARY }
        assertEquals("one alert of the run sounds", 1, sounding)
        passed("second_known_match_during_a_batch_also_alerts", "two alerts in one run")
    }

    // ---- the scanner, its list and its alerts ----

    private fun engine() =
        NativeScanEngine(KorinNative, TrackerSignatures { ByteArrayInputStream(TRACKERS_JSON.toByteArray()) }) {
            hashesFile
        }

    /**
     * Step 2 ran (Plan 5b Task 6) and found the target's tracker [S2]: the row is COMPLETE with `trackers ==
     * [e2e-test]`. Its trackers come from the isolated analyzer, which reads the APK's own `trackers.json`: the debug
     * APK's asset is data/trackers.json plus the e2e signature (Gradle task mergeDebugTrackers, Task 7).
     */
    private fun assertTrackerStepRan(row: AppScanResultEntity) {
        E2e.log("$TEST tracker step: ${row.status}, trackers ${row.trackers}, issues ${row.trackerIssues}")
        assertEquals("step 2 complete: ${row.trackerIssues}", ScanStatus.COMPLETE, row.status)
        assertEquals("the target's tracker, found in :analyzer", listOf(E2E_TRACKER), row.trackers)
        assertFalse("no pending tracker issue", "pending" in row.trackerIssues)
        // The identity check and the reply validation hold on a device (Minor 1).
        val refused = listOf(TrackerIssue.UNREADABLE, TrackerIssue.INVALID_REPLY).filter { it in row.trackerIssues }
        assertTrue("no unreadable file nor invalid reply on a device: $refused", refused.isEmpty())
    }

    private fun scanner(alerts: AppAlerts = AppAlerts(context)) =
        AppScanner(
            apps = AndroidInstalledApps(context),
            engine = engine(),
            trackers =
                IsolatedTrackerAnalyzer(AnalyzerClient(ServiceAnalyzerBinder(context)), KorinNative) {
                    TrackerSignatures { context.assets.open("trackers.json") }.entries().keys
                },
            budgets = { AppBudget(clock = SystemClock::elapsedRealtime) },
            results = db.appScans(),
            trusted = db.trustedApps(),
            settings = ModuleOn(),
            cursor = MemoryCursor(),
            root = NO_ROOT,
            hashesListAt = { hashesAt },
            alerts = alerts,
            clock = System::currentTimeMillis,
            selfPackage = context.packageName,
        )

    /** Writes a new KHS1 list (docs/formats.md) holding [hex] and makes it the scanner's list, a newer generation. */
    private fun useHashList(vararg hex: String) {
        val hashes = hex.map(::bytesOf).sortedWith(UNSIGNED_ORDER)
        val buffer = ByteBuffer.allocate(KHS1_HEADER + SHA256_BYTES * hashes.size).order(ByteOrder.LITTLE_ENDIAN)
        buffer
            .put("KHS1".toByteArray(Charsets.US_ASCII))
            .putShort(1)
            .putShort(0)
            .putInt(hashes.size)
        hashes.forEach { buffer.put(it) }
        val generation = listFiles.size + 1
        val file = File(context.cacheDir, "e2e-hashes-$generation.khs")
        file.writeBytes(buffer.array())
        listFiles += file
        hashesFile = file
        hashesAt = LIST_TIME + generation
    }

    private fun row(name: String): AppScanResultEntity {
        val row = runBlocking { db.appScans().get(name) }
        return checkNotNull(row) { "no row for $name" }
    }

    /** The app of [alert]: its tag is random, and only the app's own record says whose it is. */
    private fun appOf(alert: StatusBarNotification): String? = alert.tag?.let { AppAlertTags(context).packageOf(it) }

    private fun alertOf(name: String): StatusBarNotification? =
        notifications.activeNotifications.firstOrNull { it.id == AppAlerts.ID_BASE && appOf(it) == name }

    private fun awaitAlert(name: String): StatusBarNotification {
        E2e.waitUntil("the alert of $name", ALERT_TIMEOUT_MS, diagnose = ::activeAlerts) { alertOf(name) != null }
        val alert = checkNotNull(alertOf(name))
        // Its post time in logcat: a later stale alert of the same app is matched against it.
        E2e.log("$TEST ${testName.methodName} saw ${describe(listOf(alert))}")
        return alert
    }

    private fun activeAlerts(): String = "active notifications: " + describe(notifications.activeNotifications.toList())

    /**
     * The alerts of the tests' apps (the target and this APK, or one whose app is not recorded) and the summary, as
     * listed.
     */
    private fun ownAlerts(): List<StatusBarNotification> =
        notifications.activeNotifications.filter {
            (it.id == AppAlerts.ID_BASE && appOf(it) in setOf(TARGET, testPackage, null)) ||
                (it.id == AppAlerts.SUMMARY_ID && it.tag == null)
        }

    /**
     * No alert of the app [name] now, nor one whose app is not recorded, which may be its; checked once, with no wait
     * (a failure says when the alert was posted).
     */
    private fun assertNoAlert(
        message: String,
        name: String,
    ) {
        val found =
            notifications.activeNotifications.filter {
                it.id == AppAlerts.ID_BASE && appOf(it) in setOf(name, null)
            }
        if (found.isNotEmpty()) fail("$message:\n${timeline(found)}")
    }

    /** [alerts] with their post times, against this test's start and the previous test's teardown. */
    private fun timeline(alerts: List<StatusBarNotification>): String =
        "${describe(alerts)}\nnow ${stamp(System.currentTimeMillis())}; ${testName.methodName} started at " +
            "${stamp(startedAtMs)}; previous teardown: ${lastTeardown ?: "none in this run"}"

    private fun describe(alerts: List<StatusBarNotification>): String =
        alerts.joinToString(prefix = "[", postfix = "]") {
            "${it.tag}/${it.id}/${it.notification.channelId} postTime=${stamp(it.postTime)} " +
                "when=${stamp(it.notification.`when`)} actions=${it.notification.actions?.size ?: 0} key=${it.key}"
        }

    /**
     * The alert of the known match [row]: channel `app_alerts`, id 0x200000, a random tag that the app's own record
     * gives to this app, the neutral title and line, and «Ver detalles» as its only action, which opens this alert's
     * app: no «Desinstalar» on a notification (Task 29, legal opinion C1 (i)). Neither the package nor the label is in
     * its tag, key or extras.
     */
    private fun assertKnownMalwareAlert(
        alert: StatusBarNotification,
        row: AppScanResultEntity,
    ) {
        val name = row.packageName
        assertEquals(AppAlerts.CHANNEL, alert.notification.channelId)
        assertEquals(AppAlerts.ID_BASE, alert.id)
        assertTrue("a random tag: ${alert.tag}", AppAlertTags.isTag(alert.tag))
        assertEquals("the tag is this app's", name, appOf(alert))
        val extras = alert.notification.extras
        assertEquals(
            context.getString(R.string.apps_alert_public),
            extras.getCharSequence(Notification.EXTRA_TITLE)?.toString(),
        )
        assertEquals(
            context.getString(R.string.apps_alert_open),
            extras.getCharSequence(Notification.EXTRA_TEXT)?.toString(),
        )
        val inside = "${alert.key} ${alert.groupKey} $extras"
        for (telling in listOf(name, row.label, "KNOWN_MALWARE")) {
            assertFalse("$telling in $inside", inside.contains(telling))
        }
        val actions = alert.notification.actions.orEmpty()
        assertEquals("only «Ver detalles»: ${actions.map { it.title }}", 1, actions.size)
        val details = actions.single()
        assertEquals(context.getString(R.string.apps_alert_details), details.title?.toString())
        assertEquals(AppIntents.openDetails(context, alert.tag), details.actionIntent)
        // The device speaks the emulator's language; the Spanish text of the same action is «Ver detalles».
        assertEquals("Ver detalles", spanish().getString(R.string.apps_alert_details))
    }

    /** By the recorded tag (an alert Android does not list yet) and by the list (one whose record is gone). */
    private fun cancelAlerts() {
        val records = listOf(TARGET, testPackage).mapNotNull { AppAlertTags(context).get(it) }
        val recorded = records.flatMap { it.earlier + it.tag }
        val listed = ownAlerts().mapNotNull { it.tag }
        (recorded + listed).toSet().forEach { notifications.cancel(it, AppAlerts.ID_BASE) }
        notifications.cancel(null, AppAlerts.SUMMARY_ID)
    }

    /** CI grants POST_NOTIFICATIONS with `pm grant` (without it Android drops every alert). */
    private fun requireNotificationsAllowed() {
        assertEquals(
            "POST_NOTIFICATIONS not granted: `adb shell pm grant ${context.packageName} $POST_NOTIFICATIONS`",
            PackageManager.PERMISSION_GRANTED,
            context.checkSelfPermission(POST_NOTIFICATIONS),
        )
        assertTrue("notifications are turned off for the app", notifications.areNotificationsEnabled())
    }

    private fun spanish() =
        context.createConfigurationContext(
            Configuration(context.resources.configuration).apply { setLocale(Locale.forLanguageTag("es")) },
        )

    // ---- the activity ----

    private fun wakeAndUnlock() {
        E2e.shell("input keyevent KEYCODE_WAKEUP")
        E2e.shell("wm dismiss-keyguard")
        instrumentation.waitForIdleSync()
    }

    private fun hasLaunchMark(activity: Activity): Boolean {
        var marked = false
        instrumentation.runOnMainSync { marked = activity.intent?.getBooleanExtra(LAUNCH_MARK, false) == true }
        return marked
    }

    /**
     * What the system's notification shade passes when it sends a tap: the sender lets the start through (Android
     * asks the sender to say so). The activity is in the foreground anyway.
     */
    private fun tapOptions(): Bundle =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA) {
            val always = ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOW_ALWAYS
            ActivityOptions.makeBasic().setPendingIntentBackgroundActivityStartMode(always).toBundle()
        } else {
            @Suppress("DEPRECATION") // replaced by ALLOW_ALWAYS in API 36, used above from there
            val allowed = ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED
            ActivityOptions.makeBasic().setPendingIntentBackgroundActivityStartMode(allowed).toBundle()
        }

    /** Counts `onCreate` of [MainActivity]; every other callback is ignored. */
    private class CreationCounter(
        private val created: AtomicInteger,
    ) : Application.ActivityLifecycleCallbacks {
        override fun onActivityCreated(
            activity: Activity,
            savedInstanceState: Bundle?,
        ) {
            if (activity is MainActivity) created.incrementAndGet()
        }

        override fun onActivityStarted(activity: Activity) = Unit

        override fun onActivityResumed(activity: Activity) = Unit

        override fun onActivityPaused(activity: Activity) = Unit

        override fun onActivityStopped(activity: Activity) = Unit

        override fun onActivitySaveInstanceState(
            activity: Activity,
            outState: Bundle,
        ) = Unit

        override fun onActivityDestroyed(activity: Activity) = Unit
    }

    // ---- fixed collaborators ----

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

        /** Instrumentation argument with the lowercase SHA-256 of the installed target APK (CI computes it). */
        const val TARGET_SHA256_ARGUMENT = "e2eTargetSha256"

        /** The budget `AppScanner` gives one app's hash step: the whole time of one app. */
        const val HASH_BUDGET_MS = AppBudget.TIME_MS

        /** The e2e target's tracker (android/e2e-target/tracker.json). */
        const val E2E_TRACKER = "e2e-test"
        const val TRACKERS_JSON =
            """{"format":1,"license":"Apache-2.0","trackers":[{"id":"e2e-test","name":"E2E",""" +
                """"category":"analytics","prefixes":["Lio/github/egt17baa/e2etarget/tracker/"]}]}"""
        const val CHANNEL = AppAlerts.CHANNEL
        const val POST_NOTIFICATIONS = Manifest.permission.POST_NOTIFICATIONS
        const val TEST = "AppScanEndToEndTest"
        const val PASSED = "$TEST passed"
        const val LAUNCH_MARK = "io.github.egt17baa.egtkorin.test.E2E_LAUNCH"
        const val LIST_TIME = 1_800_000_000L
        const val KHS1_HEADER = 12
        const val SHA256_BYTES = 32
        const val MAX_PATHS = 64
        const val MAX_PATH_BYTES = 4096
        const val ALERT_TIMEOUT_MS = 10_000L
        const val CANCEL_TIMEOUT_MS = 10_000L
        const val QUIET_WINDOW_MS = 500L
        const val CANCEL_POLL_MS = 10L
        const val NO_ALERT_GRACE_MS = 1_000L
        const val TAP_TIMEOUT_MS = 10_000L
        const val TAP_SETTLE_MS = 2_000L
        val SHA256_HEX = Regex("[0-9a-f]{64}")

        /** What the last teardown in this process saw (JUnit makes one instance per test; this outlives them). */
        @Volatile
        var lastTeardown: String? = null

        /** [ms] of the wall clock as a number and as logcat's time of day (the device's time zone). */
        fun stamp(ms: Long): String = "$ms (${SimpleDateFormat("HH:mm:ss.SSS", Locale.ROOT).format(Date(ms))})"

        /** No root hint, whatever the image: the target is a user app and gets the full analysis anyway. */
        val NO_ROOT = RootSignals({ false }, { false }, { null }, { null })

        /** KHS1 order: strictly ascending, bytes compared unsigned. */
        val UNSIGNED_ORDER =
            Comparator<ByteArray> { a, b ->
                val at = a.indices.firstOrNull { a[it] != b[it] }
                if (at == null) a.size - b.size else (a[at].toInt() and 0xff) - (b[at].toInt() and 0xff)
            }

        fun targetSha256Argument(): String {
            val value = InstrumentationRegistry.getArguments().getString(TARGET_SHA256_ARGUMENT).orEmpty()
            if (!SHA256_HEX.matches(value)) {
                fail("run with `-e $TARGET_SHA256_ARGUMENT <SHA-256 of the target APK>`, got '$value'")
            }
            return value
        }

        /** A hash that is not the target's: the SHA-256 of a fixed text. */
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

        fun assertKorinError(
            expected: String,
            call: () -> Unit,
        ) {
            val e = assertThrows(KorinException::class.java) { call() }
            assertTrue("'${e.message}' does not say '$expected'", e.message.orEmpty().contains(expected))
        }

        fun passed(
            test: String,
            detail: String,
        ) {
            E2e.log("$PASSED $test: $detail (API ${Build.VERSION.SDK_INT})")
        }
    }
}
