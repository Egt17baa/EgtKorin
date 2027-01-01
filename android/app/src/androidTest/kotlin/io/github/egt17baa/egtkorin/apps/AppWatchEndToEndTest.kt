// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationManager
import android.app.role.RoleManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.os.SystemClock
import android.service.notification.StatusBarNotification
import android.view.accessibility.AccessibilityManager
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.analyzer.AnalyzerClient
import io.github.egt17baa.egtkorin.analyzer.ServiceAnalyzerBinder
import io.github.egt17baa.egtkorin.check.ForeignApp
import io.github.egt17baa.egtkorin.check.RecentsThumbnail
import io.github.egt17baa.egtkorin.check.ScreenNode
import io.github.egt17baa.egtkorin.core.AnalyzerCodes
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.data.AppDatabase
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.FileVerdict
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.files.FileAlertTags
import io.github.egt17baa.egtkorin.files.FileAlerts
import io.github.egt17baa.egtkorin.files.FileScanQueue
import io.github.egt17baa.egtkorin.files.FileSource
import io.github.egt17baa.egtkorin.files.NativeFileScanEngine
import io.github.egt17baa.egtkorin.files.ScanCause
import io.github.egt17baa.egtkorin.files.StorageAccess
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import io.github.egt17baa.egtkorin.ui.SystemIntents
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import java.io.File
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * What the app reads of the apps that a phone may hide, on the emulator: which one has an accessibility service on, is
 * the keyboard, the autofill service or the SMS app; the marks that an app writes about itself; the comparison with the
 * list of the kind `stalkerware`, for apps and files, and its alerts; and the assistant that helps to remove an app.
 *
 * The apps are the two of `android/e2e-watch`, which CI installs for this class only. Without them every test fails.
 * Their certificates and hashes are read from the phone. What a test chooses in Android's settings is put back at its
 * end ([DeviceChoices]). Each test logs one `AppWatchEndToEndTest passed <name>:` line, and CI requires all of them on
 * every version (docs/android.md, «Pruebas en el emulador»).
 */
@RunWith(AndroidJUnit4::class)
@Suppress("LargeClass", "TooManyFunctions") // One test per claim, and the steps they share.
class AppWatchEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph = (context.applicationContext as EgtKorinApplication).graph
    private val notifications = checkNotNull(context.getSystemService(NotificationManager::class.java))
    private val apps = AndroidInstalledApps(context)
    private val choices = DeviceChoices(context)
    private val native = CountedScans()
    private val trackers = graph.trackerSignatures
    private val clients = mutableListOf<AnalyzerClient>()
    private val toRelease = mutableListOf<() -> Unit>()
    private val written = mutableListOf<File>()

    /** The compiled list of the kind `stalkerware` of the test, and its date. */
    private val secondList = File(context.cacheDir, "e2e-watch-second.khs")
    private var secondAt = LIST_TIME

    private var assistant: AssistantUi? = null
    private lateinit var db: AppDatabase

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
        for (name in listOf(WATCH, OTHER)) {
            val installed = runCatching { context.packageManager.getApplicationInfo(name, 0) }.isSuccess
            assertTrue("$name is not installed (scripts/build_e2e_target.sh)", installed)
        }
        val loaded = KorinNative.loader.ensureLoaded()
        assertTrue("libkorin_jni.so did not load: ${loaded.exceptionOrNull()}", loaded.isSuccess)
        assertEquals("alerts of the test's app at the start", emptyList<String>(), watchAlerts().map { it.key })
        db = Room.inMemoryDatabaseBuilder(context, AppDatabase::class.java).build()
    }

    /** Every step runs whatever the ones before it did, and the phone's settings go first. */
    @After
    fun tearDown() {
        val steps =
            listOf(
                choices::restore,
                { assistant?.close() },
                { toRelease.forEach { it() } },
                { clients.forEach { it.release() } },
                ::forgetFiles,
                ::cancelAppAlerts,
                { if (::db.isInitialized) db.close() },
            )
        val failed = steps.mapNotNull { step -> runCatching { step() }.exceptionOrNull() }
        failed.firstOrNull()?.let { first ->
            failed.drop(1).forEach(first::addSuppressed)
            throw first
        }
    }

    // ---- what is switched on and chosen ----

    /**
     * While a test holds `UiAutomation`, Android binds no other accessibility service and lists none: one that the
     * settings name is then on and not bound, as after its app was stopped.
     */
    @Test
    fun accessibility_service_on_and_not_bound_is_read_as_on() {
        assertEquals("before", false, watch().accessibilityEnabled)
        choices.switchOnAccessibility(component(WATCH, "WatchAccessibilityService"))

        E2e.waitUntil("the service read as on", DeviceChoices.STEP_MS, diagnose = { "read ${apps.capabilities()}" }) {
            watch().accessibilityEnabled == true
        }
        val bound = boundAccessibilityServices()
        E2e.log("accessibility on=${choices.secure(ENABLED_SERVICES)} bound=$bound sdk=${Build.VERSION.SDK_INT}")
        assertTrue("it is not bound, or this shows nothing: $bound", bound.none { it.startsWith("$WATCH/") })
        assertEquals("on, with it not bound", true, watch().accessibilityEnabled)
        passed("on in the settings, bound: $bound")
    }

    /**
     * A known value in each of the two places: under `<application>` in the first app, only under `<manifest>` in the
     * second. The one that is not known, and none, are in [ManifestMarkEndToEndTest].
     */
    @Test
    fun marks_under_the_application_and_under_the_manifest_are_read() {
        val flags = PackageManager.ApplicationInfoFlags.of(PackageManager.GET_META_DATA.toLong())
        val given =
            listOf(WATCH, OTHER).associateWith { name ->
                val meta = context.packageManager.getApplicationInfo(name, flags).metaData
                meta?.getString(MARK)
            }
        E2e.log("marks given by Android with the application: $given (API ${Build.VERSION.SDK_INT})")
        assertEquals("Android gives only the one under the application", mapOf(WATCH to CHILD, OTHER to null), given)

        val read = listOf(WATCH, OTHER).associateWith { facts(it).monitoring }
        assertEquals(mapOf(WATCH to MonitoringMark.CHILD, OTHER to MonitoringMark.CHILD), read)
        passed("application and manifest: $read")
    }

    /** The app reads them as any app would: it asks for no permission for it, and the shell's are not lent to it. */
    @Test
    fun chosen_keyboard_autofill_service_and_sms_app_are_read_with_the_apps_own_permissions() {
        val held = NOT_HELD.filter { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED }
        assertEquals("permissions that would make this say nothing", emptyList<String>(), held)
        val before = watch()
        val chosen = listOf(before.keyboardSelected, before.autofillSelected, before.defaultSmsApp)
        assertTrue("not chosen before: $chosen", chosen.none { it == true })

        choices.chooseKeyboard(component(WATCH, "WatchKeyboard"))
        choices.chooseAutofill(component(WATCH, "WatchAutofillService"))
        E2e.waitUntil("the keyboard read", DeviceChoices.STEP_MS, diagnose = ::choicesRead) {
            watch().keyboardSelected == true
        }
        E2e.waitUntil("the autofill service read", DeviceChoices.STEP_MS, diagnose = ::choicesRead) {
            watch().autofillSelected == true
        }
        assertSmsAppRead()
        val others = facts(OTHER)
        assertEquals("another app is not the keyboard", false, others.keyboardSelected)
        assertEquals("another app is not the autofill service", false, others.autofillSelected)
        assertEquals("another app is not the SMS app", false, others.defaultSmsApp)
        passed("keyboard, autofill and SMS app read")
    }

    /** The images are phones, so each has the role of the SMS app: without it nothing would be shown here. */
    private fun assertSmsAppRead() {
        val roles = checkNotNull(context.getSystemService(RoleManager::class.java))
        assertTrue("a phone image without the role of the SMS app", roles.isRoleAvailable(RoleManager.ROLE_SMS))
        choices.chooseSmsApp(WATCH)
        val diagnose = { "${choicesRead()}\n${choices.roles()}" }
        E2e.waitUntil("the SMS app read", DeviceChoices.STEP_MS, diagnose = diagnose) {
            watch().defaultSmsApp == true
        }
    }

    // ---- the list ----

    /**
     * The four contexts that the engine allows, all in use: an app being hashed, a comparison with a malware list that
     * was replaced meanwhile, the list in its place, and the second list, which twenty comparisons ask for at once.
     *
     * Not shown here: that the second list gives way when a fifth context is needed, as none ever is, nor how
     * `AppGraph` puts the parts together, as the test does it by itself. Both are for the tests without a phone.
     */
    @Test
    fun four_contexts_with_apps_and_files_refuse_and_lose_nothing() {
        awaitFreeContexts("before")
        val file = writeDownload("egtkorin-e2e-contexts.txt", "EgtKorin e2e: a file of the second list")
        val sha = sha256Of(file)
        CountedScans.writeList(secondList, sha, certificatePair())
        val first = malwareList("one")
        val second = malwareList("two")
        var path = first.path
        val matcher = matcher()
        val files = fileEngine(matcher) { path }
        val scanner = scanner(matcher, first)
        val hashing = CountDownLatch(1)
        val using = CountDownLatch(1)
        val letGo = CountDownLatch(1)
        toRelease.add(0) { letGo.countDown() }
        native.onHashApp = { hashing.countDown().also { letGo.met("the app's turn") } }
        native.onMatch = { if (it == first.path) using.countDown().also { letGo.met("the first list's turn") } }

        runBlocking(Dispatchers.IO) {
            val app = async { scanner.scanPackages(listOf(WATCH), force = true) }
            hashing.met("the app being hashed")
            val replaced = async { files.knownHashes(listOf(NOT_LISTED)) }
            using.met("the first list in use")
            path = second.path
            val scanned = files.open(FileSource.Path(file)).use { files.scan(it) }
            assertEquals("the file's own hash", sha, scanned.hash.sha256)
            assertEquals("the file in the second list", true, scanned.stalkerware?.own)

            val asked = List(COMPARISONS) { async { matcher.match(listOf(sha, NOT_LISTED))?.known } }
            assertEquals("none lost", List(COMPARISONS) { listOf(true, false) }, asked.awaitAll())
            assertEquals("open with everything in use", CountedScans.MAX, native.alive)
            letGo.countDown()
            assertEquals("the comparison with the replaced list", listOf(false), replaced.await())
            assertEquals("the app's row", 1, app.await())
        }
        val row = checkNotNull(runBlocking { db.appScans().get(WATCH) }) { "no row for $WATCH" }
        assertEquals("the app compared too", StalkerwareMatch.PAIR, row.stalkerwareMatch)
        files.releaseContext()
        matcher.release()

        assertEquals("refused by the engine", emptyList<String>(), native.refused)
        assertEquals("the most at once", CountedScans.MAX, native.most)
        assertEquals("left open", 0, native.alive)
        awaitFreeContexts("after")
        passed("most ${native.most}, refused 0, left open 0, $COMPARISONS comparisons answered")
    }

    /** A file of the list is told and never moved, and the alert says neither which file nor what was found. */
    @Test
    fun listed_file_stays_in_its_place_with_a_neutral_alert() {
        requireNotifications()
        assertTrue("access to all files", graph.storageAccess.check())
        val file = writeDownload("egtkorin-e2e-holiday.txt", "EgtKorin e2e: a listed file")
        CountedScans.writeList(secondList, sha256Of(file))
        val malware = malwareList("one")
        val queue = fileQueue(matcher(), malware)
        // Only this file: the rows that other tests left in the app's database are not for the lists of this one.
        runBlocking { queue.scanPaths(listOf(file.path), ScanCause.WATCH, takeUpStored = false) }

        val row = checkNotNull(runBlocking { graph.db.fileScans().get(file.path) }) { "no row for ${file.path}" }
        assertEquals("$row", FileVerdict.RISK, row.verdict)
        assertTrue("the list's finding: ${row.findings}", row.findings.any { it.code == LIST_MATCH })
        E2e.waitUntil("the file's alert", ALERT_MS, diagnose = ::activeAlerts) { fileAlerts(file).isNotEmpty() }
        val alert = fileAlerts(file).single()
        val telling = NAMES_OF_A_FILE + whatNames(file)
        assertNeutral(alert, R.string.files_alert_public, R.string.files_alert_details, telling)

        runBlocking { queue.scanPaths(listOf(file.path), ScanCause.WATCH, takeUpStored = false) }
        SystemClock.sleep(GRACE_MS)
        assertEquals("one alert, not posted again", listOf(alert.postTime), fileAlerts(file).map { it.postTime })
        assertTrue("in its place", file.exists())
        val held = runBlocking { graph.db.quarantine().inState(QuarantineState.entries) }
        assertTrue("not in the quarantine", held.none { it.originalName == file.name })
        passed("RISK ${row.findings.map { it.code }}, in its place, one neutral alert")
    }

    @Test
    fun app_listed_by_its_certificate_gives_one_neutral_alert() {
        listedAppAlertsOnce(certificatePair(), StalkerwareMatch.PAIR)
    }

    @Test
    fun app_listed_by_its_file_gives_one_neutral_alert() {
        val apk = File(context.packageManager.getApplicationInfo(WATCH, 0).sourceDir)
        listedAppAlertsOnce(sha256Of(apk), StalkerwareMatch.FILE)
    }

    /** [value] is in the list: a match of [kind], and one alert however many times the app and the list are read. */
    private fun listedAppAlertsOnce(
        value: String,
        kind: StalkerwareMatch,
    ) {
        requireNotifications()
        CountedScans.writeList(secondList, value)
        val scanner = scanner(matcher(), malwareList("one"))
        assertEquals("rows", 1, runBlocking { scanner.scanPackages(listOf(WATCH), force = false) })
        val row = checkNotNull(runBlocking { db.appScans().get(WATCH) }) { "no row for $WATCH" }
        assertEquals("how it is in the list", kind, row.stalkerwareMatch)
        assertNotEquals("a high risk alerts by itself: ${row.reasons}", AppVerdict.HIGH, row.verdict)
        E2e.waitUntil("the app's alert", ALERT_MS, diagnose = ::activeAlerts) { watchAlerts().isNotEmpty() }
        val alert = watchAlerts().single()
        assertTrue("a random tag: ${alert.tag}", AppAlertTags.isTag(alert.tag))
        assertNeutral(alert, R.string.apps_alert_public, R.string.apps_alert_details, listOf(WATCH, row.label))

        // The app read again, and then a later list that says the same.
        runBlocking { scanner.scanPackages(listOf(WATCH), force = true) }
        secondAt++
        assertEquals("compared with the later list", 1, runBlocking { scanner.rematchStalkerware() })
        SystemClock.sleep(GRACE_MS)
        assertEquals("one alert, not posted again", listOf(alert.postTime), watchAlerts().map { it.postTime })
        passed("$kind, ${row.verdict}, one neutral alert")
    }

    /** The path of [file], and its usual digest and encoding. */
    private fun whatNames(file: File): List<String> {
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(file.path.toByteArray())
        return listOf(file.path, encoded, FileAlertTags.oldTag(file.path).substringAfter(':'))
    }

    /**
     * The words of the app's alert that says nothing, one action that only opens the app, and none of [telling],
     * also in the intents that it carries: Android hands one over to whoever sends it.
     */
    private fun assertNeutral(
        alert: StatusBarNotification,
        title: Int,
        action: Int,
        telling: List<String>,
    ) {
        val n = alert.notification
        assertEquals(context.getString(title), n.extras.getCharSequence(Notification.EXTRA_TITLE)?.toString())
        val text = n.extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
        assertEquals(context.getString(R.string.apps_alert_open), text)
        assertEquals(listOf(context.getString(action)), n.actions.orEmpty().map { it.title.toString() })
        val outside =
            listOfNotNull(n, n.publicVersion).flatMap { shown ->
                @Suppress("DEPRECATION") // get: every value there is, of any type.
                shown.extras.keySet().map { "$it=${shown.extras.get(it)}" }
            } + listOf(alert.key, alert.groupKey) + carried(n)
        for (word in telling) {
            assertFalse("«$word» in $outside", outside.any { it.contains(word, ignoreCase = true) })
        }
    }

    /** What each intent of [n] carries, as whoever sends it is handed it. The activity that its tap opens is closed. */
    private fun carried(n: Notification): List<String> {
        val intents = listOfNotNull(n.contentIntent, n.deleteIntent) + n.actions.orEmpty().map { it.actionIntent }
        val monitor = instrumentation.addMonitor(MainActivity::class.java.name, null, false)
        try {
            return intents.map { pending ->
                val sent = CompletableFuture<Intent>()
                pending.send(0, { _, intent, _, _, _ -> sent.complete(intent) }, null)
                val intent = sent.get(ALERT_MS, TimeUnit.MILLISECONDS)
                if (pending.isActivity) {
                    val opened = instrumentation.waitForMonitorWithTimeout(monitor, ALERT_MS)
                    instrumentation.runOnMainSync { opened?.finish() }
                }
                @Suppress("DEPRECATION") // get: every value there is, of any type.
                val extras = intent.extras?.let { e -> e.keySet().map { "$it=${e.get(it)}" } }
                "${intent.toUri(Intent.URI_INTENT_SCHEME)} $extras"
            }
        } finally {
            instrumentation.removeMonitor(monitor)
        }
    }

    // ---- the assistant ----

    /**
     * Its step of autofill opens the list of services in Android's settings, which is still there five seconds later.
     * Back without a change, the step says «Sigue activo»; back with another service chosen, «Hecho». The app to
     * remove is the second one, which has nothing else to turn off.
     */
    @Test
    fun autofill_step_opens_the_settings_which_stay_and_says_what_changed() {
        val screens = assistantUi()
        val services = AppIntents.autofillServices(context.packageName)
        screens.ui.flow("the step of autofill") {
            choices.chooseAutofill(component(OTHER, "WatchAutofillService"))
            awaitAutofill(OTHER)
            screens.openAssistant(OTHER)
            screens.assertSays(R.string.removal_step_autofill, R.string.removal_still_active, R.string.removal_done)

            screens.openAutofillStep()
            val texts = screens.assertSettingsStay("autofill", services, OTHER_LABEL)
            assertTrue("the list with «$OTHER_LABEL»: $texts", texts.any { OTHER_LABEL in it })
            screens.back()
            screens.assertSays(R.string.removal_still_active, R.string.removal_done)

            screens.openAutofillStep()
            screens.assertSettingsStay("autofill_again", services, OTHER_LABEL)
            choices.chooseAutofill(component(WATCH, "WatchAutofillService"))
            awaitAutofill(WATCH)
            screens.back()
            screens.assertSays(R.string.removal_done, R.string.removal_still_active, R.string.removal_unknown)
        }
        passed("settings opened and stayed; no change: still active; another service: done${screens.ui.note()}")
    }

    /**
     * The steps of accessibility and of the notifications, each by its own access: back with both still there, neither
     * is «Hecho»; without the first, only the first is; without both, the two.
     */
    @Test
    fun steps_of_accessibility_and_notifications_say_done_only_without_their_access() {
        val screens = assistantUi()
        val service = component(WATCH, "WatchAccessibilityService")
        val listener = component(WATCH, "WatchListenerService")
        val (done, active) = R.string.removal_done to R.string.removal_still_active
        val unknown = R.string.removal_unknown
        val (reading, hearing) = R.string.removal_step_accessibility to R.string.removal_step_notifications
        choices.switchOnAccessibility(service)
        choices.allowListener(listener)
        awaitBothAccesses(accessibility = true, notifications = true)
        // Once: what it takes away is not given back for a second try.
        screens.openAssistant(WATCH)
        screens.assertStepSays(reading, null, done, active, unknown)

        screens.openStep(R.string.apps_action_accessibility_settings)
        screens.back()
        screens.assertStepSays(reading, active, done, unknown)
        screens.assertStepSays(hearing, null, done, active, unknown)

        screens.openStep(R.string.apps_action_accessibility_settings)
        choices.switchOffAccessibility(service)
        awaitBothAccesses(accessibility = false, notifications = true)
        screens.back()
        screens.assertStepSays(reading, done, active, unknown)
        screens.assertStepSays(hearing, null, done, active, unknown)

        screens.openStep(R.string.removal_open_notifications)
        screens.back()
        screens.assertStepSays(hearing, active, done, unknown)

        screens.openStep(R.string.removal_open_notifications)
        choices.disallowListener(listener)
        awaitBothAccesses(accessibility = false, notifications = false)
        screens.back()
        screens.assertStepSays(reading, done, active, unknown)
        screens.assertStepSays(hearing, done, active, unknown)
        passed("each done only without its own access${screens.ui.note()}")
    }

    private fun awaitBothAccesses(
        accessibility: Boolean,
        notifications: Boolean,
    ) = E2e.waitUntil("accessibility $accessibility, notifications $notifications", DeviceChoices.STEP_MS) {
        watch().run { accessibilityEnabled == accessibility && notificationListenerEnabled == notifications }
    }

    /** Which screens open for one app's access to the notifications and for the keyboards: logged, and Android's. */
    @Test
    fun screens_of_one_listener_and_of_the_keyboards_are_androids_and_stay() {
        val screens = assistantUi()
        val listener = ComponentName(WATCH, "$CODE.WatchListenerService")
        choices.allowListener(listener.flattenToShortString())
        E2e.waitUntil("the access to the notifications read", DeviceChoices.STEP_MS) {
            watch().notificationListenerEnabled == true
        }
        mapOf("one_listener" to AppIntents.notificationAccess(listener), "keyboards" to AppIntents.inputMethods())
            .forEach { (what, intent) ->
                val resolved = SystemIntents.resolve(context.packageManager, intent)
                E2e.log("settings_screen what=$what sdk=${Build.VERSION.SDK_INT} resolved=${resolved?.component}")
                assertNotNull("no system app opens $intent", resolved)
                screens.ui.flow(what) {
                    screens.openFromApp(intent)
                    screens.assertSettingsStay(what, intent, WATCH_LABEL)
                }
            }
        passed("both opened and stayed${screens.ui.note()}")
    }

    /** «Salir ya» of the assistant takes the app out of the recents. */
    @Test
    fun leaving_the_assistant_leaves_nothing_in_the_recents() {
        val screens = assistantUi()
        val before =
            screens.ui.flow("leave the assistant") {
                recentTasks().forEach { task -> unlessGone { task.finishAndRemoveTask() } }
                E2e.waitUntil("nothing in the recents before", DeviceChoices.STEP_MS, diagnose = { "${ownTasks()}" }) {
                    ownTasks().isEmpty()
                }
                screens.openAssistant(OTHER)
                val tasks = ownTasks()
                assertEquals("the app in the recents before: $tasks", 1, tasks.size)
                screens.ui.click(R.string.action_leave_now)
                tasks
            }
        E2e.waitUntil("nothing of the app in the recents", DeviceChoices.STEP_MS, diagnose = { "${ownTasks()}" }) {
            ownTasks().isEmpty()
        }
        val inFront = screens.front()
        assertFalse("the app in front: $inFront", inFront?.packageName == context.packageName)
        passed("before $before, after none, in front $inFront${screens.ui.note()}")
    }

    /**
     * The image that Android keeps for the recents shows no text of the assistant; the other app's, its own. Only the
     * opening of the two may run again after another app's dialog: what the assistant's image shows is judged once.
     */
    @Test
    fun recents_image_of_the_assistant_shows_nothing_of_it() {
        val screens = assistantUi()
        val control = screens.ui.flow("the other app") { ForeignApp.controlLook(screens.ui, "app_watch") }
        screens.ui.flow("the assistant open") {
            screens.openAssistant(OTHER)
            screens.ui.find("the app to remove") { it.text?.contains(OTHER) == true }
        }
        val task = RecentsThumbnail.taskOf("MainActivity")
        val look = RecentsThumbnail.take(task, RecentsThumbnail.frame(screens.ui))
        RecentsThumbnail.assertNothingSeen(RecentsThumbnail.log(control, mapOf("assistant" to look)))
        passed("$look${screens.ui.note()}")
    }

    // ---- home ----

    /**
     * Home with something to review: the first app has no icon, came from no store and has its accessibility service
     * and its notification listener on. The tool of this test, which is one for accessibility, reads the sentence and
     * its button takes it to the apps; the image that Android keeps for the recents shows nothing of it, and the other
     * app's, its own.
     */
    @Test
    fun home_with_something_to_review_is_read_by_the_tool_and_not_shown_in_the_recents() {
        val screens = assistantUi()
        val ui = screens.ui
        val control = ui.flow("the other app") { ForeignApp.controlLook(ui, "home") }
        reviewNeeded()
        val sentence = ui.string(R.string.shield_review)
        ui.flow("home and the way to the apps") {
            screens.openApp()
            ui.find("the sentence on home") { sentence in it.text.orEmpty() || sentence in it.description.orEmpty() }
            ui.click(R.string.apps_shield_open_list)
            ui.find("the app in the list", wanted = ::isWatchRow)
        }
        ui.flow("home open") {
            screens.openApp()
            ui.find("the sentence on home") { sentence in it.text.orEmpty() || sentence in it.description.orEmpty() }
        }
        val look = RecentsThumbnail.take(RecentsThumbnail.taskOf("MainActivity"), RecentsThumbnail.frame(ui))
        RecentsThumbnail.assertNothingSeen(RecentsThumbnail.log(control, mapOf("home" to look)))
        passed("read, led to the apps, $look${ui.note()}")
    }

    /**
     * The road to the assistant as a person takes it: home, the apps, the details of the app, «Quiero quitarla». Back
     * from the assistant are the details.
     */
    @Test
    fun the_details_of_an_app_to_review_lead_to_the_assistant_and_back() {
        val screens = assistantUi()
        val ui = screens.ui
        reviewNeeded()
        val title = ui.string(R.string.apps_detail_title)
        val firstStep = ui.string(R.string.removal_first_step)
        ui.flow("from home to the assistant and back") {
            screens.openApp()
            ui.click(R.string.apps_shield_open_list)
            ui.click("the app in the list", ::isWatchRow)
            ui.find("the details") { it.text == title }
            ui.click(R.string.removal_title)
            ui.find("the assistant") { it.text == firstStep }
            val inFront = screens.front()
            assertEquals("nothing of Android opened: $inFront", context.packageName, inFront?.packageName)
            ui.click("the assistant's way back") { it.text == "‹ " + ui.string(R.string.navigate_back) }
            ui.find("the details again") { it.text == title }
        }
        passed("home, apps, details, assistant and back to the details${ui.note()}")
    }

    /**
     * The first app's accessibility service, which does not say that it is a tool for accessibility, is given nothing
     * of home with something to review, the list of apps, the details of one, the assistant and the report, while the
     * tool of the test reads each. The settings of the app, before and after, are given to both: it is on, and it
     * reads.
     */
    @Test
    fun service_that_is_not_a_tool_reads_none_of_the_discreet_screens_and_reads_another() {
        val screens = assistantUi()
        val ui = screens.ui
        reviewNeeded()
        ui.flow("home open") {
            screens.openApp()
            ui.find("the button to the apps") { it.text == ui.string(R.string.apps_shield_open_list) }
        }
        val reader = OtherReader(context, ui)
        reader.whileConnected {
            reader.assertReadsTheSettings("settings_before")
            ui.click("the way back") { it.text == "‹ " + ui.string(R.string.navigate_back) }
            reader.assertReadsNothing("home", ui.string(R.string.shield_review))
            ui.click(R.string.apps_shield_open_list)
            reader.assertReadsNothing("list", WATCH_LABEL)
            ui.click("the app in the list", ::isWatchRow)
            reader.assertReadsNothing("details", ui.string(R.string.apps_detail_title))
            ui.click(R.string.removal_title)
            reader.assertReadsNothing("assistant", ui.string(R.string.removal_first_step))
            ui.click(R.string.report_save)
            reader.assertReadsNothing("report", ui.string(R.string.report_before))
            val again = Intent(context, MainActivity::class.java)
            again.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
            ui.track(instrumentation.startActivitySync(again))
            reader.assertReadsTheSettings("settings_after")
        }
        passed("nothing of five screens, and the settings before and after${ui.note()}")
    }

    /** The first app, read by the app's own scanner with its service and its listener on: one to review. */
    private fun reviewNeeded() {
        val before = runBlocking { graph.settings.settings.first() }
        toRelease += {
            runBlocking {
                graph.settings.update { it.copy(appScanEnabled = before.appScanEnabled) }
                graph.db.appScans().delete(listOf(WATCH))
            }
        }
        choices.switchOnAccessibility(component(WATCH, "WatchAccessibilityService"))
        choices.allowListener(component(WATCH, "WatchListenerService"))
        E2e.waitUntil("the service and the listener read as on", DeviceChoices.STEP_MS) {
            watch().run { accessibilityEnabled == true && notificationListenerEnabled == true }
        }
        runBlocking {
            graph.settings.update { it.copy(appScanEnabled = true) }
            graph.appScanner.scanPackages(listOf(WATCH), force = true)
        }
        val row = checkNotNull(runBlocking { graph.db.appScans().get(WATCH) }) { "no row for $WATCH" }
        assertEquals("its level: ${row.reasons}", WatchLevel.HIDDEN_ACCESS, row.watchLevel)
    }

    // ---- the phone ----

    private fun facts(name: String): AppFacts = checkNotNull(apps.facts(name, apps.capabilities())) { "no $name" }

    private fun watch(): AppFacts = facts(WATCH)

    private fun isWatchRow(node: ScreenNode): Boolean =
        isAppRow(context.getString(R.string.apps_label_named, WATCH_LABEL), node.description)

    private fun choicesRead(): String =
        apps.capabilities().run { "keyboard=$keyboard autofill=$autofill sms=$smsApp; ${choices.secure(AUTOFILL)}" }

    private fun awaitAutofill(name: String) =
        E2e.waitUntil("$name read as the autofill service", DeviceChoices.STEP_MS, diagnose = ::choicesRead) {
            apps.capabilities().autofill.of(name) == true
        }

    private fun boundAccessibilityServices(): List<String> {
        val manager = checkNotNull(context.getSystemService(AccessibilityManager::class.java))
        return manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK).map { it.id }
    }

    /** The app's tasks in the recents; one of an earlier test may still be there, with nothing open in it. */
    private fun ownTasks(): List<String> =
        recentTasks()
            .mapNotNull { task -> unlessGone { task.taskInfo } }
            .map { "${it.taskId} ${it.baseActivity?.shortClassName}" }

    private fun recentTasks() = checkNotNull(context.getSystemService(ActivityManager::class.java)).appTasks

    /** [step] on a task, or null if the task is gone since it was listed: Android then says that it has no such id. */
    private fun <T> unlessGone(step: () -> T): T? =
        try {
            step()
        } catch (e: IllegalArgumentException) {
            E2e.log("a task of the recents was gone when it was asked for: ${e.message}")
            null
        }

    private fun assistantUi() = AssistantUi(testName.methodName).also { assistant = it }

    // ---- the engine, the queues and their lists ----

    /** Of the app's own graph too: what it had open goes, and four can be opened. */
    private fun awaitFreeContexts(whenAsked: String) {
        graph.fileScanEngine.releaseContext()
        graph.stalkerwareMatcher.release()
        var free = 0
        E2e.waitUntil("${CountedScans.MAX} contexts free $whenAsked", FREE_MS, diagnose = { "$free free" }) {
            free = CountedScans.free(trackers.json())
            free == CountedScans.MAX
        }
    }

    private fun matcher() =
        StalkerwareMatcher(NativeScanEngine(native, trackers) { secondList }) { secondAt }
            .also { toRelease += it::release }

    private fun fileEngine(
        matcher: StalkerwareMatcher,
        hashesPath: () -> String,
    ) = NativeFileScanEngine(
        native = native,
        trackersJson = trackers::json,
        hashesPath = hashesPath,
        analyzer = client(),
        trackerIds = { trackers.entries().keys },
        asking = matcher::givingWay,
        stalkerware = matcher,
    ).also { toRelease += it::releaseContext }

    private fun fileQueue(
        matcher: StalkerwareMatcher,
        malware: File,
    ) = FileScanQueue(
        engine = fileEngine(matcher) { malware.path },
        results = graph.db.fileScans(),
        quarantine = graph.quarantine,
        restored = graph.db.restoredFiles(),
        alerts = graph.fileAlerts,
        settings = ModulesOn,
        access = StorageAccess { graph.storageAccess.check() },
        hashesListAt = { LIST_TIME },
        analyzerVersion = KorinNative::nativeAnalyzerVersion,
        clock = System::currentTimeMillis,
    )

    private fun scanner(
        matcher: StalkerwareMatcher,
        malware: File,
    ) = AppScanner(
        apps = apps,
        engine = NativeScanEngine(native, trackers, matcher::givingWay) { malware },
        trackers = IsolatedTrackerAnalyzer(client(), KorinNative) { trackers.entries().keys },
        budgets = { AppBudget(clock = SystemClock::elapsedRealtime) },
        results = db.appScans(),
        trusted = db.trustedApps(),
        settings = ModulesOn,
        cursor = MemoryCursor(),
        root = RootSignals({ false }, { false }, { null }, { null }),
        hashesListAt = { LIST_TIME },
        alerts = AppAlerts(context),
        clock = System::currentTimeMillis,
        selfPackage = context.packageName,
        stalkerware = matcher,
    )

    private fun client() = AnalyzerClient(ServiceAnalyzerBinder(context)).also { clients += it }

    /** A list of malware with nothing of the phone in it. */
    private fun malwareList(name: String): File {
        val file = File(context.cacheDir, "e2e-watch-malware-$name.khs")
        CountedScans.writeList(file, sha256("EgtKorin e2e: in no phone, $name".toByteArray()))
        return file.also { written += it }
    }

    /** The value of the first app with its certificate, as this phone gives it. */
    private fun certificatePair(): String {
        val flags = PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
        val info = context.packageManager.getPackageInfo(WATCH, flags)
        val signer = checkNotNull(info.signingInfo).apkContentsSigners.single()
        return checkNotNull(PackageCertificate.value(WATCH, signer.toByteArray()))
    }

    private fun writeDownload(
        name: String,
        text: String,
    ): File {
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val file = File(downloads, name).also { written += it }
        file.writeText(text)
        return file
    }

    private fun forgetFiles() {
        val paths = written.map { it.path }
        runBlocking { graph.db.fileScans().delete(paths) }
        paths.forEach { graph.fileAlerts.cancelFile(it) }
        (written + secondList).forEach { it.delete() }
    }

    // ---- the alerts ----

    private fun requireNotifications() {
        val granted = context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
        assertEquals("POST_NOTIFICATIONS not granted", PackageManager.PERMISSION_GRANTED, granted)
        assertTrue("notifications are turned off for the app", notifications.areNotificationsEnabled())
    }

    private fun fileAlerts(file: File): List<StatusBarNotification> {
        val tag = FileAlertTags(context).get(file.path) ?: return emptyList()
        return notifications.activeNotifications.filter { it.id == FileAlerts.ID && it.tag == tag }
    }

    /** The alerts of the first app: only the app's own record says whose each one is. */
    private fun watchAlerts(): List<StatusBarNotification> {
        val tags = AppAlertTags(context)
        return notifications.activeNotifications.filter {
            it.id == AppAlerts.ID_BASE && it.tag?.let(tags::packageOf) == WATCH
        }
    }

    private fun activeAlerts(): String =
        notifications.activeNotifications.joinToString { "${it.tag}/${it.id}/${it.notification.channelId}" }

    /** The app's alerts and their summary gone, and none back for [QUIET_MS]: Android may still be posting one. */
    private fun cancelAppAlerts() {
        val record = AppAlertTags(context).get(WATCH)
        val tags = record?.let { it.earlier + it.tag }.orEmpty()
        tags.forEach { notifications.cancel(it, AppAlerts.ID_BASE) }
        notifications.cancel(null, AppAlerts.SUMMARY_ID)
        var quietSince = SystemClock.elapsedRealtime()
        E2e.waitUntil("no alert of the test's app", ALERT_MS, pollMs = 10, diagnose = ::activeAlerts) {
            val now = SystemClock.elapsedRealtime()
            if (watchAlerts().isNotEmpty()) quietSince = now
            now - quietSince >= QUIET_MS
        }
    }

    private fun passed(detail: String) {
        E2e.log("$TEST passed ${testName.methodName}: $detail (API ${Build.VERSION.SDK_INT})")
    }

    /** The modules on; never written. */
    private object ModulesOn : SettingsRepository {
        override val settings: Flow<Settings> = flowOf(Settings(appScanEnabled = true, filesEnabled = true))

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
        const val TEST = "AppWatchEndToEndTest"

        /** The package of the code of both apps, and the names of the apps (android/e2e-watch). */
        const val CODE = "io.github.egt17baa.e2ewatch"
        const val WATCH = CODE
        const val OTHER = "$CODE.other"
        const val WATCH_LABEL = "EgtKorin E2E watch"
        const val OTHER_LABEL = "EgtKorin E2E other"
        const val MARK = "isMonitoringTool"
        const val CHILD = "child_monitoring"
        const val LIST_MATCH = AnalyzerCodes.STALKERWARE_LIST_MATCH
        const val AUTOFILL = DeviceChoices.AUTOFILL
        const val ENABLED_SERVICES = android.provider.Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        const val LIST_TIME = 1_800_000_000L
        const val COMPARISONS = 20
        const val ALERT_MS = 30_000L
        const val FREE_MS = 60_000L
        const val HOLD_S = 60L
        const val GRACE_MS = 1_000L
        const val QUIET_MS = 500L
        val NOT_LISTED = sha256("EgtKorin e2e: in no list".toByteArray())

        /** What an alert about the file would say if it told anything of it. */
        val NAMES_OF_A_FILE = listOf("holiday", "stalker", LIST_MATCH)

        /** What the shell has and the app must not need. */
        val NOT_HELD =
            listOf(
                Manifest.permission.WRITE_SECURE_SETTINGS,
                Manifest.permission.READ_SMS,
                Manifest.permission.RECEIVE_SMS,
                "android.permission.MANAGE_ROLE_HOLDERS",
                "android.permission.OBSERVE_ROLE_HOLDERS",
                "android.permission.INTERACT_ACROSS_USERS_FULL",
            )

        /** [service] of [app] as Android writes it: the code of both has the same package. */
        fun component(
            app: String,
            service: String,
        ): String = ComponentName(app, "$CODE.$service").flattenToShortString()

        /** Waits for the other side of a step, for [HOLD_S] at most. */
        fun CountDownLatch.met(what: String) = check(await(HOLD_S, TimeUnit.SECONDS)) { "timed out: $what" }

        fun sha256Of(file: File): String = sha256(file.readBytes())

        fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).toHexString()
    }
}
