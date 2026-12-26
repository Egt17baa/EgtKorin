// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import io.github.egt17baa.egtkorin.EgtKorinApplication
import io.github.egt17baa.egtkorin.MainActivity
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.core.KorinNative
import io.github.egt17baa.egtkorin.filter.DnsClient
import io.github.egt17baa.egtkorin.filter.DnsWire
import io.github.egt17baa.egtkorin.filter.E2e
import io.github.egt17baa.egtkorin.filter.FakeTun
import io.github.egt17baa.egtkorin.filter.startEngine
import io.github.egt17baa.egtkorin.filter.stubInputs
import io.github.egt17baa.egtkorin.ui.check.CheckTexts
import io.github.egt17baa.egtkorin.ui.check.ProcessTextActivity
import io.github.egt17baa.egtkorin.ui.files.ShareActivity
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import java.io.File
import java.net.InetAddress
import java.net.UnknownHostException

/**
 * The link checker on the emulator, end to end (Plan 5c Task 24 Step 1): a listed link, a share and a text selection of
 * another app, a message like the owner's, no DNS query, nothing left behind, the memory of one check, the screen as
 * TalkBack reads it, and what the recents thumbnail keeps. The lists are the test lists of this CI run
 * ([E2eCheckLists]); every link is made up. Each test logs `CheckEndToEndTest passed <name>:`, and CI requires all of
 * them.
 */
@RunWith(AndroidJUnit4::class)
@Suppress("TooManyFunctions") // One test per claim and the steps they share.
class CheckEndToEndTest {
    @get:Rule
    val testName = TestName()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val graph = (context.applicationContext as EgtKorinApplication).graph
    private val lists = E2eCheckLists(graph)
    private val ui by lazy { CheckUi(testName.methodName) }

    @Before
    fun setUp() {
        E2e.log("$TEST start ${testName.methodName}")
        assertTrue("libkorin_jni.so did not load", KorinNative.loader.ensureLoaded().isSuccess)
        lists.install()
    }

    @After
    fun tearDown() {
        try {
            ui.close()
            E2e.shell("input keyevent KEYCODE_HOME")
        } finally {
            lists.restore()
        }
    }

    /** A link in the phishing list: «Peligro», typed and checked on the app's own screen. */
    @Test
    fun listed_domain_is_danger_end_to_end() {
        lists.assertTestListsCurrent()
        ui.flow("a listed link checked") {
            ui.openChecker()
            val texts = ui.check(LISTED)
            ui.assertHeading(R.string.check_level_danger, texts)
            assertTrue("the list's sentence in $texts", ui.string(R.string.check_signal_list_phishing) in texts)
            // The control of the reading: another link of the same screen is not in the list.
            val clean = ui.check(CLEAN)
            ui.assertHeading(R.string.check_level_no_match, clean)
        }
        passed("danger for a listed link, no match for another")
    }

    /** `am start` with `SEND` of a text, as another app's share: checked at once, on the share's own screen. */
    @Test
    fun shared_text_from_another_app_is_checked() {
        ui.flow("a shared link checked") {
            E2e.wakeAndUnlock()
            startActivity(
                "-a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT $LISTED -n $SHARE",
            )
            ui.assertHeading(R.string.check_level_danger, ui.awaitAnswer())
            assertTrue("on the share's screen", ShareActivity::class.java.simpleName in E2e.resumedActivities())
        }
        passed("danger for the shared link")
    }

    /**
     * The text of another app's field selected, and the action «Comprobar con EgtKorin» Android offers for it: the
     * system's own list of the apps that take a selection, read and used through the accessibility node of the field.
     */
    @Test
    fun process_text_from_a_text_field() {
        ui.flow("a selected link checked") {
            processText(LISTED)
            ui.assertHeading(R.string.check_level_danger, ui.awaitAnswer())
            assertTrue("on its own screen", ProcessTextActivity::class.java.simpleName in E2e.resumedActivities())
        }
        passed("danger for the selected link")
    }

    /**
     * The owner's message (`core/crates/korin-core/tests/data/sms_golden.txt`), filled with the first brand of the
     * app's own `marcas.json` that has names and pasted: «Precaución», complete, and the first reason is the pattern
     * (a brand named by a message whose link goes elsewhere). The defect it must catch is «Sin coincidencias».
     */
    @Test
    fun sms_golden_shows_caution_with_the_pattern_first() {
        lists.assertTestListsCurrent()
        val (name, token) = firstNamedBrand()
        val message = SMS_GOLDEN.replace("{marca}", name).replace("{parecido}", lookalike(token))
        val clipboard = checkNotNull(context.getSystemService(ClipboardManager::class.java))
        try {
            ui.flow("the message pasted and checked") {
                ui.openChecker()
                instrumentation.runOnMainSync { clipboard.setPrimaryClip(ClipData.newPlainText("", message)) }
                ui.click(R.string.check_paste)
                E2e.waitUntil("the message pasted", CheckUi.STEP_MS, diagnose = ui::diagnostics) {
                    ui.nodes().any { it.info.isEditable && it.text?.trim() == message.trim() }
                }
                ui.click(R.string.check_run)
                val texts = ui.awaitAnswer()
                ui.assertHeading(R.string.check_level_caution, texts)
                val pattern = ui.string(R.string.check_signal_brand_named_elsewhere, CheckTexts.untrusted(name))
                assertEquals("the first reason", pattern, ui.firstSignal(texts, name))
            }
        } finally {
            instrumentation.runOnMainSync { clipboard.clearPrimaryClip() }
        }
        passed("caution, complete, the pattern first")
    }

    /**
     * No DNS query for what is checked. The evidence is Android's own record of this app's lookups (`dumpsys
     * dnsresolver querylog`, by uid): a lookup made on purpose appears in it right before and right after the check,
     * and the check itself adds no line. If the record cannot be read, the test fails: nothing was measured. The test
     * resolver behind an engine of the filter (`scripts/e2e_dns_stub.py`) is asked too, but it only tells of queries
     * that go through the filter: the app's own do not (it is outside its VPN).
     */
    @Test
    fun checker_makes_no_dns_query() {
        val stub = E2e.stubResolver()
        ui.flow("the app in front") { ui.openChecker() }
        E2e.requireStubReachable(stub)
        val checked = unique()
        val control = unique()
        val measured: String
        FakeTun().use { tun ->
            val handle = startEngine(tun, stubInputs(stub))
            try {
                val client = DnsClient(tun, CLIENT_PORT)
                assertNotNull("the control answered", client.ask(DnsWire.query(control, id = 1)))
                assertTrue("the resolver keeps the names it is asked", stubSaw(client, control, id = 2))
                measured = checkedWithoutALookup(checked)
                assertFalse("the checked name reached the resolver", stubSaw(client, checked, id = 3))
            } finally {
                KorinNative.nativeFilterStop(handle)
            }
        }
        passed("platform_lookups=0 (one made before and one after are in the record), $measured")
    }

    /**
     * After a check, no file of the app (its databases, preferences, files and caches) and no line of the log holds the
     * checked name. The name is typed through the accessibility tree, so no command line carries it either.
     */
    @Test
    fun nothing_persisted_after_check() {
        val host = unique()
        ui.flow("a unique link checked") {
            ui.openChecker()
            val texts = ui.check("https://$host/x")
            assertTrue("the link was checked: $texts", texts.any { host in it })
        }
        ui.close()
        E2e.shell("input keyevent KEYCODE_HOME")
        SystemClock.sleep(WRITES_MS)
        val label = host.substringBefore('.').toByteArray()
        val root = context.dataDir
        val files = root.walkTopDown().filter { it.isFile && it.canRead() }.toList()
        assertTrue("the database is among them", files.any { it.parentFile?.name == "databases" })
        assertTrue("the caches are looked at", File(root, "cache").isDirectory)
        val control = File(context.cacheDir, "e2e-persisted-control").apply { writeText("x$host") }
        assertTrue("the search finds a name in a file", holds(control, label))
        control.delete()
        val left = files.filter { it.exists() && holds(it, label) }.map { it.relativeTo(root).path }
        assertEquals("files with the checked name", emptyList<String>(), left)
        val log = shellBytes("logcat -d -b main -b system -b crash -b events")
        assertTrue("the log was read", log.size > MIN_LOG)
        assertFalse("the log holds the checked name", holds(log, label))
        passed("${files.size} files and ${log.size / KIB} KiB of log without it")
    }

    /** One whole check (open, check, close): the engine's peak, by its own counter, within the lists' bound. */
    @Test
    fun memory_of_one_check_is_bounded() {
        lists.assertTestListsCurrent()
        val base = KorinNative.nativeHeapLiveBytes()
        assertTrue("the debug library counts its heap", base >= 0)
        KorinNative.nativeHeapTakePeakBytes()
        val result = runBlocking { graph.linkChecker.checkText(LISTED) }
        val peak = KorinNative.nativeHeapTakePeakBytes() - base
        val after = KorinNative.nativeHeapLiveBytes() - base
        assertEquals(CheckHeading.DANGER, (result as CheckResult.Done).outcome.heading())
        val bytes =
            CheckConfig.KINDS.sumOf { kind ->
                graph.listsStore
                    .active()
                    ?.files
                    ?.get(kind)
                    ?.length() ?: 0L
            }
        val bound = LISTS_FACTOR * bytes + MARGIN
        assertTrue("peak $peak B over $bound B", peak <= bound)
        assertTrue("$after B left after the check", after <= LEFT_AFTER)
        passed("peak_kib=${peak / KIB} left_kib=${after / KIB} lists_kib=${bytes / KIB} bound_kib=${bound / KIB}")
    }

    /**
     * What TalkBack finds, as far as an emulator can tell (Task 22's device items): every control has a name and is at
     * least 48 dp high, the title and the result's heading are headings, and the reading order is the title, the field,
     * the buttons, the result, its reasons. How it sounds on a phone stays with the owner (D1).
     */
    @Test
    fun screen_reads_in_order_with_named_controls() {
        lists.assertTestListsCurrent()
        ui.flow("the screen as TalkBack reads it") {
            ui.openChecker()
            ui.toTop()
            val title = ui.find("the title") { it.text == ui.string(R.string.check_title) }
            assertTrue("the title is a heading", title.info.isHeading)
            val order =
                listOf(R.string.check_title, R.string.check_input_hint, R.string.check_paste, R.string.check_run)
                    .map { id -> ui.nodes().indexOfFirst { named(it, ui.string(id)) } }
            assertTrue("every one on screen: $order", order.none { it < 0 })
            assertEquals("the reading order", order.sorted(), order)
            assertNamedControls()
            val texts = ui.check(LISTED)
            val answer =
                listOf(
                    R.string.check_level_danger,
                    R.string.check_level_danger_detail,
                    R.string.check_signal_list_phishing,
                ).map { texts.indexOf(ui.string(it)) }
            assertTrue("heading, detail and reason on screen: $answer in $texts", answer.none { it < 0 })
            assertEquals("heading, detail, reason", answer.sorted(), answer)
            ui.toTop()
            val heading = ui.find("the result's heading") { it.text == ui.string(R.string.check_level_danger) }
            assertTrue("the result's heading is a heading", heading.info.isHeading)
            assertNamedControls()
        }
        passed("controls named, 48 dp, in order")
    }

    /**
     * Task 23's emulator row (a): what the recents thumbnail keeps of another app's task after «Comprobar con EgtKorin»
     * and after a share. Measured and logged (`recents_thumbnail case=…`), with the other app's own thumbnail as the
     * control: without its text seen there, a «no» of the others is «unread». An «unread» fails, and so does a «yes»
     * whatever the control says: the app keeps both screens out of the thumbnail. The app's own checker, in the app's
     * own task, is a case too; it is then measured again with the image given back to Android on purpose
     * (`recents_thumbnail_uncovered`), which only says whether this version shows the text.
     */
    @Test
    fun recents_thumbnail_after_an_entry() {
        val looks = LinkedHashMap<String, ThumbnailLook>()
        val control = ForeignApp.controlLook(ui, "after_an_entry")
        ui.flow("the entry of a selected text") {
            processText(LISTED)
            ui.awaitAnswer()
        }
        looks["process_text"] = lookAt(ProcessTextActivity::class.java.simpleName)
        ui.flow("the entry of a share") {
            ForeignApp.open(ui, LISTED, share = true)
            ui.awaitAnswer()
        }
        looks["share"] = lookAt(ShareActivity::class.java.simpleName)
        looks[OWN_CHECKER] = ownChecker()
        val judged = RecentsThumbnail.log(control, looks)
        RecentsThumbnail.logUncovered(RecentsThumbnail.Uncovered(OWN_CHECKER, ownChecker(uncover = true)))
        RecentsThumbnail.assertNothingSeen(judged)
        passed("measured ${looks.keys}")
    }

    // ---- steps ----

    /** The app's own checker with an answer; [uncover]: with the image for the recents allowed again by the test. */
    private fun ownChecker(uncover: Boolean = false): ThumbnailLook {
        ui.flow("the app's own checker") {
            ui.openChecker()
            ui.check(LISTED)
        }
        if (uncover) {
            instrumentation.runOnMainSync {
                ActivityLifecycleMonitorRegistry
                    .getInstance()
                    .getActivitiesInStage(Stage.RESUMED)
                    .filterIsInstance<MainActivity>()
                    .single()
                    .setRecentsScreenshotEnabled(true)
            }
        }
        return lookAt(MainActivity::class.java.simpleName)
    }

    private fun lookAt(activity: String): ThumbnailLook =
        RecentsThumbnail.take(RecentsThumbnail.taskOf(activity), RecentsThumbnail.frame(ui))

    private fun assertNamedControls() {
        val minimum = MIN_TOUCH_DP * context.resources.displayMetrics.density - 1
        val screen = ui.nodes()
        // What scrolls lies between the fixed title and the system's bar: one cut by its edge shows less than its size.
        val area = ui.scrollArea()?.bounds
        for (control in screen.filter { it.info.isClickable && !it.info.isEditable }) {
            val names = listOfNotNull(control.text, control.description) + childTexts(control.info)
            assertTrue("a control without a name at ${control.bounds}", names.any { it.isNotBlank() })
            val at = control.bounds
            val cut = area != null && Rect.intersects(area, at) && (at.bottom >= area.bottom || at.top <= area.top)
            val height = control.bounds.height()
            assertTrue("«${names.first()}» is $height px high", cut || height >= minimum)
        }
    }

    private fun childTexts(node: AccessibilityNodeInfo): List<String> =
        (0 until node.childCount).mapNotNull(node::getChild).flatMap { child ->
            listOfNotNull(child.text?.toString(), child.contentDescription?.toString()) + childTexts(child)
        }

    /** The field's hint is its label: a text, a hint or a text inside it, by version of Compose and Android. */
    private fun named(
        node: ScreenNode,
        name: String,
    ): Boolean = node.text == name || node.info.hintText?.toString() == name || node.description == name

    private fun processText(text: String) {
        ForeignApp.open(ui, text, share = false)
        val field = ui.find("the other app's field") { it.info.isEditable }
        field.info.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
        ui.accessibilityFocus(field)
        val all = Bundle()
        all.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, 0)
        all.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, text.length)
        assertTrue("selected", field.info.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, all))
        val label = ui.string(R.string.check_process_text_label)
        var offered = emptyList<String>()
        E2e.waitUntil("«$label» for the selection", CheckUi.STEP_MS, diagnose = {
            "offered: $offered; the field took the accessibility focus; has it now: " +
                "${field.info.isAccessibilityFocused}"
        }) {
            field.info.refresh()
            offered = field.info.actionList.mapNotNull { it.label?.toString() }
            label in offered
        }
        val action = field.info.actionList.first { it.label?.toString() == label }
        assertTrue("«$label» taken", field.info.performAction(action.id))
    }

    /** The name and the first token of the first brand of the app's own `marcas.json` that has names. */
    private fun firstNamedBrand(): Pair<String, String> {
        val asset = context.assets.open(ApkCheckerAssets.BRANDS_ASSET).use { it.readBytes() }
        val brands = JSONObject(asset.toString(Charsets.UTF_8)).getJSONArray("brands")
        val brand =
            (0 until brands.length())
                .map(brands::getJSONObject)
                .first { (it.optJSONArray("names")?.length() ?: 0) > 0 }
        return brand.getJSONArray("names").getString(0) to brand.getJSONArray("tokens").getString(0)
    }

    /** The token with its first letter three times, as `check_message.rs` makes it. */
    private fun lookalike(token: String): String = token.take(1).repeat(2) + token

    /** Whether the test resolver was asked for [name] (its `seen-` answer, asked through the filter). */
    private fun stubSaw(
        client: DnsClient,
        name: String,
        id: Int,
    ): Boolean {
        val probe = "seen-${sha256Hex(name.toByteArray()).take(SEEN_HEX)}.e2e.test"
        val reply = checkNotNull(client.ask(DnsWire.query(probe, id))) { "the resolver did not answer" }
        return when (val rcode = reply[RCODE_BYTE].toInt() and RCODE_MASK) {
            0 -> true
            NXDOMAIN -> false
            else -> throw AssertionError("the resolver answered rcode $rcode to a seen- question")
        }
    }

    /**
     * Checks [host] and fails if Android's record gained a lookup of this app from then until the one made on purpose
     * after it: any line but that one's. Another part of the app may look a name up at that moment, so a check with one
     * more is tried again, at most [LOOKUP_TRIES] times: a checker that asks does it every time. Android writes a line
     * when a lookup ends, so one that ends later than the control's is not seen: the bound is `window_ms` in the log,
     * at least [LOOKUP_SETTLE_MS] after the check. Returns what was measured.
     */
    private fun checkedWithoutALookup(host: String): String {
        var extra = emptySet<String>()
        repeat(LOOKUP_TRIES) { attempt ->
            lookUpOnPurpose("before the check")
            val before = lookups()
            val done = runBlocking { graph.linkChecker.checkText("https://$host/x") }
            assertTrue("checked: $done", done is CheckResult.Done)
            val checked = SystemClock.elapsedRealtime()
            SystemClock.sleep(LOOKUP_SETTLE_MS)
            lookUpOnPurpose("after the check")
            val window = SystemClock.elapsedRealtime() - checked
            val added = DnsQueryLog.added(before, lookups())
            extra = added - DnsQueryLog.startingWith(ON_PURPOSE, added)
            if (extra.isEmpty()) return "tries=${attempt + 1} window_ms=$window"
        }
        throw AssertionError("lookups of the app during each of $LOOKUP_TRIES checks, the last: $extra")
    }

    /**
     * The control: a lookup of a made-up name, which must appear in the record; without it nothing is measured. Its
     * name starts with [ON_PURPOSE], as no checked one does, so a late line of another lookup is not taken for it.
     */
    private fun lookUpOnPurpose(moment: String) {
        val before = lookups()
        try {
            InetAddress.getByName("$ON_PURPOSE${unique()}")
        } catch (_: UnknownHostException) {
            // Made up: no address. What counts is that it was asked.
        }
        val what = "platform_lookups=unread: the record was read, without a lookup $moment"
        E2e.waitUntil(what, LOOKUP_WAIT_MS, diagnose = { "lines of the app: ${lookups()}" }) {
            DnsQueryLog.startingWith(ON_PURPOSE, DnsQueryLog.added(before, lookups())).isNotEmpty()
        }
    }

    /** The lines of this app in the record: it prints only with `querylog`, and `shell` may not find the service. */
    private fun lookups(): Set<String> {
        val dump = E2e.shellWithErrors("su 0 dumpsys dnsresolver querylog")
        val start = dump.lines().take(DUMP_LINES).joinToString("\n")
        val read = DnsQueryLog.HEADER in dump
        assertTrue("platform_lookups=unread: no record in `dumpsys dnsresolver querylog`:\n$start", read)
        return DnsQueryLog.linesOf(context.applicationInfo.uid, dump)
    }

    private fun holds(
        file: File,
        what: ByteArray,
    ): Boolean = holds(file.readBytes(), what)

    /** Read as Latin-1, a byte is a character, so the text search is a byte search. */
    private fun holds(
        bytes: ByteArray,
        what: ByteArray,
    ): Boolean = bytes.toString(Charsets.ISO_8859_1).contains(what.toString(Charsets.ISO_8859_1))

    private fun unique(): String = "unico${System.nanoTime()}.test"

    private fun passed(detail: String) {
        E2e.log("$TEST passed ${testName.methodName}: $detail${ui.note()} (API ${Build.VERSION.SDK_INT})")
    }

    internal companion object {
        const val TEST = "CheckEndToEndTest"
        const val LISTED = "https://phishing-ejemplo.test/acceso"
        const val CLEAN = "https://sitio-cualquiera.test/pagina"
        const val TEST_PACKAGE = "io.github.egt17baa.egtkorin.test"
        const val FOREIGN = "$TEST_PACKAGE/io.github.egt17baa.egtkorin.check.ForeignAppActivity"
        const val SHARE = "io.github.egt17baa.egtkorin/io.github.egt17baa.egtkorin.ui.files.ShareActivity"

        /** `core/crates/korin-core/tests/data/sms_golden.txt`, byte for byte (`scripts/test_data_files.py`). */
        const val SMS_GOLDEN =
            "{marca}\n" +
                "Incidencia en la entrega de su paquete por falta de datos. " +
                "Actualice para poder realizar el reenvio: https://corto.test/{parecido}-ejemplo\n"

        const val OWN_CHECKER = "own_checker"
        const val CLIENT_PORT = 42_100
        const val SEEN_HEX = 32
        const val RCODE_BYTE = 3
        const val RCODE_MASK = 0xF
        const val NXDOMAIN = 3
        const val LOOKUP_TRIES = 3

        /** How the names looked up on purpose start; [unique] ones start with another letter. */
        const val ON_PURPOSE = 'z'
        const val DUMP_LINES = 8
        const val LOOKUP_SETTLE_MS = 1_500L
        const val LOOKUP_WAIT_MS = 15_000L
        const val WRITES_MS = 3_000L
        const val MIN_LOG = 1_024
        const val KIB = 1_024L
        const val MARGIN = 32L * 1024 * 1024
        const val LISTS_FACTOR = 3
        const val LEFT_AFTER = 256L * 1024
        const val MIN_TOUCH_DP = 48
    }
}
