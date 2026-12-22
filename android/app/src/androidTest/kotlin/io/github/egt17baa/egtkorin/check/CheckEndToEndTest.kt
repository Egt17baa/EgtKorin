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
import io.github.egt17baa.egtkorin.EgtKorinApplication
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
            assertTrue("the list's sentence", ui.string(R.string.check_signal_list_phishing) in texts)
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
            val out =
                E2e.shellWithErrors(
                    "am start -W -a android.intent.action.SEND -t text/plain " +
                        "--es android.intent.extra.TEXT $LISTED -n $SHARE",
                )
            assertFalse("the share did not start: $out", "Error" in out)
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
     * No DNS query for what is checked. With an engine of the filter forwarding to the test resolver
     * (`scripts/e2e_dns_stub.py`), the resolver never saw a unique name after its check, and it does see another one
     * asked through the filter (the control). The app's own lookups do not go to that resolver (the app is outside its
     * VPN), so Android's record of them (`dumpsys dnsresolver`, by uid) is read too where the image lets the shell: a
     * lookup made on purpose appears there, and the check adds none.
     */
    @Test
    fun checker_makes_no_dns_query() {
        val stub = E2e.stubResolver()
        ui.flow("the app in front") { ui.openChecker() }
        E2e.requireStubReachable(stub)
        val checked = unique()
        val control = unique()
        val platform: String
        FakeTun().use { tun ->
            val handle = startEngine(tun, stubInputs(stub))
            try {
                val client = DnsClient(tun, CLIENT_PORT)
                assertNotNull("the control answered", client.ask(DnsWire.query(control, id = 1)))
                assertTrue("the resolver keeps the names it is asked", stubSaw(client, control, id = 2))
                platform = lookupsByTheApp(checked)
                assertFalse("the checked name reached the resolver", stubSaw(client, checked, id = 3))
            } finally {
                KorinNative.nativeFilterStop(handle)
            }
        }
        passed("the test resolver saw the control and not the checked name; platform_lookups=$platform")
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
            assertTrue("the link was checked", texts.any { host in it })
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
            assertTrue("heading, detail and reason on screen: $answer", answer.none { it < 0 })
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
     * control of the reading. A «yes» goes to the director; it is not decided or fixed here.
     */
    @Test
    fun recents_thumbnail_after_an_entry() {
        val looks = LinkedHashMap<String, RecentsThumbnail.Look>()
        startForeign(LISTED, share = false)
        looks["control_other_app"] = lookAt("ForeignAppActivity")
        ui.flow("the entry of a selected text") {
            processText(LISTED)
            ui.awaitAnswer()
        }
        looks["process_text"] = lookAt(ProcessTextActivity::class.java.simpleName)
        ui.flow("the entry of a share") {
            startForeign(LISTED, share = true)
            ui.awaitAnswer()
        }
        looks["share"] = lookAt(ShareActivity::class.java.simpleName)
        looks.forEach { (case, look) -> E2e.log("recents_thumbnail case=$case $look sdk=${Build.VERSION.SDK_INT}") }
        passed("measured ${looks.keys}")
    }

    // ---- steps ----

    private fun lookAt(activity: String): RecentsThumbnail.Look {
        val task = RecentsThumbnail.taskOf(activity)
        return RecentsThumbnail.take(task, textPlaces(ui))
    }

    private fun assertNamedControls() {
        val minimum = MIN_TOUCH_DP * context.resources.displayMetrics.density - 1
        val screen = ui.nodes()
        val whole = screen.first().bounds
        for (control in screen.filter { it.info.isClickable && !it.info.isEditable }) {
            val names = listOfNotNull(control.text, control.description) + childTexts(control.info)
            assertTrue("a control without a name at ${control.bounds}", names.any { it.isNotBlank() })
            // One cut by the window's edge shows less than its size.
            val cut = control.bounds.bottom >= whole.bottom || control.bounds.top <= whole.top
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

    /** «Another app» with [text] in its field (`ForeignAppActivity`, in its own task); it [share]s it by itself. */
    private fun startForeign(
        text: String,
        share: Boolean,
    ) {
        E2e.wakeAndUnlock()
        val target = if (share) " --es ${ForeignAppActivity.EXTRA_SHARE_TO} $SHARE" else ""
        val out =
            E2e.shellWithErrors(
                "am start -W --activity-clear-task --activity-new-task " +
                    "--es ${ForeignAppActivity.EXTRA_TEXT} $text$target -n $FOREIGN",
            )
        assertFalse("the other app did not start: $out", "Error" in out)
        if (!share) ui.find("the other app's text") { it.info.isEditable && it.text == text }
    }

    private fun processText(text: String) {
        startForeign(text, share = false)
        val field = ui.find("the other app's field") { it.info.isEditable }
        field.info.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
        val all = Bundle()
        all.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, 0)
        all.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, text.length)
        assertTrue("selected", field.info.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, all))
        val label = ui.string(R.string.check_process_text_label)
        var offered = emptyList<String>()
        E2e.waitUntil("«$label» for the selection", CheckUi.STEP_MS, diagnose = { "offered: $offered" }) {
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
     * Checks [host] and counts the lookups Android logged for this app meanwhile; `unread` where a lookup made on
     * purpose does not appear (the image does not show them). Another part of the app may look a name up at that
     * moment, so a check with one more is tried again; every try with one is a failure.
     */
    private fun lookupsByTheApp(host: String): String {
        val before = loggedLookups()
        try {
            InetAddress.getByName(unique())
        } catch (_: UnknownHostException) {
            // Made up: no address. What counts is that it was asked.
        }
        val readable = loggedLookups() > before
        var extra = 0
        repeat(LOOKUP_TRIES) {
            val start = loggedLookups()
            val done = runBlocking { graph.linkChecker.checkText("https://$host/x") }
            assertTrue("checked: $done", done is CheckResult.Done)
            extra = loggedLookups() - start
            if (extra == 0) return if (readable) "0" else "unread"
        }
        throw AssertionError("$extra lookups of the app during each of $LOOKUP_TRIES checks")
    }

    private fun loggedLookups(): Int {
        val mine = Regex("\\buid=${context.applicationInfo.uid}\\b")
        return E2e.shell("dumpsys dnsresolver").lineSequence().count { "hostname=" in it && mine.containsMatchIn(it) }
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

        const val CLIENT_PORT = 42_100
        const val SEEN_HEX = 32
        const val RCODE_BYTE = 3
        const val RCODE_MASK = 0xF
        const val NXDOMAIN = 3
        const val LOOKUP_TRIES = 3
        const val WRITES_MS = 3_000L
        const val MIN_LOG = 1_024
        const val KIB = 1_024L
        const val MARGIN = 32L * 1024 * 1024
        const val LISTS_FACTOR = 3
        const val LEFT_AFTER = 256L * 1024
        const val MIN_TOUCH_DP = 48

        /** Where the checked text and the result are on screen now, whatever the window. */
        fun textPlaces(ui: CheckUi): List<Rect> =
            ui
                .nodes()
                .filter { !it.text.isNullOrBlank() && it.bounds.height() > 0 }
                .map { it.bounds }
    }
}
