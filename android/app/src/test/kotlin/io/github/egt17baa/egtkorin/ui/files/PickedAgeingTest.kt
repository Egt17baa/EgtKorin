// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.Risk
import io.github.egt17baa.egtkorin.apps.RiskLevel
import io.github.egt17baa.egtkorin.apps.RiskReason
import io.github.egt17baa.egtkorin.files.AndroidDocumentCalls
import io.github.egt17baa.egtkorin.files.DocumentCalls
import io.github.egt17baa.egtkorin.files.FileHash
import io.github.egt17baa.egtkorin.files.FileScanEngine
import io.github.egt17baa.egtkorin.files.FileScanOutcome
import io.github.egt17baa.egtkorin.files.FileSource
import io.github.egt17baa.egtkorin.files.OpenedFile
import io.github.egt17baa.egtkorin.files.ParsedAnalysis
import io.github.egt17baa.egtkorin.files.PickedScans
import io.github.egt17baa.egtkorin.files.PipeProvider
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.files.StalkerwareFileAnswer
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.PickedResultRoute
import io.github.egt17baa.egtkorin.ui.theme.AuroraTheme
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

/**
 * A chosen or shared file ages with the hash list that its batch was compared with (Invariant 1): its complete «Sin
 * coincidencias» is «Análisis parcial» once that list is old, whatever way the file came in. A real batch, over the
 * real gate and a provider of the test; the clock is the test's.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "es-w400dp-h4000dp")
class PickedAgeingTest {
    @get:Rule
    val rule = createEmptyComposeRule()

    private val context = ApplicationProvider.getApplicationContext<Context>()

    @Volatile private var now = (LIST + 6 * DAY) * 1000
    private val installed = MutableStateFlow(HashSources(LIST, listOf("ESET")))

    /** What the installed list is read from. */
    private var source: Flow<HashSources> = installed

    /** Whether the installed list came out whole. */
    private val whole = MutableStateFlow(ListWhole.WHOLE)

    /** Runs while a file is analysed: a list installed in the middle of the batch. */
    @Volatile private var meanwhile: () -> Unit = {}

    /** How many times a file was analysed. */
    private val analysed = AtomicInteger()

    /** What the engine says of the file. */
    @Volatile private var shape: (FileScanOutcome) -> FileScanOutcome = { it }
    private val closing = mutableListOf<() -> Unit>()

    private val engine =
        object : FileScanEngine {
            override suspend fun open(source: FileSource.Path): OpenedFile = error("the gate opens, never the engine")

            override suspend fun hash(file: OpenedFile): FileHash {
                val size = FileInputStream(file.pfd.fileDescriptor).readBytes().size.toLong()
                return FileHash(true, "ab".repeat(32), size, null, false, 0, nameRuleRan = true)
            }

            override suspend fun analyze(
                file: OpenedFile,
                hash: FileHash,
            ): FileScanOutcome {
                analysed.incrementAndGet()
                meanwhile()
                val analysis = ParsedAnalysis("other", emptyList(), emptyList(), null, emptyList())
                return shape(FileScanOutcome(hash, analysis, null, emptyList(), null))
            }

            override suspend fun knownHashes(sha256s: List<String>): List<Boolean>? = null
        }

    /** Whether the provider says that the document can be deleted: then it can be moved. */
    @Volatile private var deletable = false

    /** The stalkerware list installed now. */
    private val spyApps = MutableStateFlow(HashSources())

    private val documents =
        object : DocumentCalls by AndroidDocumentCalls(context.contentResolver) {
            override fun deletes(
                uri: Uri,
                signal: CancellationSignal,
            ) = deletable
        }

    private fun scans() =
        PickedScans(
            engine = engine,
            gate = ProviderGate(documents, File(context.cacheDir, "picked")),
            hold = { _, _, _, _, _ -> error("never moved here") },
            markTold = {},
            isDocumentUri = { deletable },
        )

    @Before
    fun provider() {
        PipeProvider.content = "shared".toByteArray()
        PipeProvider.declared = null
        Robolectric.setupContentProvider(PipeProvider::class.java, "pipes")
    }

    @After
    fun tearDown() {
        closing.asReversed().forEach { it() }
        ShareActivity.overrides = null
    }

    /** [seconds] after the date of the list. */
    private fun at(seconds: Long) {
        now = (LIST + seconds) * 1000
    }

    private fun model(dispatcher: CoroutineDispatcher = Dispatchers.IO) =
        PickedResultViewModel(
            scans(),
            dispatcher,
            hashSources = source,
            clock = { now },
            hashListWhole = whole,
            stalkerwareSources = spyApps,
        ).also { closing += it::close }

    private fun PickedResultViewModel.pick(pump: () -> Unit = {}): PickedResultState {
        scan(listOf(Uri.parse("content://pipes/shared/1")))
        val deadline = System.currentTimeMillis() + WAIT_MS
        while (state.value.run { scanning || results.isEmpty() } && System.currentTimeMillis() < deadline) {
            pump()
            Thread.sleep(5)
        }
        assertEquals("the batch ended", 1, state.value.analysed)
        return state.value
    }

    /** One of the two ways in, with its batch done: its model, and its screen left and back in front. */
    private class Way(
        val vm: PickedResultViewModel,
        val screen: ActivityScenario<out ComponentActivity>,
        val to: (Lifecycle.State) -> Unit,
    )

    private fun chosen(): Way {
        val vm = model()
        vm.pick()
        val screen = ActivityScenario.launch(ComponentActivity::class.java)
        closing += screen::close
        screen.onActivity { it.setContent { AuroraTheme { PickedResultRoute(vm) {} } } }
        return Way(vm, screen) { screen.moveToState(it) }
    }

    private fun shared(): Way {
        ShareActivity.overrides =
            ShareActivity.Overrides(
                { scans() },
                { it.authority == "pipes" },
                { now },
                { source },
                { whole },
                { spyApps },
            )
        val send =
            Intent(context, ShareActivity::class.java)
                .setAction(Intent.ACTION_SEND)
                .setType("*/*")
                .putExtra(Intent.EXTRA_STREAM, Uri.parse("content://pipes/shared/1"))
        val screen = ActivityScenario.launch<ShareActivity>(send)
        closing += screen::close
        lateinit var vm: PickedResultViewModel
        screen.onActivity { vm = ViewModelProvider(it)[PickedResultViewModel::class.java] }
        rule.waitUntil(WAIT_MS) { vm.state.value.analysed == 1 }
        return Way(vm, screen) { screen.moveToState(it) }
    }

    private val ways = listOf(::chosen, ::shared)

    private fun count(text: String) = rule.onAllNodesWithText(text).fetchSemanticsNodes().size

    private fun count(id: Int) = count(context.getString(id))

    private val dated get() = context.getString(R.string.files_detail_list, Formats.date(LIST))

    private fun assertClean() {
        rule.waitForIdle()
        assertEquals(1, count(R.string.files_verdict_no_match))
        assertEquals(1, count(R.string.files_no_match_note))
        assertEquals(0, count(R.string.files_verdict_partial))
        assertEquals(0, count(R.string.check_lists_old))
    }

    private fun assertOld() {
        rule.waitForIdle()
        assertEquals(0, count(R.string.files_verdict_no_match))
        assertEquals(0, count(R.string.files_no_match_note))
        assertEquals(1, count(R.string.files_verdict_partial))
        assertEquals(1, count(R.string.check_lists_old))
    }

    private fun way(
        n: Int,
        block: (Way) -> Unit,
    ) {
        block(ways[n]())
    }

    // --- the screens, by both ways in ---------------------------------------------------------------------------

    @Test
    fun a_chosen_file_with_a_list_of_8_days_is_partial_at_once() = oldAtOnce(0)

    @Test
    fun a_shared_file_with_a_list_of_8_days_is_partial_at_once() = oldAtOnce(1)

    private fun oldAtOnce(n: Int) {
        at(8 * DAY)
        way(n) {
            assertOld()
            assertEquals("the date of the list is said", 1, count(dated))
        }
    }

    @Test
    fun a_chosen_file_ages_when_its_screen_comes_back() = comesBack(0)

    @Test
    fun a_shared_file_ages_when_its_screen_comes_back() = comesBack(1)

    /** And the clock that goes back takes no doubt away. */
    private fun comesBack(n: Int) =
        way(n) { way ->
            assertClean()
            assertEquals(1, count(dated))
            way.to(Lifecycle.State.CREATED)
            at(7 * DAY + 1)
            way.to(Lifecycle.State.RESUMED)
            assertOld()
            way.to(Lifecycle.State.CREATED)
            at(DAY)
            way.to(Lifecycle.State.RESUMED)
            assertOld()
        }

    @Test
    fun a_list_installed_in_the_middle_leaves_no_date_and_the_older_one_judges() {
        meanwhile = { installed.value = HashSources(LIST + 7 * DAY) }
        at(7 * DAY + 1)
        way(0) {
            assertOld()
            assertEquals(0, count(dated))
            assertEquals(0, count(context.getString(R.string.files_detail_list, Formats.date(LIST + 7 * DAY))))
        }
    }

    /** With no list, the file says so with its own text, as always: neither the line of old lists nor a date. */
    @Test
    fun with_no_list_the_text_of_the_missing_list_stands_alone() {
        installed.value = HashSources()
        shape = { it.copy(hash = it.hash.copy(hashesLoaded = false)) }
        way(0) {
            rule.waitForIdle()
            assertEquals(1, count(R.string.files_verdict_partial))
            assertEquals(1, count("• " + context.getString(R.string.files_issue_no_hash_list)))
            assertEquals(0, count(R.string.check_lists_old))
            assertEquals(0, count(dated))
        }
    }

    // --- whether the list came out whole ---

    private fun assertWholeness(
        incomplete: Int,
        notKnown: Int,
    ) {
        rule.waitForIdle()
        assertEquals("incomplete", incomplete, count(R.string.hash_list_incomplete))
        assertEquals("not known", notKnown, count(R.string.hash_list_not_known))
    }

    @Test
    fun a_chosen_file_says_that_the_list_came_out_incomplete() = saysWholeness(0)

    @Test
    fun a_shared_file_says_that_the_list_came_out_incomplete() = saysWholeness(1)

    private fun saysWholeness(n: Int) {
        whole.value = ListWhole.INCOMPLETE
        way(n) {
            assertWholeness(incomplete = 1, notKnown = 0)
            // Of the list it was compared with, whatever is installed later.
            whole.value = ListWhole.WHOLE
            installed.value = HashSources(LIST + DAY)
            assertWholeness(incomplete = 1, notKnown = 0)
        }
    }

    @Test
    fun a_whole_list_says_nothing_of_it() = way(0) { assertWholeness(0, 0) }

    @Test
    fun a_list_not_known_to_be_whole_is_said() {
        whole.value = ListWhole.NOT_KNOWN
        way(1) { assertWholeness(incomplete = 0, notKnown = 1) }
    }

    @Test
    fun a_list_installed_in_the_middle_leaves_it_not_known() {
        meanwhile = { installed.value = HashSources(LIST + DAY) }
        way(0) { assertWholeness(incomplete = 0, notKnown = 1) }
    }

    /** At once, not when the batch ends: files compared with either list are on the screen by then. */
    @Test
    fun another_list_while_the_batch_runs_leaves_it_not_known_already() {
        val began =
            PickedResultState(
                scanning = true,
                hashKnown = HashSources(LIST),
                batchListAt = LIST,
                batchListWhole = ListWhole.INCOMPLETE,
            )
        assertEquals(ListWhole.INCOMPLETE, began.listWhole)
        val later = began.copy(hashKnown = HashSources(LIST + DAY))
        assertEquals(ListWhole.NOT_KNOWN, later.listWhole)
        assertEquals("over: it is of its own list", ListWhole.INCOMPLETE, later.copy(scanning = false).listWhole)
    }

    @Test
    fun the_same_list_said_another_way_in_the_middle_is_not_known_either() {
        meanwhile = { whole.value = ListWhole.INCOMPLETE }
        way(1) { assertWholeness(incomplete = 0, notKnown = 1) }
    }

    @Test
    fun a_file_not_compared_or_known_malware_does_not_speak_of_it() {
        whole.value = ListWhole.INCOMPLETE
        shape = { it.copy(hash = it.hash.copy(hashesLoaded = false)) }
        way(0) { assertWholeness(0, 0) }
        shape = { it.copy(hash = it.hash.copy(known = true)) }
        way(1) { assertWholeness(0, 0) }
    }

    /** An APK keeps its level and its reasons: its rules saw it whole. */
    @Test
    fun an_apk_with_an_old_list_keeps_its_level_and_its_reasons() {
        shape = { it.copy(apkRisk = Risk(RiskLevel.LOW, null, listOf(RiskReason.OVERLAY))) }
        at(8 * DAY)
        way(0) {
            assertOld()
            assertEquals(0, count(R.string.files_no_match_apk_note))
            val level = context.getString(R.string.apps_risk_low)
            assertEquals(1, count(context.getString(R.string.files_detail_apk_title, level)))
        }
    }

    // --- the stalkerware list ---

    private fun listed() {
        spyApps.value = HashSources(LIST, listOf("Uno"))
        shape = { it.copy(stalkerware = StalkerwareFileAnswer(LIST, own = true, entries = emptyList(), whole = true)) }
    }

    @Test
    fun a_chosen_file_names_the_sources_of_the_list_installed_now() = namesTheSources(0)

    @Test
    fun a_shared_file_names_the_sources_of_the_list_installed_now() = namesTheSources(1)

    private fun namesTheSources(n: Int) {
        listed()
        val source = context.getString(R.string.files_listed_source, "Uno")
        val named = { rule.onAllNodesWithText(source, substring = true).fetchSemanticsNodes().size }
        way(n) {
            // For real: the model reads the list on its own thread.
            rule.waitUntil("named", WAIT_MS) { named() == 1 }
            spyApps.value = HashSources(LIST + DAY, listOf("Uno"))
            rule.waitUntil("of another list", WAIT_MS) { named() == 0 }
        }
    }

    /** From the warning of a shared file, and back to its result by either way. */
    @Test
    fun a_shared_file_leads_to_who_to_call_and_back() {
        listed()
        deletable = true
        val screen = shared().screen
        val contacts = context.getString(R.string.contacts_title)
        repeat(2) { time ->
            rule.onNodeWithText(context.getString(R.string.files_alert_quarantine)).performClick()
            rule.mainClock.advanceTimeBy(READ_MS)
            rule.onNodeWithText(context.getString(R.string.contacts_see)).performClick()
            rule.waitForIdle()
            assertEquals(1, count(contacts))
            assertEquals("the result is not under it", 0, count(R.string.files_alert_quarantine))
            if (time == 0) {
                rule.onNodeWithText("‹ Atrás").performClick()
            } else {
                screen.onActivity { it.onBackPressedDispatcher.onBackPressed() }
            }
            rule.waitForIdle()
            assertEquals(0, count(contacts))
            assertEquals("its result again", 1, count(R.string.files_alert_quarantine))
        }
    }

    /** From its card, when EgtKorin cannot move it: the same result comes back, not analysed again. */
    @Test
    fun a_shared_file_that_cannot_be_moved_leads_to_who_to_call_and_back() {
        listed()
        val way = shared()
        val result = way.vm.state.value.results
        val contacts = context.getString(R.string.contacts_title)
        for (back in listOf("‹ Atrás", null)) {
            rule.onNodeWithText(context.getString(R.string.contacts_see)).performClick()
            rule.waitForIdle()
            assertEquals(1, count(contacts))
            assertEquals("the result is not under it", 0, count(R.string.files_picked_safety_notice))
            if (back != null) {
                rule.onNodeWithText(back).performClick()
            } else {
                way.screen.onActivity { it.onBackPressedDispatcher.onBackPressed() }
            }
            rule.waitForIdle()
            assertEquals(0, count(contacts))
            assertEquals("its result again", 1, count(R.string.files_picked_safety_notice))
        }
        assertEquals(result, way.vm.state.value.results)
        assertEquals(1, analysed.get())
    }

    /** Whether the window that shows [id] is kept for the services that are accessibility tools. */
    private fun forToolsOnly(id: Int): Boolean {
        val node = rule.onNodeWithText(context.getString(id)).fetchSemanticsNode()
        return (node.root as ViewRootForTest).view.isAccessibilityDataSensitive
    }

    /** It may say that a file is in the list of spy apps: as in the app, and over each way through it. */
    @Test
    fun a_shared_file_is_kept_for_accessibility_tools_with_its_warning_and_after_the_contacts() {
        listed()
        deletable = true
        shared()
        repeat(2) { time ->
            assertTrue("the result, $time", forToolsOnly(R.string.files_alert_quarantine))
            rule.onNodeWithText(context.getString(R.string.files_alert_quarantine)).performClick()
            assertTrue("the warning, $time", forToolsOnly(R.string.files_safety_keep))
            rule.mainClock.advanceTimeBy(READ_MS)
            rule.onNodeWithText(context.getString(R.string.contacts_see)).performClick()
            assertTrue("who to call, $time", forToolsOnly(R.string.contacts_title))
            rule.onNodeWithText("‹ Atrás").performClick()
        }
        assertTrue("come back to", forToolsOnly(R.string.files_alert_quarantine))
    }

    /** Whatever is said of the file: being kept only for some would say which. */
    @Test
    fun a_shared_file_of_no_list_is_kept_for_accessibility_tools_too() {
        shared()
        assertTrue(forToolsOnly(R.string.files_verdict_no_match))
    }

    // --- the model ----------------------------------------------------------------------------------------------

    @Test
    fun a_batch_ages_by_the_minute_while_its_screen_is_visible() =
        runTest {
            val vm = model(StandardTestDispatcher(testScheduler))
            try {
                vm.pick { testScheduler.runCurrent() }
                vm.visible(true)
                at(7 * DAY)
                testScheduler.advanceTimeBy(MINUTE_MS + 1)
                assertFalse("exactly 7 days", vm.state.value.listsOld)
                at(7 * DAY + 1)
                testScheduler.advanceTimeBy(MINUTE_MS - 2)
                assertFalse(vm.state.value.listsOld)
                testScheduler.advanceTimeBy(2)
                assertTrue(vm.state.value.listsOld)
                at(DAY)
                testScheduler.advanceTimeBy(2 * MINUTE_MS)
                assertTrue("a clock that goes back", vm.state.value.listsOld)
            } finally {
                vm.close()
            }
        }

    @Test
    fun hidden_the_clock_is_not_asked() =
        runTest {
            val vm = model(StandardTestDispatcher(testScheduler))
            try {
                vm.pick { testScheduler.runCurrent() }
                vm.visible(true)
                vm.visible(false)
                at(8 * DAY)
                testScheduler.advanceTimeBy(5 * MINUTE_MS)
                assertFalse(vm.state.value.listsOld)
            } finally {
                vm.close()
            }
        }

    @Test
    fun a_new_batch_with_a_new_list_is_judged_by_its_own() {
        val vm = model()
        at(8 * DAY)
        assertTrue(vm.pick().listsOld)
        installed.value = HashSources(LIST + 8 * DAY)
        val fresh = vm.pick()
        assertFalse(fresh.listsOld)
        assertEquals(LIST + 8 * DAY, fresh.listShownAt)
    }

    /** A list more than 48 h ahead of the clock has no age that can be known. */
    @Test
    fun a_list_dated_after_the_clock_is_old() {
        val vm = model()
        at(-2 * DAY)
        assertFalse(vm.pick().listsOld)
        at(-2 * DAY - 1)
        assertTrue(vm.pick().listsOld)
    }

    /** There was a list, and its date could not be read, at the beginning or never: old, and no date is named. */
    @Test
    fun a_list_whose_date_was_not_read_is_old() {
        source = flow { throw IOException("the manifest") }
        model().pick().let {
            assertTrue(it.listsOld)
            assertNull(it.listShownAt)
        }
        var reads = 0
        // The first read is of the sources shown, or of the batch's beginning: both fail.
        source =
            flow {
                if (++reads <= 2) throw IOException("the manifest")
                emit(installed.value)
            }
        model().pick().let {
            assertTrue(it.listsOld)
            assertNull(it.listShownAt)
        }
    }

    private companion object {
        const val READ_MS = 1_000L
        const val DAY = 24L * 60 * 60

        /** 2026-12-01T00:00:00Z. */
        const val LIST = 1_796_083_200L
        const val MINUTE_MS = 60_000L
        const val WAIT_MS = 20_000L
    }
}
