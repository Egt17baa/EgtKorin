// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.NoFilterNative
import io.github.egt17baa.egtkorin.filter.DefaultNetwork
import io.github.egt17baa.egtkorin.filter.EngineConfig
import io.github.egt17baa.egtkorin.filter.FilterInputs
import io.github.egt17baa.egtkorin.filter.UserException
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.ListsAge
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog
import java.io.File
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Plan 5c Task 20: one native checker context per check, with the lists, allowlist and assets of that moment, always
 * closed; nothing of the text reaches a log; the report is read by [CheckReportParser] (Invariant 1).
 * Robolectric only for [ShadowLog].
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class LinkCheckerTest {
    /** A native double that records every call and answers with [report] (or [onCheck]). */
    private class FakeCheckNative(
        var report: String = NO_MATCH_REPORT,
        val available: Boolean = true,
    ) : NoFilterNative() {
        val configs: MutableList<String> = Collections.synchronizedList(mutableListOf())
        val closed: MutableList<Long> = Collections.synchronizedList(mutableListOf())
        val texts: MutableList<String> = Collections.synchronizedList(mutableListOf())
        var onCheck: (() -> Unit)? = null
        private var next = 0L

        override fun isEngineAvailable(): Boolean = available

        override fun nativeVerifyManifest(
            publicKeysHex: Array<String>,
            sig: ByteArray,
            manifest: ByteArray,
        ): String = throw UnsupportedOperationException()

        override fun nativeCheckListFile(
            sha256Hex: String,
            size: Long,
            bytes: ByteArray,
        ): Unit = throw UnsupportedOperationException()

        @Synchronized
        override fun nativeCheckOpen(configJson: String): Long {
            configs += configJson
            return ++next
        }

        override fun nativeCheckText(
            check: Long,
            text: String,
            budgetMs: Long,
        ): String {
            assertEquals(CHECK_BUDGET_MS, budgetMs)
            texts += text
            onCheck?.invoke()
            return report
        }

        override fun nativeCheckQr(
            check: Long,
            payload: String,
            budgetMs: Long,
        ): String = nativeCheckText(check, payload, budgetMs)

        override fun nativeCheckClose(check: Long) {
            closed += check
        }
    }

    /** Assets as plain texts; null is a missing asset. */
    private class FakeAssets(
        var neverBlock: String? = "dns.quad9.net\n# comment\nConnectivityCheck.Gstatic.com\n",
        var brands: String? = """{"brands":[]}""",
        var params: String? = "utm_*\n",
    ) : CheckerAssets {
        override fun neverBlock(): String? = neverBlock

        override fun brands(): String? = brands

        override fun params(): String? = params
    }

    private val nowMs = 1_800_000_000_000L
    private val genAt = nowMs / 1000 - 3600

    @Suppress("LongParameterList") // Named defaults: each test sets only what it is about.
    private fun lists(
        kinds: Collection<String> = ALL_KINDS,
        generatedAtUnix: Long = genAt,
        dir: String = "/data/lists/gen-1",
        named: Set<String>? = null,
        withheld: Set<String>? = null,
        incomplete: Set<String>? = emptySet(),
    ) = ActiveLists(
        generatedAtUnix,
        kinds.associateWith { File("$dir/$it.kfl") },
        named,
        withheld,
        incomplete = incomplete,
    )

    private fun checker(
        native: FakeCheckNative = FakeCheckNative(),
        active: () -> ActiveLists? = { lists() },
        allowed: List<UserException> = emptyList(),
        assets: CheckerAssets = FakeAssets(),
        waitMs: Long = CHECK_WAIT_MS,
    ) = LinkChecker(
        native = native,
        lists = active,
        allowed = { allowed },
        assets = assets,
        clock = { nowMs },
        waitMs = waitMs,
    )

    @Suppress("UNCHECKED_CAST")
    private fun config(json: String) = MiniJson.parse(json) as Map<String, Any?>

    @Suppress("UNCHECKED_CAST")
    private fun paths(cfg: Map<String, Any?>) = cfg["lists"] as Map<String, Any?>

    private fun listPaths(json: String) = paths(config(json))

    private fun outcome(result: CheckResult): CheckOutcome = (result as CheckResult.Done).outcome

    // --- each check opens its own context, with the data of that moment ----------------------------------------

    @Test
    fun one_context_per_check_and_always_closed() {
        val native = FakeCheckNative()
        val checker = checker(native)
        runBlocking {
            checker.checkText("mira https://x.test/a")
            checker.checkQr("https://x.test/b")
        }
        assertEquals(2, native.configs.size)
        assertEquals(listOf(1L, 2L), native.closed)
        assertEquals(listOf("mira https://x.test/a", "https://x.test/b"), native.texts)
    }

    @Test
    fun config_sends_every_list_path_and_the_assets() {
        val native = FakeCheckNative()
        runBlocking { checker(native).checkText("x.test") }
        val cfg = config(native.configs.single())
        assertEquals(setOf("lists", "brands", "params", "allow", "never_block"), cfg.keys)
        val paths = listPaths(native.configs.single())
        assertEquals(setOf("phishing", "malware", "shorteners", "hosting", "psl"), paths.keys)
        for (kind in paths.keys) assertEquals("/data/lists/gen-1/$kind.kfl", paths[kind])
        assertEquals("""{"brands":[]}""", cfg["brands"])
        assertEquals("utm_*\n", cfg["params"])
        assertEquals(listOf("dns.quad9.net", "connectivitycheck.gstatic.com"), cfg["never_block"])
    }

    @Test
    fun lists_changed_between_checks_are_used() {
        val native = FakeCheckNative()
        var active = lists(dir = "/data/lists/gen-1")
        val checker = checker(native, active = { active })
        runBlocking {
            checker.checkText("x.test")
            active = lists(dir = "/data/lists/gen-2")
            checker.checkText("x.test")
        }
        assertEquals("/data/lists/gen-1/phishing.kfl", listPaths(native.configs[0])["phishing"])
        assertEquals("/data/lists/gen-2/phishing.kfl", listPaths(native.configs[1])["phishing"])
    }

    @Test
    fun missing_assets_are_sent_as_null() {
        val native = FakeCheckNative()
        val assets = FakeAssets(neverBlock = null, brands = null, params = null)
        runBlocking { checker(native, assets = assets).checkText("x") }
        val cfg = config(native.configs.single())
        assertNull(cfg["brands"])
        assertNull(cfg["params"])
        assertEquals(emptyList<String>(), cfg["never_block"])
    }

    @Test
    fun allow_is_the_user_part_of_the_filter_allow_list() {
        // Review of Task 10, concern 8: exactly the user entries EngineConfig.allow() sends, in content and order.
        val assets = FakeAssets(neverBlock = "dns.quad9.net\nshared.test\n")
        val allowed =
            listOf(
                UserException("b.test", setOf(FilterCategory.PHISHING)),
                UserException("shared.test"), // never-block's entry wins: not a user entry
                UserException("none.test", emptySet()), // grants nothing: not sent
                UserException("a.test"),
            )
        val native = FakeCheckNative()
        runBlocking { checker(native, allowed = allowed, assets = assets).checkText("x") }
        val neverBlock = EngineConfig.parseNeverBlock(assets.neverBlock!!)
        val inputs = FilterInputs(Settings(), allowed, null, DefaultNetwork(), neverBlock)
        val users = EngineConfig.allow(inputs).drop(EngineConfig.reserved(neverBlock).size)
        val expected = users.map { mapOf("domain" to it.domain, "categories" to it.categories) }
        assertEquals(expected, config(native.configs.single())["allow"])
        assertEquals(listOf("b.test", "a.test"), users.map { it.domain })
    }

    // --- Review point 3: a snapshot without the caution kinds is never «Sin coincidencias» ----------------------

    @Test
    fun snapshot_without_caution_kinds_is_never_no_match() {
        // An engine that (wrongly) said «nomatch» is not believed: the app knows which lists it did not send.
        val native = FakeCheckNative(NO_MATCH_REPORT)
        val snapshot = lists(listOf("phishing", "malware"))
        val result = runBlocking { checker(native, active = { snapshot }).checkText("x.test") }
        val paths = listPaths(native.configs.single())
        for (kind in listOf("shorteners", "hosting", "psl")) assertNull(kind, paths[kind])
        val outcome = outcome(result)
        assertEquals(CheckLevel.UNCHECKED, outcome.level)
        assertFalse(outcome.complete)
        for (kind in listOf("shorteners", "hosting", "psl")) assertTrue(kind, "list_missing:$kind" in outcome.issues)
        assertNotEquals(CheckHeading.NO_MATCH, outcome.headingOf(outcome.links.single()))
    }

    @Test
    fun no_lists_at_all_is_never_no_match_nor_nothing_found() {
        val nothing = FakeCheckNative(EMPTY_REPORT)
        val result = runBlocking { checker(nothing, active = { null }).checkText("hola") }
        assertEquals(CheckLevel.UNCHECKED, outcome(result).level)
        assertTrue("list_missing:phishing" in outcome(result).issues)
    }

    @Test
    fun missing_brands_asset_is_never_no_match() {
        val result = runBlocking { checker(assets = FakeAssets(brands = null)).checkText("x.test") }
        assertEquals(CheckLevel.UNCHECKED, outcome(result).level)
        assertTrue("list_missing:brands" in outcome(result).issues)
    }

    // --- lists that came out incomplete, or not known to be whole ------------------------------------------------

    @Test
    fun incomplete_list_is_partial_never_no_match() {
        for (kind in CheckConfig.KINDS) {
            val native = FakeCheckNative()
            val marked = lists(incomplete = setOf(kind, "ads", "hashes"))
            val outcome = outcome(runBlocking { checker(native, active = { marked }).checkText("x.test") })
            assertEquals(kind, listOf("list_incomplete:$kind"), outcome.issues)
            assertFalse(outcome.complete)
            assertEquals(CheckHeading.UNCHECKED, outcome.heading())
            val opened = listPaths(native.configs.single())
            assertEquals("it is checked all the same", "/data/lists/gen-1/$kind.kfl", opened[kind])
        }
    }

    @Test
    fun lists_not_known_to_be_whole_are_partial_never_no_match() {
        val outcome = outcome(runBlocking { checker(active = { lists(incomplete = null) }).checkText("x.test") })
        assertEquals(listOf(CheckReportParser.LISTS_NOT_KNOWN), outcome.issues)
        assertFalse(outcome.complete)
        assertEquals(CheckHeading.UNCHECKED, outcome.heading())
        val known = outcome(runBlocking { checker(active = { lists() }).checkText("x.test") })
        assertEquals("the same check, but for that", CheckHeading.NO_MATCH, known.heading())
        // With no list at all, that is what is said.
        val none = outcome(runBlocking { checker(active = { null }).checkText("x.test") })
        assertFalse(CheckReportParser.LISTS_NOT_KNOWN in none.issues)
    }

    /** Its previous copy is not the list the mark is about: the kind is missing, and that is what is said. */
    @Test
    fun a_withheld_kind_is_missing_not_incomplete() {
        val kept = mapOf("malware" to File("/data/lists/gen-1/malware.kfl"))
        val marked =
            lists(ALL_KINDS - "malware", withheld = setOf("malware"), incomplete = setOf("malware"))
                .copy(kept = kept, keptAt = mapOf("malware" to genAt))
        val outcome = outcome(runBlocking { checker(active = { marked }).checkText("x.test") })
        assertEquals(listOf("list_missing:malware"), outcome.issues)
        assertEquals(setOf("malware"), outcome.kept)
    }

    @Test
    fun a_match_in_an_incomplete_list_is_still_danger() {
        val marked = lists(incomplete = setOf("phishing"))
        val danger = NO_MATCH_REPORT.replace(""""level":"nomatch"""", """"level":"danger"""")
        val result = runBlocking { checker(FakeCheckNative(danger), active = { marked }).checkText("x.test") }
        assertEquals(CheckHeading.DANGER, outcome(result).heading())
        assertTrue("list_incomplete:phishing" in outcome(result).issues)
    }

    // --- lists age, read at the end of the check ----------------------------------------------------------------

    @Test
    fun clock_skewed_lists_are_not_current() {
        val future = nowMs / 1000 + 3 * 24 * 3600
        val result = runBlocking { checker(active = { lists(generatedAtUnix = future) }).checkText("x.test") }
        assertEquals(CheckLevel.UNCHECKED, outcome(result).level)
        assertTrue("lists_old" in outcome(result).issues)
    }

    @Test
    fun stale_lists_turn_no_match_into_unchecked() {
        val old = nowMs / 1000 - 8 * 24 * 3600
        val result = runBlocking { checker(active = { lists(generatedAtUnix = old) }).checkText("x.test") }
        assertEquals(CheckLevel.UNCHECKED, outcome(result).level)
        assertTrue("lists_old" in outcome(result).issues)
    }

    /** A list of an earlier publication is as old as itself, in the middle of lists of today. */
    @Test
    fun one_old_list_among_new_ones_turns_no_match_into_unchecked() {
        val old = nowMs / 1000 - 8 * 24 * 3600
        for (kind in CheckConfig.KINDS) {
            val mixed = lists().copy(carriedAt = mapOf(kind to old))
            val outcome = outcome(runBlocking { checker(active = { mixed }).checkText("x.test") })
            assertEquals(kind, CheckLevel.UNCHECKED, outcome.level)
            assertTrue(kind, "lists_old" in outcome.issues)
        }
        val ofOthers = lists(ALL_KINDS + "ads").copy(carriedAt = mapOf("ads" to old))
        val outcome = outcome(runBlocking { checker(active = { ofOthers }).checkText("x.test") })
        assertEquals("a list the check does not read", CheckLevel.NO_MATCH, outcome.level)
    }

    @Test
    fun current_complete_lists_give_no_match() {
        val result = runBlocking { checker().checkText("x.test") }
        assertEquals(CheckLevel.NO_MATCH, outcome(result).level)
        assertTrue(outcome(result).complete)
    }

    // --- §11 bis.3: the checker works with the filter's categories switched off ---------------------------------

    @Test
    fun works_with_antiphishing_switched_off() {
        // The checker is built without the filter's settings: the user's choice of categories (or a filter that is
        // off) never takes a list out of a check. A user exception granted for phishing is still only a note.
        val native = FakeCheckNative()
        val allowed = listOf(UserException("x.test", setOf(FilterCategory.PHISHING)))
        val result = runBlocking { checker(native, allowed = allowed).checkText("x.test") }
        assertEquals("/data/lists/gen-1/phishing.kfl", listPaths(native.configs.single())["phishing"])
        assertEquals(CheckLevel.NO_MATCH, outcome(result).level)
    }

    // --- refusals -----------------------------------------------------------------------------------------------

    @Test
    fun over_65536_bytes_is_refused_before_native() {
        val native = FakeCheckNative()
        val checker = checker(native)
        runBlocking {
            assertEquals(CheckResult.Refused(Refusal.TOO_LONG), checker.checkText("a".repeat(65_537)))
            assertEquals(CheckResult.Refused(Refusal.TOO_LONG), checker.checkText("€".repeat(21_846))) // 65 538 bytes
            assertEquals(CheckResult.Refused(Refusal.TOO_LONG), checker.checkQr("a".repeat(4_097)))
            assertTrue(native.configs.isEmpty())
            assertTrue(checker.checkText("a".repeat(65_536)) is CheckResult.Done)
            assertTrue(checker.checkQr("€".repeat(1_365)) is CheckResult.Done) // 4 095 bytes
        }
        assertEquals(2, native.configs.size)
    }

    @Test
    fun engine_unavailable_is_refused() {
        val native = FakeCheckNative(available = false)
        val result = runBlocking { checker(native).checkText("x.test") }
        assertEquals(CheckResult.Refused(Refusal.ENGINE_UNAVAILABLE), result)
        assertTrue(native.configs.isEmpty())
    }

    @Test
    fun context_is_closed_even_when_check_throws() {
        val native = FakeCheckNative()
        native.onCheck = { throw KorinException("text is not valid UTF-16", KorinErrorKind.CONTENT) }
        val result = runBlocking { checker(native).checkText("x.test") }
        assertEquals(CheckResult.Refused(Refusal.FAILED), result)
        assertEquals(listOf(1L), native.closed)
        native.onCheck = { throw OutOfMemoryError("big") }
        assertEquals(CheckResult.Refused(Refusal.FAILED), runBlocking { checker(native).checkText("x.test") })
        assertEquals(listOf(1L, 2L), native.closed)
    }

    @Test
    fun engine_limit_is_too_long() {
        val native = FakeCheckNative()
        native.onCheck = { throw KorinException("text longer than 64 KiB", KorinErrorKind.LIMIT) }
        assertEquals(CheckResult.Refused(Refusal.TOO_LONG), runBlocking { checker(native).checkText("x") })
    }

    /** The person leaves twice: the check under way ends by itself, the one that waited never opens. */
    @Test
    fun a_check_left_while_it_waits_never_opens() {
        val native = FakeCheckNative()
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        native.onCheck = {
            started.countDown()
            release.await(10, TimeUnit.SECONDS)
        }
        val checker = checker(native)
        runBlocking(Dispatchers.Default) {
            val first = launch { checker.checkText("a.test") }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            first.cancelAndJoin()
            val second = launch(start = CoroutineStart.UNDISPATCHED) { checker.checkText("b.test") }
            delay(200)
            second.cancelAndJoin()
            release.countDown()
            assertTrue(checker.checkText("c.test") is CheckResult.Done)
        }
        assertEquals(listOf("a.test", "c.test"), native.texts)
        assertEquals(listOf(1L, 2L), native.closed)
    }

    /** What the engine still owes to a check that was left is not taken out of the next one's time. */
    @Test
    fun the_time_of_a_check_starts_when_the_one_before_ends() {
        val native = FakeCheckNative()
        val started = CountDownLatch(1)
        native.onCheck = {
            val first = started.count == 1L
            started.countDown()
            Thread.sleep(if (first) 1_500 else 1_200)
        }
        val checker = checker(native, waitMs = 2_000)
        val result =
            runBlocking(Dispatchers.Default) {
                val left = launch { checker.checkText("a.test") }
                assertTrue(started.await(5, TimeUnit.SECONDS))
                left.cancelAndJoin()
                checker.checkText("b.test")
            }
        assertTrue("$result", result is CheckResult.Done)
    }

    /** Behind an engine that never answers nobody waits for ever. */
    @Test
    fun a_check_behind_one_that_never_ends_is_timed_out_and_never_opens() {
        val native = FakeCheckNative()
        val release = CountDownLatch(1)
        native.onCheck = { release.await(10, TimeUnit.SECONDS) }
        val checker = checker(native, waitMs = 200)
        val results = runBlocking { List(2) { checker.checkText("x.test") } }
        assertEquals(List(2) { CheckResult.Refused(Refusal.TIMED_OUT) }, results)
        assertEquals(1, native.configs.size)
        release.countDown()
    }

    @Test
    fun a_check_past_the_wait_is_timed_out_and_still_closed() {
        val native = FakeCheckNative()
        val release = CountDownLatch(1)
        native.onCheck = { release.await(10, TimeUnit.SECONDS) }
        val result = runBlocking { checker(native, waitMs = 200).checkText("x.test") }
        assertEquals(CheckResult.Refused(Refusal.TIMED_OUT), result)
        release.countDown()
        val deadline = System.currentTimeMillis() + 5_000
        while (native.closed.isEmpty() && System.currentTimeMillis() < deadline) Thread.sleep(10)
        assertEquals(listOf(1L), native.closed)
    }

    @Test
    fun an_unreadable_report_is_unchecked() {
        val result = runBlocking { checker(FakeCheckNative("{not json")).checkText("x.test") }
        assertEquals(CheckLevel.UNCHECKED, outcome(result).level)
    }

    @Test
    fun apk_assets_over_their_cap_or_missing_are_null() {
        val files =
            mapOf(
                ApkCheckerAssets.NEVER_BLOCK_ASSET to "dns.quad9.net\n",
                ApkCheckerAssets.BRANDS_ASSET to "x".repeat(ApkCheckerAssets.MAX_BRANDS_BYTES + 1),
            )
        val assets =
            ApkCheckerAssets { name ->
                files[name]?.byteInputStream() ?: throw java.io.FileNotFoundException(name)
            }
        assertEquals("dns.quad9.net\n", assets.neverBlock())
        assertNull(assets.brands())
        assertNull(assets.params())
        val exact = ApkCheckerAssets { "y".repeat(ApkCheckerAssets.MAX_PARAMS_BYTES).byteInputStream() }
        assertEquals(ApkCheckerAssets.MAX_PARAMS_BYTES, exact.params()?.length)
    }

    // --- nothing of the text reaches a log (spec §5) -------------------------------------------------------------

    @Test
    @Suppress("ThrowsCount") // One failure of each kind.
    fun check_never_logs_input() {
        val marker = "MARCA-7731-secreta"
        val text = "hola https://$marker.test/a $marker"
        ShadowLog.clear()
        val failures: List<() -> Unit> =
            listOf(
                { throw KorinException("bad $marker", KorinErrorKind.CONTENT) },
                { throw KorinException("long $marker", KorinErrorKind.LIMIT) },
                { throw IllegalStateException("state $marker") },
                { throw OutOfMemoryError("oom $marker") },
            )
        for (failure in failures) {
            val native = FakeCheckNative()
            native.onCheck = failure
            runBlocking { checker(native).checkText(text) }
        }
        runBlocking {
            checker(FakeCheckNative("{\"$marker\"")).checkText(text)
            checker(FakeCheckNative()).checkQr(text)
            checker(FakeCheckNative(), active = { null }, assets = FakeAssets(null, null, null)).checkText(text)
            val slow = FakeCheckNative()
            val release = CountDownLatch(1)
            slow.onCheck = { release.await(10, TimeUnit.SECONDS) }
            checker(slow, waitMs = 100).checkText(text)
            release.countDown()
        }
        Thread.sleep(200)
        for (entry in ShadowLog.getLogs()) {
            val logged = entry.msg + (entry.throwable?.let { it.toString() + it.stackTraceToString() } ?: "")
            assertFalse(logged, logged.contains(marker))
        }
    }

    // --- amendment 66 (FP-7): malware absent by the manifest ----------------------------------------------------

    @Test
    fun absent_malware_is_sent_as_absent_only_when_not_named_nor_withheld() {
        fun sent(active: ActiveLists?): Map<String, Any?> {
            val native = FakeCheckNative()
            runBlocking { checker(native, active = { active }).checkText("x") }
            return config(native.configs.single())
        }
        val withoutMalware = ALL_KINDS - "malware"
        // Named nowhere, withheld nowhere: absent by the manifest.
        val absent = sent(lists(withoutMalware, named = withoutMalware.toSet(), withheld = emptySet()))
        assertEquals(listOf("malware"), absent["absent_by_manifest"])
        assertNull(paths(absent)["malware"])
        // Withheld by the channel: a fault, never scope.
        val held = sent(lists(withoutMalware, named = withoutMalware.toSet(), withheld = setOf("malware")))
        assertFalse("absent_by_manifest" in held)
        // Named (the file is there): its path.
        val named = sent(lists(ALL_KINDS, named = ALL_KINDS.toSet(), withheld = emptySet()))
        assertFalse("absent_by_manifest" in named)
        assertEquals("/data/lists/gen-1/malware.kfl", paths(named)["malware"])
        // Not known what the manifest named (before FP-7 records it), or nothing installed: never taken as absent.
        assertFalse("absent_by_manifest" in sent(lists(withoutMalware)))
        assertFalse("absent_by_manifest" in sent(lists(withoutMalware, named = withoutMalware.toSet())))
        assertFalse("absent_by_manifest" in sent(null))
    }

    /**
     * FP-7 and fix round 1, C-1: the copy kept for a withheld kind ([ActiveLists.kept]) is sent, so its «Peligro» still
     * shows, and the kind is `list_missing` whatever the engine says: never complete, never «Sin coincidencias».
     */
    @Test
    fun kept_copy_of_a_withheld_kind_is_sent_and_still_missing() {
        val withoutMalware = ALL_KINDS - "malware"
        val kept = File("/data/lists/gen-1/malware.kfl")
        val active =
            lists(withoutMalware, named = withoutMalware.toSet(), withheld = setOf("malware"))
                .copy(kept = mapOf("malware" to kept), keptAt = mapOf("malware" to genAt))
        val native = FakeCheckNative()
        val outcome = outcome(runBlocking { checker(native, active = { active }).checkText("x.test") })
        assertEquals(kept.path, paths(config(native.configs.single()))["malware"])
        assertTrue("list_missing:malware" in outcome.issues)
        assertFalse(outcome.level == CheckLevel.NO_MATCH)
    }

    /**
     * FP-7 round 2: the kept copy is sent only while its own signed manifest's date is current by
     * the app's stale threshold ([ListsAge.STALE_AFTER_SECONDS]); one second past it, it is not sent, and its kind is
     * `list_missing` either way.
     */
    @Test
    fun kept_copy_past_the_stale_threshold_is_not_sent_and_stays_missing() {
        val withoutMalware = ALL_KINDS - "malware"
        val kept = File("/data/lists/gen-1/malware.kfl")
        val lastCurrent = nowMs / 1000 - ListsAge.STALE_AFTER_SECONDS
        for ((keptAt, sent) in listOf(lastCurrent to true, lastCurrent - 1 to false, null to false)) {
            val active =
                lists(withoutMalware, named = withoutMalware.toSet(), withheld = setOf("malware"))
                    .copy(kept = mapOf("malware" to kept), keptAt = listOfNotNull(keptAt).associateBy { "malware" })
            val native = FakeCheckNative()
            val outcome = outcome(runBlocking { checker(native, active = { active }).checkText("x.test") })
            assertEquals("$keptAt", if (sent) kept.path else null, paths(config(native.configs.single()))["malware"])
            assertTrue("$keptAt", "list_missing:malware" in outcome.issues)
        }
    }

    /**
     * Counsel's opinion on lot 5c, point 9 (b): the result says which withheld kinds were checked with the copy the
     * phone kept ([CheckOutcome.kept], for `check_issue_list_kept`): only while that copy is current, the very rule of
     * what is sent. Their code stays `list_missing`, so with a copy or without it the result is never «Sin
     * coincidencias».
     */
    @Test
    fun outcome_names_the_kinds_checked_with_their_kept_copy() {
        val withoutPhishing = ALL_KINDS - "phishing"
        val kept = File("/data/lists/gen-1/phishing.kfl")
        val lastCurrent = nowMs / 1000 - ListsAge.STALE_AFTER_SECONDS
        for ((keptAt, used) in listOf(lastCurrent to true, lastCurrent - 1 to false, null to false)) {
            val active =
                lists(withoutPhishing, named = withoutPhishing.toSet(), withheld = setOf("phishing"))
                    .copy(kept = mapOf("phishing" to kept), keptAt = listOfNotNull(keptAt).associateBy { "phishing" })
            val outcome = outcome(runBlocking { checker(FakeCheckNative(), active = { active }).checkText("x.test") })
            assertEquals("$keptAt", if (used) setOf("phishing") else emptySet<String>(), outcome.kept)
            assertTrue("$keptAt", "list_missing:phishing" in outcome.issues)
            assertFalse("$keptAt", outcome.complete)
            assertFalse("$keptAt", outcome.heading() == CheckHeading.NO_MATCH)
        }
        // A kept copy of a kind the channel did not withhold is never named (it is not sent either).
        val notWithheld = lists(ALL_KINDS, named = ALL_KINDS.toSet(), withheld = emptySet())
        assertEquals(emptySet<String>(), outcome(runBlocking { checker(active = { notWithheld }).checkText("x") }).kept)
    }

    /**
     * Review of point 9, I-1: a kept copy that is sent but that the engine could not read
     * (`list_unreadable:<kind>`) was not checked with: its kind is never in [CheckOutcome.kept], so the screen never
     * says that part was checked.
     */
    @Test
    fun kept_copy_the_engine_could_not_read_is_not_named_as_checked() {
        val withoutPhishing = ALL_KINDS - "phishing"
        val active =
            lists(withoutPhishing, named = withoutPhishing.toSet(), withheld = setOf("phishing"))
                .copy(
                    kept = mapOf("phishing" to File("/data/lists/gen-1/phishing.kfl")),
                    keptAt = mapOf("phishing" to genAt),
                )
        val unreadable =
            NO_MATCH_REPORT.replaceFirst(
                "\"complete\":true,\"issues\":[]",
                "\"complete\":false,\"issues\":[\"list_unreadable:phishing\"]",
            )
        val outcome = outcome(runBlocking { checker(FakeCheckNative(unreadable), active = { active }).checkText("x") })
        assertTrue("list_unreadable:phishing" in outcome.issues)
        assertEquals(emptySet<String>(), outcome.kept)
        assertFalse(outcome.heading() == CheckHeading.NO_MATCH)
    }

    @Test
    fun absent_malware_is_not_reported_missing_by_the_app() {
        val withoutMalware = ALL_KINDS - "malware"
        val active = lists(withoutMalware, named = withoutMalware.toSet(), withheld = emptySet())
        val report = NO_MATCH_REPORT.dropLast(1) + ""","notes":["no_list:malware"]}"""
        val outcome = outcome(runBlocking { checker(FakeCheckNative(report), active = { active }).checkText("x.test") })
        assertEquals(CheckLevel.NO_MATCH, outcome.level)
        assertEquals(listOf("no_list:malware"), outcome.notes)
        // Without that record, the same lists are a missing malware list.
        val unknown = outcome(runBlocking { checker(active = { lists(withoutMalware) }).checkText("x.test") })
        assertTrue("list_missing:malware" in unknown.issues)
    }

    // --- review M-b: the lists, the database and the assets are read on the I/O dispatcher ---------------------

    @Test
    fun lists_allowlist_and_assets_are_read_on_the_io_dispatcher() {
        val pool = Executors.newSingleThreadExecutor { Thread(it, "test-io") }
        val threads = Collections.synchronizedList(mutableListOf<String>())

        fun here() = threads.add(Thread.currentThread().name)
        val assets =
            object : CheckerAssets {
                override fun neverBlock(): String? = "dns.quad9.net\n".also { here() }

                override fun brands(): String? = """{"brands":[]}""".also { here() }

                override fun params(): String? = "utm_*\n".also { here() }
            }
        try {
            val checker =
                LinkChecker(
                    native = FakeCheckNative(),
                    lists = { lists().also { here() } },
                    allowed = { emptyList<UserException>().also { here() } },
                    assets = assets,
                    clock = { nowMs },
                    io = pool.asCoroutineDispatcher(),
                )
            assertTrue(runBlocking { checker.checkText("x.test") } is CheckResult.Done)
            assertEquals(5, threads.size)
            assertTrue(threads.toString(), threads.all { it.startsWith("test-io") })
        } finally {
            pool.shutdownNow()
        }
    }

    // --- review I-2: the result says which generation it was checked with -----------------------------------------

    @Test
    fun a_result_carries_the_lists_it_was_checked_with() {
        var active: ActiveLists? = lists(dir = "/data/lists/gen-1")
        val checker = checker(active = { active })
        val first = runBlocking { checker.checkText("x.test") } as CheckResult.Done
        assertEquals(lists(dir = "/data/lists/gen-1"), first.lists)
        active = null
        val none = runBlocking { checker.checkText("x.test") } as CheckResult.Done
        assertNull(none.lists)
    }

    @Test
    fun sources_lists_only_for_the_generation_checked() {
        val gen1 = lists(dir = "/data/lists/gen-1")
        val gen2 = lists(generatedAtUnix = genAt + 60, dir = "/data/lists/gen-2")
        val done = runBlocking { checker(active = { gen1 }).checkText("x.test") } as CheckResult.Done
        // The same generation still installed: its manifest and date may be named.
        assertEquals(gen1, done.listsForSources(lists(dir = "/data/lists/gen-1")))
        // Another generation installed since, none, or the same date from other files: the form without sources.
        assertNull(done.listsForSources(gen2))
        assertNull(done.listsForSources(null))
        assertNull(done.listsForSources(lists(dir = "/data/lists/gen-3")))
        val unknown = runBlocking { checker(active = { null }).checkText("x.test") } as CheckResult.Done
        assertNull(unknown.listsForSources(gen1))
    }

    companion object {
        val ALL_KINDS = listOf("ads", "trackers", "phishing", "malware", "hashes", "shorteners", "hosting", "psl")

        const val NO_MATCH_REPORT =
            """{"version":1,"level":"nomatch","complete":true,"issues":[],"more":0,"qr":null,"signals":[],"items":[""" +
                """{"text":"x.test","source":"domain","level":"nomatch","host":"x.test","host_unicode":"x.test",""" +
                """"registrable":"x.test","signals":[],"issues":[],"allowed_by_user":false,""" +
                """"clean":{"status":"not_applicable","url":null,"removed":[]}}]}"""

        const val EMPTY_REPORT =
            """{"version":1,"level":"empty","complete":true,"issues":[],"more":0,"qr":null,"signals":[],"items":[]}"""
    }
}
