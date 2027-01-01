// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.check

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.filter.AllowEntry
import io.github.egt17baa.egtkorin.filter.DefaultNetwork
import io.github.egt17baa.egtkorin.filter.EngineConfig
import io.github.egt17baa.egtkorin.filter.FilterInputs
import io.github.egt17baa.egtkorin.filter.UserException
import io.github.egt17baa.egtkorin.filter.jsonArray
import io.github.egt17baa.egtkorin.filter.jsonString
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.readBounded
import io.github.egt17baa.egtkorin.lists.withKept
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.ListsAge
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.io.InputStream

/** The engine's budget for one check (docs/formats.md, «Plazo y apertura»): it starts inside the check call. */
const val CHECK_BUDGET_MS = 3_000L

/** How long the app waits for open, check and close together, once its turn came: the budget and 2 000 ms more. */
const val CHECK_WAIT_MS = CHECK_BUDGET_MS + 2_000L

/** The largest text the engine checks: 65 536 bytes of UTF-8 (more is refused, never cut). */
const val MAX_CHECK_TEXT_BYTES = 65_536

/** The largest QR content the engine checks: 4 096 bytes of UTF-8. */
const val MAX_CHECK_QR_BYTES = 4_096

/** The link checker's own data, shipped as APK assets (Plan 5c Task 14) and read again for every check. */
interface CheckerAssets {
    /** `never-block.txt`, or null if it cannot be read. */
    fun neverBlock(): String?

    /** `marcas.json`, or null if it cannot be read (the engine then reports `list_missing:brands`). */
    fun brands(): String?

    /** `parametros-de-rastreo.txt`, or null if it cannot be read (the engine cleans no link). */
    fun params(): String?
}

/**
 * [CheckerAssets] over the APK's assets ([open] is `AssetManager.open`), read with their size caps (the engine's for
 * `marcas.json`, the filter's for `never-block.txt`). One that cannot be read, or is over its cap, is null: a missing
 * list for the engine, never an empty one.
 */
class ApkCheckerAssets(
    private val open: (String) -> InputStream,
) : CheckerAssets {
    override fun neverBlock(): String? = read(NEVER_BLOCK_ASSET, EngineConfig.MAX_NEVER_BLOCK_BYTES)

    override fun brands(): String? = read(BRANDS_ASSET, MAX_BRANDS_BYTES)

    override fun params(): String? = read(PARAMS_ASSET, MAX_PARAMS_BYTES)

    private fun read(
        name: String,
        maxBytes: Int,
    ): String? =
        try {
            open(name).use { readBounded(it, maxBytes) }.toString(Charsets.UTF_8)
        } catch (e: IOException) {
            safeLog("checker asset $name unreadable: ${e.javaClass.simpleName}")
            null
        }

    companion object {
        const val NEVER_BLOCK_ASSET = "never-block.txt"
        const val BRANDS_ASSET = "marcas.json"
        const val PARAMS_ASSET = "parametros-de-rastreo.txt"

        /** The engine's caps (docs/formats.md, «Comprobador»): `marcas.json` 256 KiB, the parameters 64 KiB. */
        const val MAX_BRANDS_BYTES = 256 * 1024
        const val MAX_PARAMS_BYTES = 64 * 1024
    }
}

/**
 * The link checker (Plan 5c Task 20; spec §5, §7). Each check opens a native checker context with the lists, the
 * user's exceptions and the assets **of that moment**, checks, and closes it in `finally`: nothing is kept between
 * checks, and nothing of the text is stored or logged. It does not look at the filter's settings: it works with the
 * filter off or a category switched off (§11 bis.3). Checks run one at a time on [dispatcher] (the lists, the
 * exceptions and the assets are read on [io]); the caller waits at most [waitMs] ([CHECK_WAIT_MS]) for its check, from
 * the moment its turn comes, and at most as long again for that turn, and then gets [Refusal.TIMED_OUT]. A check left
 * behind (out of time, or its caller was cancelled) never opens a context if it had not; once in the engine nothing
 * stops it before its own budget ([CHECK_BUDGET_MS]), and it still closes its context.
 */
@Suppress("LongParameterList") // Each is one source of the check's moment, or a wait the tests shorten.
class LinkChecker(
    private val native: KorinNativeApi,
    /** The installed generation now (`ListsStore.trusted()`), or null. Read on [io] at every check. */
    private val lists: () -> ActiveLists?,
    /** The user's exceptions now. */
    private val allowed: suspend () -> List<UserException>,
    private val assets: CheckerAssets,
    /** Wall clock (ms) for the lists' age. */
    private val clock: () -> Long,
    private val dispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val waitMs: Long = CHECK_WAIT_MS,
    /** Where [lists], [allowed] and [assets] are read: they touch files and the database (review M-b). */
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    /** Outlives a caller that gave up, so the context it opened is always closed. */
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)

    /**
     * One context at a time (review of Task 10, M6: the engine allows 4). A native call that never returns keeps it
     * held: every later check is then [Refusal.TIMED_OUT] until the process ends. That fails closed (never a result),
     * and is accepted as it is (review of Task 20, M-a).
     */
    private val serial = Mutex()

    /** Checks [text], at most [MAX_CHECK_TEXT_BYTES] bytes of UTF-8 (more is refused before the engine sees it). */
    suspend fun checkText(text: String): CheckResult =
        check(text, MAX_CHECK_TEXT_BYTES) { handle -> native.nativeCheckText(handle, text, CHECK_BUDGET_MS) }

    /** Checks a QR code's content [payload], at most [MAX_CHECK_QR_BYTES] bytes of UTF-8. */
    suspend fun checkQr(payload: String): CheckResult =
        check(payload, MAX_CHECK_QR_BYTES) { handle -> native.nativeCheckQr(handle, payload, CHECK_BUDGET_MS) }

    private suspend fun check(
        input: String,
        maxBytes: Int,
        run: (Long) -> String,
    ): CheckResult {
        if (utf8Bytes(input) > maxBytes) return CheckResult.Refused(Refusal.TOO_LONG)
        val turn = CompletableDeferred<Unit>()
        val job =
            scope.async {
                serial.withLock {
                    turn.complete(Unit)
                    runContained(run)
                }
            }
        try {
            // Apart, so that what the engine still owes to a check that was left is not taken out of this one's time.
            val started = withTimeoutOrNull(waitMs) { turn.await() } != null
            val result = if (started) withTimeoutOrNull(waitMs) { job.await() } else null
            return result ?: CheckResult.Refused(Refusal.TIMED_OUT)
        } finally {
            job.cancel() // done: nothing; not opened yet: it never opens; in the engine: it finishes and closes
        }
    }

    @Suppress("TooGenericExceptionCaught") // Whatever the engine or a store throws is a failed check, never a result.
    private suspend fun runContained(run: (Long) -> String): CheckResult =
        try {
            if (!native.isEngineAvailable()) {
                CheckResult.Refused(Refusal.ENGINE_UNAVAILABLE)
            } else {
                runOnce(run)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: KorinException) {
            // Only the kind: an exception's text is never logged here (it could one day quote the input).
            safeLog("link check failed: ${e.kind}")
            CheckResult.Refused(if (e.kind == KorinErrorKind.LIMIT) Refusal.TOO_LONG else Refusal.FAILED)
        } catch (e: Throwable) {
            safeLog("link check failed: ${e.javaClass.simpleName}")
            CheckResult.Refused(Refusal.FAILED)
        }

    private suspend fun runOnce(run: (Long) -> String): CheckResult.Done {
        val (active, config) =
            withContext(io) {
                val active = lists()
                val neverBlock = assets.neverBlock()?.let(EngineConfig::parseNeverBlock).orEmpty()
                val users = CheckConfig.userAllow(allowed(), neverBlock)
                active to CheckConfig.of(active, users, neverBlock, assets.brands(), assets.params(), clock())
            }
        val handle = native.nativeCheckOpen(config.json)
        val report =
            try {
                run(handle)
            } finally {
                native.nativeCheckClose(handle)
            }
        val age = ListsAge.state(active?.oldestOf(CheckConfig.KINDS), clock())
        val outcome = CheckReportParser.parse(report, age, config.missing)
        // Review of point 9, I-1: a kept copy the engine could not read was not checked with.
        val unreadable = (outcome.issues + outcome.links.flatMap { it.issues }).toSet()
        val kept = config.kept.filterTo(mutableSetOf()) { "list_unreadable:$it" !in unreadable }
        return CheckResult.Done(outcome.copy(kept = kept), active)
    }

    private fun utf8Bytes(s: String): Int = s.toByteArray(Charsets.UTF_8).size
}

/**
 * The `configJson` of `nativeCheckOpen` (docs/formats.md, «Comprobador: configuración») and the issues the app knows
 * from it: each list or asset it sends as null is `list_missing:<slot>` whatever the engine says (Review point 3), and
 * so is each kind the channel withheld (FP-7), whose kept copy is still sent. A list that came out incomplete, or not
 * known to be whole, is sent and named too.
 */
internal class CheckConfig private constructor(
    val json: String,
    val missing: List<String>,
    /**
     * The withheld kinds whose kept copy is sent ([CheckOutcome.kept] once the engine read it; counsel's opinion on lot
     * 5c, point 9 (b)).
     */
    val kept: Set<String>,
) {
    companion object {
        /** The list kinds the checker reads, in the order of its `lists` object. */
        val KINDS = listOf("phishing", "malware", "shorteners", "hosting", "psl")

        private const val MALWARE = "malware"

        /**
         * [MALWARE] is absent by the manifest (amendment 66, FP-7) only when a generation is installed, its
         * signed manifest is known not to name it and the channel did not withhold it. Anything not known (no record
         * yet, nothing installed) is a missing list, never scope.
         */
        fun absentByManifest(active: ActiveLists?): Boolean {
            if (active == null) return false
            val named = active.named
            val withheld = active.withheld
            return named != null && withheld != null && MALWARE !in named && MALWARE !in withheld &&
                active.files[MALWARE] == null
        }

        /**
         * The user's part of [EngineConfig.allow]: the entries after never-block's, in the same order and with the
         * same caps (review of Task 10, concern 8: «Tú permitiste este dominio» only for what the filter receives).
         * [neverBlock] is [EngineConfig.parseNeverBlock]'s output, as the filter gets it.
         */
        fun userAllow(
            allowed: List<UserException>,
            neverBlock: List<String>,
        ): List<AllowEntry> {
            val inputs = FilterInputs(Settings(), allowed, null, DefaultNetwork(), neverBlock)
            return EngineConfig.allow(inputs).drop(EngineConfig.reserved(neverBlock).size)
        }

        /**
         * [nowMs]: a kept copy is sent only while its own date is current (FP-7 round 2:
         * `usableKept`); its kind is `list_missing` either way.
         */
        @Suppress("LongParameterList") // The config's inputs, each read once by the caller.
        fun of(
            active: ActiveLists?,
            allow: List<AllowEntry>,
            neverBlock: List<String>,
            brands: String?,
            params: String?,
            nowMs: Long,
        ): CheckConfig {
            val files = active?.withKept(nowMs).orEmpty()
            val absent = absentByManifest(active)
            // FP-7: a kind the channel withheld is a fault even while the copy the phone kept is sent (its «Peligro»
            // still shows): never complete, never «Sin coincidencias».
            val withheld = active?.withheld.orEmpty()
            val missing =
                KINDS
                    .filter { (files[it] == null && !(it == MALWARE && absent)) || it in withheld }
                    .map { "list_missing:$it" } +
                    listOfNotNull("list_missing:brands".takeIf { brands == null }) + notWhole(active, files.keys)
            val json =
                buildString {
                    append("{\"lists\":{")
                    append(KINDS.joinToString(",") { "${jsonString(it)}:${files[it]?.absolutePath.json()}" })
                    append("},\"brands\":").append(brands.json())
                    append(",\"params\":").append(params.json())
                    append(",\"allow\":").append(allow.joinToString(",", "[", "]") { it.json() })
                    append(",\"never_block\":").append(jsonArray(neverBlock))
                    if (absent) append(",\"absent_by_manifest\":").append(jsonArray(listOf(MALWARE)))
                    append('}')
                }
            val kept = KINDS.filter { it in withheld && files[it] != null }.toSet()
            return CheckConfig(json, missing, kept)
        }

        /**
         * Of the kinds [sent] from [active], those whose list came out incomplete, or one code for all when that is
         * not known: what they do not match is never «Sin coincidencias». A withheld kind is a missing one already.
         */
        private fun notWhole(
            active: ActiveLists?,
            sent: Set<String>,
        ): List<String> {
            val own = KINDS.filter { it in sent && it !in active?.withheld.orEmpty() }
            val incomplete = active?.incomplete
            return when {
                own.isEmpty() -> emptyList()
                incomplete == null -> listOf(CheckReportParser.LISTS_NOT_KNOWN)
                else -> own.filter { it in incomplete }.map { CheckReportParser.LIST_INCOMPLETE + it }
            }
        }

        private fun String?.json(): String = this?.let(::jsonString) ?: "null"
    }
}
