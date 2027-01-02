// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.service.notification.StatusBarNotification
import io.github.egt17baa.egtkorin.TestHooks
import io.github.egt17baa.egtkorin.data.AppScanDao
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppTrackerColumns
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.TrustedAppDao
import io.github.egt17baa.egtkorin.lists.ListWithdrawals
import io.github.egt17baa.egtkorin.lists.without
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.security.SecureRandom

/**
 * Publishes the alert of every row the scanner writes, as [AlertPolicy.action] decides from the stored row (its
 * `alertedKind` mark), and says what it did; the scanner then stores the mark ([Published]). [trusted]: the user trusts
 * this package and [row] is signed by the same certificate (an unknown signer is never trusted). Called on the
 * scanner's thread; it must not block for long.
 */
fun interface AppAlertSink {
    fun publish(
        row: AppScanResultEntity,
        trusted: Boolean,
    ): Published

    /** Told before [packageName]'s row is deleted (the app is gone): its alert is retired first. */
    fun retire(packageName: String) {}

    /**
     * Told before a row that merits a new alert ([AlertPolicy.decide]: a first match, a new known hash, a changed
     * signer, another install) is stored: whatever was recorded of an earlier alert of [packageName] stands for that
     * earlier alert only, never for this one. It throws when it cannot forget it; the row is then not stored.
     */
    fun newAlertMerited(packageName: String) {}

    /** Runs [block] as one run: the alerts published inside it share their sound, whatever their kind. */
    suspend fun <T> batch(block: suspend () -> T): T = block()

    /** The app whose alert the active notification [n] is; null when it is no app alert or whose it is is not known. */
    fun packageOf(n: StatusBarNotification): String? = null

    /**
     * Before a sweep posts: gives the alerts that are up and whose app is no longer known to apps that merit one and
     * have none known ([claims], every app that merits one; read only if needed), so that theirs is not posted again.
     */
    suspend fun adoptStrays(claims: suspend () -> List<AlertClaim>) {}

    /**
     * After a sweep posted: takes down the alerts of apps that merit none now, and those whose app is no longer known
     * that no app can still have ([claims], every app that merits one; read only if an alert is up).
     */
    suspend fun trimStrays(claims: suspend () -> List<AlertClaim>) {}

    /** The sweep is over, however it ended: what [adoptStrays] found out for it no longer holds. */
    fun sweepEnded() {}
}

/** The app of [row] merits an alert of [kind] now, published or not. */
class AlertClaim(
    val row: AppScanResultEntity,
    val kind: AlertKind,
)

/** [apps] in a random order: what a full pass's public count says does not tell which app it is at. */
internal fun shuffled(apps: List<AppSummary>): List<AppSummary> = apps.shuffled(SecureRandom())

/**
 * The app scan queue (spec Plan 5a §7): one serial, cancellable queue. Per app, in two steps with one [budgets] budget
 * (Plan 5b §5.2 points 1-2, §5.11): step 1, facts, hash ([ScanSession.hash]), score, Room and alert: the verdict is
 * stored and alerted first, as HASHED for a full analysis; step 2, the app's trackers in the isolated analyzer
 * ([trackers]), which only writes the trackers and the status (COMPLETE, or PARTIAL with the reason) and never the
 * verdict. A hash-only analysis (a system app) has no step 2 and never binds the analyzer. A HASHED row of an unchanged
 * app (the process died between the steps) only runs step 2 again. When step 2 could not use the analyzer
 * ([TrackerIssue.ANALYZER_UNAVAILABLE], also when «Pausar» released it) or the call was cancelled, nothing is written:
 * the row stays HASHED and a later pass runs step 2 again. Three apps in a row whose step 2 ends in
 * [TrackerIssue.ANALYZER_DIED] or [TrackerIssue.ANALYZER_TIMEOUT] stop step 2 for the rest of the call: the apps after
 * them are left HASHED (pending, never marked), and the stop is recorded in the scan cursor. An unchanged row left
 * PARTIAL by such a failure gets step 2 again only once [analyzerVersion] differs from the one the cursor stored at
 * the end of the last healthy full pass, which also clears the stop (Minor 8). An unchanged COMPLETE row whose trackers
 * another analyzer version gave gets step 2 again too, once: the version is in the row, so a pass that was cut does not
 * start over.
 * Every public method takes the queue, first runs
 * [sweeper]'s sweep (Plan 5b §5.2: «al empezar cada pasada»), lets the analyzer go when it ends
 * ([AppTrackerAnalyzer.release]), runs on [dispatcher] (I/O), checks cancellation between apps, opens at most one
 * native session per call, writes each app in its own short statement (never one transaction for a pass)
 * and returns how many rows it wrote (skipped and deleted apps do not count). With the module off, or settings that
 * cannot be read, every method returns 0 and touches nothing. A Room write that fails (a full disk) ends the call:
 * the session is closed, the exception reaches the caller, and the remaining apps wait for the next call.
 *
 * An app is unchanged when its version code, update time, APK paths and required kind of analysis are the stored
 * ones. Unchanged apps are not read again: a newer hash list only re-matches the stored hashes; an unchanged FAILED
 * row is retried when forced, when the engine or the hash list was missing (a session that cannot open counts as a
 * missing engine), or a day after it failed. A failed scan of an unchanged app never replaces a valid result. EgtKorin
 * itself ([selfPackage]) is never scanned.
 *
 * Every row is compared with the list of [stalkerware] just before it is written ([StalkerwareRows]), so that whatever
 * it merits is one alert; the passes over every app end by comparing the stored rows of an older list. That comparison
 * never changes the verdict, its reasons or the status.
 */
@Suppress(
    // The constructor takes the queue's collaborators, as Task 10 defines them; failed() takes what ScanRows.failed
    // needs plus the batch, and each caller knows a different part of it. Annotating the constructor alone would
    // re-indent the whole class.
    "LongParameterList",
    // The functions left here are the steps that share the private Batch, the serial lock and the writes; the pure
    // decisions live in HashRematch.kt, Rescore.kt, ScanRows.kt, ChunkedScan.kt and StalkerwareRows.kt.
    "TooManyFunctions",
    "LargeClass",
)
class AppScanner(
    private val apps: InstalledApps,
    private val engine: ScanEngine,
    /** Step 2: the trackers, outside this process. */
    private val trackers: AppTrackerAnalyzer,
    /** A fresh budget for each app (90 s and 512 MiB of DEX for both steps together). */
    private val budgets: () -> AppBudget,
    private val results: AppScanDao,
    private val trusted: TrustedAppDao,
    private val settings: SettingsRepository,
    private val cursor: ScanCursorStore,
    private val root: RootSignals,
    private val hashesListAt: () -> Long?,
    private val alerts: AppAlertSink,
    private val clock: () -> Long,
    private val selfPackage: String,
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO,
    /** The process's alert sweep: run at the start of every call, and the lock each write shares with it. */
    private val sweeper: AlertSweeper? = null,
    /** The engine's `ANALYZER_VERSION`; null when it cannot be read (no retry, nothing recorded). */
    private val analyzerVersion: () -> Int? = { null },
    /** The order in which a full pass takes the installed apps. */
    private val order: (List<AppSummary>) -> List<AppSummary> = ::shuffled,
    /** The process's one comparison with the stalkerware list; null: nothing is compared. */
    private val stalkerware: StalkerwareMatcher? = null,
    /** The lists withdrawn while a call runs: none of its writes brings their date back. */
    private val withdrawals: ListWithdrawals = ListWithdrawals(),
) : AppScanQueue {
    private val queue = Mutex()

    /** [ListWithdrawals.since] of the call that has [queue]: taken before it reads any row. */
    private var since = 0
    private val progressState = MutableStateFlow(ScanProgress.IDLE)
    private val rootState = MutableStateFlow<Set<RootSignal>>(emptySet())
    private val trustOfGone = TrustOfGone(apps, trusted)

    val progress: StateFlow<ScanProgress> = progressState.asStateFlow()

    /** The root hints of the last batch that needed them (empty until then). */
    val rootSignals: StateFlow<Set<RootSignal>> = rootState.asStateFlow()

    /** Scans [names] (deleting the rows of those no longer installed); [force] re-reads unchanged apps too. */
    override suspend fun scanPackages(
        names: Collection<String>,
        force: Boolean,
    ): Int =
        serial { start ->
            Batch(start, force).use { batch ->
                val list = names.distinct()
                var written = 0
                list.forEachIndexed { i, name ->
                    step(i, list.size, name)
                    if (process(batch, name, listed = null, stored = results.get(name)) != null) written++
                }
                written
            }
        }

    /** Every installed app; rows of apps no longer installed are deleted. [force] re-reads unchanged apps too. */
    suspend fun scanAll(force: Boolean = false): Int =
        serial { start ->
            Batch(start, force).use { batch ->
                val written = pass(batch).written
                compareRows(batch)
                recordHealthyPass(batch)
                written
            }
        }

    /**
     * Installed apps against Room: new or changed apps are scanned, uninstalled ones deleted, rows of an older hash
     * list re-matched, and then every other row re-scored from the facts ([rescore]). Records the time of the reconcile
     * in the scan cursor. One progress count: the pass's N apps, then N of N while the closing re-score runs (it
     * reports no row of its own, so the count never goes back); cancellation is still checked before every row. The
     * rows that are not scored again get at least their level ([fillWatch]) and those of an older stalkerware list are
     * compared ([compareRows]), which do not count as written rows.
     */
    override suspend fun reconcile(): Int =
        serial { start ->
            Batch(start, force = false).use { batch ->
                val pass = pass(batch)
                progressState.value = ScanProgress(running = true, done = pass.apps, total = pass.apps, current = null)
                val written = pass.written + rescoreRows(batch, results.all(), progress = false)
                fillWatch(batch)
                compareRows(batch)
                recordReconcile()
                recordHealthyPass(batch)
                written
            }
        }

    /**
     * Rows whose hash list is not the current one, matched again from their stored hashes, without reading any APK.
     * A row that stops being KNOWN_MALWARE (its hash left the list), or whose stored hash is unreadable, is scanned
     * from its APKs in the same pass. A HASHED row stays HASHED [S20] (its tracker step runs on the next pass).
     * Returns how many rows became KNOWN_MALWARE; no hash list: 0. With or without it, the rows of an older stalkerware
     * list are compared at the end ([compareRows]).
     */
    suspend fun rematchHashes(): Int =
        serial { start ->
            Batch(start, force = false).use { batch -> rematchStale(batch).also { compareRows(batch) } }
        }

    private suspend fun rematchStale(batch: Batch): Int {
        val at = batch.hashesAt ?: return 0
        val old = results.all().filter { it.status != ScanStatus.FAILED && it.hashesListAtUnix != at }
        // As in a full pass: a pass that waits shows this count in its notification.
        val stale = old.shuffled(SecureRandom())
        var newlyKnown = 0
        stale.forEachIndexed { i, row ->
            step(i, stale.size, row.packageName)
            val written = rematchOrRescan(batch, row)
            if (written?.verdict == AppVerdict.KNOWN_MALWARE && row.verdict != AppVerdict.KNOWN_MALWARE) {
                newlyKnown++
            }
        }
        return newlyKnown
    }

    /**
     * The stored rows not compared with the stalkerware list of now, whatever their verdict or status, compared from
     * their stored hashes and pair values, without reading any APK. Returns how many rows changed; no list: 0, nothing
     * touched.
     */
    suspend fun rematchStalkerware(): Int =
        serial { start ->
            Batch(start, force = false).use { batch -> compareRows(batch) }
        }

    /**
     * The risk of unchanged, fully analysed rows (not FAILED, not KNOWN_MALWARE) computed again from the facts of now,
     * on the stored file data: no native session, no APK read. [names] null = every stored row. A row is written, and
     * the alert sink told, only when its verdict or reasons changed; when only its level did, that is written and the
     * sink not told. Its scan time stays. An app no longer installed
     * is deleted; one whose facts cannot be read is left as it is. A verdict of the same or a lower level is not
     * written when it drops a stored reason whose fact is unknown now (a failed read scores as absent); a higher one
     * always is. A PARTIAL or HASHED row keeps its status [S20]. Returns how many rows changed.
     */
    override suspend fun rescore(names: Collection<String>?): Int =
        serial { start ->
            Batch(start, force = false).use { batch ->
                val rows = names?.distinct()?.mapNotNull { results.get(it) } ?: results.all()
                rescoreRows(batch, rows.shuffled(SecureRandom()))
            }
        }

    // ---- the queue ----

    /** What a call starts from: the settings, and the analyzer's version now and at the end of the last full pass. */
    private class Start(
        val settings: Settings,
        val analyzerVersion: Int?,
        val retriesAnalyzerFailures: Boolean,
    )

    /** Runs [block] alone on the queue with the current settings, or returns 0 when the module is off. */
    private suspend fun serial(block: suspend (Start) -> Int): Int =
        withContext(dispatcher) {
            queue.withLock {
                val current = readSettings()
                if (current?.appScanEnabled != true) return@withLock 0
                since = withdrawals.since
                // Contained by the sweeper: it never throws but cancellation.
                sweeper?.sweep(SweepReason.PASS_START)
                val version = readAnalyzerVersion()
                val stored = readCursor()
                // A cursor that cannot be read retries nothing: the next pass that reads it does.
                val retries = version != null && stored != null && stored.analyzerVersion != version
                try {
                    block(Start(current, version, retries))
                } finally {
                    progressState.value = ScanProgress.IDLE
                    // Idle: the analyzer is let go (it never waits for a call); the next call binds again.
                    trackers.release()
                    // It waits for a comparison of the other queue, never on the main thread: see [dispatcher].
                    stalkerware?.release()
                }
            }
        }

    @Suppress("TooGenericExceptionCaught") // An engine that cannot say its version retries nothing.
    private fun readAnalyzerVersion(): Int? =
        try {
            analyzerVersion()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: analyzer version unreadable", e)
            null
        } catch (e: LinkageError) {
            safeLog("app scan: analyzer version unreadable", e)
            null
        }

    @Suppress("TooGenericExceptionCaught") // Unreadable cursor: no retry of the tracker step this call.
    private suspend fun readCursor(): ScanCursor? =
        try {
            cursor.cursor.first()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: scan cursor unreadable", e)
            null
        }

    @Suppress("TooGenericExceptionCaught") // Unreadable settings: log, do nothing.
    private suspend fun readSettings(): Settings? =
        try {
            settings.settings.first()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: settings unreadable", e)
            null
        }

    private suspend fun step(
        done: Int,
        total: Int,
        name: String,
    ) {
        currentCoroutineContext().ensureActive()
        progressState.value = ScanProgress(running = true, done = done, total = total, current = name)
    }

    /**
     * One call's shared state: the settings, the hash list's time (read before the engine opens, so a list that
     * changes during the batch leaves the stamp too old, which only costs a spare re-match), the capabilities and the
     * root check (each read once, when first needed) and the native session (opened once, when first needed; a failed
     * open is not retried within the batch).
     */
    private inner class Batch(
        val start: Start,
        val force: Boolean,
    ) : AutoCloseable {
        val settings: Settings = start.settings
        val hashesAt: Long? = readHashesListAt()

        /** Apps in a row whose step 2 ended with the analyzer dead or timed out; [trackersStopped] at three. */
        var analyzerFailures = 0

        /** Step 2 is stopped for the rest of this call: the apps left are pending (HASHED), not marked. */
        var trackersStopped = false

        /** A step-2 call of this call ended [TrackerIssue.ANALYZER_UNAVAILABLE] (refused, paused, released…). */
        var analyzerUnavailable = false

        /** A full pass that ends so was healthy: step 2 neither stopped nor met an unavailable analyzer. */
        val healthy: Boolean get() = !trackersStopped && !analyzerUnavailable
        val caps: ActiveCapabilities by lazy { apps.capabilities() }
        private val rootSuspected: Boolean by lazy { root.check().also { rootState.value = it }.isNotEmpty() }
        private var session: ScanSession? = null
        private var openFailure: Throwable? = null

        /** Packages whose facts this batch read and scored: [reconcile]'s re-score skips them. */
        val scored = mutableSetOf<String>()

        /** The comparison of this batch's rows with the stalkerware list. */
        val second = StalkerwareRows(stalkerware, apps::pairValues)

        /** The rows this batch builds. */
        val rows = ScanRows(hashesAt, ::requiresFull, clock)

        fun requiresFull(system: Boolean): Boolean = !system || settings.scanSystemApps || rootSuspected

        /** The batch's session; throws what the engine threw, again for every later app of the batch. */
        fun session(): ScanSession {
            openFailure?.let { throw it }
            return session ?: open().getOrThrow().also { session = it }
        }

        @Suppress("TooGenericExceptionCaught") // Any failure to open is the batch's failure; cancellation is rethrown.
        private fun open(): Result<ScanSession> {
            val opened =
                try {
                    Result.success(engine.open())
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Result.failure(transient(e))
                } catch (e: LinkageError) {
                    Result.failure(transient(e))
                }
            openFailure = opened.exceptionOrNull()
            return opened
        }

        /**
         * A session that cannot open says nothing about any app, so its failure must not last (R2 M3): one that is
         * already transient keeps its own, anything else (too many contexts, a list or tracker file that cannot be
         * read now, …) is `ENGINE_UNAVAILABLE`, retried on the next pass. A failure inside a scan is not touched.
         */
        private fun transient(error: Throwable): Throwable =
            if (failureOf(error) in TRANSIENT_FAILURES) {
                error
            } else {
                ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "scan session did not open", error)
            }

        override fun close() {
            session?.close()
        }
    }

    @Suppress("TooGenericExceptionCaught") // No stamp is safe: rows are matched again later.
    private fun readHashesListAt(): Long? =
        try {
            hashesListAt()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: hash list time unreadable", e)
            null
        }

    // ---- passes ----

    /** A pass over [apps] installed apps, of which [written] rows were written. */
    private class Pass(
        val apps: Int,
        val written: Int,
    )

    /**
     * Every installed app but this one, in [order]; rows of apps no longer installed are deleted first, and the trust
     * of those that Android no longer knows, which may have no row, or of an earlier install. The
     * scan's notification shows how many are done, and an alert goes out while its app is analysed: in a known order,
     * whoever reads both could tell the app. Nothing depends on the order: a pass that was cut goes on from the stored
     * rows.
     */
    private suspend fun pass(batch: Batch): Pass {
        val installed = order(apps.summaries().filter { it.packageName != selfPackage })
        val stored = results.all().associateBy { it.packageName }
        val names = installed.mapTo(HashSet()) { it.packageName }
        delete((stored.keys + trustOfGone.names()).filter { it !in names })
        forgetEarlierTrust(stored)
        var written = 0
        installed.forEachIndexed { i, summary ->
            step(i, installed.size, summary.packageName)
            if (process(batch, summary.packageName, summary, stored[summary.packageName]) != null) written++
        }
        return Pass(installed.size, written)
    }

    /** The trust of an earlier install goes too when the result in [stored] does not change, and so is not written. */
    private suspend fun forgetEarlierTrust(stored: Map<String, AppScanResultEntity>) {
        for (row in trustOfGone.names().mapNotNull(stored::get)) {
            alone { trustOfGone.forgetEarlier(row, replaced = null, nowMs = clock()) }
        }
    }

    /**
     * One app. [listed]: its summary when the caller listed the installed apps, which lets an unchanged app be
     * settled without reading its facts. Returns the row written, or null (skipped, kept or deleted).
     */
    @Suppress("ReturnCount") // One early exit per outcome reads clearer than nesting.
    private suspend fun process(
        batch: Batch,
        name: String,
        listed: AppSummary?,
        stored: AppScanResultEntity?,
    ): AppScanResultEntity? {
        if (name == selfPackage) {
            if (stored != null) delete(listOf(name))
            return null
        }
        if (listed != null && stored != null) {
            settle(batch, listed, stored)?.let { return it.row }
        }
        val facts =
            when (val read = readFacts(batch, name, stored)) {
                is FactsRead.Failed -> return unreadable(batch, name, listed, stored, read.error)
                is FactsRead.Gone -> return drop(name, stored)
                is FactsRead.Found -> read.facts
            }
        if (listed == null && stored != null) {
            settle(batch, facts.summary, stored)?.let { return it.row }
        }
        return scanApp(batch, facts, stored, retried = false)
    }

    /** The outcome of an app that needs no APK read: [row] written, or null when nothing was written. */
    private class Settled(
        val row: AppScanResultEntity?,
    )

    /** Settles an unchanged app (skipped or re-matched); null when it must be scanned from its APKs. */
    private suspend fun settle(
        batch: Batch,
        summary: AppSummary,
        stored: AppScanResultEntity,
    ): Settled? =
        when (plan(batch, summary, stored)) {
            Plan.SKIP -> {
                Settled(null)
            }

            Plan.SCAN -> {
                null
            }

            Plan.REMATCH -> {
                when (val r = rematch(batch, stored)) {
                    Rematch.NeedsScan -> null
                    Rematch.Kept -> Settled(null)
                    is Rematch.Changed -> Settled(r.row)
                }
            }

            Plan.TRACKERS -> {
                resume(batch, summary, stored)
            }
        }

    private enum class Plan { SKIP, REMATCH, TRACKERS, SCAN }

    private fun plan(
        batch: Batch,
        summary: AppSummary,
        stored: AppScanResultEntity,
    ): Plan =
        when {
            !sameApp(summary, stored) || stored.fullAnalysis != batch.requiresFull(summary.system) -> Plan.SCAN

            verdictUnread(stored) -> Plan.SCAN

            stored.status == ScanStatus.FAILED -> if (retries(batch, stored)) Plan.SCAN else Plan.SKIP

            batch.force || stored.files.isEmpty() || stored.files.any { it.undecodable() } -> Plan.SCAN

            // [S2] A row of Plan 5b Task 2 waits for trackers that no step will bring: it is analysed again.
            LEGACY_TRACKERS_PENDING in stored.trackerIssues -> Plan.SCAN

            stored.status == ScanStatus.HASHED -> Plan.TRACKERS

            retriesTrackerStep(batch, stored) -> Plan.TRACKERS

            needsRematch(batch, stored) -> Plan.REMATCH

            else -> Plan.SKIP
        }

    /**
     * A row left PARTIAL by a dead or timed-out analyzer of another version, and the version changed since the last
     * healthy pass; or a COMPLETE one whose trackers are not of the version of now (one that cannot be read asks for
     * nothing).
     */
    private fun retriesTrackerStep(
        batch: Batch,
        stored: AppScanResultEntity,
    ): Boolean =
        when (stored.status) {
            ScanStatus.PARTIAL -> {
                // The version in the row too: a pass that was not healthy records none, and the next would start over.
                batch.start.retriesAnalyzerFailures &&
                    stored.trackersVersion != batch.start.analyzerVersion &&
                    stored.trackerIssues.any { it in ANALYZER_FAILURES }
            }

            ScanStatus.COMPLETE -> {
                val version = batch.start.analyzerVersion
                stored.fullAnalysis && version != null && stored.trackersVersion != version
            }

            else -> {
                false
            }
        }

    private fun needsRematch(
        batch: Batch,
        stored: AppScanResultEntity,
    ): Boolean = batch.hashesAt != null && stored.hashesListAtUnix != batch.hashesAt

    /**
     * An unchanged HASHED row (the process died, or step 2 could not run, between the steps), or one that a new
     * analyzer version looks at again ([retriesTrackerStep]): only step 2 runs again, on [summary]'s paths and a fresh
     * budget; the hash step is not repeated. A row of an older hash list is re-matched
     * first (it stays HASHED [S20]); one that needs its APKs for that is scanned in full (null).
     */
    private suspend fun resume(
        batch: Batch,
        summary: AppSummary,
        stored: AppScanResultEntity,
    ): Settled? {
        val rematched = if (needsRematch(batch, stored)) rematch(batch, stored) else Rematch.Kept
        if (rematched == Rematch.NeedsScan) return null
        val written = (rematched as? Rematch.Changed)?.row
        val row = written ?: stored
        batch.scored += summary.packageName
        // Step 2 stopped for this call: nothing opened, the row stays as it is.
        val tracked =
            if (batch.trackersStopped) {
                null
            } else {
                val budget = budgets()
                trackers.open(summary.apkPaths).use { files -> trackerStep(batch, row, files, budget) }
            }
        return Settled(tracked ?: written)
    }

    /** An unchanged FAILED row: retried when forced, when it lacked the engine or the list, or a day later. */
    private fun retries(
        batch: Batch,
        stored: AppScanResultEntity,
    ): Boolean =
        batch.force ||
            stored.failure == null ||
            stored.failure in TRANSIENT_FAILURES ||
            clock() - stored.scannedAtMs !in 0 until RETRY_FAILED_AFTER_MS

    private suspend fun rematchOrRescan(
        batch: Batch,
        row: AppScanResultEntity,
    ): AppScanResultEntity? {
        if (row.packageName == selfPackage) return drop(row.packageName, row)
        return when (val r = rematch(batch, row)) {
            Rematch.Kept -> {
                null
            }

            is Rematch.Changed -> {
                r.row
            }

            Rematch.NeedsScan -> {
                when (val read = readFacts(batch, row.packageName, row)) {
                    is FactsRead.Failed -> unreadable(batch, row.packageName, null, row, read.error)
                    is FactsRead.Gone -> drop(row.packageName, row)
                    is FactsRead.Found -> scanApp(batch, read.facts, row, retried = false)
                }
            }
        }
    }

    // ---- re-matching stored hashes ----

    /**
     * [stored]'s hashes matched against the current list, `known` recomputed for each file. Becoming KNOWN_MALWARE (or
     * staying it) is decided again from the stored files; leaving it, or a stored hash that does not decode, needs the
     * APKs. A session that cannot open keeps the row as it is for a later pass.
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount") // An engine failure keeps the row; cancellation is rethrown.
    private suspend fun rematch(
        batch: Batch,
        stored: AppScanResultEntity,
    ): Rematch {
        if (verdictUnread(stored)) return Rematch.NeedsScan
        val hashes = storedHashes(stored) ?: return Rematch.NeedsScan
        val found =
            try {
                batch.session().match(hashes)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                safeLog("app scan: re-match failed, row kept", e)
                return Rematch.Kept
            } catch (e: LinkageError) {
                safeLog("app scan: re-match failed, row kept", e)
                return Rematch.Kept
            }
        val rematched = rematched(stored, hashes, found, batch.hashesAt)
        if (rematched is Rematch.Changed) return Rematch.Changed(write(batch, stored, rematched.row))
        return rematched
    }

    // ---- scanning from the APKs ----

    private sealed interface FactsRead {
        class Found(
            val facts: AppFacts,
        ) : FactsRead

        data object Gone : FactsRead

        class Failed(
            val error: Exception,
        ) : FactsRead
    }

    /**
     * The facts of [name]. What it declares about itself is not read again when its [stored] row is still of the same
     * app and has it, unless the scan is forced; a forced read that fails keeps what the row had ([keeping]).
     */
    @Suppress("TooGenericExceptionCaught") // Any failure to read the package is stored as PACKAGE_UNREADABLE.
    private fun readFacts(
        batch: Batch,
        name: String,
        stored: AppScanResultEntity?,
    ): FactsRead =
        try {
            val known = stored?.takeUnless { batch.force }
            val facts = apps.facts(name, batch.caps) { now -> known?.takeIf { sameApp(now, it) }?.monitoringMark }
            facts?.let { FactsRead.Found(it.keeping(stored)) } ?: FactsRead.Gone
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: package unreadable", e)
            FactsRead.Failed(e)
        }

    /**
     * Scans [facts]' APKs in two steps and writes the row after each (see the class). When the engine throws or a file
     * cannot be read, the facts are read again once: the app is gone ⇒ its row is deleted; it changed ⇒ it is scanned
     * once more with the new facts. For a full analysis the APKs are opened before step 1 and held until step 2 ends,
     * so step 2 reads the files step 1 hashed ([IsolatedTrackerAnalyzer]); they are closed on every outcome. The app's
     * [budget] starts with its first try: a scan once more of a changed app carries what is left, not a new budget.
     */
    @Suppress("ReturnCount") // One early exit per outcome reads clearer than nesting.
    private suspend fun scanApp(
        batch: Batch,
        facts: AppFacts,
        stored: AppScanResultEntity?,
        retried: Boolean,
        budget: AppBudget = budgets(),
    ): AppScanResultEntity? {
        val summary = facts.summary
        val name = summary.packageName
        val paths = summary.apkPaths
        if (paths.isEmpty() || paths.size > MAX_PATHS) {
            return failed(batch, name, summary, facts, stored, ScanFailure.PACKAGE_UNREADABLE)
        }
        val full = batch.requiresFull(summary.system)
        // A hash-only analysis opens nothing and never binds the analyzer.
        val files = if (full) trackers.open(paths) else null
        try {
            return scanSteps(batch, facts, stored, retried, budget, files)
        } finally {
            files?.close()
        }
    }

    /** [scanApp]'s two steps, with the app's [budget] and its [files] (null: hash only). */
    @Suppress("ReturnCount", "LongParameterList") // One early exit per outcome; the steps share the app's budget.
    private suspend fun scanSteps(
        batch: Batch,
        facts: AppFacts,
        stored: AppScanResultEntity?,
        retried: Boolean,
        budget: AppBudget,
        files: AppFiles?,
    ): AppScanResultEntity? {
        val summary = facts.summary
        val name = summary.packageName
        val full = files != null
        val (scan, error) = scanInChunks(batch::session, summary.apkPaths, budget)
        val thrown = error?.let(::failureOf)
        if (!retried && (error != null || scan?.files.orEmpty().any { it.issue == ISSUE_UNREADABLE })) {
            // Gone or replaced while being read? A failure to read the facts again keeps the first answer.
            val again = readFacts(batch, name, stored)
            if (again is FactsRead.Gone) return drop(name, stored)
            if (again is FactsRead.Found && again.facts.summary != summary) {
                return scanApp(batch, again.facts, stored, retried = true, budget = budget)
            }
        }
        batch.scored += name
        // Step 1: the row of the hash step, written and alerted; null keeps a valid result.
        val row = batch.rows.scanned(facts, stored, scan, thrown, full) ?: return null
        val hashed = write(batch, stored, row)
        if (files == null || hashed.status != ScanStatus.HASHED) return hashed
        // Step 2, with what is left of the same budget.
        return trackerStep(batch, hashed, files, budget) ?: hashed
    }

    /**
     * Step 2 on the HASHED row [hashed]: its trackers, then only the trackers, their issues and the status written
     * ([AppScanDao.setTrackers]; the verdict, the files and the alert mark as stored, and the alert sink is not told:
     * the verdict did not change). Returns the row as written, or null when nothing was written: the analyzer could
     * not be used ([TrackerIssue.ANALYZER_UNAVAILABLE]; «Pausar» releasing it included), or [batch] stopped step 2
     * after three analyzer failures in a row, so the row stays as it is for a later pass, or the call was cancelled
     * (thrown).
     */
    private suspend fun trackerStep(
        batch: Batch,
        hashed: AppScanResultEntity,
        files: AppFiles,
        budget: AppBudget,
    ): AppScanResultEntity? {
        // Stopped for this call: no analysis, the row stays as it is.
        val outcome = if (batch.trackersStopped) null else trackers.analyze(files, budget)
        // «Pausar» cancels the run: a cancelled step writes nothing and the row stays HASHED.
        currentCoroutineContext().ensureActive()
        if (outcome == null || outcome == TrackerOutcome.Failed(TrackerIssue.ANALYZER_UNAVAILABLE)) {
            outcome?.let {
                batch.analyzerUnavailable = true
                safeLog("app scan: analyzer unavailable, tracker step left for a later pass")
            }
            return null
        }
        val (now, issues) =
            when (outcome) {
                is TrackerOutcome.Done -> outcome.trackers to outcome.issues
                is TrackerOutcome.Failed -> emptyList<String>() to listOf(outcome.issue)
            }
        // A second look that did not see everything takes away nothing that the first one found in the same files.
        val found = if (issues.isEmpty()) now else (now + hashed.trackers).distinct()
        val version = batch.start.analyzerVersion
        val scan = storedScan(hashed).copy(trackers = found, trackerIssues = issues)
        // A risk fact that step 1 could not read keeps the row PARTIAL (general audit A-I3).
        val factsUnknown = hashed.verdict != AppVerdict.KNOWN_MALWARE && unknownFacts(hashed.reasons).isNotEmpty()
        val status = Verdicts.completeness(scan, hashed.failure, factsUnknown)
        // Only these columns: the verdict and its alert were settled by step 1 (no alert is told again).
        results.setTrackers(AppTrackerColumns(hashed.packageName, found, issues, status, version))
        countAnalyzerFailure(batch, outcome)
        return hashed.copy(trackers = found, trackerIssues = issues, status = status, trackersVersion = version)
    }

    /**
     * Three apps in a row whose step 2 ended with the analyzer dead or timed out stop step 2 for the rest of [batch]
     * (spec Plan 5b §5.12's «tres caídas seguidas», applied to apps): the fault is probably
     * the analyzer's, and three timeouts already cost minutes. Any other outcome of a call resets the count.
     */
    private suspend fun countAnalyzerFailure(
        batch: Batch,
        outcome: TrackerOutcome,
    ) {
        val failed = outcome is TrackerOutcome.Failed && outcome.issue in ANALYZER_FAILURES
        batch.analyzerFailures = if (failed) batch.analyzerFailures + 1 else 0
        if (batch.analyzerFailures < ANALYZER_FAILURES_TO_STOP) return
        batch.trackersStopped = true
        safeLog("app scan: three analyzer failures in a row, tracker step stopped for this pass")
        updateCursor { it.copy(trackerStepStoppedMs = clock()) }
    }

    /** The facts could not be read: a FAILED row, unless that would replace a valid result. */
    private suspend fun unreadable(
        batch: Batch,
        name: String,
        listed: AppSummary?,
        stored: AppScanResultEntity?,
        error: Exception,
    ): AppScanResultEntity? {
        // Without a listed summary the change cannot be seen: a valid row stays until a pass lists the app.
        if (keepsValid(stored, listed)) {
            safeLog("app scan: facts unreadable, valid result kept", error)
            return null
        }
        return failed(batch, name, listed, null, stored, ScanFailure.PACKAGE_UNREADABLE)
    }

    /** A FAILED row with no scan ([ScanRows.failed]), unless that would replace a valid result. */
    private suspend fun failed(
        batch: Batch,
        name: String,
        summary: AppSummary?,
        facts: AppFacts?,
        stored: AppScanResultEntity?,
        failure: ScanFailure,
    ): AppScanResultEntity? {
        if (keepsValid(stored, summary)) {
            safeLog("app scan: $failure, valid result kept")
            return null
        }
        batch.scored += name
        return write(batch, stored, batch.rows.failed(name, summary, facts, stored, failure))
    }

    // ---- re-scoring from the facts ----

    /** [rows] re-scored; [progress] false publishes no count of its own (cancellation is still checked per row). */
    private suspend fun rescoreRows(
        batch: Batch,
        rows: List<AppScanResultEntity>,
        progress: Boolean = true,
    ): Int {
        var changed = 0
        rows.forEachIndexed { i, row ->
            if (progress) step(i, rows.size, row.packageName) else currentCoroutineContext().ensureActive()
            if (rescoreRow(batch, row)) changed++
        }
        return changed
    }

    @Suppress("ReturnCount") // One early exit per row that is not re-scored.
    private suspend fun rescoreRow(
        batch: Batch,
        row: AppScanResultEntity,
    ): Boolean {
        val name = row.packageName
        if (name == selfPackage) {
            drop(name, row)
            return false
        }
        if (name in batch.scored || !rescorable(row)) return false
        val facts = factsOfNow(batch, row)?.takeIf { batch.requiresFull(it.summary.system) } ?: return false
        val rescored = rescored(row, facts)
        if (rescored is Rescored.Held) safeLog("app scan: a reason lost to an unknown fact, stored verdict kept")
        if (rescored is Rescored.Changed) {
            if (rescored.onlyWatch) writeWatch(rescored.row) else write(batch, row, rescored.row)
        }
        return rescored is Rescored.Changed
    }

    /**
     * The facts of the app of [row] while it is still the one that was analysed. Null when they cannot be read or it is
     * another one, and the row stays as it is; or when it is gone, and so is its row.
     */
    private suspend fun factsOfNow(
        batch: Batch,
        row: AppScanResultEntity,
    ): AppFacts? {
        val read = readFacts(batch, row.packageName, row)
        if (read is FactsRead.Gone) drop(row.packageName, row)
        return (read as? FactsRead.Found)?.facts?.takeIf { sameApp(it.summary, row) }
    }

    /**
     * The level of the rows that no re-score gives one: those never worked out, whatever their verdict, and those of
     * known malware and of a failed scan, which the re-score leaves alone, as it does those compared only by their
     * hash: of these, the ones whose level is not known, once in each pass. Only the columns of the level are written,
     * and only when they change. A row whose facts cannot be read stays as it is.
     */
    private suspend fun fillWatch(batch: Batch) {
        val rows =
            results.all().filter {
                val notKnown = !it.fullAnalysis && it.watchState == WatchState.UNKNOWN
                val leftAlone = notKnown || it.verdict == AppVerdict.KNOWN_MALWARE || it.status == ScanStatus.FAILED
                it.watchState == WatchState.PENDING || (leftAlone && it.packageName !in batch.scored)
            }
        for (row in rows) {
            currentCoroutineContext().ensureActive()
            val filled = factsOfNow(batch, row)?.let { withWatch(row, it) }
            if (filled != null && filled != row) writeWatch(filled)
        }
    }

    private suspend fun writeWatch(row: AppScanResultEntity) =
        results.setWatch(row.packageName, row.watchLevel, row.watchState, row.monitoringMark, row.pairValues)

    // ---- the stalkerware list ----

    /**
     * Compares the stored rows that [batch] has not compared yet and that are of another list than the one of now
     * ([StalkerwareRows.waits]); each at most once. A match that comes or goes is written with its alert; anything
     * else, only in the columns of the comparison. Returns how many rows changed.
     */
    private suspend fun compareRows(batch: Batch): Int =
        batch.second.compareAll(results.all().filter { it.packageName != selfPackage }) { was, now ->
            if (isListed(now) != isListed(was)) {
                write(batch, was, now)
            } else {
                withdrawals.write(since) { withdrawnAt ->
                    val listAt = now.without(withdrawnAt).stalkerwareListAtUnix
                    results.setStalkerware(now.packageName, now.stalkerwareMatch, listAt, now.pairValues)
                }
            }
        }

    // ---- Room and the alert sink ----

    /**
     * Writes [scanned], compared with the stalkerware list, and its alert, in this order (spec Plan 5b §5.2 point 3):
     * (0) a new alert merited, the sink forgets the record of an earlier one ([AppAlertSink.newAlertMerited]; failing,
     * nothing is written and the call throws); (1) the row, with the mark [AlertPolicy.carriedMark] gives (a new alert
     * merited clears it; nothing else touches it); (2) the sink publishes what the stored row asks for; (3) the mark of
     * what was published (null when retired). Without permission (3) is not written, so the sweep posts it later; if
     * the process dies between (1) and (3), the sweep posts it at the next start. A failing publish is logged and the
     * queue goes on. The trust is read first; once the write starts it runs to the end even if the call is cancelled,
     * alone with the sweeps, and the mark it carries is the stored one of now.
     */
    private suspend fun write(
        batch: Batch,
        previous: AppScanResultEntity?,
        scanned: AppScanResultEntity,
    ): AppScanResultEntity {
        // Before anything is stored: one write, and one alert for all that is known of the app.
        val row = batch.second.compared(previous, scanned)
        // Uninstalled and installed again since the last pass: whoever trusted the one before has not seen this one.
        val replaced = previous?.takeUnless { sameInstall(it, row) }
        val nowMs = clock()
        val isTrusted = isTrusted(row, replaced, nowMs)
        return withContext(NonCancellable) {
            alone {
                trustOfGone.forgetEarlier(row, replaced, clock())
                // The stored mark of now: a sweep may have written it since [previous] was read. Another install of
                // the package (audit I2: uninstalled, its row kept, installed again) has no previous: alerted afresh.
                val before =
                    previous
                        ?.takeIf { sameInstall(it, row) }
                        ?.copy(alertedKind = results.get(previous.packageName)?.alertedKind)
                val merited = AlertPolicy.decide(before, row, isTrusted) != null
                val marked = row.copy(alertedKind = AlertPolicy.carriedMark(before, row, isTrusted))
                // Before the row (review I1): once it is stored, a death or a failure here would leave the sweep an
                // earlier alert's record to take the new one for. A drop that fails stores nothing: the next pass
                // derives the new alert again, as after a row that could not be written.
                if (merited) alerts.newAlertMerited(marked.packageName)
                withdrawals.write(since) { withdrawnAt -> results.upsert(marked.without(withdrawnAt)) }
                // Emulator tests only (debug build): a death here leaves a verdict stored but not alerted.
                TestHooks.point("after-verdict-write")
                val action = AlertPolicy.action(marked, isTrusted)
                val published =
                    tellAlerts("app scan: alert failed", Published.NOTHING) { alerts.publish(marked, isTrusted) }
                when {
                    published == Published.POSTED && action is AlertAction.Post -> {
                        results.setAlerted(marked.packageName, action.kind)
                    }

                    published == Published.RETIRED -> {
                        results.setAlerted(marked.packageName, null)
                    }
                }
                marked
            }
        }
    }

    /**
     * [stored] and [row] are of one install: the same `firstInstallTime`, or one of them not known. Known edge (review
     * S-m9), accepted: a row from before MIGRATION_4_5 has no `firstInstallTime`, so if the app is uninstalled and
     * installed again before that row's first rescan, its alert mark is carried to the new install once (its alert is
     * not posted again). It happens at most once per row; every later row has the time.
     */
    private fun sameInstall(
        stored: AppScanResultEntity,
        row: AppScanResultEntity,
    ): Boolean {
        val before = stored.firstInstallTime ?: return true
        return row.firstInstallTime == null || row.firstInstallTime == before
    }

    /** Runs [block] alone with the alert sweeps (none: as it is). */
    private suspend fun <T> alone(block: suspend () -> T): T = sweeper?.exclusive(block) ?: block()

    /** The only call into the alert sink: cancellation passes, any other failure is logged and the queue goes on. */
    @Suppress("TooGenericExceptionCaught") // The alert sink must never stop the queue.
    private inline fun <T> tellAlerts(
        what: String,
        fallback: T,
        tell: () -> T,
    ): T =
        try {
            tell()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog(what, e)
            fallback
        }

    /**
     * The rule of trust, and not one that is of the install that was [replaced] ([notOfInstall]); a trust row that
     * cannot be read is no trust.
     */
    @Suppress("TooGenericExceptionCaught") // A trust row that cannot be read is no trust; cancellation is rethrown.
    private suspend fun isTrusted(
        row: AppScanResultEntity,
        replaced: AppScanResultEntity?,
        nowMs: Long,
    ): Boolean =
        try {
            val trust = trusted.get(row.packageName)
            isTrusted(row, trust) && trust != null && !notOfInstall(row, trust, replaced, nowMs)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: trust unreadable, alerting as untrusted", e)
            false
        }

    /** Deletes what is kept of [name], which is gone ([delete]), if there is any. Always null: nothing was written. */
    private suspend fun drop(
        name: String,
        stored: AppScanResultEntity?,
    ): AppScanResultEntity? {
        if (stored != null || name in trustOfGone.names()) delete(listOf(name))
        return null
    }

    /**
     * Deletes in statements of at most 900 names (below SQLite's oldest limit of 999 bound variables). Each name's
     * alert is retired first, then the rows are deleted (spec Plan 5b §5.2 point 5: a process that dies in between
     * leaves a row without an alert, never an alert without a row); a failing sink is logged and the queue goes on.
     * Last, the trust of those that Android no longer knows ([TrustOfGone]): the other way round, a cut would leave an
     * alert of an app that is gone. Like [write], each chunk runs to the end once started, even if the call is
     * cancelled.
     */
    private suspend fun delete(names: List<String>) {
        names.chunked(MAX_DELETE_NAMES).forEach { chunk ->
            withContext(NonCancellable) {
                alone {
                    chunk.forEach { name -> tellAlerts("app scan: alert removal failed", Unit) { alerts.retire(name) } }
                    results.delete(chunk)
                    trustOfGone.forgetUnknown(chunk)
                }
            }
        }
    }

    private suspend fun recordReconcile() = updateCursor { it.copy(lastFullReconcileMs = clock()) }

    /**
     * A full pass ([scanAll], [reconcile]) ran to its end: when it was healthy ([Batch.healthy]), one cursor write
     * records the analyzer's version it ran with (the next pass retries the analyzer's failures only if it changes)
     * and clears the stop of an earlier pass (N2 and N3). Not when step 2 was stopped or met
     * an unavailable analyzer: the apps waiting for a retry keep it, and the stop has not been seen to go away. A
     * cancelled pass never gets here; [scanPackages] never calls it.
     */
    private suspend fun recordHealthyPass(batch: Batch) {
        if (!batch.healthy) return
        val version = batch.start.analyzerVersion
        updateCursor { it.copy(analyzerVersion = version ?: it.analyzerVersion, trackerStepStoppedMs = null) }
    }

    // A cursor that cannot be written only makes the next reconcile sooner, or a retry come again.
    @Suppress("TooGenericExceptionCaught")
    private suspend fun updateCursor(transform: (ScanCursor) -> ScanCursor) {
        try {
            cursor.update(transform)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: scan cursor not written", e)
        }
    }

    private companion object {
        const val MAX_PATHS = 256
        const val MAX_DELETE_NAMES = 900
        const val RETRY_FAILED_AFTER_MS = 24L * 60 * 60 * 1000
        const val ISSUE_UNREADABLE = "unreadable"

        /**
         * The tracker issue Plan 5b Task 2 stored on a fully analysed app before the tracker step existed (status
         * PARTIAL). No code writes it any more; a row that has it is analysed again in full [S2].
         */
        const val LEGACY_TRACKERS_PENDING = "pending"

        /** Step 2's issues counted towards [ANALYZER_FAILURES_TO_STOP], and retried on a new analyzer version. */
        val ANALYZER_FAILURES = setOf(TrackerIssue.ANALYZER_DIED, TrackerIssue.ANALYZER_TIMEOUT)

        /** Analyzer failures in a row that stop step 2 for the rest of a call. */
        const val ANALYZER_FAILURES_TO_STOP = 3

        /** Failures that say nothing about the app: retried on every pass. */
        val TRANSIENT_FAILURES = setOf(ScanFailure.ENGINE_UNAVAILABLE, ScanFailure.NO_HASH_LIST)
    }
}
