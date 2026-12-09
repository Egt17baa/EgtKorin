// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanDao
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.data.TrustedAppDao
import io.github.egt17baa.egtkorin.filter.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Told after every row the scanner writes. [trusted]: the user trusts this package and [current] is signed by the
 * same certificate (an unknown signer is never trusted). Called on the scanner's thread; it must not block for long.
 */
fun interface AppAlertSink {
    fun onResult(
        previous: AppScanResultEntity?,
        current: AppScanResultEntity,
        trusted: Boolean,
    )

    /** Told after [packageName]'s row was deleted (the app is gone). Called on the scanner's thread. */
    fun onRemoved(packageName: String) {}
}

/**
 * The app scan queue (spec Plan 5a §7): one serial, cancellable queue. Per app: facts, native scan, score, Room,
 * alert. Every public method takes the queue, runs on [dispatcher] (I/O), checks cancellation between apps, opens at
 * most one native session per call, writes each app in its own short statement (never one transaction for a pass)
 * and returns how many rows it wrote (skipped and deleted apps do not count). With the module off, or settings that
 * cannot be read, every method returns 0 and touches nothing. A Room write that fails (a full disk) ends the call:
 * the session is closed, the exception reaches the caller, and the remaining apps wait for the next call.
 *
 * An app is unchanged when its version code, update time, APK paths and required kind of analysis are the stored
 * ones. Unchanged apps are not read again: a newer hash list only re-matches the stored hashes; an unchanged FAILED
 * row is retried when forced, when the engine or the hash list was missing, or a day after it failed. A failed scan of
 * an unchanged app never replaces a valid result. EgtKorin itself ([selfPackage]) is never scanned.
 */
@Suppress("LongParameterList", "TooManyFunctions") // The queue's collaborators, as Task 10 defines them.
class AppScanner(
    private val apps: InstalledApps,
    private val engine: ScanEngine,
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
) : AppScanQueue {
    private val queue = Mutex()
    private val progressState = MutableStateFlow(ScanProgress.IDLE)
    private val rootState = MutableStateFlow<Set<RootSignal>>(emptySet())

    val progress: StateFlow<ScanProgress> = progressState.asStateFlow()

    /** The root hints of the last batch that needed them (empty until then). */
    val rootSignals: StateFlow<Set<RootSignal>> = rootState.asStateFlow()

    /** Scans [names] (deleting the rows of those no longer installed); [force] re-reads unchanged apps too. */
    override suspend fun scanPackages(
        names: Collection<String>,
        force: Boolean,
    ): Int =
        serial { current ->
            Batch(current, force).use { batch ->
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
    suspend fun scanAll(force: Boolean = false): Int = serial { current -> Batch(current, force).use { pass(it) } }

    /**
     * Installed apps against Room: new or changed apps are scanned, uninstalled ones deleted, rows of an older hash
     * list re-matched, and then every other row re-scored from the facts ([rescore]). Records the time of the reconcile
     * in the scan cursor.
     */
    override suspend fun reconcile(): Int =
        serial { current ->
            Batch(current, force = false).use { batch ->
                val written = pass(batch) + rescoreRows(batch, results.all())
                recordReconcile()
                written
            }
        }

    /**
     * Rows whose hash list is not the current one, matched again from their stored hashes, without reading any APK.
     * A row that stops being KNOWN_MALWARE (its hash left the list), or whose stored hash is unreadable, is scanned
     * from its APKs in the same pass. Returns how many rows became KNOWN_MALWARE. No hash list: 0, nothing touched.
     */
    suspend fun rematchHashes(): Int =
        serial { current ->
            Batch(current, force = false).use { batch ->
                val at = batch.hashesAt ?: return@use 0
                val stale = results.all().filter { it.status != ScanStatus.FAILED && it.hashesListAtUnix != at }
                var newlyKnown = 0
                stale.forEachIndexed { i, row ->
                    step(i, stale.size, row.packageName)
                    val written = rematchOrRescan(batch, row)
                    if (written?.verdict == AppVerdict.KNOWN_MALWARE && row.verdict != AppVerdict.KNOWN_MALWARE) {
                        newlyKnown++
                    }
                }
                newlyKnown
            }
        }

    /**
     * The risk of unchanged, fully analysed rows (not FAILED, not KNOWN_MALWARE) computed again from the facts of now,
     * on the stored file data: no native session, no APK read. [names] null = every stored row. A row is written, and
     * the alert sink told, only when its verdict or reasons changed; its scan time stays. An app no longer installed
     * is deleted; one whose facts cannot be read is left as it is. A lower verdict is not written while a fact it would
     * rest on is unknown (a failed read scores as absent), and a PARTIAL row stays PARTIAL. Returns how many rows
     * changed.
     */
    override suspend fun rescore(names: Collection<String>?): Int =
        serial { current ->
            Batch(current, force = false).use { batch ->
                val rows = names?.distinct()?.mapNotNull { results.get(it) } ?: results.all()
                rescoreRows(batch, rows)
            }
        }

    // ---- the queue ----

    /** Runs [block] alone on the queue with the current settings, or returns 0 when the module is off. */
    private suspend fun serial(block: suspend (Settings) -> Int): Int =
        withContext(dispatcher) {
            queue.withLock {
                val current = readSettings()
                if (current?.appScanEnabled != true) return@withLock 0
                try {
                    block(current)
                } finally {
                    progressState.value = ScanProgress.IDLE
                }
            }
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
        val settings: Settings,
        val force: Boolean,
    ) : AutoCloseable {
        val hashesAt: Long? = readHashesListAt()
        val caps: ActiveCapabilities by lazy { apps.capabilities() }
        private val rootSuspected: Boolean by lazy { root.check().also { rootState.value = it }.isNotEmpty() }
        private var session: ScanSession? = null
        private var openFailure: Throwable? = null

        /** Packages whose facts this batch read and scored: [reconcile]'s re-score skips them. */
        val scored = mutableSetOf<String>()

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
                    Result.failure(e)
                } catch (e: LinkageError) {
                    Result.failure(e)
                }
            openFailure = opened.exceptionOrNull()
            return opened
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

    /** Every installed app but this one; rows of apps no longer installed are deleted first. */
    private suspend fun pass(batch: Batch): Int {
        val installed = apps.summaries().filter { it.packageName != selfPackage }
        val stored = results.all().associateBy { it.packageName }
        val names = installed.mapTo(HashSet()) { it.packageName }
        delete(stored.keys.filter { it !in names })
        var written = 0
        installed.forEachIndexed { i, summary ->
            step(i, installed.size, summary.packageName)
            if (process(batch, summary.packageName, summary, stored[summary.packageName]) != null) written++
        }
        return written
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
            when (val read = readFacts(batch, name)) {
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
                    is Rematch.Written -> Settled(r.row)
                }
            }
        }

    private enum class Plan { SKIP, REMATCH, SCAN }

    private fun plan(
        batch: Batch,
        summary: AppSummary,
        stored: AppScanResultEntity,
    ): Plan =
        when {
            !sameApp(summary, stored) || stored.fullAnalysis != batch.requiresFull(summary.system) -> Plan.SCAN
            stored.status == ScanStatus.FAILED -> if (retries(batch, stored)) Plan.SCAN else Plan.SKIP
            batch.force || stored.files.isEmpty() || stored.files.any { it.undecodable() } -> Plan.SCAN
            batch.hashesAt != null && stored.hashesListAtUnix != batch.hashesAt -> Plan.REMATCH
            else -> Plan.SKIP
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

            is Rematch.Written -> {
                r.row
            }

            Rematch.NeedsScan -> {
                when (val read = readFacts(batch, row.packageName)) {
                    is FactsRead.Failed -> unreadable(batch, row.packageName, null, row, read.error)
                    is FactsRead.Gone -> drop(row.packageName, row)
                    is FactsRead.Found -> scanApp(batch, read.facts, row, retried = false)
                }
            }
        }
    }

    // ---- re-matching stored hashes ----

    private sealed interface Rematch {
        data object NeedsScan : Rematch

        data object Kept : Rematch

        class Written(
            val row: AppScanResultEntity,
        ) : Rematch
    }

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
        // A valid row without files had a corrupt cell: it is treated as changed (Task 5 minor 2).
        if (stored.files.isEmpty()) return Rematch.NeedsScan
        val hashes = stored.files.mapNotNull { it.sha256 }.map { decodeSha256(it) ?: return Rematch.NeedsScan }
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
        if (found.size != hashes.size) return Rematch.Kept
        var next = 0
        val files = stored.files.map { f -> f.copy(known = f.sha256 != null && found[next++]) }
        val known = files.any { it.known }
        val wasKnown = stored.verdict == AppVerdict.KNOWN_MALWARE
        if (wasKnown && !known) return Rematch.NeedsScan
        var row = stored.copy(files = files, hashesListAtUnix = batch.hashesAt)
        if (known) {
            val (status, verdict) = Verdicts.decide(storedScan(row), null, stored.failure, stored.fullAnalysis)
            row = row.copy(status = status, verdict = verdict)
        }
        return Rematch.Written(write(stored, row))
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

    @Suppress("TooGenericExceptionCaught") // Any failure to read the package is stored as PACKAGE_UNREADABLE.
    private fun readFacts(
        batch: Batch,
        name: String,
    ): FactsRead =
        try {
            apps.facts(name, batch.caps)?.let { FactsRead.Found(it) } ?: FactsRead.Gone
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: package unreadable", e)
            FactsRead.Failed(e)
        }

    /**
     * Scans [facts]' APKs and writes the row. When the engine throws or a file cannot be read, the facts are read
     * again once: the app is gone ⇒ its row is deleted; it changed ⇒ it is scanned once more with the new facts.
     */
    @Suppress("ReturnCount") // One early exit per outcome reads clearer than nesting.
    private suspend fun scanApp(
        batch: Batch,
        facts: AppFacts,
        stored: AppScanResultEntity?,
        retried: Boolean,
    ): AppScanResultEntity? {
        val summary = facts.summary
        val name = summary.packageName
        val paths = summary.apkPaths
        if (paths.isEmpty() || paths.size > MAX_PATHS) {
            return failed(batch, name, summary, facts, stored, ScanFailure.PACKAGE_UNREADABLE)
        }
        val full = batch.requiresFull(summary.system)
        val (scan, error) = scanInChunks(batch, paths, full)
        val thrown = error?.let(::failureOf)
        if (!retried && (error != null || scan?.files.orEmpty().any { it.issue == ISSUE_UNREADABLE })) {
            // Gone or replaced while being read? A failure to read the facts again keeps the first answer.
            val again = readFacts(batch, name)
            if (again is FactsRead.Gone) return drop(name, stored)
            if (again is FactsRead.Found && again.facts.summary != summary) {
                return scanApp(batch, again.facts, stored, retried = true)
            }
        }
        batch.scored += name
        return record(batch, facts, stored, scan, thrown, full)
    }

    /** The row of a finished scan, with the failure rules of Task 9's carries (a) and (b). */
    private suspend fun record(
        batch: Batch,
        facts: AppFacts,
        stored: AppScanResultEntity?,
        scan: NativeScan?,
        thrown: ScanFailure?,
        full: Boolean,
    ): AppScanResultEntity? {
        val summary = facts.summary
        val risk = if (full) RiskScorer.score(facts) else null
        // Only a thrown error or the first file with an issue: the tracker phase never makes a failure.
        val failure =
            thrown ?: scan
                ?.files
                ?.firstOrNull { it.issue != null }
                ?.issue
                ?.let(::failureOf)
        val (status, decided) = Verdicts.decide(scan, risk, failure, full)
        if (status == ScanStatus.FAILED && keepsValid(stored, summary)) {
            safeLog("app scan: scan failed, valid result kept")
            return null
        }
        val reasons =
            risk
                ?.takeIf { status != ScanStatus.FAILED }
                ?.reasons
                .orEmpty()
                .map { it.name }
        val held = stored?.takeIf { full && status != ScanStatus.FAILED && holdsDowngrade(it, decided, facts) }
        held?.let { safeLog("app scan: lower risk from unknown facts on a rescan, stored verdict kept") }
        val row =
            AppScanResultEntity(
                packageName = summary.packageName,
                label = facts.label,
                versionName = facts.versionName,
                versionCode = summary.versionCode,
                lastUpdateTime = summary.lastUpdateTime,
                pathsKey = pathsKey(summary.apkPaths),
                files =
                    scan?.files.orEmpty().zip(summary.apkPaths) { f, path ->
                        ScannedFile(path.substringAfterLast('/'), f.sha256, f.known, f.issue)
                    },
                system = summary.system,
                fullAnalysis = full,
                status = status,
                failure = failure ?: if (status == ScanStatus.FAILED) failedWithoutCause(scan) else null,
                verdict = held?.verdict ?: decided,
                reasons = held?.reasons ?: reasons,
                trackers = scan?.trackers.orEmpty(),
                trackerIssues = scan?.trackerIssues.orEmpty(),
                signingDigest = facts.signingDigest,
                hashesListAtUnix = if (scan?.hashesLoaded == true) batch.hashesAt else null,
                scannedAtMs = clock(),
            )
        return write(stored, row)
    }

    /**
     * A rescan (an updated app or a forced one) of a valid, fully analysed HIGH or MEDIUM row would lower it while a
     * fact is unknown ([unknownBehind]): the new files and version are stored with the stored verdict and reasons,
     * which the first re-score with every fact known may then lower. KNOWN_MALWARE is never held, on either side.
     */
    private fun holdsDowngrade(
        stored: AppScanResultEntity,
        decided: AppVerdict,
        facts: AppFacts,
    ): Boolean =
        stored.fullAnalysis &&
            stored.status != ScanStatus.FAILED &&
            stored.verdict in HELD_VERDICTS &&
            decided in LOWER_VERDICTS &&
            rank(decided) < rank(stored.verdict) &&
            unknownBehind(stored, facts)

    /** `decide` said FAILED without a failure: say why all the same (Task 9 carry (a)). */
    private fun failedWithoutCause(scan: NativeScan?): ScanFailure =
        when {
            scan != null && !scan.hashesLoaded -> ScanFailure.NO_HASH_LIST
            scan == null || scan.files.isEmpty() -> ScanFailure.PACKAGE_UNREADABLE
            else -> ScanFailure.ENGINE_ERROR
        }

    /**
     * More than 64 paths: calls of at most 64, in order; files concatenated, trackers and their issues united. Each
     * call is caught on its own: when one throws (or the session cannot open) the scan stops there, and the files of
     * the earlier calls are kept with the error, so a known hash already found still decides (KNOWN_MALWARE, PARTIAL).
     * The kept files are a prefix of the paths, in order. Null scan: not even the first call returned. Cancellation is
     * checked before every call after the first; a cancelled app stores no row.
     */
    @Suppress("TooGenericExceptionCaught") // Engine failures become the row's failure; cancellation is rethrown.
    private suspend fun scanInChunks(
        batch: Batch,
        paths: List<String>,
        full: Boolean,
    ): Pair<NativeScan?, Throwable?> {
        val parts = mutableListOf<NativeScan>()
        var error: Throwable? = null
        for (chunk in paths.chunked(MAX_PATHS_PER_CALL)) {
            // «Pausar» waits for at most one call (90 s plus one file), not for every call of a large app.
            if (parts.isNotEmpty()) currentCoroutineContext().ensureActive()
            try {
                parts += batch.session().scan(chunk, full)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e
            } catch (e: LinkageError) {
                error = e
            }
            if (error != null) break
        }
        error?.let { safeLog("app scan: engine failed", it) }
        val scan =
            parts.singleOrNull() ?: parts.takeIf { it.isNotEmpty() }?.let {
                NativeScan(
                    hashesLoaded = it.all { p -> p.hashesLoaded },
                    files = it.flatMap { p -> p.files },
                    trackers = it.flatMap { p -> p.trackers }.distinct(),
                    trackerIssues = it.flatMap { p -> p.trackerIssues }.distinct(),
                )
            }
        return scan to error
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

    /**
     * A FAILED row with no scan. The fields come from [facts], [summary] or [stored], in that order; with none of
     * them the label is the package name and the version and paths are empty (0 and ""), never invented.
     */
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
        val base = stored ?: unknownRow(name)
        val listed =
            summary?.let {
                base.copy(
                    versionCode = it.versionCode,
                    lastUpdateTime = it.lastUpdateTime,
                    pathsKey = pathsKey(it.apkPaths),
                    system = it.system,
                    fullAnalysis = batch.requiresFull(it.system),
                )
            } ?: base
        val named =
            facts?.let { listed.copy(label = it.label, versionName = it.versionName, signingDigest = it.signingDigest) }
                ?: listed
        val row =
            named.copy(
                files = emptyList(),
                status = ScanStatus.FAILED,
                failure = failure,
                verdict = AppVerdict.UNSCANNED,
                reasons = emptyList(),
                trackers = emptyList(),
                trackerIssues = emptyList(),
                hashesListAtUnix = null,
                scannedAtMs = clock(),
            )
        return write(stored, row)
    }

    /** A valid row of an app that did not change (or whose change cannot be seen): a failure must not replace it. */
    private fun keepsValid(
        stored: AppScanResultEntity?,
        summary: AppSummary?,
    ): Boolean = stored != null && stored.status != ScanStatus.FAILED && (summary == null || sameApp(summary, stored))

    // ---- re-scoring from the facts ----

    private suspend fun rescoreRows(
        batch: Batch,
        rows: List<AppScanResultEntity>,
    ): Int {
        var changed = 0
        rows.forEachIndexed { i, row ->
            step(i, rows.size, row.packageName)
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
        val read = readFacts(batch, name)
        if (read is FactsRead.Gone) drop(name, row)
        // Facts that cannot be read leave the row as it is.
        val facts = (read as? FactsRead.Found)?.facts ?: return false
        if (!sameApp(facts.summary, row) || !batch.requiresFull(facts.summary.system)) return false
        val risk = RiskScorer.score(facts)
        val (decided, verdict) = Verdicts.decide(storedScan(row), risk, row.failure, fullAnalysis = true)
        val reasons = risk.reasons.map { it.name }
        if (verdict == row.verdict && reasons == row.reasons) return false
        if (rank(verdict) < rank(row.verdict) && unknownBehind(row, facts)) {
            safeLog("app scan: lower risk from unknown facts, stored verdict kept")
            return false
        }
        // The stored tracker issues may have been lost to a corrupt cell: a rescore never completes an analysis.
        val status = if (row.status == ScanStatus.PARTIAL) ScanStatus.PARTIAL else decided
        write(row, row.copy(status = status, verdict = verdict, reasons = reasons))
        return true
    }

    /**
     * A fact the stored reasons rest on, or any `*_ACTIVE` fact, is unknown now (a failed read, scored as absent):
     * a lower verdict would rest on not knowing, so the stored one stays.
     */
    private fun unknownBehind(
        row: AppScanResultEntity,
        facts: AppFacts,
    ): Boolean {
        val activeUnknown =
            facts.accessibilityEnabled == null ||
                facts.deviceAdminActive == null ||
                facts.notificationListenerEnabled == null
        return activeUnknown ||
            row.reasons.any { reason ->
                when (reason) {
                    RiskReason.OVERLAY.name -> facts.overlayAllowed == null
                    RiskReason.HIDDEN_FROM_LAUNCHER.name -> facts.hiddenFromLauncher == null
                    RiskReason.UNKNOWN_SOURCE.name -> facts.origin == InstallOrigin.UNREADABLE
                    else -> false
                }
            }
    }

    private fun rank(verdict: AppVerdict): Int =
        when (verdict) {
            AppVerdict.HIGH -> RANK_HIGH
            AppVerdict.MEDIUM -> RANK_MEDIUM
            else -> RANK_LOW
        }

    private fun rescorable(row: AppScanResultEntity): Boolean =
        row.status != ScanStatus.FAILED &&
            row.verdict != AppVerdict.KNOWN_MALWARE &&
            row.fullAnalysis &&
            row.files.isNotEmpty()

    // ---- Room and the alert sink ----

    /** Writes [row] (one statement) and tells the alert sink; a failing sink is logged and the queue goes on. */
    @Suppress("TooGenericExceptionCaught")
    private suspend fun write(
        previous: AppScanResultEntity?,
        row: AppScanResultEntity,
    ): AppScanResultEntity {
        results.upsert(row)
        val isTrusted = isTrusted(row)
        try {
            alerts.onResult(previous, row, isTrusted)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: alert failed", e)
        }
        return row
    }

    /** Trusted only with a trust row and the same known signer; a trust row that cannot be read is no trust. */
    @Suppress("TooGenericExceptionCaught")
    private suspend fun isTrusted(row: AppScanResultEntity): Boolean =
        try {
            val trust = trusted.get(row.packageName)
            trust != null && row.signingDigest != null && trust.signingDigest == row.signingDigest
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: trust unreadable, alerting as untrusted", e)
            false
        }

    /** Deletes [name]'s row if there is one. Always null: nothing was written. */
    private suspend fun drop(
        name: String,
        stored: AppScanResultEntity?,
    ): AppScanResultEntity? {
        if (stored != null) delete(listOf(name))
        return null
    }

    /**
     * Deletes in statements of at most 900 names (SQLite's 999 bound variables before 3.32, API 26–29), then tells the
     * alert sink about each name of the statement; a failing sink is logged and the queue goes on.
     */
    @Suppress("TooGenericExceptionCaught") // As in write: the alert sink must never stop the queue.
    private suspend fun delete(names: List<String>) {
        names.chunked(MAX_DELETE_NAMES).forEach { chunk ->
            results.delete(chunk)
            chunk.forEach { name ->
                try {
                    alerts.onRemoved(name)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    safeLog("app scan: alert removal failed", e)
                }
            }
        }
    }

    @Suppress("TooGenericExceptionCaught") // A cursor that cannot be written only makes the next reconcile sooner.
    private suspend fun recordReconcile() {
        try {
            cursor.update { it.copy(lastFullReconcileMs = clock()) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: scan cursor not written", e)
        }
    }

    private companion object {
        const val MAX_PATHS_PER_CALL = 64
        const val MAX_PATHS = 256
        const val MAX_DELETE_NAMES = 900
        const val RANK_LOW = 0
        const val RANK_MEDIUM = 1
        const val RANK_HIGH = 2
        const val RETRY_FAILED_AFTER_MS = 24L * 60 * 60 * 1000
        const val ISSUE_UNREADABLE = "unreadable"
        const val SHA256_BYTES = 32
        const val HEX_RADIX = 16

        /** A rescan holds a downgrade only from these stored verdicts, and only to [LOWER_VERDICTS]. */
        val HELD_VERDICTS = setOf(AppVerdict.HIGH, AppVerdict.MEDIUM)
        val LOWER_VERDICTS = setOf(AppVerdict.MEDIUM, AppVerdict.LOW)

        /** Failures that say nothing about the app: retried on every pass. */
        val TRANSIENT_FAILURES = setOf(ScanFailure.ENGINE_UNAVAILABLE, ScanFailure.NO_HASH_LIST)

        fun pathsKey(paths: List<String>): String = paths.joinToString("\n")

        /** A row of a package nothing is known about: its name as the label, no version (0), no paths (""). */
        fun unknownRow(name: String) =
            AppScanResultEntity(
                packageName = name,
                label = name,
                versionName = null,
                versionCode = 0,
                lastUpdateTime = 0,
                pathsKey = "",
                files = emptyList(),
                system = false,
                fullAnalysis = false,
                status = ScanStatus.FAILED,
                failure = null,
                verdict = AppVerdict.UNSCANNED,
                reasons = emptyList(),
                trackers = emptyList(),
                trackerIssues = emptyList(),
                signingDigest = null,
                hashesListAtUnix = null,
                scannedAtMs = 0,
            )

        fun sameApp(
            summary: AppSummary,
            stored: AppScanResultEntity,
        ): Boolean =
            summary.versionCode == stored.versionCode &&
                summary.lastUpdateTime == stored.lastUpdateTime &&
                pathsKey(summary.apkPaths) == stored.pathsKey

        /** The stored files as the engine reported them, for [Verdicts.decide]; only valid rows had a hash list. */
        fun storedScan(row: AppScanResultEntity): NativeScan =
            NativeScan(
                hashesLoaded = true,
                files = row.files.map { FileScan(it.sha256, 0, it.known, it.issue) },
                trackers = row.trackers,
                trackerIssues = row.trackerIssues,
            )

        fun ScannedFile.undecodable(): Boolean = sha256 != null && decodeSha256(sha256) == null

        /** Strictly 64 lowercase hex digits to 32 bytes; anything else is null. */
        fun decodeSha256(hex: String): ByteArray? {
            if (hex.length != SHA256_BYTES * 2 || hex.any { it !in '0'..'9' && it !in 'a'..'f' }) return null
            return ByteArray(SHA256_BYTES) { hex.substring(it * 2, it * 2 + 2).toInt(HEX_RADIX).toByte() }
        }
    }
}
