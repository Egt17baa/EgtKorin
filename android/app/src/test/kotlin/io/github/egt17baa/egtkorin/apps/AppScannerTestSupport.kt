// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanDao
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppTrackerColumns
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.data.TrustedAppDao
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.lists.ListWithdrawals
import io.github.egt17baa.egtkorin.lists.without
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import java.io.IOException
import java.security.MessageDigest

internal const val SELF = "io.github.egt17baa.egtkorin"
internal const val DAY_MS = 24L * 60 * 60 * 1000

/** What [appFacts] scores without accessibility on, in the scorer's order. */
internal val LOW_REASONS = listOf("OVERLAY", "SMS", "ACCESSIBILITY_DECLARED")

/** The engine's hash of [path] in these tests: the SHA-256 of the path text, as lowercase hex. */
internal fun hashOf(path: String): String =
    MessageDigest.getInstance("SHA-256").digest(path.toByteArray()).joinToString("") { "%02x".format(it) }

internal fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

@Suppress("LongParameterList") // Each test names only what it changes.
internal fun appFacts(
    name: String,
    version: Long = 1,
    updated: Long = 10,
    paths: List<String> = listOf("/data/app/$name/base.apk"),
    system: Boolean = false,
    signing: String? = "sig-1",
    accessibility: Boolean? = false,
    firstInstall: Long? = null,
): AppFacts =
    AppFacts(
        summary = AppSummary(name, version, updated, paths, system, firstInstall),
        label = "Label $name",
        versionName = "v$version",
        requested = setOf(SensitivePermission.SYSTEM_ALERT_WINDOW, SensitivePermission.READ_SMS),
        granted = setOf(SensitivePermission.READ_SMS),
        declaresAccessibilityService = true,
        declaresNotificationListener = false,
        declaresDeviceAdmin = false,
        accessibilityEnabled = accessibility,
        deviceAdminActive = false,
        notificationListenerEnabled = false,
        // As when AppOps does not say (review C1).
        overlayAllowed = null,
        origin = InstallOrigin.KNOWN_STORE,
        installerPackage = "com.android.vending",
        hiddenFromLauncher = false,
        signingDigest = signing,
        defaultSmsApp = false,
        declaresVpn = false,
        declaresKeyboard = false,
        keyboardSelected = false,
        declaresAutofill = false,
        autofillSelected = false,
        monitoring = MonitoringMark.NONE,
        fromGooglePlay = true,
        pairValues = emptyList(),
    )

internal class FakeApps : InstalledApps {
    val installed = linkedMapOf<String, AppFacts>()
    val throwing = mutableMapOf<String, Exception>()
    val factsCalls = mutableListOf<String>()

    /** The packages whose files were opened to read what they declare about themselves, in order. */
    val markReads = mutableListOf<String>()
    var capabilityReads = 0

    /** Runs before each answer of [facts]: lets a test change the device between two reads. */
    var beforeFacts: (String) -> Unit = {}

    fun install(f: AppFacts) {
        installed[f.summary.packageName] = f
    }

    /** Replaces the list of apps: one that fails, or that comes short. */
    var listing: (() -> List<AppSummary>)? = null

    /** What Android answers of an app asked for by itself (null: the read failed); by default, if it is installed. */
    val known = mutableMapOf<String, Boolean?>()
    val asked = mutableListOf<String>()

    override fun summaries(): List<AppSummary> = listing?.invoke() ?: installed.values.map { it.summary }

    override fun isKnown(packageName: String): Boolean? {
        asked += packageName
        return if (packageName in known) known[packageName] else packageName in installed
    }

    override fun capabilities(): ActiveCapabilities {
        capabilityReads++
        return ActiveCapabilities(emptySet(), emptySet(), emptySet())
    }

    override fun facts(
        packageName: String,
        caps: ActiveCapabilities,
        knownMark: (AppSummary) -> MonitoringMark?,
    ): AppFacts? {
        factsCalls += packageName
        beforeFacts(packageName)
        throwing[packageName]?.let { throw it }
        val facts = installed[packageName] ?: return null
        val known = knownMark(facts.summary)
        if (known == null) markReads += packageName
        return facts.copy(monitoring = known ?: facts.monitoring)
    }

    override fun pairValues(packageName: String): List<String>? = installed[packageName]?.pairValues

    override fun changedSince(sequence: Int): ChangedPackages? = null

    override fun bootCount(): Int? = null
}

internal class FakeEngine(
    private val hashesAtReads: () -> Unit = {},
) : ScanEngine {
    var opens = 0
    var closes = 0
    var openError: Throwable? = null
    var scanError: Throwable? = null
    var hashesLoaded = true
    val malware = mutableSetOf<String>()
    val issues = mutableMapOf<String, String>()

    /** The paths of each `hash` call, in order. */
    val scans = mutableListOf<List<String>>()

    /** The budget of each `hash` call, in order. */
    val budgets = mutableListOf<Long>()
    val matched = mutableListOf<List<String>>()
    var onScan: (List<String>) -> Unit = {}

    /** Errors thrown by one call of `hash` only, by its index (0 = first call). */
    val callErrors = mutableMapOf<Int, Throwable>()

    override fun open(): ScanSession {
        hashesAtReads()
        opens++
        openError?.let { throw it }
        return object : ScanSession {
            /** The hash step, as the engine's: no trackers and no tracker issues. */
            override fun hash(
                paths: List<String>,
                budgetMs: Long,
            ): NativeScan {
                scans += paths
                budgets += budgetMs
                onScan(paths)
                scanError?.let { throw it }
                callErrors[scans.size - 1]?.let { throw it }
                val files =
                    paths.map { p ->
                        val issue = issues[p]
                        if (issue != null) {
                            FileScan(null, 1, false, issue)
                        } else {
                            val h = hashOf(p)
                            FileScan(h, 1, hashesLoaded && h in malware, null)
                        }
                    }
                return NativeScan(hashesLoaded, files, emptyList(), emptyList())
            }

            override fun match(hashes: List<ByteArray>): BooleanArray {
                val asHex = hashes.map(::hex)
                matched += asHex
                return BooleanArray(asHex.size) { asHex[it] in malware }
            }

            override fun close() {
                closes++
            }
        }
    }
}

internal class FakeResults : AppScanDao {
    val rows = linkedMapOf<String, AppScanResultEntity>()
    val deletes = mutableListOf<List<String>>()
    val upserts = mutableListOf<AppScanResultEntity>()
    var failNextGet = false

    /** Each package's row as it was before its last upsert (null: none): what the scanner replaced. */
    val replaced = mutableMapOf<String, AppScanResultEntity?>()

    /**
     * Every write in order: "upsert <name>", "delete <names>", "mark <name> <kind>", "trackers <name>" (step 2),
     * "watch <name>", "compared <name>".
     */
    val writes = mutableListOf<String>()

    /** Runs after a row is stored, inside `upsert`: like Room, a cancellation here finds the row already written. */
    var afterUpsert: suspend () -> Unit = {}

    /** Runs after the rows are deleted, inside `delete`; the same as [afterUpsert]. */
    var afterDelete: suspend () -> Unit = {}

    override fun observeAll(): Flow<List<AppScanResultEntity>> = MutableStateFlow(rows.values.toList())

    override fun observe(packageName: String): Flow<AppScanResultEntity?> = MutableStateFlow(rows[packageName])

    override suspend fun get(packageName: String): AppScanResultEntity? {
        if (failNextGet) {
            failNextGet = false
            throw IOException("disk I/O error")
        }
        return rows[packageName]
    }

    override suspend fun all(): List<AppScanResultEntity> = rows.values.toList()

    override suspend fun upsert(r: AppScanResultEntity) {
        upserts += r
        writes += "upsert ${r.packageName}"
        replaced[r.packageName] = rows[r.packageName]
        rows[r.packageName] = r
        afterUpsert()
    }

    override suspend fun delete(packageNames: List<String>) {
        deletes += packageNames
        writes += "delete ${packageNames.joinToString(",")}"
        packageNames.forEach { rows.remove(it) }
        afterDelete()
    }

    override suspend fun setTrackers(columns: AppTrackerColumns) {
        writes += "trackers ${columns.packageName}"
        rows[columns.packageName]?.let {
            rows[columns.packageName] =
                it.copy(
                    trackers = columns.trackers,
                    trackerIssues = columns.trackerIssues,
                    status = columns.status,
                    trackersVersion = columns.trackersVersion,
                )
        }
    }

    override suspend fun setAlerted(
        packageName: String,
        kind: String?,
    ) {
        writes += "mark $packageName $kind"
        rows[packageName]?.let { rows[packageName] = it.copy(alertedKind = kind) }
    }

    override suspend fun setWatch(
        packageName: String,
        level: WatchLevel?,
        state: WatchState,
        mark: MonitoringMark?,
        pairValues: List<String>?,
    ) {
        writes += "watch $packageName"
        rows[packageName]?.let {
            rows[packageName] =
                it.copy(watchLevel = level, watchState = state, monitoringMark = mark, pairValues = pairValues)
        }
    }

    override suspend fun setStalkerware(
        packageName: String,
        match: StalkerwareMatch?,
        listAt: Long?,
        pairValues: List<String>?,
    ) {
        writes += "compared $packageName"
        rows[packageName]?.let {
            rows[packageName] =
                it.copy(stalkerwareMatch = match, stalkerwareListAtUnix = listAt, pairValues = pairValues)
        }
    }
}

internal class FakeTrusted : TrustedAppDao {
    val rows = mutableMapOf<String, TrustedAppEntity>()
    var failGet = false

    /** Runs at the start of `get`: lets a test suspend the trust read. */
    var beforeGet: suspend () -> Unit = {}

    /** Runs at the start of `untrust`: lets a test see when it comes, or make it fail. */
    var beforeUntrust: suspend (String) -> Unit = {}

    override fun observeAll(): Flow<List<TrustedAppEntity>> =
        if (failGet) flow { throw IOException("disk I/O error") } else MutableStateFlow(rows.values.toList())

    override suspend fun get(packageName: String): TrustedAppEntity? {
        beforeGet()
        if (failGet) throw IOException("disk I/O error")
        return rows[packageName]
    }

    override suspend fun trust(e: TrustedAppEntity) {
        rows[e.packageName] = e
    }

    override suspend fun untrust(packageName: String) {
        beforeUntrust(packageName)
        rows.remove(packageName)
    }
}

internal class FakeSettingsRepo(
    initial: Settings,
) : SettingsRepository {
    val state = MutableStateFlow(initial)
    var broken = false

    override val settings: Flow<Settings>
        get() = if (broken) flow { throw IOException("unreadable settings") } else state

    override suspend fun update(transform: (Settings) -> Settings) {
        state.value = transform(state.value)
    }
}

internal class FakeCursor : ScanCursorStore {
    val state = MutableStateFlow(ScanCursor())
    override val cursor: Flow<ScanCursor> = state

    override suspend fun update(transform: (ScanCursor) -> ScanCursor) {
        state.value = transform(state.value)
    }
}

internal data class Alert(
    val previous: AppScanResultEntity?,
    val current: AppScanResultEntity,
    val trusted: Boolean,
)

/** The fields and helpers every `AppScanner*Test` class shares: one fresh scanner fixture per test. */
@OptIn(ExperimentalCoroutinesApi::class)
abstract class AppScannerFixture {
    internal val apps = FakeApps()
    internal var hashesAt: Long? = 100L
    internal val events = mutableListOf<String>()
    internal val engine = FakeEngine(hashesAtReads = { events += "open" })

    /** Replaces [engine] (a test with the real one). */
    internal var engineOverride: ScanEngine? = null
    internal val results = FakeResults()
    internal val trusted = FakeTrusted()
    internal val settings = FakeSettingsRepo(Settings(appScanEnabled = true))
    internal val cursor = FakeCursor()
    internal var suBinary = false

    /** What `getprop` answers for each property; null is a probe that did not answer (a timeout). */
    internal var props: Map<String, String?> = emptyMap()
    internal val root =
        RootSignals(
            fileExists = { suBinary && it == SU_PATHS.first() },
            isInstalled = { false },
            buildTags = { null },
            systemProperty = { props[it] },
        )
    internal val alerts = mutableListOf<Alert>()
    internal val removed = mutableListOf<String>()
    internal var alertError: RuntimeException? = null
    internal var now = 50 * DAY_MS

    /** The monotonic clock of the apps' budgets (a test moves it, e.g. from the engine's `onScan`). */
    internal var elapsedMs = 0L

    /** Step 2; by default every app's trackers are found complete, with none. */
    internal val trackerStep = FakeTrackers()

    /** The engine's `ANALYZER_VERSION` the scanner reads (null: unreadable, as by default). */
    internal var analyzerVersion: Int? = null

    /** Replaces [trackerStep] (a test with the real `IsolatedTrackerAnalyzer`). */
    internal var trackersOverride: AppTrackerAnalyzer? = null

    /** The stored status and verdict of [name]. */
    internal fun statusAndVerdict(name: String): Pair<ScanStatus, AppVerdict> {
        val row = results.rows.getValue(name)
        return row.status to row.verdict
    }

    /** What the recording sink answers; by default nothing was done, so no mark is written. */
    internal var answer: (AppScanResultEntity, Boolean) -> Published = { _, _ -> Published.NOTHING }

    /** The comparison with the stalkerware list (none by default). */
    internal var second: StalkerwareMatcher? = null

    /** Replaces the recording sink (a test with the real `AppAlerts`). */
    internal var sink: AppAlertSink? = null

    /** The scanner's alert sweep (none by default). */
    internal var sweeper: AlertSweeper? = null

    /** The recording sink: each publish is an [Alert] (its previous row is the one the upsert replaced). */
    internal val recordingSink =
        object : AppAlertSink {
            override fun publish(
                row: AppScanResultEntity,
                trusted: Boolean,
            ): Published {
                alertError?.let { throw it }
                alerts += Alert(results.replaced[row.packageName], row, trusted)
                return answer(row, trusted)
            }

            override fun retire(packageName: String) {
                alertError?.let { throw it }
                removed += packageName
            }
        }

    /** A sink answer that does what the policy says, as `AppAlerts` does with notifications [allowed]. */
    internal fun policyAnswer(allowed: () -> Boolean = { true }): (AppScanResultEntity, Boolean) -> Published =
        { row, trusted ->
            when (AlertPolicy.action(row, trusted)) {
                AlertAction.None -> Published.NOTHING
                AlertAction.Retire -> Published.RETIRED
                is AlertAction.Post -> if (allowed()) Published.POSTED else Published.NOT_PERMITTED
            }
        }

    /** The order of a full pass: as installed, so a test can say which app comes next (the app's own is random). */
    internal var order: (List<AppSummary>) -> List<AppSummary> = { it }

    internal val withdrawals = ListWithdrawals()

    /** The key of the lists of [at] is withdrawn: what is stored is forgotten as Room does it. */
    internal fun withdrawLists(at: Long) {
        withdrawals.withdraw(at) { bound -> results.rows.replaceAll { _, r -> r.without(bound) } }
    }

    internal fun scanner(scope: TestScope? = null) =
        AppScanner(
            apps = apps,
            engine = engineOverride ?: engine,
            trackers = trackersOverride ?: trackerStep,
            budgets = { AppBudget(clock = { elapsedMs }) },
            results = results,
            trusted = trusted,
            settings = settings,
            cursor = cursor,
            root = root,
            hashesListAt = {
                events += "hashesAt"
                hashesAt
            },
            alerts = sink ?: recordingSink,
            clock = { now },
            selfPackage = SELF,
            dispatcher = scope?.let { UnconfinedTestDispatcher(it.testScheduler) } ?: Dispatchers.IO,
            sweeper = sweeper,
            analyzerVersion = { analyzerVersion },
            order = order,
            stalkerware = second,
            withdrawals = withdrawals,
        )

    @Suppress("LongParameterList") // Each test names only what it changes.
    internal fun row(
        name: String,
        version: Long = 1,
        updated: Long = 10,
        paths: List<String> = listOf("/data/app/$name/base.apk"),
        status: ScanStatus = ScanStatus.COMPLETE,
        failure: ScanFailure? = null,
        verdict: AppVerdict = AppVerdict.LOW,
        fullAnalysis: Boolean = true,
        system: Boolean = false,
        hashesListAt: Long? = 100,
        files: List<ScannedFile> = paths.map { ScannedFile(it.substringAfterLast('/'), hashOf(it), false, null) },
        scannedAt: Long = now,
        reasons: List<String> = LOW_REASONS,
    ) = AppScanResultEntity(
        packageName = name,
        label = "Label $name",
        versionName = "v$version",
        versionCode = version,
        lastUpdateTime = updated,
        pathsKey = paths.joinToString("\n"),
        files = files,
        system = system,
        fullAnalysis = fullAnalysis,
        status = status,
        failure = failure,
        verdict = verdict,
        reasons = reasons,
        trackers = emptyList(),
        trackerIssues = emptyList(),
        signingDigest = "sig-1",
        hashesListAtUnix = hashesListAt,
        scannedAtMs = scannedAt,
        // As the scanner leaves it: nothing declared, and no level.
        watchState = WatchState.KNOWN,
        monitoringMark = MonitoringMark.NONE,
        pairValues = emptyList(),
    )

    internal fun failedRow(
        name: String,
        hashesListAt: Long? = 100,
    ) = row(
        name,
        status = ScanStatus.FAILED,
        failure = ScanFailure.TIME_LIMIT,
        verdict = AppVerdict.UNSCANNED,
        reasons = emptyList(),
        hashesListAt = hashesListAt,
    )

    internal fun hashOnlyRow(name: String) =
        row(name, system = true, fullAnalysis = false, verdict = AppVerdict.NOT_RATED, reasons = emptyList())

    internal fun store(r: AppScanResultEntity) {
        results.rows[r.packageName] = r
    }
}

/**
 * The tracker step as a test sees it: [outcome] answers each app (by its paths); every open, analysis, close and
 * release is recorded. [beforeAnalyze] runs at the start of each analysis (a test can suspend or cancel there).
 */
internal class FakeTrackers : AppTrackerAnalyzer {
    var outcome: (List<String>) -> TrackerOutcome = { TrackerOutcome.Done(emptyList(), emptyList()) }
    var beforeAnalyze: suspend () -> Unit = {}

    /** The paths of each `open`, in order. */
    val opened = mutableListOf<List<String>>()

    /** The paths of each `analyze`, in order. */
    val analyzed = mutableListOf<List<String>>()

    /** What was left of the app's time at each `analyze`. */
    val remainingAtAnalyze = mutableListOf<Long>()

    /** Every handle `open` returned, closed or not. */
    val handles = mutableListOf<Files>()
    var releases = 0

    inner class Files(
        val paths: List<String>,
    ) : AppFiles {
        var closes = 0

        override fun close() {
            closes++
        }
    }

    override fun open(paths: List<String>): AppFiles {
        opened += paths
        return Files(paths).also { handles += it }
    }

    override suspend fun analyze(
        files: AppFiles,
        budget: AppBudget,
    ): TrackerOutcome {
        val paths = (files as Files).paths
        analyzed += paths
        remainingAtAnalyze += budget.remainingMs()
        beforeAnalyze()
        return outcome(paths)
    }

    override fun release() {
        releases++
    }
}
