// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.data.AppScanDao
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.ScannedFile
import io.github.egt17baa.egtkorin.data.TrustedAppDao
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.takeWhile
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger

private const val SELF = "io.github.egt17baa.egtkorin"
private const val DAY_MS = 24L * 60 * 60 * 1000

/** What [appFacts] scores without accessibility on, in the scorer's order. */
private val LOW_REASONS = listOf("OVERLAY", "SMS", "ACCESSIBILITY_DECLARED")

/** The engine's hash of [path] in these tests: the SHA-256 of the path text, as lowercase hex. */
private fun hashOf(path: String): String =
    MessageDigest.getInstance("SHA-256").digest(path.toByteArray()).joinToString("") { "%02x".format(it) }

private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

@Suppress("LongParameterList") // Each test names only what it changes.
private fun appFacts(
    name: String,
    version: Long = 1,
    updated: Long = 10,
    paths: List<String> = listOf("/data/app/$name/base.apk"),
    system: Boolean = false,
    signing: String? = "sig-1",
    accessibility: Boolean? = false,
): AppFacts =
    AppFacts(
        summary = AppSummary(name, version, updated, paths, system),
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
        overlayAllowed = true,
        origin = InstallOrigin.KNOWN_STORE,
        installerPackage = "com.android.vending",
        hiddenFromLauncher = false,
        signingDigest = signing,
    )

private class FakeApps : InstalledApps {
    val installed = linkedMapOf<String, AppFacts>()
    val throwing = mutableMapOf<String, Exception>()
    val factsCalls = mutableListOf<String>()
    var capabilityReads = 0

    /** Runs before each answer of [facts]: lets a test change the device between two reads. */
    var beforeFacts: (String) -> Unit = {}

    fun install(f: AppFacts) {
        installed[f.summary.packageName] = f
    }

    override fun summaries(): List<AppSummary> = installed.values.map { it.summary }

    override fun capabilities(): ActiveCapabilities {
        capabilityReads++
        return ActiveCapabilities(emptySet(), emptySet(), emptySet())
    }

    override fun facts(
        packageName: String,
        caps: ActiveCapabilities,
    ): AppFacts? {
        factsCalls += packageName
        beforeFacts(packageName)
        throwing[packageName]?.let { throw it }
        return installed[packageName]
    }

    override fun changedSince(sequence: Int): ChangedPackages? = null

    override fun bootCount(): Int? = null
}

private class FakeEngine(
    private val hashesAtReads: () -> Unit = {},
) : ScanEngine {
    var opens = 0
    var closes = 0
    var openError: Throwable? = null
    var scanError: Throwable? = null
    var hashesLoaded = true
    var trackers: List<String> = emptyList()
    var trackerIssues: List<String> = emptyList()
    val malware = mutableSetOf<String>()
    val issues = mutableMapOf<String, String>()
    val scans = mutableListOf<Pair<List<String>, Boolean>>()
    val matched = mutableListOf<List<String>>()
    var onScan: (List<String>) -> Unit = {}

    /** Errors thrown by one call of `scan` only, by its index (0 = first call). */
    val callErrors = mutableMapOf<Int, Throwable>()

    override fun open(): ScanSession {
        hashesAtReads()
        opens++
        openError?.let { throw it }
        return object : ScanSession {
            override fun scan(
                paths: List<String>,
                fullAnalysis: Boolean,
            ): NativeScan {
                scans += paths to fullAnalysis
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
                return NativeScan(
                    hashesLoaded,
                    files,
                    if (fullAnalysis) trackers else emptyList(),
                    if (fullAnalysis) trackerIssues else emptyList(),
                )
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

private class FakeResults : AppScanDao {
    val rows = linkedMapOf<String, AppScanResultEntity>()
    val deletes = mutableListOf<List<String>>()
    val upserts = mutableListOf<AppScanResultEntity>()
    var failNextGet = false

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
        rows[r.packageName] = r
    }

    override suspend fun delete(packageNames: List<String>) {
        deletes += packageNames
        packageNames.forEach { rows.remove(it) }
    }

    override suspend fun staleHashes(currentAtUnix: Long): List<AppScanResultEntity> =
        rows.values.filter { it.hashesListAtUnix == null || it.hashesListAtUnix < currentAtUnix }
}

private class FakeTrusted : TrustedAppDao {
    val rows = mutableMapOf<String, TrustedAppEntity>()
    var failGet = false

    override fun observeAll(): Flow<List<TrustedAppEntity>> = MutableStateFlow(rows.values.toList())

    override suspend fun get(packageName: String): TrustedAppEntity? {
        if (failGet) throw IOException("disk I/O error")
        return rows[packageName]
    }

    override suspend fun trust(e: TrustedAppEntity) {
        rows[e.packageName] = e
    }

    override suspend fun untrust(packageName: String) {
        rows.remove(packageName)
    }
}

private class FakeSettingsRepo(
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

private class FakeCursor : ScanCursorStore {
    val state = MutableStateFlow(ScanCursor())
    override val cursor: Flow<ScanCursor> = state

    override suspend fun update(transform: (ScanCursor) -> ScanCursor) {
        state.value = transform(state.value)
    }
}

private data class Alert(
    val previous: AppScanResultEntity?,
    val current: AppScanResultEntity,
    val trusted: Boolean,
)

@OptIn(ExperimentalCoroutinesApi::class)
@Suppress("LargeClass") // One test per rule of the queue (Task 10 and its director rulings), with their doubles.
class AppScannerTest {
    private val apps = FakeApps()
    private var hashesAt: Long? = 100L
    private val events = mutableListOf<String>()
    private val engine = FakeEngine(hashesAtReads = { events += "open" })
    private val results = FakeResults()
    private val trusted = FakeTrusted()
    private val settings = FakeSettingsRepo(Settings(appScanEnabled = true))
    private val cursor = FakeCursor()
    private var suBinary = false
    private val root =
        RootSignals(
            fileExists = { suBinary && it == SU_PATHS.first() },
            isInstalled = { false },
            buildTags = { null },
            systemProperty = { null },
        )
    private val alerts = mutableListOf<Alert>()
    private val removed = mutableListOf<String>()
    private var alertError: RuntimeException? = null
    private var now = 50 * DAY_MS

    private fun scanner(scope: TestScope? = null) =
        AppScanner(
            apps = apps,
            engine = engine,
            results = results,
            trusted = trusted,
            settings = settings,
            cursor = cursor,
            root = root,
            hashesListAt = {
                events += "hashesAt"
                hashesAt
            },
            alerts =
                object : AppAlertSink {
                    override fun onResult(
                        previous: AppScanResultEntity?,
                        current: AppScanResultEntity,
                        trusted: Boolean,
                    ) {
                        alertError?.let { throw it }
                        alerts += Alert(previous, current, trusted)
                    }

                    override fun onRemoved(packageName: String) {
                        alertError?.let { throw it }
                        removed += packageName
                    }
                },
            clock = { now },
            selfPackage = SELF,
            dispatcher = scope?.let { UnconfinedTestDispatcher(it.testScheduler) } ?: Dispatchers.IO,
        )

    @Suppress("LongParameterList") // Each test names only what it changes.
    private fun row(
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
    )

    private fun failedRow(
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

    private fun hashOnlyRow(name: String) =
        row(name, system = true, fullAnalysis = false, verdict = AppVerdict.NOT_RATED, reasons = emptyList())

    private fun store(r: AppScanResultEntity) {
        results.rows[r.packageName] = r
    }

    // ---- skipping and rescanning ----

    @Test
    fun skips_unchanged_app() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            assertEquals(1, s.scanPackages(listOf("a")))
            assertEquals(1, engine.scans.size)

            assertEquals(0, s.scanPackages(listOf("a")))
            assertEquals(0, s.scanAll())
            assertEquals(1, engine.scans.size)
            assertEquals(1, results.upserts.size)
        }

    @Test
    fun failed_app_is_retried() =
        runTest {
            apps.install(appFacts("a"))
            engine.openError = ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "not loaded")
            val s = scanner(this)
            assertEquals(1, s.scanPackages(listOf("a")))
            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, results.rows.getValue("a").failure)

            engine.openError = null
            assertEquals(1, s.scanPackages(listOf("a")))

            assertEquals(ScanStatus.COMPLETE, results.rows.getValue("a").status)
            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
        }

    @Test
    fun lasting_failure_waits_a_day_unless_forced() =
        runTest {
            apps.install(appFacts("a"))
            engine.issues["/data/app/a/base.apk"] = "too_large"
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            assertEquals(ScanFailure.FILE_TOO_LARGE, results.rows.getValue("a").failure)

            assertEquals(0, s.scanPackages(listOf("a")))
            now += DAY_MS - 1
            assertEquals(0, s.scanAll())
            assertEquals(1, engine.scans.size)

            assertEquals(1, s.scanPackages(listOf("a"), force = true))
            assertEquals(2, engine.scans.size)
            now += DAY_MS
            assertEquals(1, s.scanAll())
            assertEquals(3, engine.scans.size)
        }

    @Test
    fun changed_version_is_rescanned() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", version = 2, updated = 20))

            assertEquals(1, s.scanPackages(listOf("a")))

            assertEquals(2, engine.scans.size)
            assertEquals(2L, results.rows.getValue("a").versionCode)
            assertEquals(20L, results.rows.getValue("a").lastUpdateTime)
        }

    @Test
    fun moved_paths_are_rescanned() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", paths = listOf("/data/app/other/base.apk")))

            assertEquals(1, s.scanAll())
            assertEquals(2, engine.scans.size)
        }

    @Test
    fun fullanalysis_change_is_rescanned() =
        runTest {
            store(hashOnlyRow("sys"))
            apps.install(appFacts("sys", system = true))
            settings.state.value = Settings(appScanEnabled = true, scanSystemApps = true)

            assertEquals(1, scanner(this).scanPackages(listOf("sys")))

            assertEquals(listOf(listOf("/data/app/sys/base.apk") to true), engine.scans)
            assertTrue(results.rows.getValue("sys").fullAnalysis)
        }

    @Test
    fun corrupt_files_cell_is_rescanned() =
        runTest {
            // ScanConverters decodes an unreadable JSON cell as an empty list.
            store(row("a", files = emptyList()))
            apps.install(appFacts("a"))

            assertEquals(1, scanner(this).scanAll())
            assertEquals(1, engine.scans.size)
            assertEquals(
                1,
                results.rows
                    .getValue("a")
                    .files.size,
            )
        }

    // ---- what is stored ----

    @Test
    fun scan_stores_facts_files_and_risk() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            engine.trackers = listOf("firebase")
            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, r.verdict)
            assertEquals(ScanStatus.COMPLETE, r.status)
            assertNull(r.failure)
            assertEquals(listOf("ACCESSIBILITY_ACTIVE", "OVERLAY", "SMS"), r.reasons)
            assertEquals(listOf(ScannedFile("base.apk", hashOf("/data/app/a/base.apk"), false, null)), r.files)
            assertEquals(listOf("firebase"), r.trackers)
            assertEquals("Label a", r.label)
            assertEquals("v1", r.versionName)
            assertEquals("/data/app/a/base.apk", r.pathsKey)
            assertEquals("sig-1", r.signingDigest)
            assertEquals(100L, r.hashesListAtUnix)
            assertEquals(now, r.scannedAtMs)
            assertEquals(1, engine.closes)
        }

    @Test
    fun hash_list_stamp_is_read_before_the_engine_opens() =
        runTest {
            apps.install(appFacts("a"))
            scanner(this).scanPackages(listOf("a"))

            assertEquals(listOf("hashesAt", "open"), events)
        }

    @Test
    fun package_removed_during_scan_is_dropped() =
        runTest {
            store(row("a", version = 0))
            apps.install(appFacts("a"))
            engine.onScan = { apps.installed.remove("a") }
            engine.scanError = ScanEngineException(ScanFailure.ENGINE_ERROR, "file vanished")

            assertEquals(0, scanner(this).scanPackages(listOf("a")))

            assertNull(results.rows["a"])
            assertTrue(alerts.isEmpty())
        }

    @Test
    fun app_replaced_during_scan_is_scanned_again_with_new_facts() =
        runTest {
            apps.install(appFacts("a"))
            engine.issues["/data/app/a/base.apk"] = "unreadable"
            engine.onScan = { paths ->
                if (paths == listOf("/data/app/a/base.apk")) {
                    apps.install(appFacts("a", version = 2, paths = listOf("/data/app/a2/base.apk")))
                }
            }

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            assertEquals(2, engine.scans.size)
            val r = results.rows.getValue("a")
            assertEquals(2L, r.versionCode)
            assertEquals(ScanStatus.COMPLETE, r.status)
        }

    @Test
    fun unreadable_file_of_unchanged_app_stores_the_failure_once() =
        runTest {
            apps.install(appFacts("a"))
            engine.issues["/data/app/a/base.apk"] = "unreadable"

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            assertEquals(1, engine.scans.size)
            assertEquals(ScanFailure.FILE_UNREADABLE, results.rows.getValue("a").failure)
            assertEquals(AppVerdict.UNSCANNED, results.rows.getValue("a").verdict)
        }

    @Test
    fun system_app_only_hash_checked_by_default() =
        runTest {
            apps.install(appFacts("sys", system = true, accessibility = true))
            scanner(this).scanPackages(listOf("sys"))

            assertEquals(listOf(listOf("/data/app/sys/base.apk") to false), engine.scans)
            val r = results.rows.getValue("sys")
            assertEquals(AppVerdict.NOT_RATED, r.verdict)
            assertFalse(r.fullAnalysis)
            assertTrue(r.reasons.isEmpty())
        }

    @Test
    fun system_app_fully_scanned_when_setting_on() =
        runTest {
            settings.state.value = Settings(appScanEnabled = true, scanSystemApps = true)
            apps.install(appFacts("sys", system = true, accessibility = true))
            scanner(this).scanPackages(listOf("sys"))

            assertEquals(listOf(listOf("/data/app/sys/base.apk") to true), engine.scans)
            assertEquals(AppVerdict.HIGH, results.rows.getValue("sys").verdict)
        }

    @Test
    fun system_app_fully_scanned_when_root_suspected() =
        runTest {
            suBinary = true
            apps.install(appFacts("sys", system = true))
            val s = scanner(this)
            s.scanPackages(listOf("sys"))

            assertEquals(listOf(listOf("/data/app/sys/base.apk") to true), engine.scans)
            assertTrue(results.rows.getValue("sys").fullAnalysis)
            assertEquals(setOf(RootSignal.SU_BINARY), s.rootSignals.value)
        }

    @Test
    fun self_package_never_scanned() =
        runTest {
            apps.install(appFacts(SELF))
            store(row(SELF))
            val s = scanner(this)

            assertEquals(0, s.scanPackages(listOf(SELF)))
            assertNull(results.rows[SELF])
            store(row(SELF))
            assertEquals(0, s.scanAll())
            assertEquals(0, s.reconcile())

            assertTrue(engine.scans.isEmpty())
            assertNull(results.rows[SELF])
            assertFalse(SELF in apps.factsCalls)
        }

    @Test
    fun facts_exception_saves_package_unreadable() =
        runTest {
            apps.throwing["a"] = IllegalStateException("package manager died")

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.FAILED, r.status)
            assertEquals(AppVerdict.UNSCANNED, r.verdict)
            assertEquals(ScanFailure.PACKAGE_UNREADABLE, r.failure)
            assertEquals("a", r.label)
            assertTrue(engine.scans.isEmpty())
        }

    @Test
    fun facts_exception_in_a_pass_uses_the_listed_summary() =
        runTest {
            apps.install(appFacts("a", version = 7, updated = 70))
            apps.throwing["a"] = IllegalStateException("package manager died")

            assertEquals(1, scanner(this).scanAll())

            val r = results.rows.getValue("a")
            assertEquals(ScanFailure.PACKAGE_UNREADABLE, r.failure)
            assertEquals(7L, r.versionCode)
            assertEquals(70L, r.lastUpdateTime)
            assertEquals("a", r.label)
        }

    @Test
    fun empty_apk_paths_saves_package_unreadable() =
        runTest {
            apps.install(appFacts("a", paths = emptyList()))

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(ScanFailure.PACKAGE_UNREADABLE, r.failure)
            assertEquals(ScanStatus.FAILED, r.status)
            assertEquals("Label a", r.label)
            assertTrue(engine.scans.isEmpty())
        }

    @Test
    fun engine_unavailable_saves_failed() =
        runTest {
            apps.install(appFacts("a"))
            engine.openError = ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "not loaded")

            assertEquals(1, scanner(this).scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.FAILED, r.status)
            assertEquals(AppVerdict.UNSCANNED, r.verdict)
            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, r.failure)
        }

    @Test
    fun linkage_error_saves_engine_unavailable() =
        runTest {
            apps.install(appFacts("a"))
            apps.install(appFacts("b"))
            engine.openError = NoClassDefFoundError("io/github/egt17baa/egtkorin/core/KorinNative")

            assertEquals(2, scanner(this).scanAll())

            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, results.rows.getValue("a").failure)
            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, results.rows.getValue("b").failure)
            assertEquals("one failed open per batch", 1, engine.opens)
        }

    @Test
    fun engine_failure_keeps_valid_result_of_unchanged_app() =
        runTest {
            val malware = row("a", verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList())
            store(malware)
            apps.install(appFacts("a"))
            engine.openError = KorinException("too many scan contexts")

            assertEquals(0, scanner(this).scanPackages(listOf("a"), force = true))

            assertEquals(malware, results.rows.getValue("a"))
            assertTrue(alerts.isEmpty())
        }

    @Test
    fun failed_row_always_has_a_failure() =
        runTest {
            apps.install(appFacts("nolist"))
            engine.hashesLoaded = false
            val s = scanner(this)
            s.scanPackages(listOf("nolist"))
            assertEquals(ScanFailure.NO_HASH_LIST, results.rows.getValue("nolist").failure)
            assertNull(results.rows.getValue("nolist").hashesListAtUnix)

            for (r in results.rows.values) {
                if (r.status == ScanStatus.FAILED) assertNotNull(r.packageName, r.failure)
            }
        }

    @Test
    fun tracker_time_limit_stays_partial_with_risk() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            engine.trackerIssues = listOf("time_limit")
            scanner(this).scanPackages(listOf("a"))

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.PARTIAL, r.status)
            assertEquals(AppVerdict.HIGH, r.verdict)
            assertNull(r.failure)
            assertEquals(listOf("time_limit"), r.trackerIssues)
        }

    @Test
    fun app_with_65_paths_is_scanned_in_two_calls() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.trackers = listOf("ads")
            engine.trackerIssues = listOf("dex_limit")
            engine.malware += hashOf(paths.last())

            scanner(this).scanPackages(listOf("big"))

            assertEquals(listOf(paths.take(64) to true, paths.drop(64) to true), engine.scans)
            val r = results.rows.getValue("big")
            assertEquals(paths.map { it.substringAfterLast('/') }, r.files.map { it.name })
            assertEquals(AppVerdict.KNOWN_MALWARE, r.verdict)
            assertEquals(listOf("ads"), r.trackers)
            assertEquals(listOf("dex_limit"), r.trackerIssues)
        }

    @Test
    fun chunk_failure_keeps_known_hit_of_earlier_chunk() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.malware += hashOf(paths.first())
            engine.callErrors[1] = KorinException("scan failed")

            assertEquals(1, scanner(this).scanPackages(listOf("big")))

            val r = results.rows.getValue("big")
            assertEquals(ScanStatus.PARTIAL to AppVerdict.KNOWN_MALWARE, r.status to r.verdict)
            assertEquals(ScanFailure.ENGINE_ERROR, r.failure)
            assertEquals(paths.take(64).map { it.substringAfterLast('/') }, r.files.map { it.name })
            assertTrue(r.files.first().known)
            assertEquals(1, engine.closes)
        }

    @Test
    fun chunk_failure_without_known_hit_is_failed() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.callErrors[1] = ScanEngineException(ScanFailure.ENGINE_UNAVAILABLE, "unlinked")

            assertEquals(1, scanner(this).scanPackages(listOf("big")))

            val r = results.rows.getValue("big")
            assertEquals(ScanStatus.FAILED to AppVerdict.UNSCANNED, r.status to r.verdict)
            assertEquals(ScanFailure.ENGINE_UNAVAILABLE, r.failure)
            assertTrue(r.reasons.isEmpty())
        }

    @Test
    fun cancellation_in_a_later_chunk_propagates() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            engine.malware += hashOf(paths.first())
            engine.callErrors[1] = CancellationException("stopped")
            try {
                scanner(this).scanPackages(listOf("big"))
                fail("cancellation must propagate")
            } catch (_: CancellationException) {
                // expected
            }
            assertNull(results.rows["big"])
            assertEquals(1, engine.closes)
        }

    @Test
    fun cancellation_between_chunks_stops_before_the_next_call() =
        runTest {
            val paths = List(65) { "/data/app/big/split_$it.apk" }
            apps.install(appFacts("big", paths = paths))
            val s = scanner(this)
            lateinit var job: Job
            engine.onScan = { job.cancel() } // «Pausar» while the first call runs
            job = launch { s.scanPackages(listOf("big")) }

            job.join()

            assertTrue(job.isCancelled)
            assertEquals(1, engine.scans.size)
            assertNull(results.rows["big"])
            assertEquals(1, engine.closes)
        }

    @Test
    fun app_over_256_paths_is_package_unreadable() =
        runTest {
            apps.install(appFacts("huge", paths = List(257) { "/data/app/huge/split_$it.apk" }))

            scanner(this).scanPackages(listOf("huge"))

            assertTrue(engine.scans.isEmpty())
            assertEquals(ScanFailure.PACKAGE_UNREADABLE, results.rows.getValue("huge").failure)
        }

    // ---- trust and alerts ----

    @Test
    fun alert_sink_gets_previous_and_trust() =
        runTest {
            trusted.rows["a"] = TrustedAppEntity("a", "sig-1", 1)
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val first = results.rows.getValue("a")
            apps.install(appFacts("a", version = 2, accessibility = true))
            s.scanPackages(listOf("a"))

            assertEquals(2, alerts.size)
            assertEquals(Alert(null, first, true), alerts[0])
            assertEquals(first, alerts[1].previous)
            assertEquals(results.rows.getValue("a"), alerts[1].current)
            assertTrue(alerts[1].trusted)
        }

    @Test
    fun trust_lost_when_signer_changes() =
        runTest {
            trusted.rows["a"] = TrustedAppEntity("a", "sig-1", 1)
            apps.install(appFacts("a", signing = "sig-2"))
            scanner(this).scanPackages(listOf("a"))

            assertFalse(alerts.single().trusted)
        }

    @Test
    fun missing_trust_row_is_untrusted() =
        runTest {
            apps.install(appFacts("a"))
            scanner(this).scanPackages(listOf("a"))

            assertFalse(alerts.single().trusted)
        }

    @Test
    fun null_signing_digest_is_untrusted() =
        runTest {
            trusted.rows["a"] = TrustedAppEntity("a", "sig-1", 1)
            apps.install(appFacts("a", signing = null))
            scanner(this).scanPackages(listOf("a"))

            assertFalse(alerts.single().trusted)
        }

    @Test
    fun alert_sink_exception_is_contained() =
        runTest {
            apps.install(appFacts("a"))
            apps.install(appFacts("b"))
            alertError = IllegalStateException("notification refused")

            assertEquals(2, scanner(this).scanAll())

            assertNotNull(results.rows["a"])
            assertNotNull(results.rows["b"])
        }

    @Test
    fun deleted_row_tells_the_alert_sink() =
        runTest {
            // An uninstall found by a pass.
            apps.install(appFacts("kept"))
            store(row("kept"))
            store(row("gone", verdict = AppVerdict.KNOWN_MALWARE))
            val s = scanner(this)
            s.reconcile()
            assertEquals(listOf("gone"), removed)

            // A `Removed` event.
            store(row("later", verdict = AppVerdict.HIGH))
            val flow = MutableSharedFlow<PackageEvent>(extraBufferCapacity = 4)
            val collector = launch { collectPackageEvents(flow.takeWhile { it.packageName != "stop" }, s) }
            runCurrent()
            flow.emit(PackageEvent.Removed("later"))
            flow.emit(PackageEvent.Changed("stop"))
            collector.join()
            assertEquals(listOf("gone", "later"), removed)
            assertNull(results.rows["later"])

            // A sink that throws is contained: every name is still deleted and the call returns.
            repeat(3) { store(row("x$it")) }
            alertError = IllegalStateException("notification refused")
            assertEquals(0, s.reconcile())
            assertEquals(setOf("kept"), results.rows.keys)
        }

    // ---- queue, cancellation and the module switch ----

    @Test
    fun serial_queue_never_runs_two_batches_at_once() =
        runBlocking {
            val active = AtomicInteger()
            val most = AtomicInteger()
            engine.onScan = {
                most.accumulateAndGet(active.incrementAndGet(), ::maxOf)
                Thread.sleep(20)
                active.decrementAndGet()
            }
            val names = List(6) { "app$it" }
            names.forEach { apps.install(appFacts(it)) }
            val s = scanner()

            names.map { async(Dispatchers.Default) { s.scanPackages(listOf(it)) } }.awaitAll()

            assertEquals(1, most.get())
            assertEquals(6, engine.scans.size)
            assertFalse(s.progress.value.running)
        }

    @Test
    fun cancellation_between_apps_keeps_saved_results() =
        runTest {
            listOf("a", "b", "c").forEach { apps.install(appFacts(it)) }
            val s = scanner(this)
            val started = CompletableDeferred<Unit>()
            val job =
                launch {
                    started.complete(Unit)
                    s.scanPackages(listOf("a", "b", "c"))
                }
            engine.onScan = { paths -> if (paths.single().contains("/b/")) job.cancel() }
            started.await()
            job.join()

            assertTrue(job.isCancelled)
            assertEquals(setOf("a", "b"), results.rows.keys)
            assertTrue(results.rows.values.none { it.status == ScanStatus.FAILED })
            assertEquals(2, engine.scans.size)
            assertEquals(1, engine.closes)
            assertFalse(s.progress.value.running)
        }

    @Test
    fun full_scan_resumes_skipping_unchanged() =
        runTest {
            // The FULL mode is an unforced reconcile (director decisions 4, 1.2): a cut pass goes on where it stopped.
            listOf("a", "b", "c").forEach { apps.install(appFacts(it)) }
            val s = scanner(this)
            val job = launch { s.reconcile() }
            engine.onScan = { paths -> if (paths.single().contains("/b/")) job.cancel() } // «Pausar»
            job.join()
            assertEquals(setOf("a", "b"), results.rows.keys)
            assertNull("a cut pass records no reconcile", cursor.state.value.lastFullReconcileMs)
            engine.onScan = {}

            assertEquals(1, s.reconcile())

            assertEquals(
                listOf("a", "b", "c"),
                engine.scans.map { (paths, _) -> paths.single().substringAfter("/data/app/").substringBefore('/') },
            )
            assertEquals(now, cursor.state.value.lastFullReconcileMs)
        }

    @Test
    fun cancellation_inside_the_engine_is_never_stored_as_a_failure() =
        runTest {
            apps.install(appFacts("a"))
            engine.scanError = CancellationException("stopped")
            try {
                scanner(this).scanPackages(listOf("a"))
                fail("cancellation must propagate")
            } catch (_: CancellationException) {
                // expected
            }
            assertNull(results.rows["a"])
        }

    @Test
    fun disabled_module_does_nothing() =
        runTest {
            settings.state.value = Settings(appScanEnabled = false)
            apps.install(appFacts("a"))
            store(row("gone", verdict = AppVerdict.KNOWN_MALWARE))
            val s = scanner(this)

            assertEquals(0, s.scanPackages(listOf("a")))
            assertEquals(0, s.scanAll(force = true))
            assertEquals(0, s.reconcile())
            assertEquals(0, s.rematchHashes())
            assertEquals(0, s.rescore())

            assertTrue(apps.factsCalls.isEmpty())
            assertEquals(0, engine.opens)
            assertEquals(setOf("gone"), results.rows.keys)
            assertTrue(results.upserts.isEmpty())
            assertEquals(ScanCursor(), cursor.state.value)
        }

    @Test
    fun unreadable_settings_return_zero() =
        runTest {
            settings.broken = true
            apps.install(appFacts("a"))

            assertEquals(0, scanner(this).scanAll())
            assertTrue(results.rows.isEmpty())
        }

    @Test
    fun progress_reports_each_app_and_ends_idle() =
        runTest {
            listOf("a", "b").forEach { apps.install(appFacts(it)) }
            val s = scanner(this)
            val seen = mutableListOf<ScanProgress>()
            engine.onScan = { seen += s.progress.value }

            s.scanAll()

            assertEquals(listOf(ScanProgress(true, 0, 2, "a"), ScanProgress(true, 1, 2, "b")), seen)
            assertEquals(ScanProgress(false, 0, 0, null), s.progress.value)
        }

    // ---- package events ----

    @Test
    fun package_event_triggers_scan() =
        runTest {
            apps.install(appFacts("a"))
            store(row("gone"))
            val s = scanner(this)
            val flow = MutableSharedFlow<PackageEvent>(extraBufferCapacity = 4)
            val collector = launch { collectPackageEvents(flow.takeWhile { it.packageName != "stop" }, s) }
            runCurrent()
            flow.emit(PackageEvent.Changed("a"))
            flow.emit(PackageEvent.Removed("gone"))
            flow.emit(PackageEvent.Changed("stop"))
            collector.join()

            assertEquals(listOf(listOf("/data/app/a/base.apk") to true), engine.scans)
            assertNotNull(results.rows["a"])
            assertNull(results.rows["gone"])
        }

    @Test
    fun package_event_is_scanned_while_paused() =
        runTest {
            // A pause stops the first pass's backlog, never the alert for a new install (fix round 1, ruling 4).
            cursor.state.value = ScanCursor(sequence = 3, firstScanPausedMs = now)
            apps.install(appFacts("new"))
            val s = scanner(this)
            val flow = MutableSharedFlow<PackageEvent>(extraBufferCapacity = 4)
            val collector = launch { collectPackageEvents(flow.takeWhile { it.packageName != "stop" }, s) }
            runCurrent()
            flow.emit(PackageEvent.Changed("new"))
            flow.emit(PackageEvent.Changed("stop"))
            collector.join()

            assertEquals(listOf(listOf("/data/app/new/base.apk") to true), engine.scans)
            assertNotNull(results.rows["new"])
            assertEquals(now, cursor.state.value.firstScanPausedMs)
        }

    @Test
    fun package_event_failure_is_contained() =
        runTest {
            apps.install(appFacts("b"))
            val s = scanner(this)
            results.failNextGet = true
            val flow = MutableSharedFlow<PackageEvent>(extraBufferCapacity = 4)
            val collector = launch { collectPackageEvents(flow.takeWhile { it.packageName != "stop" }, s) }
            runCurrent()
            flow.emit(PackageEvent.Changed("a"))
            flow.emit(PackageEvent.Changed("b"))
            flow.emit(PackageEvent.Changed("stop"))
            collector.join()

            assertNotNull(results.rows["b"])
        }

    // ---- reconcile ----

    @Test
    fun reconcile_deletes_uninstalled_and_scans_new() =
        runTest {
            apps.install(appFacts("kept"))
            apps.install(appFacts("new"))
            store(row("kept"))
            store(row("gone"))
            val s = scanner(this)

            assertEquals(1, s.reconcile())

            assertEquals(listOf(listOf("/data/app/new/base.apk") to true), engine.scans)
            assertEquals(setOf("kept", "new"), results.rows.keys)
            assertEquals(listOf(listOf("gone")), results.deletes)
            assertEquals(now, cursor.state.value.lastFullReconcileMs)
        }

    @Test
    fun reconcile_deletes_in_chunks_of_at_most_900() =
        runTest {
            repeat(1_901) { store(row("gone$it")) }

            scanner(this).reconcile()

            assertEquals(listOf(900, 900, 101), results.deletes.map { it.size })
            assertTrue(results.rows.isEmpty())
        }

    @Test
    fun new_hash_list_in_a_pass_is_rematched_not_reread() =
        runTest {
            apps.install(appFacts("a"))
            store(row("a", hashesListAt = 90))
            engine.malware += hashOf("/data/app/a/base.apk")

            assertEquals(1, scanner(this).scanAll())

            assertTrue(engine.scans.isEmpty())
            assertEquals(listOf(listOf(hashOf("/data/app/a/base.apk"))), engine.matched)
            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.KNOWN_MALWARE, r.verdict)
            assertEquals(100L, r.hashesListAtUnix)
            assertTrue("rematch reads no facts", apps.factsCalls.isEmpty())
        }

    // ---- rematchHashes ----

    @Test
    fun rematch_marks_known_without_rereading_apks() =
        runTest {
            store(row("a", hashesListAt = 90, verdict = AppVerdict.LOW))
            store(row("b", hashesListAt = 90, verdict = AppVerdict.LOW))
            store(row("current", hashesListAt = 100, verdict = AppVerdict.LOW))
            store(failedRow("failed", hashesListAt = 90))
            engine.malware += hashOf("/data/app/a/base.apk")
            engine.malware += hashOf("/data/app/current/base.apk")

            assertEquals(1, scanner(this).rematchHashes())

            assertTrue(engine.scans.isEmpty())
            assertTrue(apps.factsCalls.isEmpty())
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)
            assertTrue(
                results.rows
                    .getValue("a")
                    .files
                    .single()
                    .known,
            )
            assertEquals(100L, results.rows.getValue("a").hashesListAtUnix)
            assertEquals(AppVerdict.LOW, results.rows.getValue("b").verdict)
            assertEquals(100L, results.rows.getValue("b").hashesListAtUnix)
            assertEquals(AppVerdict.LOW, results.rows.getValue("current").verdict)
            assertEquals(90L, results.rows.getValue("failed").hashesListAtUnix)
            assertEquals(2, engine.matched.size)
            val alerted = alerts.single { it.current.packageName == "a" }
            assertEquals(AppVerdict.LOW, alerted.previous?.verdict)
        }

    @Test
    fun rematch_recomputes_known_per_file() =
        runTest {
            val paths = listOf("/data/app/a/base.apk", "/data/app/a/split_x.apk")
            val files =
                listOf(
                    ScannedFile("base.apk", hashOf(paths[0]), true, null),
                    ScannedFile("split_x.apk", hashOf(paths[1]), false, null),
                )
            store(row("a", paths = paths, files = files, hashesListAt = 90, verdict = AppVerdict.KNOWN_MALWARE))
            engine.malware += hashOf(paths[1])

            assertEquals(0, scanner(this).rematchHashes())

            assertTrue(engine.scans.isEmpty())
            val r = results.rows.getValue("a")
            assertEquals(listOf(false, true), r.files.map { it.known })
            assertEquals(AppVerdict.KNOWN_MALWARE, r.verdict)
        }

    @Test
    fun rematch_delisted_app_is_rescanned_from_apks() =
        runTest {
            val known = listOf(ScannedFile("base.apk", hashOf("/data/app/a/base.apk"), true, null))
            store(row("a", files = known, hashesListAt = 90, verdict = AppVerdict.KNOWN_MALWARE))
            apps.install(appFacts("a", accessibility = true))

            assertEquals(0, scanner(this).rematchHashes())

            assertEquals(listOf(listOf("/data/app/a/base.apk") to true), engine.scans)
            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, r.verdict)
            assertFalse(r.files.single().known)
            assertEquals(1, engine.opens)
        }

    @Test
    fun rematch_rescans_a_row_whose_stored_hash_does_not_decode() =
        runTest {
            val bad = listOf(ScannedFile("base.apk", "zz".repeat(32), false, null))
            store(row("a", files = bad, hashesListAt = 90, verdict = AppVerdict.LOW))
            apps.install(appFacts("a"))
            engine.malware += hashOf("/data/app/a/base.apk")

            assertEquals(1, scanner(this).rematchHashes())

            assertEquals(1, engine.scans.size)
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)
        }

    @Test
    fun rematch_without_hash_list_touches_nothing() =
        runTest {
            hashesAt = null
            store(row("a", hashesListAt = 90))

            assertEquals(0, scanner(this).rematchHashes())

            assertEquals(0, engine.opens)
            assertTrue(results.upserts.isEmpty())
        }

    // ---- rescore ----

    @Test
    fun rescore_raises_verdict_when_capability_turns_on() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val before = results.rows.getValue("a")
            assertEquals(AppVerdict.LOW, before.verdict)
            apps.install(appFacts("a", accessibility = true))
            now += 1_000

            assertEquals(1, s.rescore())

            assertEquals(1, engine.scans.size)
            val after = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, after.verdict)
            assertEquals(listOf("ACCESSIBILITY_ACTIVE", "OVERLAY", "SMS"), after.reasons)
            assertEquals(before.scannedAtMs, after.scannedAtMs)
            assertEquals(Alert(before, after, false), alerts.last())
            assertEquals("no change, no write", 0, s.rescore())
            assertEquals(2, alerts.size)
        }

    @Test
    fun rescore_leaves_known_malware_failed_and_hash_only_rows() =
        runTest {
            store(row("malware", verdict = AppVerdict.KNOWN_MALWARE, reasons = emptyList()))
            store(failedRow("failed"))
            store(hashOnlyRow("sys"))
            listOf("malware", "failed").forEach { apps.install(appFacts(it, accessibility = true)) }
            apps.install(appFacts("sys", system = true, accessibility = true))
            val before = results.rows.toMap()

            assertEquals(0, scanner(this).rescore())

            assertEquals(before, results.rows.toMap())
            assertEquals(0, engine.opens)
        }

    @Test
    fun rescore_holds_a_downgrade_caused_by_an_unknown_fact() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, high.verdict)
            apps.install(appFacts("a", accessibility = null))

            assertEquals(0, s.rescore())

            assertEquals(high, results.rows.getValue("a"))
            assertEquals(1, alerts.size)
        }

    @Test
    fun rescore_applies_a_downgrade_with_known_facts() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", accessibility = false))

            assertEquals(1, s.rescore())

            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
            assertEquals(AppVerdict.HIGH, alerts.last().previous?.verdict)
        }

    // ---- the downgrade hold on a rescan (director decisions 4, item B) ----

    @Test
    fun rescan_holds_a_downgrade_caused_by_an_unknown_fact() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            assertEquals(AppVerdict.HIGH, high.verdict)
            val updated = listOf("/data/app/a-2/base.apk")
            apps.install(appFacts("a", version = 2, paths = updated, accessibility = null))
            now += 1_000

            assertEquals(1, s.scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(2L, r.versionCode)
            assertEquals(updated.joinToString("\n"), r.pathsKey)
            assertEquals(listOf(hashOf(updated.single())), r.files.map { it.sha256 })
            assertEquals(now, r.scannedAtMs)
            assertEquals(ScanStatus.COMPLETE, r.status)
            assertEquals(high.verdict to high.reasons, r.verdict to r.reasons)
        }

    @Test
    fun rescan_applies_a_downgrade_with_known_facts() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", version = 2, accessibility = false))

            assertEquals(1, s.scanPackages(listOf("a")))

            val r = results.rows.getValue("a")
            assertEquals(AppVerdict.LOW to LOW_REASONS, r.verdict to r.reasons)
        }

    @Test
    fun rescan_to_known_malware_is_never_held() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val updated = listOf("/data/app/a-2/base.apk")
            engine.malware += hashOf(updated.single())
            apps.install(appFacts("a", version = 2, paths = updated, accessibility = null))

            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.KNOWN_MALWARE, results.rows.getValue("a").verdict)

            // Nor is a stored KNOWN_MALWARE kept when an update leaves the list, unknown facts or not.
            apps.install(appFacts("a", version = 3, accessibility = null))
            s.scanPackages(listOf("a"))
            assertEquals(AppVerdict.LOW, results.rows.getValue("a").verdict)
        }

    @Test
    fun forced_rescan_holds_a_downgrade_caused_by_an_unknown_fact() =
        runTest {
            apps.install(appFacts("a", accessibility = true))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            val high = results.rows.getValue("a")
            apps.install(appFacts("a", accessibility = null))
            now += 1_000

            assertEquals(1, s.scanPackages(listOf("a"), force = true))

            assertEquals(2, engine.scans.size)
            val r = results.rows.getValue("a")
            assertEquals(now, r.scannedAtMs)
            assertEquals(high.verdict to high.reasons, r.verdict to r.reasons)
        }

    @Test
    fun rescore_applies_an_upgrade_with_unknown_facts() =
        runTest {
            apps.install(appFacts("a"))
            val s = scanner(this)
            s.scanPackages(listOf("a"))
            apps.install(appFacts("a", accessibility = true).copy(deviceAdminActive = null, hiddenFromLauncher = null))

            assertEquals(1, s.rescore())

            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
        }

    @Test
    fun rescore_never_turns_partial_into_complete() =
        runTest {
            store(row("a", status = ScanStatus.PARTIAL))
            apps.install(appFacts("a", accessibility = true))

            assertEquals(1, scanner(this).rescore())

            val r = results.rows.getValue("a")
            assertEquals(ScanStatus.PARTIAL to AppVerdict.HIGH, r.status to r.verdict)
        }

    @Test
    fun rematch_rescans_a_row_whose_files_cell_was_corrupt() =
        runTest {
            store(row("a", files = emptyList(), hashesListAt = 90))
            apps.install(appFacts("a"))

            scanner(this).rematchHashes()

            assertEquals(1, engine.scans.size)
            assertEquals(
                1,
                results.rows
                    .getValue("a")
                    .files.size,
            )
        }

    @Test
    fun trust_lookup_failure_still_alerts_untrusted() =
        runTest {
            apps.install(appFacts("a"))
            trusted.failGet = true

            scanner(this).scanPackages(listOf("a"))

            assertFalse(alerts.single().trusted)
        }

    @Test
    fun rescore_drops_uninstalled_app() =
        runTest {
            store(row("gone"))

            assertEquals(0, scanner(this).rescore(listOf("gone")))

            assertNull(results.rows["gone"])
            assertEquals(0, engine.opens)
        }

    @Test
    fun rescore_keeps_row_when_facts_fail_or_app_changed() =
        runTest {
            val broken = row("broken", verdict = AppVerdict.LOW)
            val updated = row("updated", verdict = AppVerdict.LOW)
            store(broken)
            store(updated)
            apps.throwing["broken"] = IllegalStateException("package manager died")
            apps.install(appFacts("updated", version = 2, accessibility = true))

            assertEquals(0, scanner(this).rescore())

            assertEquals(broken, results.rows["broken"])
            assertEquals(updated, results.rows["updated"])
        }

    @Test
    fun reconcile_ends_with_rescore() =
        runTest {
            store(row("a"))
            apps.install(appFacts("a", accessibility = true))

            assertEquals(1, scanner(this).reconcile())

            assertTrue(engine.scans.isEmpty())
            assertEquals(AppVerdict.HIGH, results.rows.getValue("a").verdict)
        }
}
