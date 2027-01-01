// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.filter

import io.github.egt17baa.egtkorin.core.KorinErrorKind
import io.github.egt17baa.egtkorin.core.KorinException
import io.github.egt17baa.egtkorin.core.KorinNativeApi
import io.github.egt17baa.egtkorin.data.AllowedDomainDao
import io.github.egt17baa.egtkorin.data.AllowedDomainEntity
import io.github.egt17baa.egtkorin.data.BlockEventDao
import io.github.egt17baa.egtkorin.data.BlockEventEntity
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.MiniJson
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.SettingsRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import java.io.File

/** A settable clock in milliseconds. */
internal class TestClock(
    var now: Long = 1_800_000_000_000L,
) : () -> Long {
    override fun invoke(): Long = now
}

/** [KorinNativeApi] double for the filter entry points: records every call, fails on demand. */
internal class FakeFilterNative : KorinNativeApi {
    val starts = mutableListOf<Pair<Int, String>>()
    val passthroughs = mutableListOf<Pair<Int, String>>()
    val updates = mutableListOf<Pair<Long, String>>()
    var updateAttempts = 0
    val stops = mutableListOf<Long>()
    val status = mutableMapOf<Long, Int>()
    val polls = mutableListOf<Pair<Long, Int>>()

    /** Every configuration the engine accepted (start or reload), in order. */
    val configs = mutableListOf<String>()
    var failStart = false

    /** Runs at each native start, before its result. */
    var onStart: () -> Unit = {}

    /** Kinds whose list file does not load: a start or reload naming it fails, and so does its validation. */
    var badLists = emptySet<String>()

    /** The kind of the engine's refusal of a list in [badLists] when it validates one alone. */
    var badListKind = KorinErrorKind.CONTENT
    val validations = mutableListOf<String>()
    var failPassthrough = false
    var failUpdate = false
    var statusThrows = false
    var libraryMissing = false
    var engineAvailable = true
    var events = """{"dropped":0,"events":[]}"""
    private var next = 1L

    override fun isEngineAvailable() = engineAvailable

    override fun nativeVerifyManifest(
        publicKeysHex: Array<String>,
        sig: ByteArray,
        manifest: ByteArray,
    ): String = error("not used")

    override fun nativeCheckListFile(
        sha256Hex: String,
        size: Long,
        bytes: ByteArray,
    ): Unit = error("not used")

    override fun nativeCheckListFileAt(
        sha256Hex: String,
        size: Long,
        path: String,
    ): Unit = error("not used")

    override fun nativeScanOpen(
        trackersJson: String,
        hashesPath: String?,
    ): Long = error("not used")

    override fun nativeHashApp(
        scan: Long,
        paths: Array<String>,
        budgetMs: Long,
    ): String = error("not used")

    override fun nativeAnalyzeAppFds(
        scan: Long,
        fds: IntArray,
        budgetMs: Long,
        dexBudgetBytes: Long,
    ): ByteArray = error("not used")

    override fun nativeHashFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): String = error("not used")

    override fun nativeAnalyzeFileFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): ByteArray = error("not used")

    override fun nativeListNames(
        dirFd: Int,
        all: Boolean,
        budgetMs: Long,
    ): String = error("not used")

    override fun nativeOpenName(
        dirFd: Int,
        name: String,
        dir: Boolean,
    ): Int = error("not used")

    override fun nativeHashLargeFd(
        scan: Long,
        fd: Int,
        budgetMs: Long,
    ): String = error("not used")

    override fun nativeAnalyzeFilePage(
        scan: Long,
        fd: Int,
        cursor: String,
        pageMs: Long,
        budgetMs: Long,
    ): ByteArray = error("not used")

    override fun nativeParsePage(
        reply: ByteArray,
        cursor: String,
    ): String = error("not used")

    override fun nativeNameFindings(name: String): Int = error("not used")

    override fun nativeParseAnalysis(
        reply: ByteArray,
        kind: String,
    ): String = error("not used")

    override fun nativeAnalyzerVersion(): Int = error("not used")

    override fun nativeMatchHashes(
        scan: Long,
        hashes: Array<ByteArray>,
    ): BooleanArray = error("not used")

    override fun nativeScanClose(scan: Long): Unit = error("not used")

    override fun nativeCheckOpen(configJson: String): Long = error("not used")

    override fun nativeCheckText(
        check: Long,
        text: String,
        budgetMs: Long,
    ): String = error("not used")

    override fun nativeCheckQr(
        check: Long,
        payload: String,
        budgetMs: Long,
    ): String = error("not used")

    override fun nativeCheckClose(check: Long): Unit = error("not used")

    override fun nativeValidateListFile(
        kind: String,
        path: String,
    ) {
        validations += kind
        if (kind in badLists) throw KorinException("invalid list $kind", badListKind)
    }

    private fun refuseBadLists(configJson: String) {
        badLists.forEach { if ("\"kind\":\"$it\"" in configJson) throw KorinException("invalid list $it") }
    }

    override fun nativeFilterStart(
        tunFd: Int,
        configJson: String,
    ): Long {
        if (libraryMissing) throw UnsatisfiedLinkError("no libkorin_jni.so")
        starts += tunFd to configJson
        onStart()
        if (failStart) throw KorinException("invalid list ads")
        refuseBadLists(configJson)
        configs += configJson
        return next++.also { status[it] = 0 }
    }

    override fun nativePassthroughStart(
        tunFd: Int,
        upstreamJson: String,
    ): Long {
        if (libraryMissing) throw UnsatisfiedLinkError("no libkorin_jni.so")
        passthroughs += tunFd to upstreamJson
        if (failPassthrough) throw KorinException("cannot start")
        return next++.also { status[it] = 0 }
    }

    override fun nativeFilterUpdate(
        handle: Long,
        configJson: String,
    ) {
        updateAttempts++
        if (failUpdate) throw KorinException("invalid list malware")
        refuseBadLists(configJson)
        updates += handle to configJson
        configs += configJson
    }

    override fun nativeFilterPollEvents(
        handle: Long,
        max: Int,
    ): String {
        polls += handle to max
        return events.also { events = """{"dropped":0,"events":[]}""" }
    }

    override fun nativeFilterStatus(handle: Long): Int {
        if (statusThrows) error("status bug")
        return status[handle] ?: 1
    }

    override fun nativeFilterStop(handle: Long) {
        stops += handle
        status[handle] = 1
    }

    /** The configuration the engine last accepted, parsed. */
    fun lastConfig(): Map<*, *> = MiniJson.parse(configs.last()) as Map<*, *>
}

/** [FilterHost] double: the tunnel is a counter of descriptors handed out. */
internal class FakeHost : FilterHost {
    var lockdown = false
    var canOpen = true
    var nextFd = 100
    var tunnelOpen = false
    var closes = 0
    val scheduled = mutableListOf<Long>()
    var cancels = 0
    var pauseExpired = 0
    var fallbacks = 0
    var errors = 0
    var shutdowns = 0

    override fun openTunFd(): Int? {
        if (!canOpen) return null
        tunnelOpen = true
        return nextFd++
    }

    override fun closeTunnel() {
        if (tunnelOpen) closes++
        tunnelOpen = false
    }

    val closedFds = mutableListOf<Int>()

    override fun closeFd(fd: Int) {
        closedFds += fd
    }

    override fun isLockdown() = lockdown

    override fun scheduleResume(atMs: Long) {
        scheduled += atMs
    }

    override fun cancelResume() {
        cancels++
    }

    override fun onPauseExpired() {
        pauseExpired++
    }

    override fun notifyFallback() {
        fallbacks++
    }

    override fun notifyStoppedByError() {
        errors++
    }

    override fun shutdown() {
        shutdowns++
    }

    var vpnReady = true

    override fun vpnNetworkReady() = vpnReady

    var listsRequests = 0

    override fun reinstallLists() {
        listsRequests++
    }
}

internal class FakeSettings(
    initial: Settings = Settings(filterEnabled = true),
) : SettingsRepository {
    val state = MutableStateFlow(initial)
    override val settings: Flow<Settings> = state

    override suspend fun update(transform: (Settings) -> Settings) {
        state.value = transform(state.value)
    }
}

/** Settings whose writes wait for [gate]: a DataStore write that suspends, freeing the dispatcher. */
internal class GatedSettings(
    initial: Settings = Settings(filterEnabled = true),
) : SettingsRepository {
    val state = MutableStateFlow(initial)
    val gate = CompletableDeferred<Unit>()
    override val settings: Flow<Settings> = state

    override suspend fun update(transform: (Settings) -> Settings) {
        gate.await()
        state.value = transform(state.value)
    }
}

internal class FakeAllowedDao : AllowedDomainDao() {
    val rows = MutableStateFlow<List<AllowedDomainEntity>>(emptyList())

    override fun all(): Flow<List<AllowedDomainEntity>> = rows

    override suspend fun insert(d: AllowedDomainEntity) {
        rows.value = (rows.value.filter { it.domain != d.domain } + d).sortedBy { it.domain }
    }

    override suspend fun delete(domain: String) {
        rows.value = rows.value.filter { it.domain != domain }
    }

    override suspend fun rows(): List<AllowedDomainEntity> = rows.value

    override suspend fun find(domain: String): AllowedDomainEntity? = rows.value.firstOrNull { it.domain == domain }

    fun exceptions(): Flow<List<UserException>> =
        rows.map { list ->
            list.map { UserException(it.domain, it.categories) }
        }
}

internal class FakeBlockEventDao : BlockEventDao {
    val inserted = mutableListOf<List<BlockEventEntity>>()

    /** What each cleaning kept. */
    val purges = mutableListOf<LongRange>()
    var failInsert = false

    override suspend fun insertAll(e: List<BlockEventEntity>) {
        if (failInsert) error("disk full")
        inserted += e
    }

    val trims = mutableListOf<Int>()

    override fun recent(limit: Int): Flow<List<BlockEventEntity>> = error("not used")

    override suspend fun trimTo(keep: Int): Int {
        trims += keep
        return 0
    }

    override suspend fun deleteOutside(
        fromMs: Long,
        toMs: Long,
    ): Int {
        purges += fromMs..toMs
        return 0
    }

    override suspend fun deleteAll(): Int = error("not used")
}

/** Fabricated list files (paths only: the fake engine never reads them). */
internal fun testLists(vararg kinds: String): ActiveLists =
    ActiveLists(1_796_000_000L, kinds.associateWith { File("/data/lists/gen-0/$it-0123456789abcdef.kfl") })

@Suppress("LongParameterList") // A default for every input.
internal fun inputs(
    settings: Settings = Settings(filterEnabled = true),
    allowed: List<String> = emptyList(),
    lists: ActiveLists? = testLists("ads", "trackers", "phishing", "malware"),
    network: DefaultNetwork = DefaultNetwork(),
    neverBlock: List<String> = listOf("github.com"),
    exceptions: List<UserException> = allowed.map { UserException(it) },
) = FilterInputs(settings, exceptions, lists, network, neverBlock)

/** One engine event as `nativeFilterPollEvents` returns it. */
internal fun eventJson(
    domain: String,
    category: String,
    t: Long = 1_800_000_000_000L,
    src: String = "10.111.222.2:40000",
): String = """{"t":$t,"domain":"$domain","category":"$category","src":"$src","dst":"10.111.222.1:53"}"""

internal fun eventsJson(vararg events: String): String = """{"dropped":0,"events":[${events.joinToString(",")}]}"""
