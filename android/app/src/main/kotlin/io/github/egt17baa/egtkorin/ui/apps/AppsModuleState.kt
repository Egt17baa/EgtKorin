// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import io.github.egt17baa.egtkorin.apps.AlertPolicy
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.RootSignal
import io.github.egt17baa.egtkorin.apps.ScanCursor
import io.github.egt17baa.egtkorin.apps.ScanProgress
import io.github.egt17baa.egtkorin.apps.isListed
import io.github.egt17baa.egtkorin.apps.isTrusted
import io.github.egt17baa.egtkorin.apps.notAnalysed
import io.github.egt17baa.egtkorin.apps.shownLevel
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/**
 * Why the app scanner's rows are not known to be compared with the list of now (review S-I2), or that list may miss
 * something: it came out incomplete, or nobody knows whether it did.
 */
enum class AppsListGap { NO_HASH_LIST, NOT_REMATCHED, LIST_INCOMPLETE, LIST_NOT_KNOWN }

/** Where the app scanner stands, as the Apps tab, the home button and the module settings show it (decisions D1). */
enum class AppScanPhase { OFF, PAUSED, RUNNING, PENDING, DONE }

/** The app scanner as the UI sees it. The default is the fail-safe one: off, nothing claimed. */
data class AppsModuleState(
    val enabled: Boolean = false,
    val initialDone: Boolean = false,
    /** The user paused the first scan (the scan cursor's `firstScanPausedMs`). */
    val paused: Boolean = false,
    /** The `FULL` work is RUNNING (not merely enqueued for a retry). */
    val fullRunning: Boolean = false,
    val progress: ScanProgress = ScanProgress.IDLE,
    /** Rows that count as analysed: the others. */
    val scanned: Int = 0,
    val knownMalware: Int = 0,
    /** High-risk rows the user does not trust. */
    val high: Int = 0,
    /** Rows that count as not analysed ([io.github.egt17baa.egtkorin.apps.notAnalysed]). */
    val failed: Int = 0,
    val root: Set<RootSignal> = emptySet(),
    /**
     * The scan cursor's `trackerStepStoppedMs` is set: the tracker step was stopped and no healthy full pass has ended
     * since. Read as it is, never compared with another time (decisions D5-M8, D6).
     */
    val trackerStepStopped: Boolean = false,
    /**
     * An alert would be shown now (`AppAlerts.canPost`: the permission and the «Avisos de apps» channel). Null until
     * it is read, or when its read failed: an unread state is not «allowed», and it is a gap
     * ([protects]), said as not known (review m1), never as «off».
     */
    val notificationsAllowed: Boolean? = null,
    /** The cursor, the rows or the trust list could not be read (logged, retried): nothing is claimed. */
    val unreadable: Boolean = false,
    /**
     * `generated_at` of the verified `hashes` list installed now (the same source as the file module's); null when
     * there is none or it cannot be read (review S-I2).
     */
    val hashListAt: Long? = null,
    /** The `hashesListAtUnix` of the rows not FAILED: the lists they were matched with. */
    val rowListTimes: Set<Long?> = emptySet(),
    /**
     * [hashListAt] has been read, or its read failed (then it is null: no list). False only until the first read
     * (review S-m2): meanwhile the shield is still checking, nothing is claimed and no «no hash list» is said.
     */
    val hashListRead: Boolean = true,
    /** Whether the list of [hashListAt] came out whole; not read, or its read failed: not known. */
    val hashListWhole: ListWhole = ListWhole.NOT_KNOWN,
    /** Rows in the list of apps used to watch somebody, whatever else they are; trust takes none away. */
    val listed: Int = 0,
    /** Rows of apps that declare that they are for monitoring, whatever else they are. */
    val declared: Int = 0,
    /** Some app should be looked at ([needsReview]). */
    val toReview: Boolean = false,
    /** The comparisons of the rows with that list. */
    val spyStamps: Set<SpyStamp> = emptySet(),
    /** What is known of the one installed now; null: not read yet, and nothing is said of it. */
    val spyList: StalkerwareList? = null,
) {
    /** Home says that there is something to look at, never what. */
    val reviewNeeded: Boolean get() = enabled && toReview

    /** The gap of the rows with the list of apps used to watch somebody. It takes nothing away from [protects]. */
    fun spyListGap(nowMs: Long): SpyListGap? = spyListGap(spyStamps, spyList, nowMs)

    /** On, with the hash list not read yet: [HomeState] waits for it (review S-m2). */
    val listPending: Boolean get() = enabled && !hashListRead && !unreadable

    /** With the pause written, a run still listed as running is ending: [AppScanPhase.PAUSED] comes first. */
    val phase: AppScanPhase
        get() =
            when {
                !enabled -> AppScanPhase.OFF
                paused -> AppScanPhase.PAUSED
                fullRunning -> AppScanPhase.RUNNING
                !initialDone -> AppScanPhase.PENDING
                else -> AppScanPhase.DONE
            }

    /**
     * The app scanner backs «Estás protegido»: on, its first scan done, no app it could not analyse (a FAILED row was
     * never compared with the list, general audit A-I2: `NO_HASH_LIST` and `ENGINE_UNAVAILABLE` included), its
     * state readable, and an app alert can be shown (with alerts off, or not read yet, a match reaches no one).
     */
    val protects: Boolean
        get() =
            enabled && initialDone && failed == 0 && !unreadable && hashListRead && listGap == null &&
                notificationsAllowed == true

    /**
     * Review S-I2: no verified hash list ([AppsListGap.NO_HASH_LIST]), or a row not yet matched with the list installed
     * now ([AppsListGap.NOT_REMATCHED]): no app is known to be compared with the list of now. Then, that list did not
     * come out whole, or it is not known.
     */
    val listGap: AppsListGap?
        get() = listGap(hashListAt, rowListTimes, hashListWhole)
}

/**
 * The gap of rows compared with the lists of [rowListTimes] while the one installed now is of [hashListAt] and came
 * out [whole] or not.
 */
internal fun listGap(
    hashListAt: Long?,
    rowListTimes: Set<Long?>,
    whole: ListWhole,
): AppsListGap? =
    when {
        hashListAt == null -> {
            AppsListGap.NO_HASH_LIST
        }

        rowListTimes.any { it != hashListAt } -> {
            AppsListGap.NOT_REMATCHED
        }

        else -> {
            when (whole) {
                ListWhole.WHOLE -> null
                ListWhole.INCOMPLETE -> AppsListGap.LIST_INCOMPLETE
                ListWhole.NOT_KNOWN -> AppsListGap.LIST_NOT_KNOWN
            }
        }
    }

/** The lists that [rows] were compared with; a FAILED row was with none, and its own text says so. */
internal fun rowListTimes(rows: List<AppScanResultEntity>): Set<Long?> =
    rows.filter { it.status != ScanStatus.FAILED }.map { it.hashesListAtUnix }.toSet()

/** Where [appsModule] reads from (the app graph's flows; tests pass their own). */
@Suppress("LongParameterList") // The sources of decisions C3, by name.
class AppsSources(
    val settings: Flow<Settings>,
    /** The scan cursor: may throw an `IOException`. */
    val cursor: Flow<ScanCursor>,
    val rows: Flow<List<AppScanResultEntity>>,
    val trust: Flow<List<TrustedAppEntity>>,
    val progress: Flow<ScanProgress>,
    val fullRunning: Flow<Boolean>,
    val root: Flow<Set<RootSignal>>,
    /** `AppAlerts.canPost`: a binder call, never on the main thread. */
    val canPost: () -> Boolean,
    /** `generated_at` of the verified `hashes` list installed now, again after every lists switch; null: none. */
    val hashListAt: Flow<Long?> = flowOf(null),
    /** Whether that list came out whole, again after every lists switch. */
    val hashListWhole: Flow<ListWhole> = flowOf(ListWhole.NOT_KNOWN),
    /** What is known of the list of apps used to watch somebody, again after every lists switch. */
    val stalkerwareList: Flow<StalkerwareList> = flowOf(StalkerwareList()),
)

/**
 * The app scanner's state, and the only UI reader of the scan cursor. Never throws. A failure of the settings, the
 * cursor, the rows or the trust list (not a cancellation) is logged, marks the state [AppsModuleState.unreadable] and
 * is retried with the 1 s → 60 s backoff; the next good read clears it. A failure of the `FULL` work or of the root
 * signals is logged, read as false and empty, and retried with the same backoff (it never marks the state
 * unreadable); the next good value is shown. [AppsSources.canPost] is read at start and on every [refresh], in the
 * collector's context.
 */
fun appsModule(
    sources: AppsSources,
    refresh: Flow<Unit>,
    log: (String, Throwable?) -> Unit,
): Flow<AppsModuleState> =
    channelFlow {
        val state = MutableStateFlow(AppsModuleState(hashListRead = false))
        launch {
            combine(sources.settings, sources.cursor, sources.rows, sources.trust, ::stored)
                .retryWithBackoff { e ->
                    log("apps module: state unreadable", e)
                    state.update { it.copy(unreadable = true) }
                }.collect { read -> state.update(read) }
        }
        launch {
            sources.fullRunning
                .retryWithBackoff { e ->
                    log("apps module: FULL work state unreadable", e)
                    state.update { it.copy(fullRunning = false) }
                }.collect { running -> state.update { it.copy(fullRunning = running) } }
        }
        launch {
            sources.root
                .retryWithBackoff { e ->
                    log("apps module: root signals unreadable", e)
                    state.update { it.copy(root = emptySet()) }
                }.collect { signals -> state.update { it.copy(root = signals) } }
        }
        launch {
            // A list that cannot be read is no list (fail-safe), retried with backoff.
            combine(sources.hashListAt, sources.hashListWhole, ::Pair)
                .retryWithBackoff { e ->
                    log("apps module: hash list unreadable", e)
                    val none = ListWhole.NOT_KNOWN
                    state.update { it.copy(hashListAt = null, hashListWhole = none, hashListRead = true) }
                }.collect { (at, whole) ->
                    state.update { it.copy(hashListAt = at, hashListWhole = whole, hashListRead = true) }
                }
        }
        launch {
            sources.stalkerwareList
                .retryWithBackoff { e ->
                    log("apps module: second list unreadable", e)
                    state.update { it.copy(spyList = StalkerwareList()) }
                }.collect { list -> state.update { it.copy(spyList = list) } }
        }
        launch {
            sources.progress
                .catch { emit(ScanProgress.IDLE) }
                .collect { p -> state.update { it.copy(progress = p) } }
        }
        launch {
            refresh.onStart { emit(Unit) }.collect {
                val allowed = readCanPost(sources.canPost, log)
                state.update { it.copy(notificationsAllowed = allowed) }
            }
        }
        state.collect { send(it) }
    }

/** What one good read of the four stored sources sets on the state. */
private fun stored(
    settings: Settings,
    cursor: ScanCursor,
    rows: List<AppScanResultEntity>,
    trust: List<TrustedAppEntity>,
): (AppsModuleState) -> AppsModuleState {
    val trustBy = trust.associateBy { it.packageName }
    // An app with no level, or a level below HIGH, because a fact could not be read: not analysed.
    val failed = rows.count { notAnalysed(it) }
    return {
        it.copy(
            enabled = settings.appScanEnabled,
            initialDone = cursor.initialScanDoneMs != null,
            paused = cursor.firstScanPausedMs != null,
            trackerStepStopped = cursor.trackerStepStoppedMs != null,
            scanned = rows.size - failed,
            knownMalware = rows.count { r -> r.verdict == AppVerdict.KNOWN_MALWARE },
            high = rows.count { r -> AlertPolicy.highRisk(r, isTrusted(r, trustBy[r.packageName])) },
            failed = failed,
            unreadable = false,
            rowListTimes = rowListTimes(rows),
            listed = rows.count(::isListed),
            declared = rows.count(::declares),
            toReview = rows.any { r -> needsReview(r, trustBy[r.packageName]) },
            spyStamps = rows.map(::spyStamp).toSet(),
        )
    }
}

private fun needsReview(
    row: AppScanResultEntity,
    trust: TrustedAppEntity?,
): Boolean = isListed(row) || (hiddenOrListed(shownLevel(row)) && !isTrusted(row, trust))

/** The app of [row] says of itself that it is for monitoring; what could not be read is not counted. */
private fun declares(row: AppScanResultEntity): Boolean =
    when (row.monitoringMark) {
        MonitoringMark.CHILD, MonitoringMark.ENTERPRISE, MonitoringMark.OTHER -> true
        MonitoringMark.NONE, null -> false
    }

/** Null when the notification state cannot be read: the hint then shows, which only invites a check. */
@Suppress("TooGenericExceptionCaught") // A binder call: whatever it throws is logged, never a crash.
private fun readCanPost(
    canPost: () -> Boolean,
    log: (String, Throwable?) -> Unit,
): Boolean? =
    try {
        canPost()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        log("apps module: notification state unreadable", e)
        null
    }
