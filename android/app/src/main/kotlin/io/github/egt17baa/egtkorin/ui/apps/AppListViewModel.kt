// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.apps.AlertPolicy
import io.github.egt17baa.egtkorin.apps.MonitoringMark
import io.github.egt17baa.egtkorin.apps.WatchLevel
import io.github.egt17baa.egtkorin.apps.WatchState
import io.github.egt17baa.egtkorin.apps.isListed
import io.github.egt17baa.egtkorin.apps.isTrusted
import io.github.egt17baa.egtkorin.apps.shownLevel
import io.github.egt17baa.egtkorin.apps.undetermined
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.files.unknownWhileFailing
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.WhileVisible
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** One app in the list (decisions C5). [label] is already one clean line ([AlertPolicy.label]). */
data class AppRow(
    val packageName: String,
    val label: String,
    val verdict: AppVerdict,
    val status: ScanStatus,
    val trackers: Int,
    val trusted: Boolean,
    val system: Boolean,
    /**
     * No level, because the analysis could not read a fact that would change it (general audit A-I3,
     * [io.github.egt17baa.egtkorin.apps.undetermined]): shown as «Riesgo sin determinar», never as a level.
     */
    val undetermined: Boolean = false,
    /** How far it can be used to watch somebody ([shownLevel]); null: see [watchState]. */
    val level: WatchLevel? = null,
    /** Only [WatchState.KNOWN] with no [level] says that it has none. */
    val watchState: WatchState = WatchState.PENDING,
    /** What it declares of itself. */
    val mark: MonitoringMark? = null,
)

/** What a row's place and title are read from: a failed analysis is not rated, whatever was stored before. */
internal fun gravity(row: AppRow): AppVerdict {
    val failed = row.status == ScanStatus.FAILED
    return if (failed) AppVerdict.UNSCANNED else row.verdict
}

/** The places of the list, the first ones on top. */
private enum class Place {
    BOTH_LISTS,
    KNOWN_MALWARE,
    LISTED,
    HIDDEN_ACCESS,
    HIGH,

    /** Not analysed, or of a risk that could not be told: not among the low ones (review andc M6). */
    NOT_TOLD,
    CAPABLE,
    MEDIUM,
    DECLARED,
    LOW,
    NOT_RATED,
}

private fun riskPlace(row: AppRow): Place =
    when (if (row.undetermined) AppVerdict.UNSCANNED else gravity(row)) {
        AppVerdict.KNOWN_MALWARE -> Place.KNOWN_MALWARE
        AppVerdict.HIGH -> Place.HIGH
        AppVerdict.UNSCANNED -> Place.NOT_TOLD
        AppVerdict.MEDIUM -> Place.MEDIUM
        AppVerdict.LOW -> Place.LOW
        AppVerdict.NOT_RATED -> Place.NOT_RATED
    }

/** Where [row] sorts: by its risk or by its level, whichever goes higher; first of all what is in both lists. */
private fun placeOf(row: AppRow): Place {
    val risk = riskPlace(row)
    val level =
        when (row.level) {
            WatchLevel.LISTED -> if (risk == Place.KNOWN_MALWARE) Place.BOTH_LISTS else Place.LISTED
            WatchLevel.HIDDEN_ACCESS -> Place.HIDDEN_ACCESS
            WatchLevel.CAPABLE -> Place.CAPABLE
            WatchLevel.DECLARED -> Place.DECLARED
            null -> risk
        }
    return minOf(risk, level)
}

/** By [Place]; then by label, then by package. */
fun sortRows(rows: List<AppRow>): List<AppRow> =
    rows.sortedWith(
        compareBy<AppRow> { placeOf(it) }
            .thenBy(String.CASE_INSENSITIVE_ORDER) { it.label }
            .thenBy { it.packageName },
    )

/** The list's two sections (decisions D13), each sorted. */
data class AppSections(
    val main: List<AppRow>,
    val system: List<AppRow>,
)

/**
 * Main: every user app, and the system apps that match a list, are rated high or have no icon and accesses to watch
 * with ([hiddenOrListed]): they must not sit under hundreds of factory rows. «Apps del sistema»: the other system apps.
 */
fun appSections(rows: List<AppRow>): AppSections {
    val (main, system) = rows.partition { !it.system || gravity(it) in RAISED || hiddenOrListed(it.level) }
    return AppSections(sortRows(main), sortRows(system))
}

private val RAISED = setOf(AppVerdict.KNOWN_MALWARE, AppVerdict.HIGH)

/** A stored row as the list shows it; trust counts only with the same known signer, and never on a match. */
fun appRow(
    row: AppScanResultEntity,
    trust: TrustedAppEntity?,
): AppRow =
    AppRow(
        packageName = row.packageName,
        label = AlertPolicy.label(row.label, row.packageName),
        verdict = row.verdict,
        status = row.status,
        trackers = row.trackers.size,
        trusted = row.verdict != AppVerdict.KNOWN_MALWARE && !isListed(row) && isTrusted(row, trust),
        system = row.system,
        undetermined = undetermined(row),
        level = shownLevel(row),
        watchState = row.watchState,
        mark = row.monitoringMark,
    )

data class AppListState(
    val loaded: Boolean = false,
    /** `Settings.appScanEnabled`: off ⇒ the stored rows may be out of date, and the list says so. */
    val enabled: Boolean = true,
    val main: List<AppRow> = emptyList(),
    val system: List<AppRow> = emptyList(),
    /** The rows, the trust list or the settings could not be read (logged, retried). */
    val unreadable: Boolean = false,
    /** `generated_at` of the hash list installed now; null: none, or it cannot be read. */
    val hashListAt: Long? = null,
    /** The clock, asked when the screen becomes visible and every minute while it is; 0: not asked yet. */
    val nowMs: Long = 0,
    /** The `hashesListAtUnix` of the rows not FAILED: the lists they were compared with. */
    val rowListTimes: Set<Long?> = emptySet(),
    /** Whether the hash list installed now came out whole. */
    val hashListWhole: ListWhole = ListWhole.NOT_KNOWN,
    /** The comparisons of the rows with the list of apps used to watch somebody. */
    val spyStamps: Set<SpyStamp> = emptySet(),
    /** What is known of the one installed now; null: not read yet. */
    val spyList: StalkerwareList? = null,
) {
    /**
     * There is no hash list, some row was compared with another one than the installed, or that one did not come out
     * whole, as far as it is known: said once, above.
     */
    val listGap: AppsListGap?
        get() = if (main.isEmpty() && system.isEmpty()) null else listGap(hashListAt, rowListTimes, hashListWhole)

    /** The same of the list of apps used to watch somebody. */
    val spyListGap: SpyListGap? get() = spyListGap(spyStamps, spyList, nowMs)

    /** There is some stored row and an installed list is old, or dated after the clock: said once, above. */
    val listsOld: Boolean
        get() {
            val hashes = (main.isNotEmpty() || system.isNotEmpty()) && ListsAge.isOldList(hashListAt, nowMs)
            return hashes || spyListOld(spyListGap, spyList, nowMs)
        }
}

class AppListActions(
    val onOpen: (String) -> Unit = {},
    val onBack: () -> Unit = {},
    /** «Lo que se sigue viendo». */
    val onStillVisible: () -> Unit = {},
)

/** The app list (decisions D13): the stored rows, read and sorted on [dispatcher]; a failed read is retried. */
@Suppress("LongParameterList") // One source per part of the list, by name.
class AppListViewModel(
    settings: Flow<Settings>,
    rows: Flow<List<AppScanResultEntity>>,
    trust: Flow<List<TrustedAppEntity>>,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    log: (String, Throwable?) -> Unit = ::safeLog,
    /** `generated_at` of the verified hash list installed now; null or a failure: none or unknown. */
    hashListAt: Flow<Long?> = flowOf(null),
    /** Wall clock (ms) for its age. */
    private val clock: () -> Long = System::currentTimeMillis,
    /** Whether that list came out whole; a failure: not known. */
    hashListWhole: Flow<ListWhole> = flowOf(ListWhole.NOT_KNOWN),
    /** What is known of the list of apps used to watch somebody; a failure: nothing. */
    stalkerwareList: Flow<StalkerwareList> = flowOf(StalkerwareList()),
) : ViewModel() {
    private val scope =
        CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("app list failed", e) })
    private val mutableState = MutableStateFlow(AppListState())
    val state: StateFlow<AppListState> = mutableState.asStateFlow()
    private val ages = WhileVisible(scope) { mutableState.update { it.copy(nowMs = clock()) } }

    init {
        scope.launch {
            val listAt = hashListAt.unknownWhileFailing(log, "hash list")
            val wholes = hashListWhole.unknownWhileFailing(log, "hash list")
            val spyLists = stalkerwareList.unknownWhileFailing(log, "second list")
            val lists = combine(listAt, wholes, spyLists, ::Triple)
            combine(settings, rows, trust, lists) { s, r, t, (at, whole, spyList) ->
                val known = spyList ?: StalkerwareList()
                read(s, r, t, at).copy(hashListWhole = whole ?: ListWhole.NOT_KNOWN, spyList = known)
            }.retryWithBackoff { e ->
                log("app list unreadable", e)
                mutableState.update { it.copy(loaded = true, unreadable = true) }
            }.collect { mutableState.value = it }
        }
    }

    /** The screen became visible ([shown]) or hidden: the clock is asked at once and every minute while it is. */
    fun visible(shown: Boolean) = ages.visible(shown)

    private fun read(
        settings: Settings,
        rows: List<AppScanResultEntity>,
        trust: List<TrustedAppEntity>,
        hashListAt: Long?,
    ): AppListState {
        val trustBy = trust.associateBy { it.packageName }
        val sections = appSections(rows.map { appRow(it, trustBy[it.packageName]) })
        return AppListState(
            loaded = true,
            enabled = settings.appScanEnabled,
            main = sections.main,
            system = sections.system,
            hashListAt = hashListAt,
            nowMs = clock(),
            rowListTimes = rowListTimes(rows),
            spyStamps = rows.map(::spyStamp).toSet(),
        )
    }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        @Suppress("LongParameterList") // One source per part of the list, by name.
        fun factory(
            settings: () -> Flow<Settings>,
            rows: () -> Flow<List<AppScanResultEntity>>,
            trust: () -> Flow<List<TrustedAppEntity>>,
            hashListAt: () -> Flow<Long?>,
            hashListWhole: () -> Flow<ListWhole>,
            stalkerwareList: () -> Flow<StalkerwareList>,
        ): ViewModelProvider.Factory {
            val create = {
                AppListViewModel(
                    settings(),
                    rows(),
                    trust(),
                    hashListAt = hashListAt(),
                    hashListWhole = hashListWhole(),
                    stalkerwareList = stalkerwareList(),
                )
            }
            return viewModelFactory { initializer { create() } }
        }
    }
}
