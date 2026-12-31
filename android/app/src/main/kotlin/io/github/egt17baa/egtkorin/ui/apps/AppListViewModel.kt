// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.apps.AlertPolicy
import io.github.egt17baa.egtkorin.apps.isTrusted
import io.github.egt17baa.egtkorin.apps.undetermined
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.files.unknownWhileFailing
import io.github.egt17baa.egtkorin.lists.ListWhole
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
)

/** What a row's place and title are read from: a failed analysis is not rated, whatever was stored before. */
internal fun gravity(row: AppRow): AppVerdict {
    val failed = row.status == ScanStatus.FAILED
    return if (failed) AppVerdict.UNSCANNED else row.verdict
}

private val ORDER =
    listOf(
        AppVerdict.KNOWN_MALWARE,
        AppVerdict.HIGH,
        AppVerdict.UNSCANNED,
        AppVerdict.MEDIUM,
        AppVerdict.LOW,
        AppVerdict.NOT_RATED,
    )

/**
 * Where [row] sorts: by [gravity], except that «Riesgo sin determinar» ([AppRow.undetermined]) sorts with UNSCANNED,
 * above MEDIUM and LOW (review andc M6): an app whose risk could not be told is not listed among the low ones.
 */
private fun sortRank(row: AppRow): Int = ORDER.indexOf(if (row.undetermined) AppVerdict.UNSCANNED else gravity(row))

/**
 * KNOWN_MALWARE, HIGH, UNSCANNED (and FAILED, and an undetermined app), MEDIUM, LOW, NOT_RATED; then by label, then by
 * package.
 */
fun sortRows(rows: List<AppRow>): List<AppRow> =
    rows.sortedWith(
        compareBy<AppRow> { sortRank(it) }
            .thenBy(String.CASE_INSENSITIVE_ORDER) { it.label }
            .thenBy { it.packageName },
    )

/** The list's two sections (decisions D13), each sorted. */
data class AppSections(
    val main: List<AppRow>,
    val system: List<AppRow>,
)

/**
 * Main: every user app, and the system apps that match known malware or are rated high (a system app that matches
 * known malware must not sit under hundreds of factory rows). «Apps del sistema»: the other system apps.
 */
fun appSections(rows: List<AppRow>): AppSections {
    val (main, system) = rows.partition { !it.system || gravity(it) in RAISED }
    return AppSections(sortRows(main), sortRows(system))
}

private val RAISED = setOf(AppVerdict.KNOWN_MALWARE, AppVerdict.HIGH)

/** A stored row as the list shows it; trust counts only with the same known signer, and never on a known match. */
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
        trusted = row.verdict != AppVerdict.KNOWN_MALWARE && isTrusted(row, trust),
        system = row.system,
        undetermined = undetermined(row),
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
) {
    /**
     * There is no hash list, some row was compared with another one than the installed, or that one did not come out
     * whole, as far as it is known: said once, above.
     */
    val listGap: AppsListGap?
        get() = if (main.isEmpty() && system.isEmpty()) null else listGap(hashListAt, rowListTimes, hashListWhole)

    /** There is some stored row and the installed hash list is old, or dated after the clock: said once, above. */
    val listsOld: Boolean
        get() = (main.isNotEmpty() || system.isNotEmpty()) && ListsAge.isOldList(hashListAt, nowMs)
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
            combine(settings, rows, trust, listAt, wholes) { s, r, t, at, whole ->
                read(s, r, t, at).copy(hashListWhole = whole ?: ListWhole.NOT_KNOWN)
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
        )
    }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    companion object {
        fun factory(
            settings: () -> Flow<Settings>,
            rows: () -> Flow<List<AppScanResultEntity>>,
            trust: () -> Flow<List<TrustedAppEntity>>,
            hashListAt: () -> Flow<Long?>,
            hashListWhole: () -> Flow<ListWhole>,
        ): ViewModelProvider.Factory {
            val create = {
                val (at, whole) = hashListAt() to hashListWhole()
                AppListViewModel(settings(), rows(), trust(), hashListAt = at, hashListWhole = whole)
            }
            return viewModelFactory { initializer { create() } }
        }
    }
}
