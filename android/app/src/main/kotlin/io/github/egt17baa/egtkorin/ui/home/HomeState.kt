// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import io.github.egt17baa.egtkorin.files.WatchMode
import io.github.egt17baa.egtkorin.filter.BootCard
import io.github.egt17baa.egtkorin.filter.BootSeen
import io.github.egt17baa.egtkorin.filter.ENGINE_UNAVAILABLE_REASON
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.filter.PrivateDnsServer
import io.github.egt17baa.egtkorin.filter.StrictPrivateDns
import io.github.egt17baa.egtkorin.settings.FilterCategory
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.ListsAgeState
import io.github.egt17baa.egtkorin.ui.apps.AppsListGap
import io.github.egt17baa.egtkorin.ui.apps.AppsModuleState
import io.github.egt17baa.egtkorin.ui.apps.ScanAction
import io.github.egt17baa.egtkorin.ui.files.FilesGap
import io.github.egt17baa.egtkorin.ui.files.FilesModuleState

sealed interface EngineStatus {
    data class Ready(
        val version: String,
    ) : EngineStatus

    data object Unavailable : EngineStatus
}

/**
 * The home screen's module cards, each with the filter category its switch controls. The antivirus card is the app
 * scanner (no category: its switch writes `Settings.appScanEnabled` only); malware sites are their own card. The files
 * card is the file antimalware (no category: its switch writes `Settings.filesEnabled` only, Plan 5b §5.10).
 */
enum class ModuleKind(
    val category: FilterCategory?,
) {
    Antivirus(null),
    Files(null),
    MalwareSites(FilterCategory.MALWARE),
    Antiphishing(FilterCategory.PHISHING),
    Ads(FilterCategory.ADS),
    Trackers(FilterCategory.TRACKERS),
}

enum class ModuleStatus {
    /** Off: the filter is not filtering or the user switched the category off. */
    NotActive,

    /** Filtering. */
    Active,

    /**
     * Switched on, but not backing the claim yet: a filter category's list is not installed yet; the app scanner or
     * the file module has not done what [AppsModuleState.protects] or [FilesModuleState.protects] needs.
     */
    NotReady,

    /**
     * Switched on, but the lists it rests on are more than 7 days old, of an unknown date, or dated after the phone's
     * clock (reviews S-I5 and S-m7): never «Activo», and not «Aún no disponible» either.
     */
    ListsNotCurrent,

    /**
     * FP-7 (Q4 «Decirlo y seguir»): switched on, but the installed signed manifest names no list for it
     * ([FilterState.Active.noList], only malware sites): «Sin lista disponible», never «Activo», and never «Aún no
     * disponible» either (nothing is being prepared).
     */
    NoList,
}

data class ModuleCard(
    val kind: ModuleKind,
    /** The user's switch (settings), whatever the filter is doing. */
    val enabled: Boolean,
    val status: ModuleStatus,
)

/** Why the installed lists do not back «Estás protegido» (general audit A-I1). */
enum class ListsGap {
    /** More than 7 days old: the installed ones, or those the engine goes on with. */
    STALE,

    /** Their date could not be read. */
    UNKNOWN_AGE,

    /** Dated after the phone's clock: the clock looks wrong (review S-I1). */
    CLOCK,
}

/**
 * Why the app scanner does not back «Estás protegido» yet. [SOME_UNSCANNED]: some app could not be analysed (FAILED),
 * so it was never compared with the list (general audit A-I2), or its level is undetermined.
 * [NOTIFICATIONS_OFF]: an app alert cannot be shown; [NOTIFICATIONS_UNREAD]: whether one can is
 * not known (not read yet, or its read failed: review m1). [LIST_INCOMPLETE]: the hash list came out incomplete;
 * [LIST_NOT_KNOWN]: nobody knows whether it did.
 */
enum class AppsGap {
    OFF,
    FIRST_SCAN_PENDING,
    FIRST_SCAN_PAUSED,
    SOME_UNSCANNED,
    NO_HASH_LIST,
    NOT_REMATCHED,
    LIST_INCOMPLETE,
    LIST_NOT_KNOWN,
    NOTIFICATIONS_OFF,
    NOTIFICATIONS_UNREAD,
}

/** What the shield says. Only [Protected] says «Estás protegido». */
sealed interface Shield {
    /** The startup check is still running. */
    data object Checking : Shield

    /** The engine cannot run on this device. */
    data object Unavailable : Shield

    /**
     * The filter state or the app scanner's state could not be read, or, while filtering, whether strict private DNS
     * takes the DNS past the filter: never shown as protected. Settings that
     * cannot be read alone do not make it unknown ([HomeState.settingsUnreadable]).
     */
    data object Unknown : Shield

    data object Off : Shield

    /** The switch is on and nothing filters: never «off», which would ask to turn on what is on already. */
    data object NotRunning : Shield

    data object Starting : Shield

    /**
     * Filtering with phishing and malware on and no private DNS bypass (spec Plan 4 §4, §6.5), and the app scanner on
     * with its first scan done ([AppsModuleState.protects]). [noList] (FP-7, Q4 «Decirlo y seguir»): the categories the
     * installed manifest names no list for ([FilterState.Active.noList]); they do not block «Protección activa», and
     * the shield then always carries the line «Sin lista disponible: …» for each.
     */
    data class Protected(
        val noList: Set<FilterCategory> = emptySet(),
    ) : Shield

    /**
     * All that [Protected] needs, but some app should be looked at ([AppsModuleState.reviewNeeded]): it says only that,
     * since somebody else may be seeing the screen. [noList] as in [Protected].
     */
    data class Review(
        val noList: Set<FilterCategory> = emptySet(),
    ) : Shield

    /**
     * Something on the phone matches the known-malware list: [apps] installed apps (counted only with the app scanner
     * on) and [files] files with a path still in place (counted only with the file module on; what is in the
     * quarantine is not). Shown whatever the filter does, below only [Checking] and [Unknown].
     */
    data class Threat(
        val apps: Int,
        val files: Int = 0,
    ) : Shield {
        val count: Int get() = apps + files
    }

    /**
     * Filtering, but phishing or malware is switched off ([disabled]) or has no list yet ([notReady]), or the app
     * scanner does not back the claim yet ([apps]), or the file module, switched on, does not yet ([filesGap]), or the
     * lists are old or of an unknown date ([lists]). [noList] as in [Protected]: said on the shield, never a reason
     * for the partial shield. [incomplete]: of phishing and malware, those that filter with a list that came out
     * incomplete; [notKnownWhole]: those of which nobody knows whether it did.
     */
    data class Partial(
        val disabled: Set<FilterCategory>,
        val notReady: Set<FilterCategory>,
        val apps: AppsGap? = null,
        val filesGap: FilesGap? = null,
        val lists: ListsGap? = null,
        val noList: Set<FilterCategory> = emptySet(),
        val incomplete: Set<FilterCategory> = emptySet(),
        val notKnownWhole: Set<FilterCategory> = emptySet(),
    ) : Shield

    /** Strict private DNS: Android sends DNS elsewhere and the filter sees nothing. */
    data object PrivateDns : Shield

    data class Paused(
        val untilMs: Long,
    ) : Shield

    /** The filter failed and restarts soon; meanwhile DNS works unfiltered (re-review N5). */
    data object Retrying : Shield

    /** Pass-through after repeated failures under "Block connections without VPN": unfiltered internet. */
    data object Fallback : Shield

    /** The filter stopped because of an error ([engineUnavailable]: the native engine is missing). */
    data class Error(
        val engineUnavailable: Boolean,
    ) : Shield
}

/** The categories whose absence means the phone is not protected (ads and trackers are comfort, not safety). */
val DANGEROUS: Set<FilterCategory> = setOf(FilterCategory.PHISHING, FilterCategory.MALWARE)

data class HomeState(
    val engine: EngineStatus = EngineStatus.Unavailable,
    val checking: Boolean = true,
    val filter: FilterState = FilterState.Off,
    val privateDnsBypass: StrictPrivateDns = StrictPrivateDns.NO,
    /** A private DNS server is set on the phone ([PrivateDnsServer]), with the filter on or off. */
    val privateDnsServerSet: Boolean = false,
    /** How the protection started when the phone was turned on; null: not known, and nothing is said of it. */
    val boot: BootSeen? = null,
    /** Another app's VPN is connected; null: it cannot be known. */
    val otherVpn: Boolean? = false,
    val operatorFallback: Boolean = false,
    val settings: Settings = Settings(),
    /** The date of the oldest installed list (seconds), null while none are installed or it is unknown. */
    val listsInstalledAtUnix: Long? = null,
    /**
     * The same of the lists the filter's engine has loaded (seconds), null while none are: not always the
     * installed ones, since a reload may fail.
     */
    val listsLoadedAtUnix: Long? = null,
    /**
     * [listsInstalledAtUnix] has been read. False only until the view model's first read (review S-m2): meanwhile the
     * shield is still checking, never «no se ha podido leer la fecha» for a moment.
     */
    val listsRead: Boolean = true,
    /** The kinds of the installed lists that came out incomplete (`ActiveLists.incomplete`); null: not known. */
    val listsIncomplete: Set<String>? = null,
    val nowMs: Long = 0,
    /** Reading the settings failed (logged); retried with backoff, cleared by the next good read. */
    val settingsFailed: Boolean = false,
    /** [settings] are the stored ones. False only until the view model's first read. */
    val settingsRead: Boolean = true,
    /** [settings] stand for stored ones that cannot be read: their outgoing DNS may not be the chosen one. */
    val settingsAssumed: Boolean = false,
    /** Following the filter state failed (logged). */
    val filterFailed: Boolean = false,
    /** The app scanner (the Antivirus card, the Apps tab, the scan button). */
    val apps: AppsModuleState = AppsModuleState(),
    /** A scan control call is in flight: its buttons are disabled. */
    val appScanBusy: Boolean = false,
    /** The last scan control call failed (shown until dismissed). */
    val appScanFailed: ScanAction? = null,
    /**
     * The file antimalware (Plan 5b). Off, it counts for nothing: the shield is exactly the Plan 5a one (spec §5.10,
     * [B4]).
     */
    val files: FilesModuleState = FilesModuleState(),
    /** A call of the file module's controls is in flight: its switch and buttons are disabled. */
    val filesBusy: Boolean = false,
    /** The last call of the file module's controls failed (shown until dismissed). */
    val filesFailed: FilesAction? = null,
    /** The user switched the file module on in this session: the screen offers the first full scan at once. */
    val filesJustEnabled: Boolean = false,
) {
    /**
     * The filter's notice is not accepted yet: home keeps the legal documents at hand. Not said before the settings
     * are read, or they would show for a moment at each opening to who accepted it long ago.
     */
    val firstStart: Boolean get() = (settingsRead || settingsFailed) && !settings.filterNoticeAccepted

    /** The outgoing DNS of [settings] is the chosen one. */
    val upstreamKnown: Boolean get() = settingsRead && !settingsFailed && !settingsAssumed

    /** Part of the state is unknown: the module cards then claim nothing (fail-safe). */
    val failed: Boolean get() = settingsFailed || filterFailed || apps.unreadable || files.stateUnknown

    /**
     * Only the settings could not be read (spec 5b §6 M11): the filter state is known, so the shield shows it, with
     * a note that the settings could not be read. Whether it claims protection never rests on the settings: the
     * filter's [FilterState.Active.missing] already counts a category that is switched off. Only the split of a
     * partial shield into switched-off and not-ready categories uses the last settings read.
     */
    val settingsUnreadable: Boolean get() = settingsFailed && !stateUnknown

    /** What the shield claims cannot be known: [Shield.Unknown]. The file module only while it is on. */
    private val stateUnknown: Boolean get() = filterFailed || apps.unreadable || files.stateUnknown

    /** Apps that match, counted only with the app scanner on. */
    private val appThreats: Int get() = if (apps.enabled) apps.knownMalware else 0

    /** Files that match and are still in place, counted only with the file module on. */
    private val fileThreats: Int get() = if (files.enabled) files.threats else 0

    private val installedAge: ListsAgeState get() = ListsAge.state(listsInstalledAtUnix, nowMs)

    /** The age of the lists the engine blocks with; while it does not filter they back nothing: [installedAge]. */
    private val loadedAge: ListsAgeState
        get() = if (filter is FilterState.Active) ListsAge.state(listsLoadedAtUnix, nowMs) else installedAge

    /**
     * The date the home screen shows: the installed lists', or that of the ones the filter goes on with, when these are
     * not current.
     */
    val listsShownAtUnix: Long?
        get() {
            val lagging = filter is FilterState.Active && loadedAge != ListsAgeState.CURRENT
            return listsLoadedAtUnix?.takeIf { lagging } ?: listsInstalledAtUnix
        }

    /** The «más de 7 días» line under the shield: only for a date that was read ([listsGap] says the rest). */
    val listsStale: Boolean get() = ListsAge.state(listsShownAtUnix, nowMs) == ListsAgeState.OLD

    /**
     * Something the shield rests on is not read yet: the file module's setting (whether it is on is not known, review
     * I1), the lists' date, or a module's hash list (review S-m2). Nothing to say for a moment.
     */
    private val pending: Boolean
        get() = files.settingPending || !listsRead || apps.listPending || files.listPending

    /**
     * The shield says something else first, and that some app should be looked at is one more line, with the way to the
     * apps: it is about them, not about the filter. No `else`: a new shield is decided here.
     */
    val reviewBeside: Boolean
        get() =
            apps.reviewNeeded &&
                when (shield) {
                    is Shield.Partial, Shield.PrivateDns, is Shield.Paused, Shield.Starting, Shield.Retrying,
                    Shield.Fallback, is Shield.Error, Shield.Unavailable, Shield.Off,
                    Shield.NotRunning,
                    -> true

                    Shield.Checking, Shield.Unknown, is Shield.Threat, is Shield.Protected, is Shield.Review -> false
                }

    val shield: Shield
        get() =
            when {
                checking || pending -> Shield.Checking

                stateUnknown -> Shield.Unknown

                // The red shield needs the module on: with it off the queue deletes nothing, and the row of an app
                // uninstalled since would keep it red for ever. The same holds for a file's row.
                appThreats + fileThreats > 0 -> Shield.Threat(appThreats, fileThreats)

                filter is FilterState.Error -> Shield.Error(filter.reason == ENGINE_UNAVAILABLE_REASON)

                engine !is EngineStatus.Ready -> Shield.Unavailable

                else -> filterShield(filter)
            }

    private fun filterShield(f: FilterState): Shield =
        when (f) {
            FilterState.Off -> if (settings.filterEnabled) Shield.NotRunning else Shield.Off
            FilterState.Starting -> Shield.Starting
            FilterState.Retrying -> Shield.Retrying
            is FilterState.Paused -> Shield.Paused(f.untilMs)
            FilterState.Fallback -> Shield.Fallback
            is FilterState.Error -> Shield.Error(f.reason == ENGINE_UNAVAILABLE_REASON)
            is FilterState.Active -> activeShield(f.missing, f.noList)
        }

    /** The card about starting by itself, under the shield. */
    val bootCard: BootCard?
        get() =
            BootCard.of(
                boot,
                filterRuns = filter is FilterState.Active,
                watchRuns = files.watch == WatchMode.REALTIME || files.watch == WatchMode.PARTIAL,
                privateDns = bypass == StrictPrivateDns.YES,
            )

    /** What the filter says of private DNS, or the phone itself: either is enough for a yes. */
    val bypass: StrictPrivateDns
        get() = if (privateDnsServerSet) StrictPrivateDns.YES else privateDnsBypass

    private fun activeShield(
        missing: Set<FilterCategory>,
        noList: Set<FilterCategory>,
    ): Shield {
        val dangerous = missing intersect DANGEROUS
        val gap = appsGap()
        val filesGap = files.gap
        val lists = listsGap(dangerous)
        // What filters now with a list of its own: ads and trackers are not safety, the rest is said by itself.
        val filtering = DANGEROUS - missing - noList
        val incomplete = filtering.filter { it.name.lowercase() in listsIncomplete.orEmpty() }.toSet()
        val notKnownWhole = if (listsIncomplete == null) filtering else emptySet()
        val whole = incomplete.isEmpty() && notKnownWhole.isEmpty()
        return when {
            bypass == StrictPrivateDns.YES -> {
                Shield.PrivateDns
            }

            bypass == StrictPrivateDns.UNKNOWN -> {
                Shield.Unknown
            }

            dangerous.isEmpty() && gap == null && filesGap == null && lists == null && whole -> {
                if (apps.reviewNeeded) Shield.Review(noList) else Shield.Protected(noList)
            }

            else -> {
                val off = dangerous - settings.categories
                val notReady = dangerous intersect settings.categories
                Shield.Partial(off, notReady, gap, filesGap, lists, noList, incomplete, notKnownWhole)
            }
        }
    }

    /**
     * Lists older than 7 days, or of a date that could not be read, never back «Estás protegido» (A-I1). With a
     * dangerous category missing its list, «se están preparando» already says what there is to say: no date line.
     * Both dates count, first that of the loaded lists: after a reload that failed the engine keeps the old ones.
     */
    private fun listsGap(dangerous: Set<FilterCategory>): ListsGap? =
        listOf(loadedAge, installedAge).firstNotNullOfOrNull {
            when (it) {
                ListsAgeState.CURRENT -> null
                ListsAgeState.OLD -> ListsGap.STALE
                ListsAgeState.UNKNOWN -> ListsGap.UNKNOWN_AGE.takeIf { dangerous.isEmpty() }
                ListsAgeState.CLOCK -> ListsGap.CLOCK
            }
        }

    /**
     * Null when the app scanner backs «Estás protegido» ([AppsModuleState.protects]); what is left last is the alerts:
     * off, or not known: not read yet, or its read failed (review m1). An unreadable state is
     * [Shield.Unknown] and a pending list [Shield.Checking] before this.
     */
    private fun appsGap(): AppsGap? =
        when {
            apps.protects -> null
            !apps.enabled -> AppsGap.OFF
            apps.paused -> AppsGap.FIRST_SCAN_PAUSED
            !apps.initialDone -> AppsGap.FIRST_SCAN_PENDING
            apps.failed > 0 -> AppsGap.SOME_UNSCANNED
            apps.listGap == AppsListGap.NO_HASH_LIST -> AppsGap.NO_HASH_LIST
            apps.listGap == AppsListGap.NOT_REMATCHED -> AppsGap.NOT_REMATCHED
            apps.listGap == AppsListGap.LIST_INCOMPLETE -> AppsGap.LIST_INCOMPLETE
            apps.listGap == AppsListGap.LIST_NOT_KNOWN -> AppsGap.LIST_NOT_KNOWN
            apps.notificationsAllowed == false -> AppsGap.NOTIFICATIONS_OFF
            else -> AppsGap.NOTIFICATIONS_UNREAD
        }

    /**
     * Lists of the last 7 days, dated and not after the clock (review S-I5): the only lists that back «Activo» on the
     * cards that rest on them, the two dangerous filter categories, Antivirus and Files. For the filter's the loaded
     * ones too ([loadedAge]).
     */
    private val listsCurrent: Boolean get() = installedAge == ListsAgeState.CURRENT

    val modules: List<ModuleCard>
        get() =
            ModuleKind.entries.map { kind ->
                if (kind == ModuleKind.Files) return@map filesCard()
                val category = kind.category ?: return@map antivirusCard()
                val enabled = category in settings.categories
                val active = filter as? FilterState.Active
                // Strict private DNS (A-I8), or not known: Android may send DNS elsewhere, past the filter.
                val current = listsCurrent && loadedAge == ListsAgeState.CURRENT
                val unseen = bypass != StrictPrivateDns.NO
                val status =
                    when {
                        failed || active == null || !enabled || unseen -> ModuleStatus.NotActive
                        category in active.missing -> ModuleStatus.NotReady
                        category in active.noList -> ModuleStatus.NoList
                        category in DANGEROUS && !current -> ModuleStatus.ListsNotCurrent
                        else -> ModuleStatus.Active
                    }
                ModuleCard(kind, enabled, status)
            }

    /**
     * The app scanner's card follows its own setting, not the filter. «Activo» only once it backs the claim
     * ([AppsModuleState.protects], GAN-M3): switched on before that, «Aún no disponible».
     */
    private fun antivirusCard(): ModuleCard =
        ModuleCard(
            ModuleKind.Antivirus,
            apps.enabled,
            when {
                failed || !apps.enabled -> ModuleStatus.NotActive
                !apps.protects -> ModuleStatus.NotReady
                listsCurrent -> ModuleStatus.Active
                else -> ModuleStatus.ListsNotCurrent
            },
        )

    /**
     * The files card follows its own setting (Task 19 concern 1: never the watch mode). «Activo» only once the module
     * backs the claim ([FilesModuleState.protects], item 15): switched on before that, «Aún no disponible».
     */
    private fun filesCard(): ModuleCard =
        ModuleCard(
            ModuleKind.Files,
            files.enabled,
            when {
                failed || !files.enabled -> ModuleStatus.NotActive
                !files.protects -> ModuleStatus.NotReady
                listsCurrent -> ModuleStatus.Active
                else -> ModuleStatus.ListsNotCurrent
            },
        )
}

/** Which control of the file module failed. */
enum class FilesAction { SWITCH, REALTIME, FULL_SCAN, CANCEL }
