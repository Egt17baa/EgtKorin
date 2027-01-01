// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.Intent
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.TrackerInfo
import io.github.egt17baa.egtkorin.apps.isListed
import io.github.egt17baa.egtkorin.apps.isTrusted
import io.github.egt17baa.egtkorin.apps.ofEarlierInstall
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.data.AppVerdict
import io.github.egt17baa.egtkorin.data.ScanFailure
import io.github.egt17baa.egtkorin.data.ScanStatus
import io.github.egt17baa.egtkorin.data.TrustedAppEntity
import io.github.egt17baa.egtkorin.files.unknownWhileFailing
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.ListWhole
import io.github.egt17baa.egtkorin.lists.StalkerwareList
import io.github.egt17baa.egtkorin.safeLog
import io.github.egt17baa.egtkorin.settings.Settings
import io.github.egt17baa.egtkorin.settings.retryWithBackoff
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.WhileVisible
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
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
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger

/** Where the details read and write (decisions C6): lambdas and flows, no `AppGraph`, no `Context`. */
@Suppress("LongParameterList") // The sources of decisions C6 and the live facts (Plan 5b §6), by name.
class AppDetailSources(
    /** `db.appScans().observe(packageName)`. */
    val row: (String) -> Flow<AppScanResultEntity?>,
    /** `db.trustedApps().observeAll()`. */
    val trust: Flow<List<TrustedAppEntity>>,
    /** `settings.settings`. */
    val settings: Flow<Settings>,
    /** `installedApps.capabilities()`: binder calls, never on the main thread. */
    val capabilities: () -> ActiveCapabilities,
    /** `installedApps.facts(packageName, capabilities)`: `PackageManager`, never on the main thread; null = gone. */
    val facts: (String, ActiveCapabilities) -> AppFacts?,
    /** `trackerSignatures.entries()`: may throw `IOException`. */
    val trackers: () -> Map<String, TrackerInfo>,
    /** `db.trustedApps().trust`. */
    val trustApp: suspend (TrustedAppEntity) -> Unit,
    /** `AppGraph.untrustApp`: the trust row goes, the alert is stored as shown (no alert is posted). */
    val untrustApp: suspend (String) -> Unit,
    /** `appAlerts.cancel`. */
    val cancelAlert: (String) -> Unit,
    /** `appScanner.scanPackages(names, force)`. */
    val scan: suspend (Collection<String>, Boolean) -> Int,
    val clock: () -> Long,
    /** `AppGraph.hashListAt()`: the date of the hash list installed now; null or a failure: none or unknown. */
    val hashListAt: Flow<Long?>,
    /**
     * `hashSources(listsStore.trusted())`: the installed hash list's generation and the sources its signed manifest
     * names (Task 23b, M-4); reads a file, never on the main thread; a failure is none known.
     */
    val knownMatchSources: () -> HashSources = { HashSources() },
    /** Whether the hash list installed now came out whole; a failure: not known. */
    val hashListWhole: Flow<ListWhole> = flowOf(ListWhole.NOT_KNOWN),
    /** `stalkerwareList(listsStore.trusted())`, again after every lists switch; a failure: not known. */
    val stalkerwareList: Flow<StalkerwareList> = flowOf(StalkerwareList()),
    /** `stalkerwareSources(listsStore.trusted())`, again after every lists switch; a failure: none known. */
    val stalkerwareSources: Flow<HashSources> = flowOf(HashSources()),
)

/** The active capabilities of an app whose state the details may say could not be read (legal opinion C9). */
enum class AppCapability { ACCESSIBILITY, NOTIFICATION_ACCESS, DEVICE_ADMIN, SMS_APP, KEYBOARD, AUTOFILL }

/**
 * Each capability [facts] declares (its service or receiver) whose active fact is null: Android did not say whether
 * it is on (spec Plan 5b §6, «Capacidades desconocidas»). One not declared is never listed; being the SMS app is
 * declared by asking for an SMS permission.
 */
fun unknownCapabilities(facts: AppFacts): List<AppCapability> =
    buildList {
        if (facts.declaresAccessibilityService && facts.accessibilityEnabled == null) add(AppCapability.ACCESSIBILITY)
        if (facts.declaresNotificationListener && facts.notificationListenerEnabled == null) {
            add(AppCapability.NOTIFICATION_ACCESS)
        }
        if (facts.declaresDeviceAdmin && facts.deviceAdminActive == null) add(AppCapability.DEVICE_ADMIN)
        if (facts.smsAppUnknown) add(AppCapability.SMS_APP)
        if (facts.keyboardUnknown) add(AppCapability.KEYBOARD)
        if (facts.autofillUnknown) add(AppCapability.AUTOFILL)
    }

/** The capabilities whose active set [capabilities] could not read whole (all when none was read). */
internal fun unreadSets(capabilities: ActiveCapabilities?): List<AppCapability> =
    buildList {
        if (capabilities?.accessibility == null || !capabilities.accessibilityWhole) add(AppCapability.ACCESSIBILITY)
        if (capabilities?.notificationListeners == null || !capabilities.notificationListenersWhole) {
            add(AppCapability.NOTIFICATION_ACCESS)
        }
        if (capabilities?.deviceAdmins == null) add(AppCapability.DEVICE_ADMIN)
        if (capabilities?.smsApp?.read != true) add(AppCapability.SMS_APP)
        if (capabilities?.keyboard?.read != true) add(AppCapability.KEYBOARD)
        if (capabilities?.autofill?.read != true) add(AppCapability.AUTOFILL)
    }

/** A failed action, shown until dismissed. */
enum class DetailMessage { TRUST_FAILED, UNTRUST_FAILED, RESCAN_FAILED }

/** What the details of [packageName] show; the screen ignores a state for another package than its own. */
data class AppDetailState(
    val packageName: String? = null,
    /** The row has been read once (null [row] then means: not installed any more, or not analysed yet). */
    val loaded: Boolean = false,
    val row: AppScanResultEntity? = null,
    val trustRow: TrustedAppEntity? = null,
    /** `Settings.appScanEnabled`. */
    val enabled: Boolean = false,
    /** Null: unknown (unreadable), so neither the admin nor the accessibility block is shown. */
    val capabilities: ActiveCapabilities? = null,
    /** Read live with the capabilities; with the facts failing, those whose set was not read, and the earlier ones. */
    val unknownCapabilities: List<AppCapability> = emptyList(),
    /** Null: the tracker document could not be read; the ids are shown. */
    val trackers: Map<String, TrackerInfo>? = null,
    /** «Volver a analizar» is queued or running. */
    val rescanning: Boolean = false,
    /** «Confío» or «Ya no confío» is being written. */
    val busy: Boolean = false,
    val message: DetailMessage? = null,
    /** The row, the trust list or the settings could not be read (logged, retried). */
    val unreadable: Boolean = false,
    /** What a known match names as its list's sources; empty: none known, the sentence without them (Task 23b). */
    val matchSources: HashSources = HashSources(),
    /**
     * The clock, asked when the screen becomes visible and every minute while it is: the age of the row's list
     * ([listsOld]). 0, not asked yet: that age is not known, never current.
     */
    val nowMs: Long = 0,
    /** `generated_at` of the hash list installed now; null: none, or it cannot be read. */
    val hashListAt: Long? = null,
    /** [hashListAt] has been read, or its read failed: before that nothing is said of it. */
    val hashListRead: Boolean = false,
    /** Whether that list came out whole. */
    val hashListWhole: ListWhole = ListWhole.NOT_KNOWN,
    /** What is known of the stalkerware list installed now; the default: nothing. */
    val stalkerwareList: StalkerwareList = StalkerwareList(),
    /** [stalkerwareList] has been read, or its read failed: before that nothing is said of it. */
    val stalkerwareListRead: Boolean = false,
    /** What a match with that list names as its sources; empty: none known. */
    val stalkerwareSources: HashSources = HashSources(),
    /** What Android says of the app now, read with [capabilities]; null: not read yet, being read again, or gone. */
    val facts: AppFacts? = null,
    /**
     * What `knownLow` answers for this state, kept by the view model: the risk is low, and everything it rests on is
     * known and of now. False until worked out, and while the facts are being read.
     */
    val knownLow: Boolean = false,
) {
    private val known: Boolean get() = row?.verdict == AppVerdict.KNOWN_MALWARE

    /** In the list of apps used to watch somebody: whoever put it there may also have marked it as trusted. */
    private val listed: Boolean get() = row != null && isListed(row)

    /**
     * The hash list that the app was compared with is old, or its date is not known: one line says so, and neither the
     * level nor the title changes (the level comes from what the app declares). Never on a known match or a failed
     * analysis, nor beside the text that there was no list.
     */
    val listsOld: Boolean
        get() =
            row != null && !known && row.status != ScanStatus.FAILED && row.failure != ScanFailure.NO_HASH_LIST &&
                ListsAge.isStale(row.hashesListAtUnix, nowMs)

    /**
     * There is no hash list, the app was compared with another one than the installed, or that one did not come out
     * whole, as far as it is known: one line under the level, which stays. Never on a known match or a failed
     * analysis, nor beside the text that there was no list.
     */
    val listGap: AppsListGap?
        get() {
            val level = row?.takeIf { hashListRead && !known && it.status != ScanStatus.FAILED } ?: return null
            val said = hashListAt == null && level.failure == ScanFailure.NO_HASH_LIST
            return if (said) null else listGap(hashListAt, setOf(level.hashesListAtUnix), hashListWhole)
        }

    /** What takes away from the row's comparison with the list of apps used to watch somebody; never on a match. */
    val spyListGap: SpyListGap?
        get() = row?.let { spyListGap(listOf(spyStamp(it)), stalkerwareList.takeIf { stalkerwareListRead }, nowMs) }

    /** That list is old, or dated after the clock. */
    val spyListOld: Boolean get() = spyListOld(spyListGap, stalkerwareList, nowMs)

    /** A failed analysis is not rated, whatever verdict was stored before (decisions D11). */
    private val rated: Boolean
        get() = row != null && row.status != ScanStatus.FAILED && row.verdict in TRUSTABLE

    /** When the app was marked as trusted (ms), with the certificate that it has; null: it is not, or a known match. */
    val trustedSinceMs: Long?
        get() = trustRow?.addedMs.takeIf { row != null && !known && isTrusted(row, trustRow) }

    /** Trust counts with the same known signer, and never on a match with a list. */
    val trusted: Boolean get() = trustedSinceMs != null && !listed

    /** A trust row for another certificate: no longer counts, and the screen says why. */
    val signerChanged: Boolean
        get() = ofThisInstall && !known && row?.signingDigest != null && trustedSinceMs == null

    /** «Confío en esta app»: not offered on a match with the list of apps used to watch somebody. */
    val canTrust: Boolean get() = rated && !listed && row?.signingDigest != null && !trusted && !busy

    /** No known signer: «Confío» is not offered, and one line says why. */
    val noSigner: Boolean get() = rated && !listed && row?.signingDigest == null

    /** «Ya no confío». */
    val canUntrust: Boolean get() = ofThisInstall && !known && !busy

    /** There is a trust row, and it is not known to be of an install before this one: that one counts as none. */
    private val ofThisInstall: Boolean
        get() = row != null && trustRow != null && ofEarlierInstall(row, trustRow) != true

    /** «Volver a analizar»: module on, analysis not complete, not already waiting. */
    val canRescan: Boolean
        get() = enabled && !rescanning && row != null && row.status in RETRIABLE

    /** The button is shown, disabled while [rescanning]. */
    val offersRescan: Boolean get() = enabled && row != null && row.status in RETRIABLE

    private companion object {
        val TRUSTABLE = setOf(AppVerdict.HIGH, AppVerdict.MEDIUM, AppVerdict.LOW)

        /** Not complete: FAILED, PARTIAL, and HASHED (its tracker step has not run yet). */
        val RETRIABLE = setOf(ScanStatus.FAILED, ScanStatus.PARTIAL, ScanStatus.HASHED)
    }
}

@Suppress("LongParameterList") // One callback per thing the screen can ask for, each a no-op by default.
class AppDetailActions(
    val onTrust: () -> Unit = {},
    val onUntrust: () -> Unit = {},
    val onRescan: () -> Unit = {},
    val onDismiss: () -> Unit = {},
    val onBack: () -> Unit = {},
    /** `MainActivity`'s contained `startActivity`: the system's dialogs and settings decide, never this app. */
    val launch: (Intent) -> Unit = {},
    /** «Ver a quién llamar», from the safety warning. */
    val onContacts: () -> Unit = {},
    /** «Lo que se sigue viendo». */
    val onStillVisible: () -> Unit = {},
    /** «Guardar un informe». */
    val onReport: () -> Unit = {},
    /** «Quiero quitarla»: the assistant that helps to remove the app. */
    val onRemove: () -> Unit = {},
)

/**
 * The details of one app (decisions C6, D6, D9, D10). Every read and write runs on [dispatcher]; every failure is
 * logged and shown, never thrown. Nothing here deletes a row or posts an alert; the one forced scan is
 * `scan(listOf(packageName), true)`.
 */
@Suppress("TooManyFunctions") // The six actions of decisions C6 and their contained helpers.
class AppDetailViewModel(
    private val sources: AppDetailSources,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) : ViewModel() {
    private val scope =
        CoroutineScope(
            SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, e -> log("app details failed", e) },
        )
    private val mutableState = MutableStateFlow(AppDetailState(nowMs = sources.clock()))
    val state: StateFlow<AppDetailState> = mutableState.asStateFlow()
    private var reading: Job? = null
    private val ages = WhileVisible(scope) { mutableState.update { judged(it.copy(nowMs = sources.clock())) } }

    /** The last read of the capabilities and the facts that was asked for: only what it finds is kept. */
    private val lastRead = AtomicInteger()

    /** The screen became visible ([shown]) or hidden: the clock is asked at once and every minute while it is. */
    fun visible(shown: Boolean) = ages.visible(shown)

    /**
     * Shows [packageName]: its row, trust and the module setting, followed; capabilities, the live facts and trackers
     * read once. The package already shown keeps its state (a rescan or a trust write in flight, a message) and only
     * reads the capabilities and the facts again.
     */
    fun show(packageName: String) {
        if (packageName == mutableState.value.packageName && reading?.isActive == true) {
            val read = readAgain(packageName)
            scope.launch { readExtras(packageName, read, trackers = false) }
            return
        }
        reading?.cancel()
        if (packageName != mutableState.value.packageName) {
            mutableState.value = AppDetailState(packageName = packageName, nowMs = sources.clock())
        }
        val read = readAgain(packageName)
        reading =
            scope.launch {
                launch { readExtras(packageName, read, trackers = true) }
                launch {
                    val wholes = sources.hashListWhole.unknownWhileFailing(log, "hash list")
                    combine(sources.hashListAt.unknownWhileFailing(log, "hash list"), wholes, ::Pair)
                        .collect { (at, whole) ->
                            val now = whole ?: ListWhole.NOT_KNOWN
                            update(packageName) { it.copy(hashListAt = at, hashListWhole = now, hashListRead = true) }
                        }
                }
                launch {
                    sources.stalkerwareList.unknownWhileFailing(log, "second list").collect { list ->
                        val now = list ?: StalkerwareList()
                        update(packageName) { it.copy(stalkerwareList = now, stalkerwareListRead = true) }
                    }
                }
                launch {
                    sources.stalkerwareSources.unknownWhileFailing(log, "second list sources").collect { known ->
                        update(packageName) { it.copy(stalkerwareSources = known ?: HashSources()) }
                    }
                }
                combine(sources.row(packageName), sources.trust, sources.settings) { row, trust, settings ->
                    Triple(row, trust.firstOrNull { it.packageName == packageName }, settings.appScanEnabled)
                }.retryWithBackoff { e ->
                    log("app details unreadable", e)
                    update(packageName) { it.copy(loaded = true, unreadable = true) }
                }.collect { (row, trust, enabled) ->
                    update(packageName) {
                        it.copy(loaded = true, row = row, trustRow = trust, enabled = enabled, unreadable = false)
                    }
                }
            }
    }

    /** The screen is back in front (the uninstall dialog, the settings): an unforced scan, capabilities again. */
    fun refresh() {
        val name = mutableState.value.packageName ?: return
        val read = readAgain(name)
        scope.launch {
            readExtras(name, read, trackers = false)
            contained("refresh scan") { sources.scan(listOf(name), false) }
        }
    }

    /**
     * «Confío en esta app»: the row's signer, then the alert cancelled. Once the write starts, the pair runs to the end
     * even if the screen is closed meanwhile (onCleared), so a stored trust never leaves its alert behind. It is never
     * dated before the install it is given to: the clock may have been ahead then.
     */
    fun trust() {
        val s = mutableState.value
        val name = s.packageName ?: return
        val digest = s.row?.signingDigest
        if (!s.canTrust || digest == null) return
        val installed = listOfNotNull(s.row.firstInstallTime, s.facts?.summary?.firstInstallTime)
        write(name, DetailMessage.TRUST_FAILED) {
            withContext(NonCancellable) {
                sources.trustApp(TrustedAppEntity(name, digest, (installed + sources.clock()).max()))
                contained("cancel alert") { sources.cancelAlert(name) }
            }
        }
    }

    /**
     * «Ya no confío»: the trust row goes and no alert is posted, now or by a later sweep (decisions D9; Plan 5b:
     * `AppGraph.untrustApp` stores the app's alert as already shown).
     */
    fun untrust() {
        val s = mutableState.value
        val name = s.packageName ?: return
        if (!s.canUntrust) return
        write(name, DetailMessage.UNTRUST_FAILED) { sources.untrustApp(name) }
    }

    /** «Volver a analizar»: forced, this package only, waiting behind the queue. */
    fun rescan() {
        val s = mutableState.value
        val name = s.packageName ?: return
        if (!s.canRescan) return
        mutableState.update { it.copy(rescanning = true) }
        scope.launch {
            val ok = contained("rescan") { sources.scan(listOf(name), true) }
            update(name) { it.copy(rescanning = false, message = if (ok) it.message else DetailMessage.RESCAN_FAILED) }
        }
    }

    fun dismissMessage() {
        mutableState.update { it.copy(message = null) }
    }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    private fun write(
        name: String,
        failed: DetailMessage,
        block: suspend () -> Unit,
    ) {
        mutableState.update { it.copy(busy = true) }
        scope.launch {
            val ok = contained(failed.name.lowercase()) { block() }
            update(name) { it.copy(busy = false, message = if (ok) it.message else failed) }
        }
    }

    /**
     * The number of a new read of [name], which is taken when it is asked for and not when its coroutine starts: that
     * may be after a later read, also of another app. Until it ends, what was read before is not known to be of now.
     */
    private fun readAgain(name: String): Int {
        val read = lastRead.incrementAndGet()
        update(name) { it.copy(facts = null) }
        return read
    }

    /** The read number [mine] of [name] ([readAgain]). */
    private suspend fun readExtras(
        name: String,
        mine: Int,
        trackers: Boolean,
    ) {
        val capabilities = attempt("capabilities") { sources.capabilities() }
        // Capabilities that could not be read at all are each unknown: the facts then say so per capability.
        val read = attempt("facts") { ReadFacts(sources.facts(name, capabilities ?: UNREAD)) }
        update(name) {
            if (lastRead.get() != mine) return@update it
            val unknown =
                if (read == null) {
                    // The facts read failed (review S-I3): each capability whose active set was not read is unknown,
                    // never absent, and the lines already shown stay (a failed refresh claims nothing new).
                    (it.unknownCapabilities + unreadSets(capabilities)).distinct().sorted()
                } else {
                    read.facts?.let(::unknownCapabilities).orEmpty()
                }
            it.copy(capabilities = capabilities, unknownCapabilities = unknown, facts = read?.facts)
        }
        if (trackers) {
            val entries = attempt("tracker document") { sources.trackers() }
            update(name) { it.copy(trackers = entries) }
        }
        val known = attempt("hash list sources") { sources.knownMatchSources() } ?: HashSources()
        update(name) { it.copy(matchSources = known) }
    }

    /** The facts as read: null [facts] is a package that is not installed; the read itself did not fail. */
    private class ReadFacts(
        val facts: AppFacts?,
    )

    /** [change] applied only while [name] is still the package shown. */
    private fun update(
        name: String,
        change: (AppDetailState) -> AppDetailState,
    ) {
        mutableState.update { if (it.packageName == name) judged(change(it)) else it }
    }

    /** [state] with whether its risk is known to be low, worked out from the rest of it. */
    private fun judged(state: AppDetailState) = state.copy(knownLow = knownLow(state))

    @Suppress("TooGenericExceptionCaught") // Whatever a source throws is logged and shown, never a crash.
    private suspend fun <T> attempt(
        what: String,
        block: suspend () -> T,
    ): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("app details: $what failed", e)
            null
        }

    private suspend fun contained(
        what: String,
        block: suspend () -> Unit,
    ): Boolean = attempt(what) { block() } != null

    companion object {
        private val UNREAD = ActiveCapabilities(null, null, null)

        fun factory(sources: () -> AppDetailSources): ViewModelProvider.Factory {
            val create = { AppDetailViewModel(sources()) }
            return viewModelFactory { initializer { create() } }
        }
    }
}
