// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.apps

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.apps.ActiveCapabilities
import io.github.egt17baa.egtkorin.apps.AppFacts
import io.github.egt17baa.egtkorin.apps.InstalledApps
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicInteger

/** Where the assistant reads; each may throw, and none is called on the main thread. */
class RemovalSources(
    /** The stored result of the app, null with none. */
    val row: suspend (String) -> AppScanResultEntity?,
    val capabilities: () -> ActiveCapabilities,
    /** What Android says of the app now; null: it is not installed. */
    val facts: (String, ActiveCapabilities) -> AppFacts?,
    val entries: (String) -> RemovalEntries,
    /** Whether the app manages the phone, or this profile of it. */
    val manages: (String) -> Boolean,
) {
    companion object {
        fun of(
            context: Context,
            apps: InstalledApps,
            row: suspend (String) -> AppScanResultEntity?,
        ): RemovalSources {
            val reader = RemovalEntryReader(context)
            // References, not lambdas: their classes keep their names, by which their lines are left out of the log.
            return RemovalSources(
                row = row,
                capabilities = apps::capabilities,
                facts = apps::facts,
                entries = reader::entriesOf,
                manages = reader::manages,
            )
        }
    }
}

/**
 * One step of the assistant. [result] is what was read last: null, not read yet, or being read again. [names]: what to
 * look for in the settings.
 */
data class RemovalCard(
    val step: RemovalStep,
    val result: StepResult?,
    val names: List<String>,
)

/** What the assistant shows of [packageName]; the screen ignores a state for another package than its own. */
data class RemovalState(
    val packageName: String? = null,
    /** The name of the app, as its author wrote it. */
    val label: String? = null,
    /** What the safety warning says first; null: not known yet, and the warning waits. */
    val first: List<Int>? = null,
    /** Which install and version of the app this is of: with another one everything begins again. */
    val install: String? = null,
    /** The results are of a read made since the screen came to the front. */
    val read: Boolean = false,
    /** Every step that the app has needed since the assistant was opened, in order. */
    val cards: List<RemovalCard> = emptyList(),
    /** The steps whose screen of Android was opened from here. */
    val opened: Set<RemovalStep> = emptySet(),
    val listener: ComponentName? = null,
    /** It is not installed any more. */
    val gone: Boolean = false,
    /** It manages the phone: there is no step to take. */
    val manages: Boolean = false,
    /** Android was asked to uninstall it, and it is still there. */
    val stays: Boolean = false,
) {
    /**
     * The steps to show, one at a time: those done or that the person has been to, and the next one. One that is still
     * not done, or could not be read, does not stop the way.
     */
    val shown: List<RemovalCard>
        get() {
            val next = cards.indexOfFirst { it.result != StepResult.DONE && it.step !in opened }
            return if (next < 0) cards else cards.take(next + 1)
        }

    /** The results are of before: none is shown until they are read again. */
    fun unread() = copy(read = false, stays = false, cards = cards.map { it.copy(result = null) })
}

/** What the assistant can ask for; [onOpened]: the person is being sent to Android's screen of a step. */
class RemovalActions(
    val onBack: () -> Unit = {},
    val onContacts: () -> Unit = {},
    /** «Lo que se sigue viendo». */
    val onStillVisible: () -> Unit = {},
    val onOpened: (RemovalStep) -> Unit = {},
    val launch: (Intent) -> Unit = {},
    /** «Guardar un informe». */
    val onReport: () -> Unit = {},
)

/**
 * The assistant that helps to remove one app. It only reads: the person does each step in Android's own screens, and a
 * step is done only when what was read afterwards says so. Nothing of it is stored nor logged, not even what fails.
 */
class RemovalViewModel(
    private val sources: RemovalSources,
    dispatcher: CoroutineDispatcher = Dispatchers.IO,
) : ViewModel() {
    // What a read may throw is contained in it; anything else must not end the app, with its protection.
    private val scope = CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, _ -> })
    private val mutableState = MutableStateFlow(RemovalState())
    val state: StateFlow<RemovalState> = mutableState.asStateFlow()
    private var reading: Job? = null

    /** The last read that was asked for: only what it finds is kept. */
    private val lastRead = AtomicInteger()

    /** The assistant is of [packageName]: of another one nothing is kept. [refresh] reads. */
    fun show(packageName: String) {
        if (mutableState.value.packageName == packageName) return
        hide()
        mutableState.value = RemovalState(packageName)
    }

    /** The screen came to the front, for the first time or back from Android's: everything is read again. */
    fun refresh() {
        val name = mutableState.value.packageName ?: return
        hide()
        val mine = lastRead.get()
        reading = scope.launch { read(name, mine) }
    }

    /** The screen is not in sight: what was read is of before. */
    fun hide() {
        lastRead.incrementAndGet()
        reading?.cancel()
        mutableState.update { it.unread() }
    }

    /** The person left the assistant. */
    fun forget() {
        hide()
        mutableState.value = RemovalState()
    }

    /** The person was sent to Android's screen of [step]. */
    fun opened(step: RemovalStep) = mutableState.update { it.copy(opened = it.opened + step) }

    fun close() = scope.cancel()

    override fun onCleared() = close()

    /** Android takes a moment to uninstall after it was told to: it is asked for a while before saying it did not. */
    private suspend fun read(
        name: String,
        mine: Int,
    ) {
        val uninstalling = RemovalStep.UNINSTALL in mutableState.value.opened
        var left = if (uninstalling) UNINSTALL_READS else 0
        do {
            val now = readNow(name)
            val waits = left > 0 && now.installed == true
            mutableState.update { if (lastRead.get() == mine) it.after(now, waits) else it }
            if (waits) delay(UNINSTALL_READ_MS)
            left--
        } while (waits)
    }

    private suspend fun readNow(name: String): Reading {
        val caps = got { sources.capabilities() }?.value
        val facts = got { sources.facts(name, caps ?: UNREAD) }
        return Reading(
            name = name,
            caps = caps,
            facts = facts?.value,
            installed = facts?.let { it.value != null },
            row = got { sources.row(name) }?.value,
            entries = got { sources.entries(name) }?.value ?: RemovalEntries(),
            manages = got { sources.manages(name) }?.value == true,
        )
    }

    private class Got<out T>(
        val value: T,
    )

    /** Null: [block] failed. */
    @Suppress("TooGenericExceptionCaught", "SwallowedException") // «Not known», and a log would say who asked.
    private suspend fun <T> got(block: suspend () -> T): Got<T>? =
        try {
            Got(block())
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }

    companion object {
        private const val UNINSTALL_READS = 10
        private const val UNINSTALL_READ_MS = 1_000L

        fun factory(sources: () -> RemovalSources): ViewModelProvider.Factory {
            val create = { RemovalViewModel(sources()) }
            return viewModelFactory { initializer { create() } }
        }
    }
}

private val UNREAD = ActiveCapabilities(null, null, null)

/** What was read at one moment; null: that could not be read. [installed] says what a null of [facts] is. */
@Suppress("LongParameterList") // One value per read, each with its own «not known».
private class Reading(
    val name: String,
    val caps: ActiveCapabilities?,
    val facts: AppFacts?,
    val installed: Boolean?,
    val row: AppScanResultEntity?,
    val entries: RemovalEntries,
    val manages: Boolean,
) {
    /** Another install or version of the app; null when it is not known. */
    val install = facts?.summary?.run { "$firstInstallTime/$lastUpdateTime/$versionCode" }

    val steps: List<RemovalStep> get() = stepsFor(name, caps ?: UNREAD, declaredBy(facts))
}

/**
 * This state with what was read [now]. Of an app that is gone only that is left to say, and one that is another than it
 * was begins again. With [waits] it may still be being uninstalled, and nothing is said of that step.
 */
private fun RemovalState.after(
    now: Reading,
    waits: Boolean,
): RemovalState {
    val before = if (isAnother(now)) RemovalState(packageName) else this
    val gone = now.installed == false
    val had = before.cards.map { it.step }
    val steps = if (gone) listOf(RemovalStep.UNINSTALL) else RemovalStep.entries.filter { it in had || it in now.steps }
    val label = now.facts?.label ?: before.label ?: now.row?.label ?: now.name
    val uninstallAsked = RemovalStep.UNINSTALL in before.opened
    return before.copy(
        label = label,
        first = now.row?.let { firstSentences(it, now.facts) } ?: listOf(R.string.apps_safety_first_other),
        install = now.install ?: before.install,
        read = true,
        cards =
            steps.map { step ->
                val result = resultOf(step, now.name, now.caps, now.installed)
                val pending = step == RemovalStep.UNINSTALL && waits
                RemovalCard(step, result.takeUnless { pending }, now.entries.names[step] ?: listOf(label))
            },
        listener = now.entries.listener,
        gone = gone,
        manages = now.manages,
        stays = uninstallAsked && now.installed == true && !waits,
    )
}

/** Whether the app that was read is not the one of this state, but a later install or version. */
private fun RemovalState.isAnother(now: Reading): Boolean {
    val known = install != null && now.install != null
    return known && install != now.install
}

/** The steps that the app of [facts] may need by what it declares: each one that is not known not to be. */
private fun declaredBy(facts: AppFacts?): Set<RemovalStep> =
    RemovalStep.entries
        .filter { step ->
            facts == null ||
                when (step) {
                    RemovalStep.ADMIN -> facts.declaresDeviceAdmin
                    RemovalStep.ACCESSIBILITY -> facts.declaresAccessibilityService
                    RemovalStep.NOTIFICATIONS -> facts.declaresNotificationListener
                    RemovalStep.KEYBOARD -> facts.declaresKeyboard != false
                    RemovalStep.AUTOFILL -> facts.declaresAutofill != false
                    RemovalStep.UNINSTALL -> true
                }
        }.toSet()
