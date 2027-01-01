// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.content.Context
import android.content.res.Resources
import android.net.Uri
import io.github.egt17baa.egtkorin.apps.AppScanQueue
import io.github.egt17baa.egtkorin.apps.InstalledApps
import io.github.egt17baa.egtkorin.data.AppScanDao
import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.files.ForeignProviders
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.ListsStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap

/** Where a report comes from and goes to. */
@Suppress("LongParameterList") // One per thing that is read or written.
class ReportSources(
    /** Analyses the apps again, whatever is stored of them (true). */
    val scan: suspend (List<String>, Boolean) -> Int,
    val row: suspend (String) -> AppScanResultEntity?,
    /** What the app is now; null: it is not installed. */
    val read: suspend (String) -> ReportData?,
    val lists: () -> ActiveLists?,
    val write: suspend (Uri, ByteArray) -> Saved,
    val resources: () -> Resources,
    val clock: () -> Long,
    /** Asks Android to let the app write in the document after the activity that chose it is gone, until [release]. */
    val keep: (Uri) -> Unit,
    val release: (Uri) -> Unit,
)

/** How the save of a report in [document] ended. */
data class ReportEnd(
    val saved: Saved,
    val document: Uri,
)

/** The app whose report is being made or saved now ([saving]; null: none), and how the ones not seen yet ended. */
data class ReportSaves(
    val saving: String? = null,
    val ended: Map<String, ReportEnd> = emptyMap(),
)

/**
 * Makes the report of an app and saves it, one at a time. It outlives the screen that asks for it: what it began goes
 * on, and the result waits in [state], in memory only, until it was [seen] and its screen is closed
 * ([forgetSeen]). Nothing else says that a report was made: it is not stored nor logged, not even what fails.
 *
 * One for the whole app, as its [ReportFile].
 */
class ReportSaver(
    private val sources: ReportSources,
    private val scope: CoroutineScope,
) {
    private val current = MutableStateFlow(ReportSaves())
    val state: StateFlow<ReportSaves> = current.asStateFlow()

    /** The results that somebody had in front. */
    private val shown = ConcurrentHashMap<String, ReportEnd>()

    /**
     * Saves the report of [packageName] in [document], which the person has just chosen. While another one goes on it
     * is not begun, and that is its result: the picker has already made the document.
     */
    fun save(
        packageName: String,
        document: Uri,
    ) {
        val before =
            current.getAndUpdate {
                if (it.saving == null) {
                    ReportSaves(packageName, it.ended - packageName)
                } else {
                    it.copy(ended = it.ended + (packageName to ReportEnd(Saved.NotMade, document)))
                }
            }
        if (before.saving != null) return
        // What was seen of an earlier one says nothing of this one, even if it ends in the same way.
        shown.remove(packageName)
        // Here and not later: the permission that the picker gave goes with the activity.
        sources.keep(document)
        scope.launch {
            val end =
                try {
                    endOf(packageName, document)
                } finally {
                    sources.release(document)
                }
            current.update { ReportSaves(ended = it.ended + (packageName to end)) }
        }
    }

    /** The person has had [end] in front. */
    fun seen(
        packageName: String,
        end: ReportEnd,
    ) {
        shown[packageName] = end
    }

    /** The screen of the report of [packageName] is closed: of a result that was [seen] nothing stays. */
    fun forgetSeen(packageName: String) {
        val end = shown.remove(packageName) ?: return
        current.update { if (it.ended[packageName] == end) it.copy(ended = it.ended - packageName) else it }
    }

    private suspend fun endOf(
        packageName: String,
        document: Uri,
    ): ReportEnd {
        val made = contained(Made(text = null, gone = false)) { textOf(packageName) }
        val text = made.text ?: return ReportEnd(if (made.gone) Saved.AppGone else Saved.NotMade, document)
        // It may have begun to write: nobody knows what there is.
        val saved = contained(Saved.Failed(leftBehind = true)) { sources.write(document, text.toByteArray()) }
        return ReportEnd(saved, document)
    }

    /** The [text] of a report; null: it could not be made, or there is no such app ([gone]). */
    private class Made(
        val text: String?,
        val gone: Boolean,
    )

    /**
     * The app is analysed first: what is stored may be of before. An analysis that fails, that stores nothing, or that
     * waits too long behind another one leaves the report without a level, and the report says so. It may also take
     * away a match that was stored, which is read before.
     */
    private suspend fun textOf(packageName: String): Made {
        val started = sources.clock()
        val before = contained(null) { sources.row(packageName) }
        contained(null) { withTimeoutOrNull(SCAN_MS) { sources.scan(listOf(packageName), true) } }
        val row = contained(null) { sources.row(packageName) }
        val now = sources.clock()
        val data = sources.read(packageName) ?: return Made(text = null, gone = true)
        val res = sources.resources()
        val lists = contained(null) { sources.lists() }
        val fresh = row != null && row.scannedAtMs in started..now
        val earlier = matches(before) || matches(row)
        val whole = data.withAnalysis(row.takeIf { fresh }, before, lists, res, now).copy(earlierMatch = earlier)
        return Made(reportText(whole, reportWords(res)), gone = false)
    }

    /** [step], or [other] when it fails. What it cancels of itself is a failure too: a save always has an end. */
    @Suppress("TooGenericExceptionCaught", "SwallowedException") // Another app's provider may throw anything.
    private suspend inline fun <T> contained(
        other: T,
        step: () -> T,
    ): T =
        try {
            step()
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            other
        } catch (e: Exception) {
            other
        }

    companion object {
        /** An analysis takes seconds; the first one of all the apps, which it waits for, takes minutes. */
        private const val SCAN_MS = 120_000L

        /**
         * The one of the app. What it calls is made here, in this package, whose lines the log leaves out: the name of
         * who asks them would say that a report is being made.
         */
        @Suppress("LongParameterList") // One per part of the app that it reads or writes with.
        fun of(
            context: Context,
            apps: InstalledApps,
            providers: ForeignProviders,
            scanner: AppScanQueue,
            rows: AppScanDao,
            lists: ListsStore,
        ): ReportSaver {
            val permissions = AndroidGrantedPermissions(context.packageManager)
            val reader = ReportReader(apps, permissions, System::currentTimeMillis)
            val file = ReportFile(providers)
            val documents = KeptDocuments(context.contentResolver)
            val sources =
                ReportSources(
                    scan = scanner::scanPackages,
                    row = rows::get,
                    read = reader::read,
                    lists = lists::active,
                    write = file::save,
                    resources = context::getResources,
                    clock = System::currentTimeMillis,
                    keep = documents::keep,
                    release = documents::release,
                )
            return ReportSaver(sources, CoroutineScope(SupervisorJob() + Dispatchers.IO))
        }
    }
}
