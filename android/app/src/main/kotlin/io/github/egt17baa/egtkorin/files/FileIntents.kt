// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import io.github.egt17baa.egtkorin.apps.AppAlertTags
import io.github.egt17baa.egtkorin.apps.AppIntents
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.QuarantineEntity
import io.github.egt17baa.egtkorin.data.QuarantineState
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/**
 * The intents of the file alerts (spec Plan 5b §5.7, Task 17). `MainActivity` is exported, so **no intent ever does a
 * quarantine action** [N15]: [ACTION_QUARANTINE_RESTORE], [ACTION_QUARANTINE_DELETE] and [ACTION_QUARANTINE_DETAILS]
 * only open the quarantine on that id, and [ACTION_FILE_DETAILS] a file's sheet ([FileRequestHandler]); restoring or
 * deleting happens only with a tap inside the app (Task 23), and so does moving a file there.
 *
 * Every `PendingIntent` is explicit, immutable, request code 0, and distinct per file and action through its `data`,
 * `egtkorin-file:<tag>` (the alert's tag: `q:<id>`, or a file's random one), and its action. The intents of a file's
 * alert carry its tag and never the file: only this phone's record says whose it is ([FileAlertTags]).
 */
@Suppress("TooManyFunctions") // Every intent of the file alerts, built and read in one place.
object FileIntents {
    const val ACTION_FILE_DETAILS = "io.github.egt17baa.egtkorin.files.DETAILS"
    const val ACTION_QUARANTINE_RESTORE = "io.github.egt17baa.egtkorin.files.RESTORE"
    const val ACTION_QUARANTINE_DELETE = "io.github.egt17baa.egtkorin.files.DELETE"

    /** «Ver detalles» of a file moved to the quarantine: its quarantine entry (its path's row is gone). */
    const val ACTION_QUARANTINE_DETAILS = "io.github.egt17baa.egtkorin.files.QUARANTINE_DETAILS"
    const val EXTRA_ID = "io.github.egt17baa.egtkorin.files.ID"

    /** The alert was swiped away: a broadcast to [FileActionReceiver] that only reports it as seen (I-2). */
    const val ACTION_ALERT_SEEN = "io.github.egt17baa.egtkorin.files.SEEN"

    /** The token of the alert an intent came from (`FileAlerts`): only that posted alert is reported as seen. */
    const val EXTRA_POST = "io.github.egt17baa.egtkorin.files.POST"

    private const val SCHEME = "egtkorin-file"
    private const val PENDING_FLAGS = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
    private val UUID = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    private val TOKEN = Regex("^[A-Z_]{1,16}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

    /** The intents an alert sends when the user taps it, one of its actions, or swipes it away. */
    private val ALERT_ACTIONS =
        setOf(
            ACTION_FILE_DETAILS,
            ACTION_QUARANTINE_RESTORE,
            ACTION_QUARANTINE_DELETE,
            ACTION_QUARANTINE_DETAILS,
            ACTION_ALERT_SEEN,
        )

    /** «Ver detalles» and the tap of the alert [tag] of a file row: the file's sheet, if its row is still stored. */
    fun details(
        context: Context,
        tag: String,
        post: String? = null,
    ): PendingIntent = activity(context, ACTION_FILE_DETAILS, tag) { posted(post) }

    /** «Restaurar»: the quarantine on [id]; the restore itself needs a tap in the app [N15]. */
    fun restore(
        context: Context,
        id: String,
        post: String? = null,
    ): PendingIntent = quarantine(context, ACTION_QUARANTINE_RESTORE, id, post)

    /** «Borrar»: the quarantine on [id]; deleting always asks for confirmation in the app [N15]. */
    fun delete(
        context: Context,
        id: String,
        post: String? = null,
    ): PendingIntent = quarantine(context, ACTION_QUARANTINE_DELETE, id, post)

    /** «Ver detalles» and the tap of a moved file's alert: the quarantine on [id]. */
    fun quarantineDetails(
        context: Context,
        id: String,
        post: String? = null,
    ): PendingIntent = quarantine(context, ACTION_QUARANTINE_DETAILS, id, post)

    /** The delete intent of the alert of [tag] posted with token [post]: [FileActionReceiver] reports it as seen. */
    fun seen(
        context: Context,
        tag: String,
        post: String,
    ): PendingIntent {
        val intent =
            Intent(context, FileActionReceiver::class.java)
                .setAction(ACTION_ALERT_SEEN)
                .setData(dataOf(tag))
                .posted(post)
        return PendingIntent.getBroadcast(context, 0, intent, PENDING_FLAGS)
    }

    /**
     * What an alert asked `MainActivity` for; null when [intent] is not a file alert's intent, or was relaunched from
     * the recents list. Details whose `data` is no file's tag (an alert of an earlier version, or a forged one) keep
     * none, and a quarantine action whose id is not a UUID, or whose `data` does not name it, keeps no id: they can
     * only open the list.
     */
    @Suppress("ReturnCount") // Not ours, a details request, or a quarantine request: each its own answer.
    fun requestOf(intent: Intent?): FileAlertRequest? {
        if (intent == null || intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return null
        val ask =
            when (intent.action) {
                ACTION_FILE_DETAILS -> return FileAlertRequest.Details(tagOf(intent)?.takeIf(AppAlertTags::isTag))
                ACTION_QUARANTINE_RESTORE -> QuarantineAsk.RESTORE
                ACTION_QUARANTINE_DELETE -> QuarantineAsk.DELETE
                ACTION_QUARANTINE_DETAILS -> QuarantineAsk.DETAILS
                else -> return null
            }
        val id =
            stringExtra(intent, EXTRA_ID)?.takeIf {
                UUID.matches(it) && intent.dataString == dataOf(FileAlerts.quarantineTag(it)).toString()
            }
        return FileAlertRequest.Quarantine(id, ask)
    }

    /**
     * The alert (tag, token) that [intent] came from, when it is one of an alert's intents with a well-formed token:
     * the user tapped it, used an action or swiped it away (I-2). Another app cannot know a token, so a forged intent
     * settles nothing (`FileAlerts.seen` needs the token of the alert posted).
     */
    @Suppress("ReturnCount") // One exit per part of the intent that is not well formed.
    fun seenOf(intent: Intent?): Pair<String, String>? {
        if (intent == null || intent.action !in ALERT_ACTIONS) return null
        val tag = tagOf(intent) ?: return null
        return stringExtra(intent, EXTRA_POST)?.takeIf { TOKEN.matches(it) }?.let { tag to it }
    }

    /** The alert's tag that the `data` of [intent] names. */
    private fun tagOf(intent: Intent): String? =
        intent.data
            ?.takeIf { it.scheme == SCHEME }
            ?.schemeSpecificPart
            ?.takeIf(FileAlerts::isTag)

    private fun Intent.posted(post: String?): Intent = if (post == null) this else putExtra(EXTRA_POST, post)

    private fun quarantine(
        context: Context,
        action: String,
        id: String,
        post: String?,
    ): PendingIntent = activity(context, action, FileAlerts.quarantineTag(id)) { putExtra(EXTRA_ID, id).posted(post) }

    private fun activity(
        context: Context,
        action: String,
        tag: String,
        extras: Intent.() -> Intent,
    ): PendingIntent = AppIntents.alertActivity(context, action, dataOf(tag), extras)

    /** `egtkorin-file:<tag>`: a tag is hex digits, `q:` and `-` only, so it needs no escaping. */
    private fun dataOf(tag: String): Uri = Uri.parse("$SCHEME:$tag")

    /** Extras from another app may not unparcel; such an intent is no request. */
    @Suppress("TooGenericExceptionCaught") // BadParcelableException and other unparcelling failures.
    private fun stringExtra(
        intent: Intent,
        name: String,
    ): String? =
        try {
            intent.getStringExtra(name)
        } catch (e: RuntimeException) {
            safeLog("file alert: unreadable intent extras", e)
            null
        }
}

/** What a quarantine alert's intent asks to see first. Never an action: the app asks the user (Task 23). */
enum class QuarantineAsk { DETAILS, RESTORE, DELETE }

/** What a file alert's intent asked for, before it is checked against the stored rows. */
sealed interface FileAlertRequest {
    /** [tag] null: the intent named no alert of now. */
    data class Details(
        val tag: String?,
    ) : FileAlertRequest

    /** [id] null: the intent named no id it could be trusted with. */
    data class Quarantine(
        val id: String?,
        val ask: QuarantineAsk,
    ) : FileAlertRequest
}

/** The screen a file alert opens (Task 23 navigates and calls [FileScreenRequests.consume]). */
sealed interface FileScreenRequest {
    data class FileDetails(
        val path: String,
    ) : FileScreenRequest

    data object FilesList : FileScreenRequest

    /** A held file; [ask] is what the user tapped, which the app may offer, never do. */
    data class QuarantineItem(
        val id: String,
        val ask: QuarantineAsk,
    ) : FileScreenRequest

    data object QuarantineList : FileScreenRequest
}

/** The screen the last file alert asked for. */
class FileScreenRequests {
    private val state = MutableStateFlow<FileScreenRequest?>(null)

    val pending: StateFlow<FileScreenRequest?> = state.asStateFlow()

    fun request(r: FileScreenRequest) {
        state.value = r
    }

    /** Clears the request only if it is still [r] (a newer one stays). */
    fun consume(r: FileScreenRequest) {
        state.compareAndSet(r, null)
    }

    fun clear() {
        state.value = null
    }
}

/**
 * Turns a [FileAlertRequest] into the screen to open, from the stored rows (read on [io]; a failing read counts as no
 * row). A quarantine id that does not name a `HELD` row opens the quarantine list and says nothing of what exists; a
 * tag without a file ([pathOf]), or a file without a stored row, opens the files list. Nothing here can
 * change a row [N15].
 */
class FileRequestHandler(
    private val quarantineRow: suspend (String) -> QuarantineEntity?,
    private val fileRow: suspend (String) -> FileScanResultEntity?,
    private val pathOf: suspend (tag: String) -> String?,
    private val requests: FileScreenRequests,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    suspend fun handle(request: FileAlertRequest) {
        val screen =
            when (request) {
                is FileAlertRequest.Details -> {
                    val row = request.tag?.let { tag -> withContext(io) { read { pathOf(tag)?.let { fileRow(it) } } } }
                    if (row != null) FileScreenRequest.FileDetails(row.path) else FileScreenRequest.FilesList
                }

                is FileAlertRequest.Quarantine -> {
                    val id = request.id
                    val row = id?.let { withContext(io) { read { quarantineRow(it) } } }
                    if (id != null && row?.state == QuarantineState.HELD) {
                        FileScreenRequest.QuarantineItem(id, request.ask)
                    } else {
                        FileScreenRequest.QuarantineList
                    }
                }
            }
        requests.request(screen)
    }

    @Suppress("TooGenericExceptionCaught") // A failing read is no row, never a crash of the activity.
    private suspend fun <T> read(block: suspend () -> T?): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("file alert: row unreadable", e)
            null
        }
}
