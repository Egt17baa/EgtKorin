// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.check

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.PersistableBundle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import io.github.egt17baa.egtkorin.check.CheckConfig
import io.github.egt17baa.egtkorin.check.CheckOutcome
import io.github.egt17baa.egtkorin.check.CheckReportParser
import io.github.egt17baa.egtkorin.check.CheckResult
import io.github.egt17baa.egtkorin.check.CheckedLink
import io.github.egt17baa.egtkorin.check.LinkChecker
import io.github.egt17baa.egtkorin.check.MAX_CHECK_TEXT_BYTES
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.check.QrReader
import io.github.egt17baa.egtkorin.check.Refusal
import io.github.egt17baa.egtkorin.check.listsForSources
import io.github.egt17baa.egtkorin.lists.ActiveLists
import io.github.egt17baa.egtkorin.lists.listOrigin
import io.github.egt17baa.egtkorin.scan.LiveQrResult
import io.github.egt17baa.egtkorin.ui.ListsAge
import io.github.egt17baa.egtkorin.ui.WhileVisible
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The sources and date a «Peligro» may name (opinion 2026-12-20 §5): [names] by list kind, from the signed manifest
 * of the generation the check used, and only while it is still the installed one (`listsForSources`); [dateUnix], the
 * `generated_at` of the generation the check used. No names: `check_list_sources_date_only`.
 *
 * FP-7 round 2: a kind whose list was the copy kept for a withheld kind is in [keptDates], with the
 * `generated_at` of that copy's own signed manifest (null: not known, and no line is written); its [names] come from
 * that manifest too (`listOrigin`). Never the active generation's date or sources for it. A list that the generation
 * has from an earlier publication is there too, with its own date (`ActiveLists.carriedAt`).
 */
data class ListSources(
    val names: Map<String, List<String>> = emptyMap(),
    val dateUnix: Long? = null,
    val keptDates: Map<String, Long?> = emptyMap(),
) {
    /** The date the line under a signal of list [kind] names: the kept copy's own, else the generation's. */
    fun dateOf(kind: String): Long? = if (kind in keptDates) keptDates[kind] else dateUnix
}

/** What the screen shows below the input: a result, or why there is none. Never a level without a check. */
sealed interface CheckView {
    /**
     * A check's [outcome], with the exact text that it judges: [input], as it was in the field, or [content], a QR's
     * text (null for a typed, pasted or shared one), and then the field was emptied ([input] is empty).
     * [listsAtUnix] is the date of the lists of that check, never of the ones installed since: the result ages with it
     * ([CheckViewModel.visible]). Null, not known, is never current.
     */
    data class Result(
        val outcome: CheckOutcome,
        val sources: ListSources = ListSources(),
        val content: String? = null,
        val input: String = "",
        val listsAtUnix: Long? = null,
    ) : CheckView

    /** The check did not run (too long, no engine, too slow, failed). */
    data class Refused(
        val why: Refusal,
    ) : CheckView

    /** The image's QR was not read (Task 21). */
    data class ImageNotRead(
        val read: QrRead,
    ) : CheckView

    /** The camera gave no text (Task 21b): «no se ha leído», a fallback sentence, never a result. */
    data class LiveNotRead(
        val result: LiveQrResult,
    ) : CheckView

    /** The camera permission was not given (now or for good): the fallback sentence and the image picker. */
    data object CameraDenied : CheckView
}

/**
 * The check screen's state, in memory only (spec §11 bis.6: no saved state handle, nothing stored): after a process
 * death the screen opens empty. [cameraAskAgain] false: the permission was refused for good, so a tap on «Escanear
 * QR» does not ask again (no loop). [appNotOpened]: the app chosen for the text selected in the field did not open; it
 * is said beside [view], which stays, until the next tap or until it is closed.
 */
data class CheckUiState(
    val text: String = "",
    val busy: Boolean = false,
    val view: CheckView? = null,
    val copied: Boolean = false,
    val cameraAskAgain: Boolean = true,
    val appNotOpened: Boolean = false,
) {
    /**
     * What the screen draws of [view]: a result only while the field holds the very text that it judges. Every change
     * of the text already takes [view] away; this holds whatever event is missed.
     */
    val shown: CheckView? get() = view.takeUnless { it is CheckView.Result && it.input != text }
}

/**
 * The screen «Comprobar enlace, mensaje o QR» (Plan 5c Task 22). It checks a text ([checkText]), an image's QR
 * ([checkImage]) or the camera's ([onLiveScan]); a QR text read either way goes to the same `checkQr` and gives the
 * same state. Nothing is stored or logged; the clipboard is written only by [copyClean], on a tap. A result that
 * comes after a newer request changes nothing, and a result is never beside a text that it does not judge: any change
 * of the text stops the work and takes the result away. A result that stays ages with its lists ([visible]).
 */
@Suppress("LongParameterList", "TooManyFunctions") // Its sources and dispatchers; one function per input.
class CheckViewModel internal constructor(
    private val checkTextCall: suspend (String) -> CheckResult,
    private val checkQrCall: suspend (String) -> CheckResult,
    private val readQr: suspend (Uri) -> QrRead,
    /** The installed generation now (`ListsStore.trusted()`): only to know if the check's is still installed. */
    private val installed: () -> ActiveLists? = { null },
    private val copy: (String) -> Unit = {},
    dispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
    /** Where the manifest is read for a «Peligro»'s sources. */
    private val io: CoroutineDispatcher = Dispatchers.IO,
    /** Wall clock (ms) for the age of a result already on the screen. */
    private val clock: () -> Long = System::currentTimeMillis,
) : ViewModel() {
    constructor(
        checker: LinkChecker,
        qr: QrReader,
        installed: () -> ActiveLists? = { null },
        copy: (String) -> Unit = {},
    ) : this(checker::checkText, checker::checkQr, qr::read, installed, copy)

    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val mutableState = MutableStateFlow(CheckUiState())
    val state: StateFlow<CheckUiState> = mutableState.asStateFlow()
    private var job: Job? = null
    private val ages = WhileVisible(scope, ::age)

    /** The request shown: a later one replaces it. */
    private var request = 0

    /** Puts [text] in the input. The same one changes nothing; another one stops the work and takes the result away. */
    fun setText(text: String) {
        if (text == mutableState.value.text) return
        job?.cancel()
        ++request
        mutableState.update {
            it.copy(text = text, busy = false, view = null, copied = false, appNotOpened = false)
        }
    }

    /** «Pegar»: [read] (the clipboard, read only on this tap) off the main thread; its text replaces the input's. */
    fun paste(read: () -> String?) {
        closeAppNotOpened()
        scope.launch { withContext(io) { read() }?.let(::setText) }
    }

    /** Checks [text], which is then the input's (refused, never cut, over 65 536 bytes). */
    fun checkText(text: String) = launchRequest(text) { result(checkTextCall(text), text) }

    /**
     * A text another app gave (Task 23: «Compartir», «Comprobar con EgtKorin»), untrusted and of any size: measured
     * and checked off the main thread. Over [MAX_CHECK_TEXT_BYTES] it is refused (`check_too_long`), never cut and
     * never put in the input; otherwise it fills the input and is checked like a typed one. The text that was there
     * goes at once.
     */
    fun checkShared(text: String) =
        launchRequest("") {
            if (!withContext(io) { fitsCheck(text) }) {
                CheckView.Refused(Refusal.TOO_LONG)
            } else {
                fill(text)
                result(withContext(io) { checkTextCall(text) }, text)
            }
        }

    /** Reads the QR of the image at [uri] in `:analyzer`, and checks its text if there is one. */
    fun checkImage(uri: Uri) =
        launchRequest {
            when (val read = readQr(uri)) {
                is QrRead.Text -> checkedQr(read.payload)
                is QrRead.Choice -> CheckView.ImageNotRead(QrRead.Several(read.codes.distinctBy { it.text }.size))
                else -> CheckView.ImageNotRead(read)
            }
        }

    /** The camera's result: a text is checked as an image's text would be; anything else is «not read». */
    fun onLiveScan(result: LiveQrResult) {
        when (result) {
            is LiveQrResult.Text -> launchRequest { checkedQr(result.payload) }
            else -> settle(CheckView.LiveNotRead(result))
        }
    }

    /** No app to choose an image with was opened: said in place of the result, as an image that is not read. */
    fun onPickerNotOpened() = settle(CheckView.ImageNotRead(QrRead.Unavailable))

    /** The app chosen for the selected text was not opened: said beside the result, which the person was reading. */
    fun onAppNotOpened() = mutableState.update { it.copy(appNotOpened = true) }

    /** That message closed, or something else tapped. */
    fun closeAppNotOpened() = mutableState.update { it.copy(appNotOpened = false) }

    /**
     * The answer to the camera permission: granted clears any fallback (the screen then starts the scanner);
     * refused shows the fallback, and [askAgainAllowed] false (refused for good) stops later taps from asking.
     */
    fun onCameraPermission(
        granted: Boolean,
        askAgainAllowed: Boolean,
    ) {
        if (granted) {
            val fallback = CheckView.CameraDenied
            mutableState.update { it.copy(view = it.view.takeUnless { v -> v == fallback }, cameraAskAgain = true) }
        } else {
            settle(CheckView.CameraDenied)
            mutableState.update { it.copy(cameraAskAgain = askAgainAllowed) }
        }
    }

    /**
     * The screen became visible ([shown]) or hidden. The result on it ages with the lists that made it (Invariant 1):
     * their age is asked again at once and every minute while it is visible, as the home screen does.
     */
    fun visible(shown: Boolean) = ages.visible(shown)

    /** The result kept is replaced by the aged one, so a clock that goes back later takes no doubt away. */
    private fun age() =
        mutableState.update { state ->
            val result = state.view as? CheckView.Result ?: return@update state
            val aged = CheckReportParser.aged(result.outcome, ListsAge.state(result.listsAtUnix, clock()))
            state.copy(view = result.copy(outcome = aged))
        }

    /** Copies [link]'s clean form, only if the result, aged to now, offers it ([CheckTexts.showsCopyClean]). */
    fun copyClean(link: CheckedLink) {
        closeAppNotOpened()
        age()
        val result = mutableState.value.shown as? CheckView.Result ?: return
        val url = link.cleanUrl
        if (link !in result.outcome.links || url == null || !CheckTexts.showsCopyClean(result.outcome, link)) return
        copy(url)
        mutableState.update { it.copy(copied = true) }
    }

    /** The result judges the code: a text typed before is not left above it. */
    private suspend fun checkedQr(payload: String): CheckView {
        fill("")
        return result(checkQrCall(payload), "", payload)
    }

    /** The running request puts [text] in the input; one that was left or replaced stops here, and checks nothing. */
    private suspend fun fill(text: String) {
        currentCoroutineContext().ensureActive()
        mutableState.update { it.copy(text = text) }
    }

    private suspend fun result(
        result: CheckResult,
        input: String,
        content: String? = null,
    ): CheckView =
        when (result) {
            is CheckResult.Refused -> CheckView.Refused(result.why)
            is CheckResult.Done -> shown(result, input, content)
        }

    private suspend fun shown(
        done: CheckResult.Done,
        input: String,
        content: String?,
    ) = CheckView.Result(done.outcome, sources(done), content, input, done.lists?.oldestOf(CheckConfig.KINDS))

    /** The names of the lists a «Peligro» came from, through [listsForSources] only (never the installed ones). */
    private suspend fun sources(done: CheckResult.Done): ListSources {
        val kinds =
            done.outcome.links
                .flatMap { it.signals }
                .mapNotNull(CheckTexts::listKindOf)
                .distinct()
        if (kinds.isEmpty()) return ListSources()
        return withContext(io) {
            val checked = done.lists
            val named = done.listsForSources(installed())
            val names =
                kinds
                    .associateWith { kind -> named?.let { listOrigin(it, kind) }?.names.orEmpty() }
                    .filterValues { it.isNotEmpty() }
            // FP-7 round 2: a kept copy's line has its own manifest's date, whatever is installed now.
            val ofEarlier = checked?.carriedAt.orEmpty().filterKeys { it in kinds }
            val keptDates =
                ofEarlier + kinds.filter { it in checked?.kept.orEmpty() }.associateWith { checked?.keptAt?.get(it) }
            ListSources(names, checked?.generatedAtUnix, keptDates)
        }
    }

    /**
     * Runs [work] as the request shown: the earlier one is cancelled, and a late answer changes nothing. [text], if
     * given, is the input's from now on.
     */
    private fun launchRequest(
        text: String? = null,
        work: suspend () -> CheckView,
    ) {
        job?.cancel()
        val mine = ++request
        mutableState.update {
            it.copy(text = text ?: it.text, busy = true, view = null, copied = false, appNotOpened = false)
        }
        job =
            scope.launch {
                val view =
                    try {
                        work()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: RuntimeException) {
                        // Never a result; nothing of the input or of the exception is logged (spec §11 bis.6).
                        CheckView.Refused(Refusal.FAILED)
                    }
                if (mine == request) mutableState.update { it.copy(busy = false, view = view) }
            }
    }

    /** Shows [view] at once, replacing (and stopping) whatever was asked before. */
    private fun settle(view: CheckView) {
        job?.cancel()
        ++request
        mutableState.update { it.copy(busy = false, view = view, copied = false, appNotOpened = false) }
    }

    /**
     * The person leaves the screen, which they can do at any moment: what is still at work is stopped and its late
     * answer changes nothing. The text and a result already shown stay for the next visit; a message does not.
     */
    fun leave() {
        closeAppNotOpened()
        if (!mutableState.value.busy) return
        job?.cancel()
        ++request
        mutableState.update { it.copy(busy = false) }
    }

    override fun onCleared() {
        scope.cancel()
    }

    companion object {
        fun factory(
            checker: () -> LinkChecker,
            qr: () -> QrReader,
            installed: () -> ActiveLists?,
            copy: (String) -> Unit,
        ): ViewModelProvider.Factory =
            viewModelFactory {
                initializer { CheckViewModel(checker(), qr(), installed, copy) }
            }
    }
}

/** Whether [text] is at most [MAX_CHECK_TEXT_BYTES] bytes of UTF-8 (counted only when its length cannot tell). */
private fun fitsCheck(text: String): Boolean =
    when {
        text.length > MAX_CHECK_TEXT_BYTES -> false
        text.length <= MAX_CHECK_TEXT_BYTES / UTF8_MAX_BYTES_PER_CHAR -> true
        else -> text.toByteArray(Charsets.UTF_8).size <= MAX_CHECK_TEXT_BYTES
    }

/** A UTF-16 unit is at most 3 bytes of UTF-8 (a surrogate pair, 2 units, is 4). */
private const val UTF8_MAX_BYTES_PER_CHAR = 3

/**
 * Writes a clean link to the clipboard, marked sensitive (`ClipDescription.EXTRA_IS_SENSITIVE`, Android 13+): the
 * system does not show it in its clipboard preview. Only on the tap of «Copiar enlace limpio».
 */
fun clipboardCopier(context: Context): (String) -> Unit {
    val app = context.applicationContext
    return { text ->
        val clip = ClipData.newPlainText("", text)
        clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
        app.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(clip)
    }
}
