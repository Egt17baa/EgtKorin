// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.LocalActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.Discreet
import io.github.egt17baa.egtkorin.ui.DiscreetScreen
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.apps.Body
import io.github.egt17baa.egtkorin.ui.apps.DetailButton
import io.github.egt17baa.egtkorin.ui.apps.DialogButton
import io.github.egt17baa.egtkorin.ui.apps.GO_ON_AFTER_MS
import io.github.egt17baa.egtkorin.ui.apps.rememberShownFor
import io.github.egt17baa.egtkorin.ui.help.StillVisibleLink
import io.github.egt17baa.egtkorin.ui.rejectObscuredTouches
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import java.time.LocalDate

/**
 * «Guardar un informe» for [packageName]: what the file is, and what may happen with it, before saving it; how it ended
 * ([ReportSaves.ended]); and, only when it was saved, the way to share it, which warns first. [notOpened]: what Android
 * could not open, as a text.
 */
@Composable
internal fun ReportScreen(
    state: ReportSaves,
    packageName: String,
    notOpened: Int?,
    actions: ReportActions = ReportActions(),
) {
    val end = state.ended[packageName].takeIf { state.saving != packageName }
    val saving = state.saving != null
    // Of one document only: another save closes it.
    var sharing by rememberSaveable(end?.document?.toString()) { mutableStateOf(false) }
    SubScreen(stringResource(R.string.report_save), actions.onBack) {
        end?.let { item { EndCard(it) { sharing = true } } }
        item {
            GlassCard {
                Body(stringResource(R.string.apps_detail_package, packageName))
                Body(stringResource(R.string.report_before))
                Body(stringResource(R.string.report_photo))
                notOpened?.let { Body(stringResource(it), modifier = said()) }
                if (saving) Body(stringResource(R.string.report_saving), modifier = said())
                DetailButton(stringResource(R.string.report_save), enabled = !saving, onClick = actions.onSave)
            }
        }
        item { StillVisibleLink(actions.onStillVisible) }
    }
    if (sharing && end?.saved is Saved.Done) {
        ShareWarning({ sharing = false }) {
            sharing = false
            actions.onShare(end.document)
        }
    }
}

private fun said() = Modifier.semantics { liveRegion = LiveRegionMode.Polite }

/** How it ended, whole, and nothing after it but the way to share what was saved. */
@Composable
private fun EndCard(
    end: ReportEnd,
    onShare: () -> Unit,
) {
    GlassCard(level = GlassLevel.Medium) {
        Body(endText(end.saved), GlassLevel.Medium, said())
        if (end.saved is Saved.Done) DetailButton(stringResource(R.string.report_share), onClick = onShare)
    }
}

@Composable
private fun endText(saved: Saved): String =
    when (saved) {
        is Saved.Done -> {
            stringResource(R.string.report_saved, saved.sha256)
        }

        Saved.NotTouched -> {
            stringResource(R.string.report_not_touched)
        }

        is Saved.Failed -> {
            stringResource(if (saved.leftBehind) R.string.report_maybe_left else R.string.report_nothing_left)
        }

        Saved.NotMade -> {
            stringResource(R.string.report_not_made)
        }

        Saved.AppGone -> {
            stringResource(R.string.report_app_gone)
        }
    }

/**
 * Before the share menu: whoever holds the phone may see what is sent from it. The button that does not share goes
 * first; the other one is no more prominent, ignores obscured touches and does nothing until the warning has been on
 * screen for [GO_ON_AFTER_MS]. Apart from both, the one that leaves EgtKorin, since this window covers that of the
 * screen below.
 */
@Composable
private fun ShareWarning(
    onClose: () -> Unit,
    goOn: () -> Unit,
) {
    val activity = LocalActivity.current
    var blocked by remember { mutableStateOf(false) }
    val answers = rememberShownFor(GO_ON_AFTER_MS)
    AlertDialog(
        onDismissRequest = onClose,
        confirmButton = {
            Column(verticalArrangement = Arrangement.spacedBy(BUTTON_GAP)) {
                DialogButton(R.string.action_leave_now) { activity?.finishAndRemoveTask() }
                if (blocked) ObscuredTouchNote(MaterialTheme.colorScheme.onSurfaceVariant)
                FlowRow(Modifier.align(Alignment.End), Arrangement.spacedBy(BUTTON_GAP, Alignment.End)) {
                    DialogButton(R.string.report_share_no, onClick = onClose)
                    DialogButton(R.string.report_share_anyway, Modifier.rejectObscuredTouches { blocked = true }) {
                        if (answers.value) goOn()
                    }
                }
            }
        },
        text = {
            Discreet {
                Text(stringResource(R.string.report_share_before), Modifier.verticalScroll(rememberScrollState()))
            }
        },
    )
}

/**
 * The screen over [saver]. A result that the person has had in front is forgotten by [ForgetReport]. Nothing that Android does not open is logged: the line would say what it was.
 */
@Composable
internal fun ReportRoute(
    saver: ReportSaver,
    packageName: String,
    back: () -> Unit,
    stillVisible: () -> Unit,
) {
    val activity = LocalActivity.current
    val state by saver.state.collectAsStateWithLifecycle()
    var notOpened by rememberSaveable { mutableStateOf<Int?>(null) }
    // The picker opens once however many times the button is tapped; its answer may come to another instance.
    var picking by rememberSaveable { mutableStateOf<String?>(null) }
    val picker =
        rememberLauncherForActivityResult(SAVE_TEXT) { document ->
            val name = picking
            picking = null
            if (name != null && document != null) saver.save(name, document)
        }
    val end = state.ended[packageName]
    Seen(saver, packageName, end)
    val fileName = R.string.report_file_name
    val actions =
        ReportActions(
            onBack = back,
            onStillVisible = stillVisible,
            onSave = {
                if (picking == null) {
                    picking = packageName
                    // ISO, in the digits that any phone reads.
                    val name = activity?.getString(fileName, LocalDate.now().toString()).orEmpty()
                    notOpened = R.string.report_picker_not_opened.takeUnless { opened { picker.launch(name) } }
                    if (notOpened != null) picking = null
                }
            },
            onShare = { document ->
                val shared = opened { activity?.startActivity(Intent.createChooser(shareIntent(document), null)) }
                notOpened = R.string.report_share_not_opened.takeUnless { shared }
            },
        )
    DiscreetScreen { ReportScreen(state, packageName, notOpened, actions) }
}

/** Tells [saver] that the person has [end] in front. */
@Composable
private fun Seen(
    saver: ReportSaver,
    packageName: String,
    end: ReportEnd?,
) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(lifecycle, end) {
        if (end != null) lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) { saver.seen(packageName, end) }
    }
}

/**
 * For as long as the screen of the report of [packageName] is open, in front or under another one: when it is closed,
 * with the app or not, the result that the person saw is forgotten, but not when the phone turns. One that nobody saw
 * waits.
 */
@Composable
internal fun ForgetReport(
    saver: ReportSaver,
    packageName: String,
) {
    val activity = LocalActivity.current
    DisposableEffect(saver, packageName) {
        onDispose { if (activity?.isChangingConfigurations != true) saver.forgetSeen(packageName) }
    }
}

/** False when Android does not open it. */
@Suppress("SwallowedException") // Said on the screen, and never in the log.
private inline fun opened(open: () -> Unit): Boolean =
    try {
        open()
        true
    } catch (e: ActivityNotFoundException) {
        false
    } catch (e: SecurityException) {
        false
    }

/** The very document that was saved, to be read and not written by the app that the person chooses. */
private fun shareIntent(document: Uri): Intent =
    Intent(Intent.ACTION_SEND)
        .setType(TEXT)
        .putExtra(Intent.EXTRA_STREAM, document)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        .apply { clipData = ClipData.newRawUri(null, document) }

private const val TEXT = "text/plain"
private val SAVE_TEXT = ActivityResultContracts.CreateDocument(TEXT)
private val BUTTON_GAP = 8.dp
