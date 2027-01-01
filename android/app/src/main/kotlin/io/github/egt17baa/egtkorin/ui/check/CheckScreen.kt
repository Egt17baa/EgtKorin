// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
@file:Suppress("TooManyFunctions", "MatchingDeclarationName") // One small composable per block of the result.

package io.github.egt17baa.egtkorin.ui.check

import android.Manifest
import android.content.ClipboardManager
import android.content.pm.PackageManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.contextmenu.data.TextContextMenuKeys
import androidx.compose.foundation.text.contextmenu.modifier.filterTextContextMenuComponents
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.autofill.ContentDataType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDataType
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.check.CheckHeading
import io.github.egt17baa.egtkorin.check.CheckOutcome
import io.github.egt17baa.egtkorin.check.CheckReportParser
import io.github.egt17baa.egtkorin.check.CheckSignal
import io.github.egt17baa.egtkorin.check.CheckedLink
import io.github.egt17baa.egtkorin.check.QrInfo
import io.github.egt17baa.egtkorin.check.QrRead
import io.github.egt17baa.egtkorin.check.heading
import io.github.egt17baa.egtkorin.check.headingOf
import io.github.egt17baa.egtkorin.lists.sourcesLine
import io.github.egt17baa.egtkorin.scan.LiveQrResult
import io.github.egt17baa.egtkorin.scan.LiveQrScan
import io.github.egt17baa.egtkorin.ui.FollowVisible
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.MessageCard
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * Everything the check screen can ask for. [onScan] null: the phone has no camera, and «Escanear QR» is not there.
 * No action opens, visits or shares the text checked: there is no «Abrir enlace».
 */
@Suppress("LongParameterList") // One callback per control of the screen, each a no-op by default.
class CheckActions(
    val onText: (String) -> Unit = {},
    val onCheck: () -> Unit = {},
    val onPaste: () -> Unit = {},
    val onPickImage: () -> Unit = {},
    val onScan: (() -> Unit)? = null,
    val onCopyClean: (CheckedLink) -> Unit = {},
    val onCloseMessage: () -> Unit = {},
    val onBack: () -> Unit = {},
)

/**
 * «Comprobar enlace, mensaje o QR» (Plan 5c Task 22; spec §2.1, §7). Stateless: the input, then the result (its
 * heading from `CheckHeading`, what was read, the reasons, each link with its real domain), and the honest limit,
 * always. Every text of the attacker is shown escaped and bidi-isolated ([CheckTexts.untrusted]), never as a link.
 */
@Composable
fun CheckScreen(
    state: CheckUiState,
    actions: CheckActions,
    modifier: Modifier = Modifier,
) {
    val colors = LocalAuroraColors.current
    Column(modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = actions.onBack, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
                Text("‹ " + stringResource(R.string.navigate_back), color = colors.onBase)
            }
        }
        Text(
            stringResource(R.string.check_title),
            color = colors.onBase,
            style = MaterialTheme.typography.headlineMedium,
            modifier = Modifier.padding(horizontal = 16.dp).heightIn(min = MIN_TOUCH).semantics { heading() },
        )
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Input(state, actions)
            if (state.appNotOpened) AppNotOpened(actions.onCloseMessage)
            if (state.busy) CircularProgressIndicator(Modifier.align(Alignment.CenterHorizontally))
            when (val view = state.shown) {
                null -> Unit
                is CheckView.Result -> Result(view, state.copied, actions.onCopyClean)
                is CheckView.Refused -> Notice(stringResource(CheckTexts.refusal(view.why)))
                is CheckView.ImageNotRead -> ImageNotRead(view.read)
                is CheckView.LiveNotRead -> Notice(stringResource(CheckTexts.liveNotRead(view.result)))
                CheckView.CameraDenied -> Notice(stringResource(R.string.check_qr_no_camera_permission))
            }
            HonestLimit()
        }
    }
}

/** Under the field, which grows with its text: once the card has its place, the screen scrolls to it. */
@Composable
private fun AppNotOpened(onClose: () -> Unit) {
    val place = remember { BringIntoViewRequester() }
    LaunchedEffect(place) {
        withFrameNanos {}
        place.bringIntoView()
    }
    MessageCard(stringResource(R.string.check_app_not_opened), onClose, Modifier.bringIntoViewRequester(place))
}

@Composable
private fun Input(
    state: CheckUiState,
    actions: CheckActions,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    GlassCard {
        OutlinedTextField(
            value = state.text,
            onValueChange = actions.onText,
            label = { Text(stringResource(R.string.check_input_hint)) },
            minLines = 3,
            modifier = Modifier.fillMaxWidth().noAutofill(),
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = actions.onPaste, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.check_paste), color = text)
            }
            Button(onClick = actions.onCheck, enabled = !state.busy, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.check_run))
            }
        }
        OutlinedButton(onClick = actions.onPickImage, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
            Text(stringResource(R.string.check_pick_image), color = text)
        }
        actions.onScan?.let { scan ->
            OutlinedButton(onClick = scan, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.check_qr_scan), color = text)
            }
            // What the camera does, said before it opens; it asks for nothing and the button does not wait for it.
            Body(stringResource(R.string.check_camera_privacy), GlassLevel.Subtle)
        }
    }
}

/**
 * This text field left out of Android's autofill. A service would get the checked text from it, and could put its own
 * screen (an unlock) over this one from the activity itself, with no call of ours for [LaunchCover] to see. Both parts
 * are needed: with no type of data Compose never tells Android of the field, but its toolbar would still offer to fill
 * it, and that asks for it anyway. `importantForAutofill` on a view above does not do it: Compose does not look at it.
 */
private fun Modifier.noAutofill(): Modifier =
    filterTextContextMenuComponents { it.key != TextContextMenuKeys.AutofillKey }
        .semantics { contentDataType = ContentDataType.None }

@Composable
private fun Notice(text: String) {
    GlassCard(level = GlassLevel.Medium) {
        Body(text, GlassLevel.Medium, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
    }
}

@Composable
private fun ImageNotRead(read: QrRead) {
    GlassCard(level = GlassLevel.Medium) {
        val text =
            if (read is QrRead.Several) {
                stringResource(R.string.check_qr_several, read.count)
            } else {
                stringResource(CheckTexts.imageNotRead(read))
            }
        Body(text, GlassLevel.Medium, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        if (CheckTexts.photoTipsFor(read)) Body(stringResource(R.string.check_qr_photo_tips), GlassLevel.Medium)
    }
}

/**
 * Always on screen (spec §2.4): what EgtKorin can and cannot recognise, and the phishing list's scope; then, in a card
 * of their own, so that no text is taller than a small screen with the largest letter, what it understands of a message
 * and that the site that opens may be another.
 */
@Composable
private fun HonestLimit() {
    GlassCard {
        Body(stringResource(R.string.check_honest_limit), GlassLevel.Subtle)
        Body(stringResource(R.string.lists_phishing_scope), GlassLevel.Subtle)
    }
    GlassCard {
        Body(stringResource(R.string.check_limit_messages), GlassLevel.Subtle)
        Body(stringResource(R.string.check_limit_site), GlassLevel.Subtle)
    }
}

@Composable
private fun Result(
    view: CheckView.Result,
    copied: Boolean,
    onCopyClean: (CheckedLink) -> Unit,
) {
    val outcome = view.outcome
    GlassCard(level = GlassLevel.Medium) {
        val heading = outcome.heading()
        Heading(heading, Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        Body(stringResource(CheckTexts.headingDetail(heading)), GlassLevel.Medium)
        NoListNote(outcome)
        for (signal in CheckTexts.ordered(outcome.signals)) Body(signalText(signal), GlassLevel.Medium)
        view.content?.let { ContentRead(it, outcome.qr) }
        outcome.qr?.let { QrBlock(it, hideWifi = view.content == null) }
    }
    if (!outcome.complete) Partial(outcome)
    for (link in CheckTexts.gravestFirst(outcome)) LinkBlock(outcome, link, view.sources, onCopyClean)
    if (copied) Notice(stringResource(R.string.check_copied))
}

/** Amendment 66: with the note `no_list:malware`, under every heading. */
@Composable
private fun NoListNote(outcome: CheckOutcome) {
    if (CheckReportParser.NO_LIST_MALWARE in outcome.notes) {
        Body(
            stringResource(R.string.shield_detail_no_list, stringResource(R.string.module_malware_sites)),
            GlassLevel.Medium,
        )
    }
}

/** A heading of the result or of a link, announced as a heading. */
@Composable
private fun Heading(
    heading: CheckHeading,
    modifier: Modifier = Modifier,
) {
    Text(
        stringResource(CheckTexts.headingText(heading)),
        color = LocalAuroraColors.current.onGlass(GlassLevel.Medium),
        style = MaterialTheme.typography.titleLarge,
        modifier = modifier.semantics { heading() },
    )
}

/**
 * What the QR held (N-1): beside the heading, as text, never a link. Shown raw only as [CheckTexts.showsRawContent]
 * says, from the engine's `qr.redacted`, which follows its `WIFI` marker (`is_skipped` in
 * core/crates/korin-core/src/check/qr.rs; docs/formats.md, «marca `WIFI`»): a wifi's raw content never (its password).
 * Without a word from the engine (no [qr]) nothing of it is shown. Under it, that it may not be the code meant.
 */
@Composable
private fun ContentRead(
    content: String,
    qr: QrInfo?,
) {
    when {
        CheckTexts.showsRawContent(qr) -> {
            Label(stringResource(R.string.check_content_read))
            Body(CheckTexts.untrusted(content, keepLines = true), GlassLevel.Medium)
            Body(stringResource(R.string.check_qr_one_read), GlassLevel.Medium)
        }

        qr != null -> {
            Label(stringResource(R.string.check_content_read))
            Body(stringResource(R.string.check_qr_wifi_password_hidden), GlassLevel.Medium)
            Body(stringResource(R.string.check_qr_one_read), GlassLevel.Medium)
        }
    }
}

@Composable
private fun QrBlock(
    qr: QrInfo,
    hideWifi: Boolean,
) {
    CheckTexts.qrKind(qr.kind)?.let {
        Body(stringResource(R.string.check_qr_contains, stringResource(it)), GlassLevel.Medium)
    }
    for ((key, values) in qr.fields) {
        val label = CheckTexts.qrField(key) ?: continue
        for (value in values) {
            val shown =
                if (key == "security" && CheckTexts.isOpenSecurity(value)) {
                    stringResource(R.string.check_qr_security_none)
                } else {
                    CheckTexts.untrusted(value)
                }
            Body(stringResource(label) + ": " + shown, GlassLevel.Medium)
        }
    }
    if (qr.kind == "wifi" && hideWifi) Body(stringResource(R.string.check_qr_wifi_password_hidden), GlassLevel.Medium)
    if (qr.kind == "payment") Body(stringResource(R.string.check_qr_payment_note), GlassLevel.Medium)
    for (signal in CheckTexts.ordered(qr.signals)) Body(signalText(signal), GlassLevel.Medium)
}

/** «Análisis parcial»: every reason, once (the result's and each link's). */
@Composable
private fun Partial(outcome: CheckOutcome) {
    val issues = (outcome.issues + outcome.links.flatMap { it.issues }).distinct()
    // A kind checked with its kept copy is not one of the lists «not on this phone yet» (point 9 (b)).
    val allListsMissing = LIST_KINDS.all { "list_missing:$it" in issues && it !in outcome.kept }
    GlassCard(level = GlassLevel.Medium) {
        Label(stringResource(R.string.check_partial_heading))
        if (allListsMissing) Body(stringResource(R.string.check_lists_missing), GlassLevel.Medium)
        val shown = if (allListsMissing) issues - LIST_KINDS.map { "list_missing:$it" }.toSet() else issues
        for (code in shown) {
            val (text, label) = CheckTexts.issueText(code, outcome.kept)
            Body(label?.let { stringResource(text, stringResource(it)) } ?: stringResource(text), GlassLevel.Medium)
        }
    }
}

@Composable
private fun LinkBlock(
    outcome: CheckOutcome,
    link: CheckedLink,
    sources: ListSources,
    onCopyClean: (CheckedLink) -> Unit,
) {
    val heading = outcome.headingOf(link)
    GlassCard {
        Heading(heading)
        Body(CheckTexts.untrusted(link.text), GlassLevel.Subtle)
        link.registrable?.let { RealDomain(it) }
        val unicode = link.hostUnicode
        if (unicode != null && unicode != link.hostAscii) {
            Body(stringResource(R.string.check_unicode_form, CheckTexts.untrusted(unicode)), GlassLevel.Subtle)
        }
        for (signal in CheckTexts.ordered(link.signals)) {
            Body(signalText(signal), GlassLevel.Subtle)
            CheckTexts.listKindOf(signal)?.let { kind -> SourcesLine(sources, kind) }
        }
        if (link.allowedByUser) Body(stringResource(R.string.check_allowed_by_user), GlassLevel.Subtle)
        if (heading == CheckHeading.DANGER) Body(stringResource(R.string.check_rectify), GlassLevel.Subtle)
        if (link.cleanStatus == CheckTexts.NOT_CLEANED) {
            Body(stringResource(R.string.check_not_cleaned), GlassLevel.Subtle)
        }
        if (CheckTexts.showsCopyClean(outcome, link)) CopyClean(link, onCopyClean)
    }
}

/** «Dominio real: …», the registrable domain in ASCII, in bold. */
@Composable
private fun RealDomain(registrable: String) {
    val shown = CheckTexts.untrusted(registrable)
    val line = stringResource(R.string.check_real_domain, shown)
    val at = line.indexOf(shown)
    val text =
        buildAnnotatedString {
            append(line.substring(0, at))
            withStyle(SpanStyle(fontWeight = FontWeight.Bold)) { append(shown) }
            append(line.substring(at + shown.length))
        }
    Text(text, color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle), style = MaterialTheme.typography.bodyLarge)
}

/** Under a list's signal: its sources and date (opinion 2026-12-20 §5), or only the date without readable names. */
@Composable
private fun SourcesLine(
    sources: ListSources,
    kind: String,
) {
    val generatedAt = sources.dateOf(kind) ?: return
    Body(sourcesLine(LocalContext.current.resources, sources.names[kind].orEmpty(), generatedAt), GlassLevel.Subtle)
}

@Composable
private fun ColumnScope.CopyClean(
    link: CheckedLink,
    onCopyClean: (CheckedLink) -> Unit,
) {
    val removed = link.cleanRemoved.joinToString(", ") { CheckTexts.untrusted(it) }
    Body(stringResource(R.string.check_clean_explainer, removed), GlassLevel.Subtle)
    OutlinedButton(
        onClick = { onCopyClean(link) },
        modifier = Modifier.align(Alignment.End).heightIn(min = MIN_TOUCH),
    ) {
        Text(
            stringResource(R.string.check_copy_clean_link),
            color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle),
        )
    }
}

@Composable
private fun signalText(signal: CheckSignal): String {
    val id = CheckTexts.signalText(signal)
    return if (signal.code in CheckTexts.SIGNALS_WITH_PART) {
        stringResource(id, CheckTexts.untrusted(signal.part))
    } else {
        stringResource(id)
    }
}

@Composable
private fun Body(
    text: String,
    level: GlassLevel,
    modifier: Modifier = Modifier,
) {
    Text(
        text,
        color = LocalAuroraColors.current.onGlass(level),
        style = MaterialTheme.typography.bodyMedium,
        modifier = modifier,
    )
}

@Composable
private fun Label(text: String) {
    Text(
        text,
        color = LocalAuroraColors.current.onGlass(GlassLevel.Medium),
        style = MaterialTheme.typography.titleSmall,
    )
}

/** The lists whose absence together is «Faltan listas» (`check_lists_missing`). */
private val LIST_KINDS = listOf("phishing", "malware", "shorteners", "hosting", "psl")

/**
 * The screen with its view model and the system around it: the clipboard (read only on «Pegar»), the photo picker
 * and the camera. «Escanear QR» exists only on a phone with a camera; a tap checks `CAMERA` and, without it, asks
 * Android (the system dialog; `check_camera_rationale` only when Android asks to explain), and starts [liveScan]
 * only once it is granted. Refused, refused for good (never asked again in a loop) or a camera that fails: the
 * fallback sentence, with «Elegir imagen con QR» in view; the picker never opens by itself. Whatever goes over this
 * screen goes through [LaunchCover], which covers the window from the tap until the way back; what it could not open is
 * said: a reading that was asked for, in place of the result, and the app for a selected text, beside it.
 */
@Composable
fun CheckRoute(
    vm: CheckViewModel,
    liveScan: LiveQrScan,
    back: () -> Unit,
) {
    // Here, in the route of every screen of the checker: a result that stays ages with its lists.
    FollowVisible(vm, vm::visible)
    val state by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val activity = LocalActivity.current
    val hasCamera = remember(context) { context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY) }
    val cover = rememberLaunchCover()
    val scanner = rememberCoveredLauncher(cover, liveScan.contract, vm::onLiveScan)
    val noCamera = { vm.onLiveScan(LiveQrResult.CameraError) }
    val startScan = { scanner.launch(Unit, noCamera) }
    val begin =
        remember(vm, cover) {
            {
                vm.closeAppNotOpened()
                cover.begin()
            }
        }
    val askAgain = { activity?.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA) == true }
    // Whether this request followed Android's own wish to explain. Only then does a refusal with no wish to explain
    // left mean «never ask again»; without it, the dialog may have been closed without a choice (review of Task 22,
    // M-2), and the button may ask again: once per tap, never in a loop.
    var afterRationale by remember { mutableStateOf(false) }
    val permission =
        rememberCoveredLauncher(cover, ActivityResultContracts.RequestPermission()) { granted ->
            vm.onCameraPermission(granted, askAgainAllowed = askAgain() || !afterRationale)
            if (granted) startScan()
        }
    val request = { followsRationale: Boolean ->
        afterRationale = followsRationale
        permission.launch(Manifest.permission.CAMERA, noCamera)
    }
    var explaining by remember { mutableStateOf(false) }
    if (explaining) {
        CameraRationale(
            onContinue = {
                explaining = false
                request(true)
            },
            onNotNow = {
                explaining = false
                cover.end()
                vm.onCameraPermission(granted = false, askAgainAllowed = true)
            },
        )
    }
    val scan = {
        val granted = context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        // Refused for good, nothing is launched and this screen stays in front: no cover.
        when {
            !granted && !state.cameraAskAgain -> vm.onCameraPermission(granted = false, askAgainAllowed = false)
            !begin() -> Unit
            granted -> startScan()
            askAgain() -> explaining = true
            else -> request(false)
        }
    }
    CoveredStarts(cover, begin, vm::onAppNotOpened) {
        CheckRouteContent(vm, state, cover, begin, back, scan.takeIf { hasCamera })
    }
}

/**
 * The check screen of the system entries (Plan 5c Task 23: «Compartir» with a text or an image, «Comprobar con
 * EgtKorin»): the same screen and the same rules as the app's own ([CheckRoute]). «Escanear QR» is there on a phone
 * with a camera, and `CAMERA` is checked and asked for only in its tap (spec §2.1, §13.5.3: the live scan is started
 * only by the tap on the screen's button, never by the shared intent or the selection itself). Nothing here starts the
 * capture or asks for the permission without that tap.
 */
@Composable
fun CheckEntryRoute(
    vm: CheckViewModel,
    liveScan: LiveQrScan,
    back: () -> Unit,
) = CheckRoute(vm, liveScan, back)

/**
 * [CheckRoute] inside the app, left at any moment: there its view model outlives the screen, and work left behind must
 * not answer on the next visit.
 */
@Composable
fun LeavableCheckRoute(
    vm: CheckViewModel,
    liveScan: LiveQrScan,
    back: () -> Unit,
) {
    val leave = {
        vm.leave()
        back()
    }
    BackHandler(onBack = leave)
    CheckRoute(vm, liveScan, leave)
}

/**
 * The screen with the clipboard (read only on «Pegar») and the photo picker, which a tap opens only if [begin] says
 * yes, and [onScan] if there is one.
 */
@Composable
@Suppress("LongParameterList") // Its model and state, the cover with its tap, and the two ways out.
private fun CheckRouteContent(
    vm: CheckViewModel,
    state: CheckUiState,
    cover: LaunchCover,
    begin: () -> Boolean,
    back: () -> Unit,
    onScan: (() -> Unit)?,
) {
    val context = LocalContext.current
    val picker =
        rememberCoveredLauncher(cover, ActivityResultContracts.PickVisualMedia()) { uri -> uri?.let(vm::checkImage) }
    val actions =
        CheckActions(
            onText = vm::setText,
            onCheck = { vm.checkText(vm.state.value.text) },
            onPaste = { vm.paste { clipboardText(context.getSystemService(ClipboardManager::class.java)) } },
            onPickImage = {
                val request = PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                if (begin()) picker.launch(request, vm::onPickerNotOpened)
            },
            onScan = onScan,
            onCopyClean = vm::copyClean,
            onCloseMessage = vm::closeAppNotOpened,
            onBack = back,
        )
    CheckScreen(state, actions)
}

/** The clipboard's first item as plain text; a URI is never opened for it. */
private fun clipboardText(clipboard: ClipboardManager?): String? =
    clipboard
        ?.primaryClip
        ?.takeIf { it.itemCount > 0 }
        ?.getItemAt(0)
        ?.text
        ?.toString()

@Composable
private fun CameraRationale(
    onContinue: () -> Unit,
    onNotNow: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onNotNow,
        text = { Text(stringResource(R.string.check_camera_rationale)) },
        confirmButton = {
            TextButton(onClick = onContinue, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.check_camera_rationale_continue))
            }
        },
        dismissButton = {
            TextButton(onClick = onNotNow, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
                Text(stringResource(R.string.check_camera_rationale_not_now))
            }
        },
    )
}
