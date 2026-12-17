// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.view.MotionEvent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * CRY-020 (spec Plan 5b §6): Android sets these flags on a touch that went through another app's window drawn over
 * this one (a tapjacking overlay), wholly or in part.
 */
fun isObscured(flags: Int): Boolean = flags and OBSCURED != 0

private const val OBSCURED = MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED

/**
 * Consumes, before the element under it sees them, every pointer event of a touch marked [isObscured], so a click
 * never starts or ends under an overlay. An event without its `MotionEvent` (one Compose made up) is consumed too:
 * fail closed. Accessibility and keyboard activation do not go through pointer input and still work.
 * [onRejected] runs when a finger goes down under another window (a real `MotionEvent` with the flags), so that the
 * screen can say why the button does nothing (Task 21: even a harmless overlay, such as a chat bubble, blocks it).
 */
fun Modifier.rejectObscuredTouches(onRejected: () -> Unit = {}): Modifier =
    pointerInput(onRejected) {
        awaitPointerEventScope {
            while (true) {
                val event = awaitPointerEvent(PointerEventPass.Initial)
                val motion = event.motionEvent
                val flags = motion?.flags
                if (flags == null || isObscured(flags)) event.changes.forEach { it.consume() }
                if (flags != null && isObscured(flags) && motion.actionMasked == MotionEvent.ACTION_DOWN) onRejected()
            }
        }
    }

/**
 * A button for an action an overlay would want to provoke (legal opinion C4: «Confío en esta app», «Restaurar»,
 * «Borrar», «Conceder acceso a todos los archivos»): it ignores obscured touches and opens a confirmation with
 * [title] and [text]; only [confirmLabel], also protected, calls [onConfirm]. Dismissing ([dismissLabel], «Cerrar» by
 * default) does nothing.
 */
@Suppress("LongParameterList") // The button and its confirmation's four texts.
@Composable
fun ConfirmedButton(
    label: String,
    title: String?,
    text: String,
    confirmLabel: String,
    dismissLabel: String? = null,
    onConfirm: () -> Unit,
) {
    var asking by rememberSaveable { mutableStateOf(false) }
    // A touch refused under an overlay: said under the button (or in the dialog) until a clear touch goes through.
    var blocked by remember { mutableStateOf(false) }
    val color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    OutlinedButton(
        onClick = {
            blocked = false
            asking = true
        },
        modifier = Modifier.rejectObscuredTouches { blocked = true }.fillMaxWidth().heightIn(min = MIN_TOUCH),
    ) {
        Text(label, color = color, style = MaterialTheme.typography.labelLarge)
    }
    if (blocked && !asking) ObscuredTouchNote(color)
    if (asking) {
        AlertDialog(
            onDismissRequest = {
                asking = false
                blocked = false
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        asking = false
                        blocked = false
                        onConfirm()
                    },
                    modifier = Modifier.rejectObscuredTouches { blocked = true }.heightIn(min = MIN_TOUCH),
                ) { Text(confirmLabel) }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        asking = false
                        blocked = false
                    },
                    modifier = Modifier.heightIn(min = MIN_TOUCH),
                ) {
                    Text(dismissLabel ?: stringResource(R.string.action_dismiss))
                }
            },
            title = title?.let { { Text(it) } },
            // Material 3's AlertDialog clips its text slot and does not scroll it (Task 29 review I1): a long text,
            // such as «Antes de eliminar» on a small or landscape screen or with large text, must still be readable
            // to its end, not only its confirm button.
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text(text)
                    if (blocked) ObscuredTouchNote(Color.Unspecified)
                }
            },
        )
    }
}

/**
 * A control that can lower the protection (the main switch, a module switch, the app scanner's switches, a pause;
 * general audit A-I9, CRY-020 class): [modifier] goes before the control's own `toggleable` or `onClick` and ignores
 * obscured touches as [rejectObscuredTouches] does; [blocked] says one was refused, until [clear] after a clear touch.
 */
@Stable
class ObscuredGuard {
    var blocked by mutableStateOf(false)
        private set

    val modifier: Modifier = Modifier.rejectObscuredTouches { blocked = true }

    fun clear() {
        blocked = false
    }
}

/** An [ObscuredGuard] kept across recompositions. */
@Composable
fun rememberObscuredGuard(): ObscuredGuard = remember { ObscuredGuard() }

/** Why a protected button did nothing: another app's window lies over EgtKorin (announced as it appears). */
@Composable
internal fun ObscuredTouchNote(color: Color) {
    Text(
        stringResource(R.string.obscured_touch_rejected),
        color = color,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
}

/**
 * «Conceder acceso a todos los archivos»: the confirmation is `files_access_explainer` (legal opinion C3: shown before
 * the permission screen opens); [onGrant] then opens `StorageIntents.allFilesAccess` through `SystemScreens`.
 */
@Composable
fun AllFilesAccessButton(onGrant: () -> Unit) {
    val label = stringResource(R.string.files_action_grant_access)
    ConfirmedButton(
        label = label,
        title = null,
        text = stringResource(R.string.files_access_explainer),
        confirmLabel = label,
        onConfirm = onGrant,
    )
}
