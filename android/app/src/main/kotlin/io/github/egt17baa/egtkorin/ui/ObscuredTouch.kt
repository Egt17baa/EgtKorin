// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.view.MotionEvent
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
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
 */
fun Modifier.rejectObscuredTouches(): Modifier =
    pointerInput(Unit) {
        awaitPointerEventScope {
            while (true) {
                val event = awaitPointerEvent(PointerEventPass.Initial)
                val flags = event.motionEvent?.flags
                if (flags == null || isObscured(flags)) event.changes.forEach { it.consume() }
            }
        }
    }

/**
 * A button for an action an overlay would want to provoke (legal opinion C4: «Confío en esta app», «Restaurar»,
 * «Borrar», «Conceder acceso a todos los archivos»): it ignores obscured touches and opens a confirmation with
 * [title] and [text]; only [confirmLabel], also protected, calls [onConfirm]. Dismissing does nothing.
 */
@Composable
fun ConfirmedButton(
    label: String,
    title: String?,
    text: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
) {
    var asking by rememberSaveable { mutableStateOf(false) }
    OutlinedButton(
        onClick = { asking = true },
        modifier = Modifier.rejectObscuredTouches().fillMaxWidth().heightIn(min = MIN_TOUCH),
    ) {
        val color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
        Text(label, color = color, style = MaterialTheme.typography.labelLarge)
    }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            confirmButton = {
                TextButton(
                    onClick = {
                        asking = false
                        onConfirm()
                    },
                    modifier = Modifier.rejectObscuredTouches().heightIn(min = MIN_TOUCH),
                ) { Text(confirmLabel) }
            },
            dismissButton = {
                TextButton(onClick = { asking = false }, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
                    Text(stringResource(R.string.action_dismiss))
                }
            },
            title = title?.let { { Text(it) } },
            text = { Text(text) },
        )
    }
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
