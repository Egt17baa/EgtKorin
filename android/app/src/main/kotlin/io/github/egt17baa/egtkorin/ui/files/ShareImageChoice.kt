// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * One image came through «Compartir» (Plan 5c Task 23, spec §11 bis.1): the screen asks what to do with it,
 * «Analizar el archivo» (the file analysis of Plan 5b) or «Leer el QR» (Task 21, in `:analyzer`). Nothing happens
 * until a tap, and neither choice opens the camera.
 */
@Composable
fun ShareImageChoice(
    onAnalyze: () -> Unit,
    onReadQr: () -> Unit,
    onBack: () -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    SubScreen(stringResource(R.string.check_share_image_question), onBack) {
        item {
            GlassCard {
                OutlinedButton(onClick = onAnalyze, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
                    Text(stringResource(R.string.check_share_image_analyze), color = text)
                }
                OutlinedButton(onClick = onReadQr, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
                    Text(stringResource(R.string.check_share_image_read_qr), color = text)
                }
            }
        }
    }
}
