// SPDX-License-Identifier: Apache-2.0
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.lists.SnapshotState
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass
import io.github.egt17baa.egtkorin.ui.theme.rememberAnimationsEnabled

private const val GLOW_BASE = 0.55f
private const val GLOW_PEAK = 0.85f
private const val GLOW_MILLIS = 2400

/** Glass card with the shield, its status and a short reason. */
@Composable
fun ShieldCard(
    state: HomeState,
    modifier: Modifier = Modifier,
) {
    val colors = LocalAuroraColors.current
    val level = GlassLevel.Medium
    val text = colors.onGlass(level)
    val title = stringResource(shieldTitle(state.shield))
    val detail = stringResource(shieldDetail(state))
    val version = (state.engine as? EngineStatus.Ready)?.let { stringResource(R.string.engine_version, it.version) }
    // TalkBack reads this instead of the child texts, so it carries status, detail and engine version.
    val status = stringResource(R.string.shield_description, title)
    val description = listOfNotNull("$status.", detail, version).joinToString(" ")
    Column(
        modifier
            .fillMaxWidth()
            .glass(level)
            .padding(24.dp)
            .semantics(mergeDescendants = true) { contentDescription = description },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        ShieldGlyph(state.shield)
        Text(title, color = text, style = MaterialTheme.typography.headlineMedium, textAlign = TextAlign.Center)
        Text(
            detail,
            color = text,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        version?.let {
            Text(
                it,
                color = text,
                style = MaterialTheme.typography.labelMedium,
            )
        }
    }
}

private fun shieldTitle(shield: Shield): Int =
    when (shield) {
        Shield.Checking -> R.string.shield_checking
        Shield.Protected -> R.string.shield_protected
        is Shield.Partial -> R.string.shield_partial
        Shield.Unavailable -> R.string.shield_unavailable
    }

private fun shieldDetail(state: HomeState): Int =
    when (state.shield) {
        Shield.Checking -> R.string.shield_detail_checking
        Shield.Protected -> R.string.shield_detail_protected
        is Shield.Partial ->
            if (state.lists is SnapshotState.Verified) R.string.shield_detail_modules else R.string.shield_detail_lists
        Shield.Unavailable -> R.string.shield_detail_unavailable
    }

@Composable
private fun ShieldGlyph(shield: Shield) {
    val colors = LocalAuroraColors.current
    val glow =
        if (rememberAnimationsEnabled()) {
            rememberInfiniteTransition(label = "shield-glow")
                .animateFloat(
                    initialValue = GLOW_BASE,
                    targetValue = GLOW_PEAK,
                    animationSpec = infiniteRepeatable(tween(GLOW_MILLIS), RepeatMode.Reverse),
                    label = "glow",
                ).value
        } else {
            GLOW_PEAK
        }
    // Decorative: the card carries the semantics, so the glyph itself is not announced.
    val tone = if (shield == Shield.Protected) colors.accent else colors.accent.copy(alpha = 0.7f)
    Canvas(Modifier.size(96.dp)) {
        val w = size.width
        val h = size.height
        drawCircle(
            Brush.radialGradient(
                listOf(colors.seed.copy(alpha = glow * 0.6f), Color.Transparent),
                center = center,
                radius = w * 0.75f,
            ),
            radius = w * 0.75f,
        )
        val path =
            Path().apply {
                moveTo(w * 0.5f, h * 0.10f)
                cubicTo(w * 0.62f, h * 0.20f, w * 0.78f, h * 0.24f, w * 0.84f, h * 0.24f)
                lineTo(w * 0.84f, h * 0.50f)
                cubicTo(w * 0.84f, h * 0.72f, w * 0.64f, h * 0.86f, w * 0.5f, h * 0.92f)
                cubicTo(w * 0.36f, h * 0.86f, w * 0.16f, h * 0.72f, w * 0.16f, h * 0.50f)
                lineTo(w * 0.16f, h * 0.24f)
                cubicTo(w * 0.22f, h * 0.24f, w * 0.38f, h * 0.20f, w * 0.5f, h * 0.10f)
                close()
            }
        drawPath(path, tone.copy(alpha = 0.18f))
        drawPath(path, tone, style = Stroke(width = 3.dp.toPx()))
        if (shield == Shield.Protected) {
            val tick =
                Path().apply {
                    moveTo(w * 0.34f, h * 0.52f)
                    lineTo(w * 0.46f, h * 0.64f)
                    lineTo(w * 0.68f, h * 0.38f)
                }
            drawPath(tick, tone, style = Stroke(width = 4.dp.toPx()))
        }
    }
}
