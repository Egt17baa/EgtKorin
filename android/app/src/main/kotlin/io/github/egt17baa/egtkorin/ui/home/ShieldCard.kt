// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.home

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.filter.FilterState
import io.github.egt17baa.egtkorin.filter.StrictPrivateDns
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.ObscuredTouchNote
import io.github.egt17baa.egtkorin.ui.Route
import io.github.egt17baa.egtkorin.ui.rememberObscuredGuard
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import io.github.egt17baa.egtkorin.ui.theme.glass
import io.github.egt17baa.egtkorin.ui.theme.rememberAnimationsEnabled

private const val GLOW_BASE = 0.55f
private const val GLOW_PEAK = 0.85f
private const val GLOW_MILLIS = 2400

/** Glass card with the shield, its status and reasons, the protection switch, pause controls and hints. */
@Composable
fun ShieldCard(
    state: HomeState,
    modifier: Modifier = Modifier,
    actions: HomeActions = HomeActions(),
    notice: HomeNotice = HomeNotice(),
) {
    Column(
        modifier.fillMaxWidth().glass(GlassLevel.Medium).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        ShieldSummary(state)
        val threat = state.shield as? Shield.Threat
        val review = state.shield is Shield.Review || state.reviewBeside
        if (review || (threat != null && threat.apps > 0)) {
            // The protection switch and the pause controls below still follow the filter (decisions D3).
            OutlinedButton(
                onClick = { actions.onOpen(Route.Apps) },
                modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH),
            ) {
                val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
                Text(stringResource(R.string.apps_shield_open_list), color = text)
            }
        }
        if (threat != null && threat.files > 0) {
            OutlinedButton(
                onClick = { actions.onOpen(Route.Files) },
                modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH),
            ) {
                val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
                Text(stringResource(R.string.files_shield_open_list), color = text)
            }
        }
        if (state.bypass == StrictPrivateDns.YES) {
            PrivateDnsHint(said = state.shield == Shield.PrivateDns, actions.onNetworkSettings)
        }
        // Not before the settings are read: what the notice of the first time asks and says is in them.
        val ready = !state.checking && (state.settingsRead || state.settingsFailed)
        ProtectionToggle(state.settings.filterEnabled, enabled = ready, onToggle = actions.onToggle)
        PauseControls(state.filter, actions)
        ShieldHints(notice, actions.onNotificationSettings)
    }
}

/** Glyph, title and reasons, announced by TalkBack as one sentence (the controls below are separate nodes). */
@Composable
private fun ShieldSummary(state: HomeState) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    val title = stringResource(shieldTitle(state.shield))
    val details = shieldDetails(state)
    val version = (state.engine as? EngineStatus.Ready)?.let { stringResource(R.string.engine_version, it.version) }
    val status = stringResource(R.string.shield_description, title)
    val description = (listOf("$status.") + details + listOfNotNull(version)).joinToString(" ")
    Column(
        Modifier.fillMaxWidth().semantics(mergeDescendants = true) { contentDescription = description },
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        ShieldGlyph(state.shield)
        Text(title, color = text, style = MaterialTheme.typography.headlineMedium, textAlign = TextAlign.Center)
        details.forEach {
            Text(it, color = text, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center)
        }
        version?.let { Text(it, color = text, style = MaterialTheme.typography.labelMedium) }
    }
}

/**
 * A private DNS server is set: above the switch, so that it is read before turning it on. Only the way to the phone's
 * settings when the shield has [said] it already.
 */
@Composable
private fun PrivateDnsHint(
    said: Boolean,
    onNetworkSettings: () -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    if (!said) {
        Text(
            stringResource(R.string.private_dns_server_set),
            color = text,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
    OutlinedButton(onClick = onNetworkSettings, modifier = Modifier.fillMaxWidth().heightIn(min = MIN_TOUCH)) {
        Text(stringResource(R.string.action_network_settings), color = text)
    }
}

/** The master switch: the whole row (≥ 48 dp) is the target, labelled by its text. */
@Composable
private fun ProtectionToggle(
    checked: Boolean,
    enabled: Boolean,
    onToggle: (Boolean) -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    // A tap under another app's window is refused (general audit A-I9): turning protection off is what it would want.
    val guard = rememberObscuredGuard()
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = MIN_TOUCH)
            .then(guard.modifier)
            .toggleable(value = checked, enabled = enabled, role = Role.Switch) {
                guard.clear()
                onToggle(it)
            },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            stringResource(R.string.protection_switch),
            color = text,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.weight(1f),
        )
        Switch(checked = checked, onCheckedChange = null, enabled = enabled)
    }
    if (guard.blocked) ObscuredTouchNote(text)
}

@Composable
private fun PauseControls(
    filter: FilterState,
    actions: HomeActions,
) {
    when (filter) {
        is FilterState.Active -> {
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                PauseButton(R.string.action_pause_15m) { actions.onPause(PAUSE_15_MIN_MS) }
                PauseButton(R.string.action_pause_1h) { actions.onPause(PAUSE_1_H_MS) }
                PauseButton(R.string.action_pause_until) { actions.onPause(-1) }
            }
        }

        is FilterState.Paused -> {
            PauseButton(R.string.action_resume, actions.onResume)
        }

        else -> {}
    }
}

@Composable
private fun PauseButton(
    label: Int,
    onClick: () -> Unit,
) {
    val guard = rememberObscuredGuard()
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    OutlinedButton(
        onClick = {
            guard.clear()
            onClick()
        },
        modifier = guard.modifier.fillMaxWidth().heightIn(min = MIN_TOUCH),
    ) {
        Text(stringResource(label), color = text)
    }
    if (guard.blocked) ObscuredTouchNote(text)
}

@Composable
private fun ShieldHints(
    notice: HomeNotice,
    onNotificationSettings: () -> Unit,
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Medium)
    if (notice.vpnDenied) {
        Text(
            stringResource(R.string.vpn_denied),
            color = text,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
    if (notice.alertsHidden) {
        Text(
            stringResource(R.string.alerts_hidden),
            color = text,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        TextButton(onClick = onNotificationSettings, modifier = Modifier.heightIn(min = MIN_TOUCH)) {
            Text(stringResource(R.string.action_allow_notifications), color = text)
        }
    }
}

private const val PAUSE_15_MIN_MS = 15L * 60 * 1000
private const val PAUSE_1_H_MS = 60L * 60 * 1000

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
    val tone = if (shield is Shield.Protected) colors.accent else colors.accent.copy(alpha = 0.7f)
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
        if (shield is Shield.Threat) {
            drawLine(tone, Offset(w * 0.5f, h * 0.30f), Offset(w * 0.5f, h * 0.60f), strokeWidth = 5.dp.toPx())
            drawCircle(tone, radius = 3.dp.toPx(), center = Offset(w * 0.5f, h * 0.72f))
        }
        if (shield is Shield.Protected) {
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
