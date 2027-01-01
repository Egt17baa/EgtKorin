// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import androidx.activity.compose.LocalActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.key
import io.github.egt17baa.egtkorin.ui.Route
import io.github.egt17baa.egtkorin.ui.Screen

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

/** [ForgetReport] for each app whose report is among [screens], the ones open. */
@Composable
internal fun ForgetReports(
    saver: () -> ReportSaver,
    screens: List<Screen>,
) {
    for (name in screens.filter { it.route == Route.Report }.mapNotNull { it.arg }.distinct()) {
        key(name) { ForgetReport(saver(), name) }
    }
}
