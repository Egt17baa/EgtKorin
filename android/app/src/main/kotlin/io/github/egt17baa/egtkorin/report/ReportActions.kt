// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.report

import android.net.Uri

/** What the screen of a report can ask for. */
internal class ReportActions(
    val onBack: () -> Unit = {},
    val onStillVisible: () -> Unit = {},
    /** Opens the picker where the person says where to save it. */
    val onSave: () -> Unit = {},
    /** The person has read the warning and goes on. */
    val onShare: (Uri) -> Unit = {},
)
