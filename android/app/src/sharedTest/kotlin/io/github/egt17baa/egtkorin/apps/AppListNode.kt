// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

/**
 * The row of an app in the list, as an accessibility service reads it: one node, with no text of its own, whose
 * [description] is the name framed as a name ([named], `apps_label_named` with the label) and then what was found.
 */
internal fun isAppRow(
    named: String,
    description: String?,
): Boolean = description == named || description?.startsWith("$named. ") == true
