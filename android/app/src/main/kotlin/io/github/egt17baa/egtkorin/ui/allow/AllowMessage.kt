// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.allow

import io.github.egt17baa.egtkorin.filter.AllowListPolicy
import io.github.egt17baa.egtkorin.filter.AllowResult

/** Outcome of an add or remove, shown once on the log and allow-list screens. */
sealed interface AllowMessage {
    data class Added(
        val domain: String,
    ) : AllowMessage

    data class Removed(
        val domain: String,
    ) : AllowMessage

    /** Not a valid domain name. */
    data object Invalid : AllowMessage

    /** The allow list is full ([AllowListPolicy]). */
    data object Full : AllowMessage

    /** The database failed (logged). */
    data object Failed : AllowMessage

    /** The block log was cleared («Borrar registro»). */
    data object Cleared : AllowMessage
}

/** The message for the outcome of adding [domain]. */
fun AllowResult.message(domain: String): AllowMessage =
    when (this) {
        AllowResult.ADDED -> AllowMessage.Added(domain)
        AllowResult.INVALID -> AllowMessage.Invalid
        AllowResult.FULL -> AllowMessage.Full
    }
