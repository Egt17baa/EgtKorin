// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import androidx.annotation.StringRes
import io.github.egt17baa.egtkorin.R

/**
 * The only texts that may be folded: what each says at first ([short]) and whole ([full]). Never in here alone what
 * someone who opens nothing would need: a danger, a help line, what a confirmation loses, what a good result lacks, a
 * protection that does not work, or the gist of a permission. One more is a decision (`FoldingTextTest`).
 */
enum class FoldedText(
    @param:StringRes val short: Int,
    @param:StringRes val full: Int,
) {
    BOOT_UNSEEN(R.string.boot_card_unseen_short, R.string.boot_card_unseen_full),
    BOOT_FILTER_FAILED(R.string.boot_card_filter_failed_short, R.string.boot_card_filter_failed_full),
    BOOT_WATCH_FAILED(R.string.boot_card_watch_failed_short, R.string.boot_card_watch_failed_full),
}
