// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.lists.UpdateFailure
import io.github.egt17baa.egtkorin.lists.UpdateResult
import io.github.egt17baa.egtkorin.settings.Upstream

/** The user-facing text of every update failure (exhaustive: a new value does not compile without one). */
fun updateFailureText(f: UpdateFailure): Int =
    when (f) {
        UpdateFailure.NETWORK -> R.string.update_failed_network
        UpdateFailure.REDIRECT_REFUSED -> R.string.update_failed_redirect
        UpdateFailure.UNTRUSTED_CERTIFICATE -> R.string.update_failed_certificate
        UpdateFailure.BAD_SIGNATURE -> R.string.update_failed_signature
        UpdateFailure.ROLLBACK -> R.string.update_failed_rollback
        UpdateFailure.CLOCK_SKEW -> R.string.update_failed_clock
        UpdateFailure.BAD_FILE -> R.string.update_failed_file
        UpdateFailure.TOO_LARGE -> R.string.update_failed_too_large
        UpdateFailure.STORAGE -> R.string.update_failed_storage
        UpdateFailure.ENGINE_UNAVAILABLE -> R.string.engine_not_available
    }

fun updateResultText(r: UpdateResult): Int =
    when (r) {
        UpdateResult.UpToDate -> R.string.update_up_to_date
        is UpdateResult.Updated -> R.string.update_updated
        is UpdateResult.Failed -> updateFailureText(r.reason)
    }

fun upstreamText(u: Upstream): Int =
    when (u) {
        Upstream.QUAD9 -> R.string.upstream_quad9
        Upstream.CLOUDFLARE -> R.string.upstream_cloudflare
        Upstream.OPERATOR -> R.string.upstream_operator
    }
