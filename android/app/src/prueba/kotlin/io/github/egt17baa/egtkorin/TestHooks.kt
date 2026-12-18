// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin

import android.content.Context

/**
 * The debug build's fault points for the emulator tests do nothing here: this build has no way to arm them, and
 * its DEX must not name them (the CI build job checks it).
 */
@Suppress("UNUSED_PARAMETER", "UnusedParameter", "FunctionOnlyReturningConstant")
object TestHooks {
    fun install(context: Context) = Unit

    fun point(name: String) = Unit

    fun flag(name: String): Boolean = false

    fun trace(message: String) = Unit

    /** No detailed trace in this build: R8 drops every `if (TestHooks.TRACING)` branch. */
    const val TRACING = false
}
