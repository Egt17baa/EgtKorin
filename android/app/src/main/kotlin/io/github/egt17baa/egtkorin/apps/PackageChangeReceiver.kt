// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat
import io.github.egt17baa.egtkorin.safeLog

/**
 * Installs, updates and removals while the filter's service or the file watch's runs (spec Plan 5a §7), registered
 * at run time with [register] by its one owner, [PackageWatch]. [onReceive] only hands the event to [onEvent]
 * (`AppGraph.emitPackageEvent`, which never suspends) and returns: no I/O, no `goAsync`. An install that replaces an
 * app also sends `PACKAGE_REPLACED`, so its `PACKAGE_ADDED` (with `EXTRA_REPLACING`) is ignored. An event missed while
 * nothing is registered is found by the next `CHANGES` run.
 */
class PackageChangeReceiver(
    private val onEvent: (PackageEvent) -> Unit,
) : BroadcastReceiver() {
    @Suppress("TooGenericExceptionCaught") // A receiver contains its exceptions (global constraints).
    override fun onReceive(
        context: Context?,
        intent: Intent?,
    ) {
        try {
            eventOf(intent)?.let(onEvent)
        } catch (e: Exception) {
            safeLog("package receiver failed", e)
        }
    }

    companion object {
        /** The three package broadcasts, `package:` URIs only. */
        fun filter(): IntentFilter =
            IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addAction(Intent.ACTION_PACKAGE_FULLY_REMOVED)
                addDataScheme("package")
            }

        /**
         * Registers [receiver] for [filter], not exported (`RECEIVER_NOT_EXPORTED` on API 33+): these are protected
         * system broadcasts, which still reach it, and no other app can send it anything.
         */
        fun register(
            context: Context,
            receiver: PackageChangeReceiver,
        ) {
            ContextCompat.registerReceiver(context, receiver, filter(), ContextCompat.RECEIVER_NOT_EXPORTED)
        }

        /** The event of [intent], or null when it is not one of ours or names no package. */
        internal fun eventOf(intent: Intent?): PackageEvent? {
            val name = intent?.data?.schemeSpecificPart?.takeIf { it.isNotEmpty() } ?: return null
            val replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
            return when (intent.action) {
                Intent.ACTION_PACKAGE_ADDED -> if (replacing) null else PackageEvent.Changed(name)
                Intent.ACTION_PACKAGE_REPLACED -> PackageEvent.Changed(name)
                Intent.ACTION_PACKAGE_FULLY_REMOVED -> PackageEvent.Removed(name)
                else -> null
            }
        }
    }
}
