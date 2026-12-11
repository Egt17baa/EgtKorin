// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui

import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * CRY-017 (spec Plan 5b §6): an implicit system intent (`ACTION_DELETE`, the settings the app details open, «Acceso a
 * todos los archivos», the notification settings) could be answered by any app that declares the same filter. Each
 * one is resolved here to an activity of a system app and launched with that explicit component; with none, nothing
 * is launched.
 */
object SystemIntents {
    private const val ANDROID = "android"

    /**
     * [intent] with the explicit component of a system app's activity, or null. One candidate: that one. Several:
     * Android's own default if it is one of them and not the chooser, otherwise the first by package and class name.
     * A `PackageManager` (Binder) call: never on the main thread.
     */
    fun resolve(
        pm: PackageManager,
        intent: Intent,
    ): Intent? {
        val flags = PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_SYSTEM_ONLY.toLong())
        val candidates =
            pm
                .queryIntentActivities(intent, flags)
                .mapNotNull { it.activityInfo }
                .filter(::isSystem) // MATCH_SYSTEM_ONLY already does this; checked again, the flag is the defence
                .sortedWith(compareBy({ it.packageName }, { it.name }))
        val chosen =
            when (candidates.size) {
                0 -> {
                    null
                }

                1 -> {
                    candidates.single()
                }

                else -> {
                    val default = pm.resolveActivity(intent, flags)?.activityInfo
                    candidates.firstOrNull { default != null && !isChooser(default) && it.same(default) }
                        ?: candidates.first()
                }
            }
        return chosen?.let { Intent(intent).setComponent(ComponentName(it.packageName, it.name)) }
    }

    private fun isSystem(info: ActivityInfo): Boolean {
        val flags = info.applicationInfo?.flags ?: return false
        return flags and ApplicationInfo.FLAG_SYSTEM != 0
    }

    /** Android's «Open with» screens live in the framework package. */
    private fun isChooser(info: ActivityInfo): Boolean =
        info.packageName == ANDROID && (info.name.endsWith("ResolverActivity") || info.name.endsWith("ChooserActivity"))

    private fun ActivityInfo.same(other: ActivityInfo): Boolean = packageName == other.packageName && name == other.name
}

/**
 * Opens system screens for the UI: [resolve] (normally [SystemIntents.resolve]) runs on [io], [start] on [scope]'s
 * thread (the main thread in the activity). A screen with no system app sets [notFound], and the UI says
 * `system_screen_not_found`; a start Android refuses is logged and the screen stays.
 */
class SystemScreens(
    private val resolve: (Intent) -> Intent?,
    private val start: (Intent) -> Unit,
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val log: (String, Throwable?) -> Unit = ::safeLog,
) {
    private val missing = MutableStateFlow(false)

    val notFound: StateFlow<Boolean> = missing.asStateFlow()

    /** [open], [notFound] and its dismissal, for `AppContent`. */
    val ui: SystemScreenUi = SystemScreenUi(::open, notFound, ::dismiss)

    fun open(intent: Intent) {
        scope.launch {
            val explicit = withContext(io) { contained(intent) }
            if (explicit == null) {
                missing.value = true
                return@launch
            }
            missing.value = false
            try {
                start(explicit)
            } catch (e: ActivityNotFoundException) {
                log("system screen vanished: ${intent.action}", e)
            } catch (e: SecurityException) {
                log("system screen refused: ${intent.action}", e)
            }
        }
    }

    fun dismiss() {
        missing.value = false
    }

    @Suppress("TooGenericExceptionCaught") // A failing PackageManager is «not found», never a crash.
    private fun contained(intent: Intent): Intent? =
        try {
            resolve(intent)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("system screen unresolved: ${intent.action}", e)
            null
        }
}

/** What the UI needs of [SystemScreens]: [open] a system screen; whether one was [missing]; [dismiss] that. */
class SystemScreenUi(
    val open: (Intent) -> Unit,
    val missing: StateFlow<Boolean> = MutableStateFlow(false),
    val dismiss: () -> Unit = {},
)

/** `system_screen_not_found`, shown over any screen until dismissed. */
@Composable
fun SystemScreenNotFound(onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_dismiss)) } },
        text = { Text(stringResource(R.string.system_screen_not_found)) },
    )
}
