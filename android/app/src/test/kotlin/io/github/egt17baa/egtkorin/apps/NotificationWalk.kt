// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.service.notification.StatusBarNotification
import org.robolectric.Shadows.shadowOf

/** A tag or a post's id: 128 random bits as hexadecimal text, with or without the dashes of a UUID. */
private val RANDOM = Regex("[0-9a-f]{32,}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")

/** Everything in [posted], as path to text: its fields, extras, actions, intents and public version. */
internal fun walk(posted: StatusBarNotification): Map<String, String> {
    val out = sortedMapOf<String, String>()
    out["sbn.tag"] = "${posted.tag}"
    out["sbn.id"] = "${posted.id}"
    out["sbn.key"] = "${posted.key}"
    out["sbn.groupKey"] = "${posted.groupKey}"
    walk("", posted.notification, out)
    return out
}

private fun walk(
    path: String,
    n: Notification,
    out: MutableMap<String, String>,
) {
    // Every field, hidden ones included: a field a later Android adds is walked too.
    for (field in Notification::class.java.declaredFields) {
        if (java.lang.reflect.Modifier
                .isStatic(field.modifiers)
        ) {
            continue
        }
        field.isAccessible = true
        walkValue("$path${field.name}", field.get(n), out)
    }
}

@Suppress("DEPRECATION") // Bundle.get: the type of each extra is not known.
private fun walkValue(
    path: String,
    value: Any?,
    out: MutableMap<String, String>,
) {
    when (value) {
        null -> Unit

        // EgtKorin's own, added by the system to every notification of the app.
        is ApplicationInfo -> out[path] = value.packageName

        is Bundle -> value.keySet().forEach { walkValue("$path.$it", value.get(it), out) }

        is PendingIntent -> walkIntent(path, shadowOf(value).savedIntent, out)

        is Intent -> walkIntent(path, value, out)

        is Notification -> walk("$path.", value, out)

        is Notification.Action -> walkAction(path, value, out)

        is Array<*> -> value.forEachIndexed { i, item -> walkValue("$path[$i]", item, out) }

        is Iterable<*> -> value.forEachIndexed { i, item -> walkValue("$path[$i]", item, out) }

        else -> out[path] = value.toString()
    }
}

private fun walkAction(
    path: String,
    action: Notification.Action,
    out: MutableMap<String, String>,
) {
    walkValue("$path.title", action.title, out)
    walkValue("$path.icon", action.getIcon(), out)
    walkValue("$path.extras", action.extras, out)
    walkValue("$path.inputs", action.remoteInputs, out)
    walkValue("$path.semantic", action.semanticAction, out)
    walkValue("$path.auth", action.isAuthenticationRequired, out)
    walkValue("$path.intent", action.actionIntent, out)
}

private fun walkIntent(
    path: String,
    intent: Intent,
    out: MutableMap<String, String>,
) {
    out["$path.uri"] = intent.toUri(Intent.URI_INTENT_SCHEME)
    walkValue("$path.clip", intent.clipData, out)
    walkValue("$path.extras", intent.extras, out)
}

/** [parts] without what may differ: the random identifiers and the time. */
internal fun masked(parts: Map<String, String>): Map<String, String> =
    parts
        // The time, and Robolectric's own object.
        .filterKeys { it.substringAfterLast('.') !in setOf("when", "creationTime", "__robo_data__") }
        .mapValues { (_, value) -> value.replace(RANDOM, "<random>") }
