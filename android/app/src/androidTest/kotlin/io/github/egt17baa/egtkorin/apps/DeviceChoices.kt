// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import android.content.Context
import android.provider.Settings
import android.provider.Telephony
import io.github.egt17baa.egtkorin.filter.E2e
import org.junit.Assert.assertEquals

/**
 * What a person chooses or switches on in Android's settings, changed by the shell and put back by [restore], also
 * after a failure: the next test and the next class see the phone as it was. Each way back is noted before its change.
 */
internal class DeviceChoices(
    private val context: Context,
) {
    private class Undo(
        val what: String,
        val run: () -> Unit,
    )

    private val undo = ArrayDeque<Undo>()

    /** The secure setting [key]; null when it is not set or empty. */
    fun secure(key: String): String? {
        val value = E2e.shell("settings get secure $key").trim()
        return value.takeUnless { it.isEmpty() || it == UNSET }
    }

    /** Adds [service] to the accessibility services that are on in Android's settings. */
    fun switchOnAccessibility(service: String) {
        val key = Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        val before = keep(key)
        put(key, listOfNotNull(before, service).joinToString(":"))
    }

    /** Takes [service] out of them, as a person who turns it off. */
    fun switchOffAccessibility(service: String) {
        val key = Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        val left = keep(key).orEmpty().split(':').filter { it.isNotEmpty() && it != service }
        if (left.isEmpty()) E2e.shell("settings delete secure $key") else put(key, left.joinToString(":"))
    }

    fun chooseAutofill(service: String) {
        keep(AUTOFILL)
        put(AUTOFILL, service)
    }

    /** Turns the keyboard [id] on and makes it the one in use, as the list of keyboards does. */
    fun chooseKeyboard(id: String) {
        val key = Settings.Secure.DEFAULT_INPUT_METHOD
        val before = secure(key)
        undo +=
            Undo("the keyboard $before") {
                before?.let { E2e.shellWithErrors("ime set $it") }
                E2e.shellWithErrors("ime disable $id")
                awaitSecure(key, before)
            }
        E2e.waitUntil("the keyboard $id in the list", STEP_MS, diagnose = { E2e.shell("ime list -a -s") }) {
            id in E2e.shell("ime list -a -s").lines().map(String::trim)
        }
        E2e.log("keyboard: ${E2e.shellWithErrors("ime enable $id").trim()}")
        E2e.log("keyboard: ${E2e.shellWithErrors("ime set $id").trim()}")
    }

    /** Makes [app] the SMS app. */
    fun chooseSmsApp(app: String) {
        val before = smsApp()
        undo +=
            Undo("the SMS app $before") {
                val (verb, holder) = if (before == null) "remove" to app else "add" to before
                role(verb, holder)
                E2e.waitUntil("the SMS app $before again", STEP_MS, diagnose = ::roles) { smsApp() == before }
            }
        role("add", app)
    }

    fun smsApp(): String? = Telephony.Sms.getDefaultSmsPackage(context)

    /** What Android keeps of the holders of each role, for a failure. */
    fun roles(): String =
        E2e
            .shellWithErrors("dumpsys role")
            .lines()
            .filter { "holders" in it || "name=" in it }
            .joinToString(" ") { it.trim() }
            .take(MAX_DUMP)

    fun allowListener(service: String) {
        undo +=
            Undo("the listener $service") { disallowListener(service) }
        E2e.shellWithErrors("cmd notification allow_listener $service")
    }

    fun disallowListener(service: String) {
        E2e.shellWithErrors("cmd notification disallow_listener $service")
        E2e.waitUntil("$service without access", STEP_MS, diagnose = { "${secure(LISTENERS)}" }) {
            service.substringBefore('/') !in secure(LISTENERS).orEmpty()
        }
    }

    /** Puts everything back, the last change first; one that fails does not stop the others, and fails the test. */
    @Suppress("TooGenericExceptionCaught") // Whatever fails, the rest of the phone is still put back.
    fun restore() {
        val failed = mutableListOf<String>()
        while (undo.isNotEmpty()) {
            val next = undo.removeLast()
            try {
                next.run()
            } catch (e: Throwable) {
                failed += "${next.what}: $e"
            }
        }
        assertEquals("not put back as it was", emptyList<String>(), failed)
    }

    private fun role(
        verb: String,
        holder: String,
    ) {
        val said = E2e.shellWithErrors("cmd role $verb-role-holder --user 0 $SMS_ROLE $holder").trim()
        E2e.log("SMS role: $verb $holder: ${said.ifEmpty { "no message" }}")
    }

    /** Notes the way back of [key]; its value now. */
    private fun keep(key: String): String? {
        val before = secure(key)
        undo +=
            Undo("$key=$before") {
                if (before == null) E2e.shell("settings delete secure $key") else put(key, before)
                awaitSecure(key, before)
            }
        return before
    }

    private fun put(
        key: String,
        value: String,
    ) {
        E2e.shell("settings put secure $key $value")
    }

    private fun awaitSecure(
        key: String,
        value: String?,
    ) = E2e.waitUntil("$key=$value", STEP_MS, diagnose = { "it is ${secure(key)}" }) { secure(key) == value }

    companion object {
        const val STEP_MS = 30_000L
        const val AUTOFILL = "autofill_service"
        private const val LISTENERS = "enabled_notification_listeners"
        private const val SMS_ROLE = "android.app.role.SMS"
        private const val UNSET = "null"
        private const val MAX_DUMP = 3_000
    }
}
