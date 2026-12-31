// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.help

import android.content.res.Resources
import io.github.egt17baa.egtkorin.R

/** The texts of [ContactsScreen] in the language of [res]; the foot keeps the place of its date. */
fun contactWords(res: Resources): ContactWords {
    val texts = ContactLine.entries.associateWith { res.getString(textOf(it)) }
    return ContactWords(texts)
}

@Suppress("CyclomaticComplexMethod") // One text per line, and no `else`.
private fun textOf(line: ContactLine): Int =
    when (line) {
        ContactLine.TITLE -> R.string.contacts_title
        ContactLine.EMERGENCY -> R.string.contacts_emergency
        ContactLine.VIOLENCE -> R.string.contacts_violence
        ContactLine.VIOLENCE_TEXT_PHONE -> R.string.contacts_violence_text_phone
        ContactLine.VIOLENCE_WHATSAPP -> R.string.contacts_violence_whatsapp
        ContactLine.VIOLENCE_WRITTEN -> R.string.contacts_violence_written
        ContactLine.POLICE -> R.string.contacts_police
        ContactLine.CYBERSECURITY -> R.string.contacts_cybersecurity
        ContactLine.MINORS -> R.string.contacts_minors
        ContactLine.NOT_VIOLENCE -> R.string.contacts_not_violence
        ContactLine.MORE -> R.string.contacts_more
        ContactLine.MINORS_FAMILIES -> R.string.contacts_minors_families
        ContactLine.VICTIMS_SERVICE -> R.string.contacts_victims_service
        ContactLine.FOOTER -> R.string.contacts_footer
        ContactLine.LEAVE -> R.string.action_leave_now
    }
