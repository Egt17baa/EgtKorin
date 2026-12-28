// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.help

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import io.github.egt17baa.egtkorin.ui.Discreet
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.Leavable
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

/**
 * The day on which every number was last checked on the official page of its service. It changes only when all of them
 * have been checked again.
 */
val CONTACTS_CHECKED: LocalDate = LocalDate.of(2026, 12, 27)

/** Every text of the contacts screen, in its order. The numbers and services are those of Spain. */
enum class ContactLine {
    TITLE,
    EMERGENCY,

    /** 016: by phone, by text telephone, by WhatsApp, and by email and chat. */
    VIOLENCE,
    VIOLENCE_TEXT_PHONE,
    VIOLENCE_WHATSAPP,
    VIOLENCE_WRITTEN,
    POLICE,
    CYBERSECURITY,
    MINORS,

    /** For whoever 016 does not serve. */
    NOT_VIOLENCE,

    /** The heading of the two that follow. */
    MORE,
    MINORS_FAMILIES,
    VICTIMS_SERVICE,

    /** Of which country the numbers are and when they were checked (`%1$s`), and what stays on the phone. */
    FOOTER,

    /** The button that leaves EgtKorin. */
    LEAVE,
}

/** The [texts] of the screen in the language of the person. None may be missing, nor the place of the date. */
class ContactWords(
    val texts: Map<ContactLine, String>,
) {
    init {
        require(texts.keys.containsAll(ContactLine.entries)) { "a text of the contacts is missing" }
        require(DATE_PLACE in texts.getValue(ContactLine.FOOTER)) { "the place of the date is missing" }
    }
}

/**
 * Who to call. It only informs: a number is not a link nor a button, so that nobody calls by mistake, and that it was
 * opened is neither stored nor logged.
 */
@Composable
fun ContactsScreen(
    words: ContactWords,
    onBack: () -> Unit,
) {
    val texts = words.texts
    Discreet {
        Leavable(texts.getValue(ContactLine.LEAVE)) {
            SubScreen(texts.getValue(ContactLine.TITLE), onBack) {
                CARDS.forEach { lines ->
                    item { GlassCard { lines.forEach { Line(it, texts.getValue(it)) } } }
                }
                item {
                    Text(
                        texts.getValue(ContactLine.FOOTER).replace(DATE_PLACE, checkedOn()),
                        color = LocalAuroraColors.current.onBase,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
        }
    }
}

/** What goes together on a card, in the order of [ContactLine]. */
private val CARDS =
    listOf(
        listOf(ContactLine.EMERGENCY),
        listOf(
            ContactLine.VIOLENCE,
            ContactLine.VIOLENCE_TEXT_PHONE,
            ContactLine.VIOLENCE_WHATSAPP,
            ContactLine.VIOLENCE_WRITTEN,
        ),
        listOf(ContactLine.POLICE),
        listOf(ContactLine.CYBERSECURITY),
        listOf(ContactLine.MINORS),
        listOf(ContactLine.NOT_VIOLENCE),
        listOf(ContactLine.MORE, ContactLine.MINORS_FAMILIES, ContactLine.VICTIMS_SERVICE),
    )

@Composable
private fun Line(
    line: ContactLine,
    text: String,
) {
    val type = MaterialTheme.typography
    Text(
        text,
        color = LocalAuroraColors.current.onGlass(GlassLevel.Subtle),
        style = if (line == ContactLine.EMERGENCY || line == ContactLine.MORE) type.titleMedium else type.bodyMedium,
        modifier = if (line == ContactLine.MORE) Modifier.semantics { heading() } else Modifier,
    )
}

/** In the phone's language; a day, so the same in every time zone. */
private fun checkedOn(): String =
    DateTimeFormatter
        .ofLocalizedDate(FormatStyle.MEDIUM)
        .withLocale(Locale.getDefault())
        .format(CONTACTS_CHECKED)

private const val DATE_PLACE = "%1\$s"
