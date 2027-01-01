// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.settings

import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.ui.GlassCard
import io.github.egt17baa.egtkorin.ui.MIN_TOUCH
import io.github.egt17baa.egtkorin.ui.NoticeCard
import io.github.egt17baa.egtkorin.ui.SubScreen
import io.github.egt17baa.egtkorin.ui.theme.GlassLevel
import io.github.egt17baa.egtkorin.ui.theme.LocalAuroraColors

/**
 * EgtKorin's Appropriate Legal Notices (GPLv3 sections 0 and 5(d); dictamen 2026-12-11-cambio-a-gpl-3.0-only, section
 * 5.2), in this order: the NOTICE header (copyright, no warranty, GPL-3.0-only, source code) with the version and the
 * source code of this build; the full GNU GPL v3; the rest of NOTICE (section 7 terms, third-party notices, data);
 * the licence of each bundled list (list-licences.json, Plan 5c Task 13); the Apache License 2.0 text, the licence
 * texts of bundled data (MPL-2.0, CC BY-SA 4.0, Unicode) and the third-party licence texts. All of it is selectable
 * and never summarised; the full texts open on demand.
 */
@Composable
fun LicensesScreen(
    state: LicensesState,
    modifier: Modifier = Modifier,
    actions: LicensesActions = LicensesActions(),
) {
    val text = LocalAuroraColors.current.onGlass(GlassLevel.Subtle)
    var open by rememberSaveable { mutableStateOf(listOf<String>()) }
    val toggle = { kind: LegalDocumentKind -> open = if (kind.name in open) open - kind.name else open + kind.name }
    val header = state.sections.firstOrNull()?.takeIf { it.title.isEmpty() }
    val rest = if (header == null) state.sections else state.sections.drop(1)
    val documents = state.documents.associateBy { it.kind }
    SubScreen(stringResource(R.string.licenses_title), actions.onBack, modifier) {
        item { Text(stringResource(R.string.licenses_intro), color = LocalAuroraColors.current.onBase) }
        if (state.failed) item { NoticeCard(stringResource(R.string.licenses_unreadable)) }
        header?.let { section(it, text) }
        item {
            GlassCard {
                SelectionContainer {
                    Text(
                        stringResource(R.string.licenses_version, state.version) + "\n" +
                            stringResource(R.string.licenses_source, state.sourceUrl),
                        color = text,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
        }
        documents[LegalDocumentKind.GPL]?.let { document(it, LegalDocumentKind.GPL.name in open, text, toggle) }
        rest.forEach { section(it, text) }
        if (!state.loading) item { ListLicencesCard(state.listLicences, state.releaseUrl, text) }
        LegalDocumentKind.entries.filter { it != LegalDocumentKind.GPL }.forEach { kind ->
            documents[kind]?.let { document(it, kind.name in open, text, toggle) }
        }
    }
}

/**
 * The licence of each list bundled in the APK, from list-licences.json, and where the source of a copyleft one is:
 * the release of this version or, in a build that is not a published one ([releaseUrl] null), the release of the
 * lists, which had it (fuentes de datos §10.8, I-4). Without a verified file it says so and where to look (never a
 * guess: it is legal information, not a security result).
 */
@Composable
private fun ListLicencesCard(
    licences: List<ListLicence>?,
    releaseUrl: String?,
    text: Color,
) {
    val published = releaseUrl != null
    val withSource = if (published) R.string.licenses_list_with_source else R.string.licenses_list_with_lists_source
    val unverified = if (published) R.string.licenses_lists_unverified else R.string.licenses_lists_unverified_elsewhere
    val lines =
        licences
            ?.map {
                stringResource(
                    if (it.hasSource) withSource else R.string.licenses_list,
                    listKindName(it.kind),
                    it.license,
                )
            } ?: listOf(stringResource(unverified))
    val release =
        if (licences != null && licences.none { it.hasSource }) {
            null
        } else if (releaseUrl != null) {
            stringResource(R.string.licenses_lists_release, releaseUrl)
        } else {
            stringResource(R.string.licenses_lists_current, LISTS_RELEASE_URL)
        }
    GlassCard {
        Text(
            stringResource(R.string.licenses_lists_title),
            color = text,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.semantics { heading() },
        )
        // The lines; once, under them, the note (counsel §18.2: the licence shown is the compiled list's, not each
        // source's data); then the link to the release (fuentes de datos §10.8, in this order).
        val note = licences?.let { stringResource(R.string.licenses_lists_note) }
        listOfNotNull(lines.joinToString("\n"), note, release).forEach {
            SelectionContainer {
                Text(it, color = text, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

/** The name of a list kind in the interface; a kind this version does not know keeps its own name. */
@Composable
private fun listKindName(kind: String): String =
    when (kind) {
        "ads" -> stringResource(R.string.licenses_kind_ads)
        "trackers" -> stringResource(R.string.licenses_kind_trackers)
        "phishing" -> stringResource(R.string.licenses_kind_phishing)
        "malware" -> stringResource(R.string.licenses_kind_malware)
        "hashes" -> stringResource(R.string.licenses_kind_hashes)
        "stalkerware" -> stringResource(R.string.licenses_kind_stalkerware)
        "shorteners" -> stringResource(R.string.licenses_kind_shorteners)
        "hosting" -> stringResource(R.string.licenses_kind_hosting)
        "psl" -> stringResource(R.string.licenses_kind_psl)
        else -> kind
    }

/** A section as one card, or (a long one, like the GPL) as consecutive cards of whole paragraphs, the title first. */
private fun LazyListScope.section(
    section: NoticeSection,
    text: Color,
) {
    paragraphChunks(section.body).forEachIndexed { i, chunk ->
        item {
            GlassCard {
                if (i == 0 && section.title.isNotEmpty()) {
                    Text(
                        section.title,
                        color = text,
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.semantics { heading() },
                    )
                }
                SelectionContainer {
                    Text(chunk, color = text, style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
}

/**
 * [body] cut at blank lines into pieces of about [max] characters at most (a paragraph longer than that stays whole),
 * so a long licence is several list items instead of one huge text. Joined with blank lines they give back [body].
 */
internal fun paragraphChunks(
    body: String,
    max: Int = CHUNK_CHARS,
): List<String> {
    if (body.length <= max) return listOf(body)
    val chunks = mutableListOf<String>()
    val current = StringBuilder()
    for (paragraph in body.split("\n\n")) {
        if (current.isNotEmpty() && current.length + 2 + paragraph.length > max) {
            chunks += current.toString()
            current.clear()
        }
        if (current.isNotEmpty()) current.append("\n\n")
        current.append(paragraph)
    }
    chunks += current.toString()
    return chunks
}

private const val CHUNK_CHARS = 4000

/** A full licence text: a heading with a button that shows or hides it; shown, each of its sections is a card. */
private fun LazyListScope.document(
    document: LegalDocument,
    expanded: Boolean,
    text: Color,
    toggle: (LegalDocumentKind) -> Unit,
) {
    item {
        GlassCard {
            Text(
                stringResource(document.kind.title()),
                color = text,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() },
            )
            when {
                document.sections == null -> {
                    Text(stringResource(R.string.licenses_document_unreadable), color = text)
                }

                else -> {
                    TextButton(
                        onClick = { toggle(document.kind) },
                        modifier = Modifier.heightIn(min = MIN_TOUCH).testTag("licenses_toggle_${document.kind.name}"),
                    ) {
                        Text(stringResource(if (expanded) R.string.licenses_hide else R.string.licenses_show))
                    }
                }
            }
        }
    }
    if (expanded) document.sections?.forEach { section(it, text) }
}

private fun LegalDocumentKind.title(): Int =
    when (this) {
        LegalDocumentKind.GPL -> R.string.licenses_gpl_open
        LegalDocumentKind.APACHE -> R.string.licenses_apache_title
        LegalDocumentKind.MPL -> R.string.licenses_mpl_title
        LegalDocumentKind.CC_BY_SA -> R.string.licenses_cc_by_sa_title
        LegalDocumentKind.UNICODE -> R.string.licenses_unicode_title
        LegalDocumentKind.RUST -> R.string.licenses_rust_title
        LegalDocumentKind.ANDROID -> R.string.licenses_android_title
    }

/** The licences screen over its view model. */
@Composable
fun LicensesRoute(
    vm: LicensesViewModel,
    back: () -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    LicensesScreen(state, actions = LicensesActions(back))
}
