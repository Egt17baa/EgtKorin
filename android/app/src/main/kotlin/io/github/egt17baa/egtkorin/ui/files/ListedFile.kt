// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import android.content.res.Resources
import androidx.compose.runtime.Composable
import io.github.egt17baa.egtkorin.R
import io.github.egt17baa.egtkorin.data.FileFinding
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.files.ByteNames
import io.github.egt17baa.egtkorin.files.PickedResult
import io.github.egt17baa.egtkorin.files.ProviderGate
import io.github.egt17baa.egtkorin.files.isListed
import io.github.egt17baa.egtkorin.files.sayListed
import io.github.egt17baa.egtkorin.files.stalkerwareMatched
import io.github.egt17baa.egtkorin.lists.Compared
import io.github.egt17baa.egtkorin.lists.HashSources
import io.github.egt17baa.egtkorin.lists.comparedWith
import io.github.egt17baa.egtkorin.lists.joinedSources
import io.github.egt17baa.egtkorin.ui.Formats
import io.github.egt17baa.egtkorin.ui.apps.SafetyDialog
import io.github.egt17baa.egtkorin.ui.apps.SafetyWords
import io.github.egt17baa.egtkorin.ui.apps.safetyText

/** What the cards of a file, stored or picked, say of its comparison with the stalkerware list. */
object ListedFile {
    /**
     * What the list says of the file, in one line however many hashes of it are there: the names inside it that are
     * known, the [sources] only if the list installed now is the one that said it ([HashSources.forMatchAt]), and that
     * list's date, [stamp]. Null when nothing in [findings] is of that list.
     */
    fun line(
        res: Resources,
        findings: List<FileFinding>,
        stamp: Long?,
        sources: HashSources,
    ): String? {
        val listed = findings.filter(::isListed).ifEmpty { return null }
        val names = sources.forMatchAt(stamp)
        val inside = listed.mapNotNull { it.path }.map(FileTexts::shownName).distinct()
        return listOfNotNull(
            res.getString(R.string.files_finding_stalkerware_list_match),
            names.takeIf { it.isNotEmpty() }?.let {
                res.getString(R.string.files_listed_source, joinedSources(res, it))
            },
            stamp?.let { res.getString(R.string.files_listed_date, Formats.date(it)) },
            res.getString(R.string.files_listed_may_be_wrong),
            inside.takeIf { it.isNotEmpty() }?.joinToString(", ", "(", ")"),
        ).joinToString(" ")
    }

    /** What a stored [row] says now of that list, with [installed] as the list of now ([comparedWith]). */
    fun compared(
        row: FileScanResultEntity,
        installed: HashSources,
        nowMs: Long,
    ): Compared = comparedWith(row.stalkerwareMatched(), row.stalkerwareListAtUnix, installed.listAt, nowMs)

    /** The same of a picked file. A copy that nothing proves whole may lack what the list would know. */
    fun compared(
        result: PickedResult,
        installed: HashSources,
        nowMs: Long,
    ): Compared {
        val decision = result.decision
        val answer = result.scan?.stalkerware
        val whole = answer?.whole == true && ProviderGate.SIZE_UNCONFIRMED !in decision?.issues.orEmpty()
        val matched = if (decision?.findings.orEmpty().sayListed()) true else false.takeIf { whole }
        return comparedWith(matched, answer?.stamp, installed.listAt, nowMs)
    }

    /** Whether the file installs apps: it was read as one, or its [name] says so. */
    fun installsApps(
        name: String,
        readAsApk: Boolean,
    ): Boolean {
        val shown = ByteNames.shown(name.substringAfterLast('/'))
        return readAsApk || INSTALLERS.any { shown.endsWith(it, ignoreCase = true) }
    }

    /**
     * What is said under the verdict, whatever it is: that a file of the list was not moved, while it is [inPlace] and
     * is not known malware (that one has its own rule); or that an [installer] was not compared. Null: nothing.
     */
    fun note(
        compared: Compared,
        installer: Boolean,
        inPlace: Boolean,
    ): Int? =
        when {
            compared == Compared.MATCH -> R.string.files_listed_not_moved.takeIf { inPlace }
            compared == Compared.NOT_COMPARED -> R.string.files_not_compared_spy_apps.takeIf { installer }
            else -> null
        }

    private val INSTALLERS = listOf(".apk", ".apks", ".xapk", ".apkm")
}

/** A step that takes a file of the stalkerware list from where whoever left it may look for it. */
enum class FileStep(
    val confirm: Int,
) {
    MOVE(R.string.files_safety_move),
    DELETE(R.string.files_safety_delete),
}

/** The warning before [step], every time, with the words for a file. Only its own button goes on ([goOn]). */
@Composable
internal fun FileSafetyWarning(
    step: FileStep,
    onClose: () -> Unit,
    onContacts: () -> Unit,
    goOn: () -> Unit,
) = SafetyDialog(
    SafetyWords(R.string.apps_safety_title_settings, FILE_TEXT, R.string.files_safety_keep, step.confirm),
    onClose = onClose,
    onContacts = {
        onClose()
        onContacts()
    },
    goOn = {
        onClose()
        goOn()
    },
)

private val FILE_TEXT =
    safetyText(
        first = listOf(R.string.files_safety_first),
        notice = R.string.files_safety_notice,
        evidence = R.string.files_safety_evidence,
        otherWays = R.string.files_safety_other_ways,
    )
