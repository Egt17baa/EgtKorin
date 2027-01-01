// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.apps

import io.github.egt17baa.egtkorin.data.AppScanResultEntity
import io.github.egt17baa.egtkorin.lists.takesNoMarkBack
import io.github.egt17baa.egtkorin.safeLog
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.security.SecureRandom

/** Comparisons in a row that the engine did not answer: the rest of the call compares nothing more. */
private const val FAILURES_TO_STOP = 3

/** Android itself: its name has no dot, so it has no value with its certificate and no list has one for it. */
private const val ANDROID = "android"

/**
 * One call's comparison of app rows with the stalkerware list, from what is stored: no APK is read. [pairValues] reads
 * the pair values of an installed package that a row does not have.
 *
 * A row is compared at most once in a call, and a list that cannot be opened is not loaded again for every app.
 */
internal class StalkerwareRows(
    private val matcher: StalkerwareMatcher?,
    private val pairValues: (String) -> List<String>?,
) {
    /** The date of the list installed when the call began; null: none, and nothing is compared. */
    private val listAt: Long? by lazy { matcher?.installedAt() }
    private val tried = mutableSetOf<String>()
    private var failures = 0

    /** [row] was not compared with the list of now, and it can still be tried in this call. */
    fun waits(row: AppScanResultEntity): Boolean =
        listAt != null && failures < FAILURES_TO_STOP && row.packageName !in tried && !isOfNow(row)

    private fun isOfNow(row: AppScanResultEntity) = row.stalkerwareMatch != null && row.stalkerwareListAtUnix == listAt

    /**
     * [row], about to be stored, with its comparison. One of its files in the list is enough; if none is, its package
     * together with one of its certificates. That it is not in the list is only said once every file and the signers
     * were looked up ([isWhole]). Short of that, a match that [previous], the row of the same app, had stays, with its
     * own date unless it was of other files ([keepingMatch]): neither a failure, nor a list that is gone, nor one older
     * than the match's takes back bad news.
     */
    @Suppress("ReturnCount") // One early exit for each way of not being compared.
    suspend fun compared(
        previous: AppScanResultEntity?,
        row: AppScanResultEntity,
    ): AppScanResultEntity {
        val kept = row.keepingMatch(previous)
        if (!waits(row)) return kept
        tried += row.packageName
        val pairs = kept.pairValues ?: readPairValues(row.packageName)
        val known = kept.copy(pairValues = pairs)
        val hashes = known.files.mapNotNull { it.sha256 }.filter(::isSha256)
        val values = pairs.orEmpty().filter(::isSha256)
        val asked = hashes + values
        if (asked.isEmpty()) return known
        val answer = matcher?.match(asked)
        failures = if (answer == null) failures + 1 else 0
        if (answer == null) return known
        val match =
            when {
                answer.known.take(hashes.size).any { it } -> StalkerwareMatch.FILE
                answer.known.drop(hashes.size).any { it } -> StalkerwareMatch.PAIR
                isWhole(known, hashes, values) -> StalkerwareMatch.NONE
                else -> return known
            }
        val older = isListed(kept) && takesNoMarkBack(answer.listAt, kept.stalkerwareListAtUnix)
        if (match == StalkerwareMatch.NONE && older) return known
        return known.copy(stalkerwareMatch = match, stalkerwareListAtUnix = answer.listAt)
    }

    /** Compares those of [rows] that wait ([waits]), and has each that changed stored ([store]): how many did. */
    suspend fun compareAll(
        rows: List<AppScanResultEntity>,
        store: suspend (was: AppScanResultEntity, now: AppScanResultEntity) -> Unit,
    ): Int {
        var changed = 0
        // The alerts go out in no known order, as in a full pass.
        for (row in rows.filter(::waits).shuffled(SecureRandom())) {
            currentCoroutineContext().ensureActive()
            val now = compared(row, row)
            if (now == row) continue
            changed++
            store(row, now)
        }
        return changed
    }

    /**
     * Every file and every certificate of [row] was looked up, and there is at least one of each. Of [ANDROID], its
     * files: it has no other value to look up.
     */
    private fun isWhole(
        row: AppScanResultEntity,
        hashes: List<String>,
        values: List<String>,
    ): Boolean =
        hashes.isNotEmpty() && hashes.size == row.files.size &&
            (row.packageName == ANDROID || (values.isNotEmpty() && values.size == row.pairValues?.size))

    private fun isSha256(hex: String): Boolean = decodeSha256(hex) != null

    @Suppress("TooGenericExceptionCaught") // Signers that cannot be read are not known; cancellation is rethrown.
    private fun readPairValues(packageName: String): List<String>? =
        try {
            pairValues(packageName)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            safeLog("app scan: signers unreadable", e)
            null
        }
}
