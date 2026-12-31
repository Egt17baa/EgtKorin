// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.ui.files

import io.github.egt17baa.egtkorin.files.unknownWhileFailing
import io.github.egt17baa.egtkorin.lists.HashSources
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine

/** What the stalkerware [list] installed now (null: not known) says of the hashes it was asked for, [known]. */
internal data class ListWord(
    val list: HashSources? = null,
    val known: Map<String, Boolean> = emptyMap(),
) {
    /** Whether [sha256] is in it, or in none if there is no list; null while that is not known. */
    fun of(sha256: String): Boolean? = if (list != null && list.listAt == null) false else known[sha256]
}

/**
 * The hashes of the held files against the stalkerware list, only while the quarantine is followed: a file may have
 * come in before the list that knows it. It is for the warning before deleting one; nothing is stored, moved or
 * alerted. Only a file's own hash is compared: its row does not keep those of its entries.
 */
internal class HeldInList(
    private val sources: QuarantineSources,
    private val log: (String, Throwable?) -> Unit,
) {
    private val said = MutableStateFlow(ListWord())
    val word: StateFlow<ListWord> = said.asStateFlow()

    /**
     * Compares [hashes] each time they change, a list is installed or the screen is [opened] again: in one question,
     * and only those that the list of now has not answered for. Without an answer they stay as not known, until the
     * next of those times.
     */
    suspend fun follow(
        hashes: Flow<Set<String>>,
        opened: Flow<Int>,
    ) {
        val lists = sources.stalkerware.unknownWhileFailing(log, "stalkerware list")
        combine(lists, hashes, opened) { list, held, _ -> list to held }
            .collectLatest { (list, held) -> compare(list, held) }
    }

    private suspend fun compare(
        list: HashSources?,
        held: Set<String>,
    ) {
        // What another list said does not stand for this one.
        val before =
            said.value
                .takeIf { it.list?.listAt == list?.listAt }
                ?.known
                .orEmpty()
        said.value = ListWord(list, before)
        val at = list?.listAt ?: return
        val missing = held.filter { it !in before && SHA256_HEX.matches(it) }
        val answer = if (missing.isEmpty()) null else known(missing, at)
        if (answer != null) said.value = ListWord(list, before + missing.zip(answer))
    }

    /** Whether each of [hashes] is in the list of [at]; null: no answer, or that of another list. */
    @Suppress("TooGenericExceptionCaught") // Any failure is «not compared».
    private suspend fun known(
        hashes: List<String>,
        at: Long,
    ): List<Boolean>? =
        try {
            sources
                .stalkerwareMatch(hashes)
                ?.takeIf { it.listAt == at }
                ?.known
                ?.takeIf { it.size == hashes.size }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            log("quarantine: not compared with the second list", e)
            null
        } finally {
            sources.releaseStalkerware()
        }

    private companion object {
        val SHA256_HEX = Regex("[0-9a-f]{64}")
    }
}
