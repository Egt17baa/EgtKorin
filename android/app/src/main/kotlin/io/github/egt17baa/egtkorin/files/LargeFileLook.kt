// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.update

/** Why the phone cannot go on with a large file now. */
enum class LargeStop {
    UNPLUGGED,
    HOT,
    SAVER,

    /** It cannot be told how the phone is. */
    UNKNOWN,
}

/** Why «Mirar ahora» left a file before its end: the person, [LargeStop], or [OTHER], which has no reason to say. */
enum class LookEnd {
    CANCELLED,
    UNPLUGGED,
    HOT,
    SAVER,
    OTHER,
    ;

    internal companion object {
        fun of(stop: LargeStop?): LookEnd =
            when (stop) {
                LargeStop.UNPLUGGED -> UNPLUGGED
                LargeStop.HOT -> HOT
                LargeStop.SAVER -> SAVER
                LargeStop.UNKNOWN, null -> OTHER
            }
    }
}

/**
 * The «Mirar ahora» of the file at [path] (of one not stored, the name that its screen gave it): [examined] files
 * inside so far; [end]: left before its end, and why.
 */
data class LargeLook(
    val path: String,
    val examined: Int = 0,
    val end: LookEnd? = null,
) {
    val running: Boolean get() = end == null
}

/** Reads one file to its end while the phone can go on, and tells how many inside it has read; false: it was left. */
typealias LargeRead = suspend (allowed: () -> Boolean, examined: (Int) -> Unit) -> Boolean

/** «Mirar ahora» as the screens have it: [start], of the stored file at a path; [read], of any other, by its name. */
class LargeLooks(
    val state: Flow<LargeLook?> = flowOf(null),
    val start: (path: String) -> Unit = {},
    val cancel: () -> Unit = {},
    val read: (name: String, LargeRead) -> Unit = { _, _ -> },
)

/**
 * «Mirar ahora»: the large file that the person asks for is read inside at once, before any other, without waiting for
 * the charger ([LargeFileLane.look]). One at a time: another one asked for takes its place. It is left if the phone is
 * hot or saves battery, or if it was charging when it began and is not any more: by then nobody may be looking. What
 * it has read stays, and the lane goes on from there in its turn.
 *
 * Only in memory: with the process gone, nobody waits for it.
 */
class LargeFileLook(
    private val power: (beganCharging: Boolean) -> LargeStop?,
    private val charging: () -> Boolean,
) {
    private val mutableState = MutableStateFlow<LargeLook?>(null)

    /** Another one for each time that it is asked: what an earlier one ends in says nothing of it. */
    private var turn = Any()
    private var read: LargeRead? = null

    /** The last one asked for; null: none, or it reached its end, which its result says. */
    val state: StateFlow<LargeLook?> = mutableState.asStateFlow()

    /** How many files inside it has gone through. */
    val examined: Flow<Int> = state.mapNotNull { it?.examined }

    fun ask(
        path: String,
        read: LargeRead,
    ) = synchronized(this) {
        turn = Any()
        this.read = read
        mutableState.value = LargeLook(path)
    }

    /** The person does not want it any more. */
    fun cancel() = synchronized(this) { mutableState.update { it?.copy(end = LookEnd.CANCELLED) } }

    /** The one that ended without a reason was ended by the person, on its notification. */
    fun cancelled() = synchronized(this) { mutableState.update { it?.cancelledIfOther() } }

    private fun LargeLook.cancelledIfOther() = if (end == LookEnd.OTHER) copy(end = LookEnd.CANCELLED) else this

    /** Reads what was asked for, to its end or until it has to be left. Nothing if nothing is asked for. */
    suspend fun run() {
        val mine: Any
        val reading: LargeRead
        synchronized(this) {
            mine = turn
            reading = read?.takeIf { state.value?.running == true } ?: return
            read = null
        }
        val beganCharging = charging()
        var stop: LargeStop? = null
        val allowed = { power(beganCharging).also { stop = it } == null }
        var end: LookEnd? = LookEnd.OTHER
        try {
            val done = reading(allowed) { n -> of(mine) { it.copy(examined = n) } }
            end = if (done) null else LookEnd.of(stop)
        } finally {
            of(mine) { look -> end?.let { look.copy(end = it) } }
        }
    }

    /** [change] of the one asked at [mine], if it is the one of now and nobody has ended it. */
    private fun of(
        mine: Any,
        change: (LargeLook) -> LargeLook?,
    ) = synchronized(this) { mutableState.update { if (turn === mine && it?.running == true) change(it) else it } }
}
