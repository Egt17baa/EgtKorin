// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.lists

import java.time.Instant

data class ListSource(
    val name: String,
    val url: String,
    val license: String,
)

data class ListInfo(
    val id: String,
    val kind: String,
    val file: String,
    val sha256: String,
    val size: Long,
    val sources: List<ListSource>,
)

/** Outcome of checking the snapshot bundled in the APK. */
sealed interface SnapshotState {
    /** Signature and every list file checked out. */
    data class Verified(
        val generatedAt: Instant,
        val lists: List<ListInfo>,
        /** The known kinds the channel withheld in that publication (FP-3, FP-7). */
        val withheld: Set<String> = emptySet(),
        /** The kinds of [lists] that came out with considerably less than usual ([SignedManifest.incomplete]). */
        val incomplete: Set<String> = emptySet(),
        /** The kinds of [lists] that are of an earlier publication, with its date ([SignedManifest.carried]). */
        val carried: Map<String, Long> = emptyMap(),
    ) : SnapshotState

    /** The snapshot is missing, malformed or fails verification. */
    data class Invalid(
        val reason: String,
    ) : SnapshotState

    /**
     * The check could not run now: the engine failed for a reason that is not a verdict on the snapshot (storage,
     * memory, a bad argument, a panic; `KorinErrorKind.judgesInput` is false). It says nothing about the snapshot.
     */
    data class Unchecked(
        val reason: String,
    ) : SnapshotState

    /** The native engine could not be loaded, so nothing can be verified. */
    data object EngineUnavailable : SnapshotState
}
