// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.files

import android.content.Context
import android.content.Intent
import android.net.Uri
import io.github.egt17baa.egtkorin.data.FileScanResultEntity
import io.github.egt17baa.egtkorin.data.FileStatus
import io.github.egt17baa.egtkorin.data.FileVerdict
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** Task 17 [S21]: «Mover a cuarentena» from a risk alert reaches the queue only for that stored risk. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FileActionReceiverTest {
    private val context: Context = RuntimeEnvironment.getApplication()
    private val results = FakeFileScanDao(Cutter())
    private val moves = mutableListOf<Pair<String, String>>()
    private val action =
        FileMoveAction(results) { path, sha ->
            moves += path to sha
            null
        }

    private fun row(
        path: String,
        verdict: FileVerdict,
        sha: String = SHA,
    ) = FileScanResultEntity(
        path = path,
        size = 10,
        mtimeMs = 20,
        sha256 = sha,
        verdict = verdict,
        status = FileStatus.COMPLETE,
        findings = emptyList(),
        issues = emptyList(),
        entries = 0,
        analyzerVersion = 7,
        hashesListAtUnix = 1,
        scannedAtMs = 1,
        moveFailure = null,
        alertedKind = null,
    )

    private fun moveIntent(
        path: String,
        sha: String = SHA,
    ): Intent = shadowOf(FileIntents.move(context, path, sha)).savedIntent

    private fun receive(intent: Intent) = runBlocking { FileIntents.moveRequestOf(intent)?.let { action.handle(it) } }

    @Test
    fun receiver_moves_only_a_stored_risk_with_the_same_hash() {
        runBlocking {
            results.upsert(row("$DOWNLOAD/risk.pdf", FileVerdict.RISK))
            results.upsert(row("$DOWNLOAD/changed.pdf", FileVerdict.RISK, sha = OTHER))
            results.upsert(row("$DOWNLOAD/nothing.pdf", FileVerdict.NO_MATCH))
            results.upsert(row("$DOWNLOAD/match.apk", FileVerdict.KNOWN_MALWARE))
        }

        receive(moveIntent("$DOWNLOAD/risk.pdf", SHA.uppercase()))
        receive(moveIntent("$DOWNLOAD/changed.pdf"))
        receive(moveIntent("$DOWNLOAD/nothing.pdf"))
        receive(moveIntent("$DOWNLOAD/match.apk"))
        receive(moveIntent("$DOWNLOAD/unknown.pdf"))

        assertEquals(listOf("$DOWNLOAD/risk.pdf" to SHA.uppercase()), moves)
    }

    @Test
    fun receiver_ignores_unknown_extras() {
        runBlocking { results.upsert(row("$DOWNLOAD/risk.pdf", FileVerdict.RISK)) }
        val good = moveIntent("$DOWNLOAD/risk.pdf")
        val forged =
            listOf(
                Intent(good).setAction("io.github.egt17baa.egtkorin.files.OTHER"),
                Intent(good).setAction(FileIntents.ACTION_QUARANTINE_DELETE),
                Intent(good).apply { removeExtra(FileIntents.EXTRA_PATH) },
                Intent(good).apply { removeExtra(FileIntents.EXTRA_SHA256) },
                Intent(good).putExtra(FileIntents.EXTRA_PATH, "%%% not base64"),
                Intent(good).putExtra(FileIntents.EXTRA_SHA256, "not-a-hash"),
                // A relative path, and a path whose data does not agree with it.
                moveIntent("Download/risk.pdf"),
                Intent(good).setData(Uri.parse("egtkorin-file:f:0000000000000000")),
                Intent(good).setData(null),
                Intent(FileIntents.ACTION_MOVE),
            )

        forged.forEach { assertNull(it.toString(), FileIntents.moveRequestOf(it)) }
        forged.forEach { receive(it) }
        assertTrue(moves.isEmpty())
        // The receiver itself returns at once for each of them (nothing reaches the app's graph).
        forged.forEach { FileActionReceiver().onReceive(context, it) }
        assertEquals(FileMoveRequest("$DOWNLOAD/risk.pdf", SHA), FileIntents.moveRequestOf(good))
    }

    private companion object {
        const val DOWNLOAD = "/storage/emulated/0/Download"
        val SHA = "a".repeat(64)
        val OTHER = "b".repeat(64)
    }
}
