// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.scan

import android.app.Activity
import androidx.activity.result.contract.ActivityResultContract

/**
 * The narrow door to the live camera QR scan (Plan 5c Task 21b, director decisions-7 §87): the rest of the app knows
 * only this file. The capture runs in its own `:scan` process, behind `scan/zxing/`, the only package that may import
 * the camera library; what comes back here is one of these results, and a [Text] is untrusted input for the checker,
 * like a pasted text. No image, no raw bytes, no other field crosses.
 */
sealed interface LiveQrResult {
    /** The code's text, at most [LIVE_QR_MAX_BYTES] in UTF-8; untrusted. */
    data class Text(
        val payload: String,
    ) : LiveQrResult

    /** The person left the capture screen without a code, or the code read had no text (nothing to check). */
    data object Cancelled : LiveQrResult

    /** The camera permission is not granted (the capture never asks for it). */
    data object NoPermission : LiveQrResult

    /** The phone has no camera at all. */
    data object NoCamera : LiveQrResult

    /** The camera could not be opened or failed, or the capture returned something that is not a QR text. */
    data object CameraError : LiveQrResult

    /** A code over [LIVE_QR_MAX_BYTES]: never a shortened text (decision (s)). */
    data object TooLarge : LiveQrResult
}

/** The image path's limit (Task 21), applied again to the camera's text. */
const val LIVE_QR_MAX_BYTES = 4_096

/** The capture activity's own result codes, besides `RESULT_OK` and `RESULT_CANCELED`. */
const val LIVE_QR_RESULT_NO_PERMISSION = Activity.RESULT_FIRST_USER + 1
const val LIVE_QR_RESULT_NO_CAMERA = Activity.RESULT_FIRST_USER + 2
const val LIVE_QR_RESULT_CAMERA_ERROR = Activity.RESULT_FIRST_USER + 3

/** The only format the capture reads; any other name in a result is an error, never a text. */
const val LIVE_QR_FORMAT = "QR_CODE"

/** Starts the capture and reads its result; the app creates the one implementation, `scan.zxing.ZxingLiveQrScan`. */
interface LiveQrScan {
    val contract: ActivityResultContract<Unit, LiveQrResult>
}

/**
 * The one result for what the capture returned: a pure function of the result code, the code's text, its format name
 * and whether the library reported a missing permission. Total: every input maps to exactly one result, and only a
 * [LiveQrResult.Text] carries text. A path to an image of the code is never an input (it is ignored wherever it is).
 */
fun liveQrResultOf(
    resultCode: Int,
    contents: String?,
    formatName: String?,
    missingPermission: Boolean,
): LiveQrResult =
    when {
        resultCode == LIVE_QR_RESULT_NO_PERMISSION || missingPermission -> LiveQrResult.NoPermission
        resultCode == LIVE_QR_RESULT_NO_CAMERA -> LiveQrResult.NoCamera
        resultCode == LIVE_QR_RESULT_CAMERA_ERROR -> LiveQrResult.CameraError
        resultCode == Activity.RESULT_OK -> readResult(contents, formatName)
        else -> LiveQrResult.Cancelled
    }

private fun readResult(
    contents: String?,
    formatName: String?,
): LiveQrResult =
    when {
        contents == null || formatName != LIVE_QR_FORMAT -> LiveQrResult.CameraError

        // The camera did open, so not a camera error; and an empty text has nothing to check, so no verdict either:
        // «nothing read» (review M-1). (The image path's decoder counts an empty text as unreadable.)
        contents.isEmpty() -> LiveQrResult.Cancelled

        contents.toByteArray(Charsets.UTF_8).size > LIVE_QR_MAX_BYTES -> LiveQrResult.TooLarge

        else -> LiveQrResult.Text(contents)
    }
