// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.scan.zxing

import android.app.Activity
import android.content.Intent
import androidx.annotation.VisibleForTesting
import com.google.zxing.ResultMetadataType
import com.google.zxing.client.android.Intents
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.CaptureManager
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import io.github.egt17baa.egtkorin.scan.LIVE_QR_RESULT_CAMERA_ERROR

/**
 * The library's [CaptureManager] with its two exits replaced (Plan 5c Task 21b):
 * - [returnResult] returns only the code's text and its format name. The library's version also puts the raw bytes,
 *   the byte segments and the metadata, and, if asked, writes the frame to a JPEG in the cache first
 *   (`getBarcodeImagePath`): that path is never reached from here, whatever flags were set. A code that is one part of
 *   several returns nothing.
 * - [displayFrameworkBugMessageAndExit] keeps the library's guard and then ends with
 *   [ScanCaptureActivity.RESULT_CAMERA_ERROR] instead of the library's dialog (its title, text and button are the
 *   library's own strings, in 33 languages; counsel's texts allow none of them on screen).
 * Everything else (opening the camera in `onResume`, releasing it in `onPause`, the orientation lock, the inactivity
 * timer) is the library's.
 */
class ScanCaptureManager(
    private val host: Activity,
    view: DecoratedBarcodeView,
) : CaptureManager(host, view) {
    // The library's guard reads two private fields; these follow the same two events.
    private var destroyed = false
    private var closing = false

    @VisibleForTesting(otherwise = VisibleForTesting.PROTECTED)
    public override fun returnResult(rawResult: BarcodeResult) {
        // One symbol of a content split over several (structured append): a part is never handed over as the whole.
        val metadata = rawResult.resultMetadata.orEmpty()
        if (PART_KEYS.any(metadata::containsKey)) {
            host.setResult(Activity.RESULT_CANCELED)
            closeAndFinish()
            return
        }
        val intent =
            Intent()
                .putExtra(Intents.Scan.RESULT, rawResult.text)
                .putExtra(Intents.Scan.RESULT_FORMAT, rawResult.barcodeFormat.toString())
        host.setResult(Activity.RESULT_OK, intent)
        closeAndFinish()
    }

    @VisibleForTesting(otherwise = VisibleForTesting.PROTECTED)
    public override fun displayFrameworkBugMessageAndExit(message: String?) {
        if (host.isFinishing || destroyed || closing) return
        host.setResult(LIVE_QR_RESULT_CAMERA_ERROR)
        host.finish()
    }

    override fun closeAndFinish() {
        closing = true
        super.closeAndFinish()
    }

    override fun onDestroy() {
        destroyed = true
        super.onDestroy()
    }

    private companion object {
        val PART_KEYS =
            listOf(ResultMetadataType.STRUCTURED_APPEND_SEQUENCE, ResultMetadataType.STRUCTURED_APPEND_PARITY)
    }
}
