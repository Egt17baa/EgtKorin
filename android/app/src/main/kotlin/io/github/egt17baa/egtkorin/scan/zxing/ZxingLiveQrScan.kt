// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.scan.zxing

import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.activity.result.contract.ActivityResultContract
import com.google.zxing.client.android.Intents
import io.github.egt17baa.egtkorin.scan.LiveQrResult
import io.github.egt17baa.egtkorin.scan.LiveQrScan
import io.github.egt17baa.egtkorin.scan.liveQrResultOf

/**
 * The live scan behind [LiveQrScan] (Plan 5c Task 21b, design A of decisions-7 §92.2): an explicit intent to
 * [ScanCaptureActivity] with no extras (the activity builds its own options and reads none), and a result read by
 * [liveQrResultOf] only. Neither the library's `ScanOptions` nor its `ScanContract`/`ScanIntentResult` is used.
 */
class ZxingLiveQrScan : LiveQrScan {
    override val contract: ActivityResultContract<Unit, LiveQrResult> = Contract

    private object Contract : ActivityResultContract<Unit, LiveQrResult>() {
        override fun createIntent(
            context: Context,
            input: Unit,
        ): Intent = Intent(context, ScanCaptureActivity::class.java)

        override fun parseResult(
            resultCode: Int,
            intent: Intent?,
        ): LiveQrResult = scanResultOf(resultCode, intent)
    }
}

/**
 * The capture's result, total: a missing intent with `RESULT_OK` is a camera error, and an extra that cannot be read
 * (of another type, or a bundle that does not unparcel) is one too, never a text. Only the text, the format name and
 * the library's missing-permission flag are read.
 */
@Suppress("TooGenericExceptionCaught") // a broken bundle is an error result, never a crash of the app
internal fun scanResultOf(
    resultCode: Int,
    intent: Intent?,
): LiveQrResult =
    try {
        liveQrResultOf(
            resultCode = resultCode,
            contents = intent?.getStringExtra(Intents.Scan.RESULT),
            formatName = intent?.getStringExtra(Intents.Scan.RESULT_FORMAT),
            missingPermission = intent?.getBooleanExtra(Intents.Scan.MISSING_CAMERA_PERMISSION, false) == true,
        )
    } catch (e: RuntimeException) {
        Log.w("ZxingLiveQrScan", "unreadable capture result: ${e.javaClass.name}")
        LiveQrResult.CameraError
    }
