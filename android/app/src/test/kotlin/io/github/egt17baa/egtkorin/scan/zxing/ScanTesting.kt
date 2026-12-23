// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
package io.github.egt17baa.egtkorin.scan.zxing

import android.Manifest
import android.app.Application
import android.content.Intent
import android.graphics.ImageFormat
import android.graphics.Rect
import android.hardware.camera2.CameraManager
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.oned.Code128Writer
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.journeyapps.barcodescanner.CaptureManager
import com.journeyapps.barcodescanner.Decoder
import com.journeyapps.barcodescanner.SourceData
import org.robolectric.Robolectric
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.shadows.ShadowCameraCharacteristics

/** Test helpers for the live capture (Plan 5c Task 21b): the activity's setup, codes made by ZXing, NV21 frames. */
internal object ScanTesting {
    const val WIDTH = 1280
    const val HEIGHT = 960
    private const val LIGHT: Byte = 235.toByte()
    private const val DARK: Byte = 20

    val app: Application get() = RuntimeEnvironment.getApplication()

    fun grantCamera() = shadowOf(app).grantPermissions(Manifest.permission.CAMERA)

    fun addCamera() {
        val manager = app.getSystemService(CameraManager::class.java)
        if ("0" !in manager.cameraIdList) {
            shadowOf(manager).addCamera("0", ShadowCameraCharacteristics.newCameraCharacteristics())
        }
    }

    /** The capture created (not resumed: resuming opens the camera, which the emulator rows check). */
    fun created(
        intent: Intent =
            Intent(app, ScanCaptureActivity::class.java),
    ): ActivityController<ScanCaptureActivity> =
        Robolectric
            .buildActivity(ScanCaptureActivity::class.java, intent)
            .create()

    /** [text] as a QR code made by ZXing itself, with its 4-module quiet zone. */
    fun qr(text: String): BitMatrix =
        QRCodeWriter().encode(
            text,
            BarcodeFormat.QR_CODE,
            0,
            0,
            mapOf(
                EncodeHintType.CHARACTER_SET to "UTF-8",
                EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
                EncodeHintType.MARGIN to 4,
            ),
        )

    fun code128(text: String): BitMatrix = Code128Writer().encode(text, BarcodeFormat.CODE_128, 0, 0)

    /**
     * An NV21 camera frame of [WIDTH] x [HEIGHT]: [code] drawn at [left], centred vertically, with [scale] pixels a
     * module and [rowScale] pixels a row (a 1D code is one row high), on a light background (dark when [inverted]).
     */
    fun frame(
        code: BitMatrix,
        scale: Int,
        left: Int = (WIDTH - code.width * scale) / 2,
        inverted: Boolean = false,
        rowScale: Int = scale,
    ): ByteArray {
        val top = (HEIGHT - code.height * rowScale) / 2
        val light = if (inverted) DARK else LIGHT
        val dark = if (inverted) LIGHT else DARK
        val data = ByteArray(WIDTH * HEIGHT * 3 / 2) { if (it < WIDTH * HEIGHT) light else 128.toByte() }
        for (y in 0 until code.height * rowScale) {
            for (x in 0 until code.width * scale) {
                val px = left + x
                val py = top + y
                if (px in 0 until WIDTH && py in 0 until HEIGHT && code.get(x / scale, y / rowScale)) {
                    data[py * WIDTH + px] = dark
                }
            }
        }
        return data
    }

    /**
     * The library's default framing rect for a preview that fills the screen (CameraPreview.calculateFramingRect,
     * no framing size set, margin [marginFraction]): what the decoder thread crops every frame to.
     */
    fun defaultFrame(marginFraction: Double): Rect {
        val r = Rect(0, 0, WIDTH, HEIGHT)
        val margin = minOf(r.width() * marginFraction, r.height() * marginFraction).toInt()
        r.inset(margin, margin)
        if (r.height() > r.width()) r.inset(0, (r.height() - r.width()) / 2)
        return r
    }

    /**
     * What the decoder thread does with consecutive frames (DecoderThread.decode): the frame cropped to [crop], given
     * to the same [decoder]. Two frames, because a mixed decoder reads one frame inverted and the next as is.
     */
    fun readFrames(
        decoder: Decoder,
        frame: ByteArray,
        crop: Rect,
        frames: Int = 2,
    ): String? {
        repeat(frames) {
            val source = SourceData(frame, WIDTH, HEIGHT, ImageFormat.NV21, 0).apply { cropRect = crop }.createSource()
            decoder.decode(source)?.let { return it.text }
        }
        return null
    }

    /** A private field of the library's [CaptureManager] (pinned 4.3.0), read to check what the activity set. */
    fun <T> managerField(
        manager: CaptureManager,
        name: String,
    ): T {
        val field = CaptureManager::class.java.getDeclaredField(name).apply { isAccessible = true }
        @Suppress("UNCHECKED_CAST")
        return field.get(manager) as T
    }

    /** Sets a private field of the library's [CaptureManager] (a flag the activity never sets, Task 21b review M-2). */
    fun setManagerField(
        manager: CaptureManager,
        name: String,
        value: Any,
    ) {
        CaptureManager::class.java
            .getDeclaredField(name)
            .apply { isAccessible = true }
            .set(manager, value)
    }

    /** The orientation the manager locked (-1 until `lockOrientation`), which it also asked of the activity. */
    fun lockedOrientation(manager: CaptureManager): Int = managerField(manager, "orientationLock")
}
