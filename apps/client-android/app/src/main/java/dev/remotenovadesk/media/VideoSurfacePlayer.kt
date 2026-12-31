// SPDX-License-Identifier: Apache-2.0
package dev.remotenovadesk.media

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.view.Surface

/**
 * Low-latency hardware `MediaCodec` -> `SurfaceView` player for 120 Hz direct
 * HWComposer overlay scanout (zero Flutter/Texture extra compositor frame!).
 */
class VideoSurfacePlayer(
    private val mimeType: String,
    private val width: Int,
    private val height: Int,
    private val surface: Surface,
    private val targetFps: Float = 120f,
) {
    private var codec: MediaCodec? = null

    fun start() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            surface.setFrameRate(
                targetFps,
                Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE,
                Surface.CHANGE_FRAME_RATE_ONLY_IF_SEAMLESS,
            )
        }
        val format = MediaFormat.createVideoFormat(mimeType, width, height).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
            }
            // Vendor low-latency hints (safely ignored if unsupported)
            setInteger("vendor.qti-ext-dec-low-latency.enable", 1)
            setInteger("vendor.rtc-ext-dec-low-latency.enable", 1)
        }
        codec = MediaCodec.createDecoderByType(mimeType).apply {
            configure(format, surface, null, 0)
            start()
        }
    }

    fun stop() {
        codec?.run {
            stop()
            release()
        }
        codec = null
    }
}
