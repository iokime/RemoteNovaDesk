// SPDX-License-Identifier: Apache-2.0
package dev.remotenovadesk.media

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Build
import android.view.Surface

/**
 * Low-latency hardware `MediaCodec` -> `SurfaceView` player for 120 Hz direct
 * HWComposer overlay scanout (zero extra compositor frame latency).
 */
class VideoSurfacePlayer(
    private val mimeType: String,
    private val width: Int,
    private val height: Int,
    private val surface: Surface,
    private val targetFps: Float = 120f,
) {
    private var codec: MediaCodec? = null
    private val bufferInfo = MediaCodec.BufferInfo()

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
            setInteger("vendor.qti-ext-dec-low-latency.enable", 1)
            setInteger("vendor.rtc-ext-dec-low-latency.enable", 1)
        }
        codec = MediaCodec.createDecoderByType(mimeType).apply {
            configure(format, surface, null, 0)
            start()
        }
    }

    /** Feed an Annex-B H.264/HEVC/AV1 frame directly into hardware `MediaCodec` and render immediately. */
    fun feedNalUnit(naluBytes: ByteArray, ptsUs: Long) {
        val dec = codec ?: return
        val inIdx = dec.dequeueInputBuffer(5_000)
        if (inIdx >= 0) {
            val buf = dec.getInputBuffer(inIdx) ?: return
            buf.clear()
            val len = minOf(naluBytes.size, buf.remaining())
            buf.put(naluBytes, 0, len)
            dec.queueInputBuffer(inIdx, 0, len, ptsUs, 0)
        }
        var outIdx = dec.dequeueOutputBuffer(bufferInfo, 0)
        while (outIdx >= 0) {
            dec.releaseOutputBuffer(outIdx, true)
            outIdx = dec.dequeueOutputBuffer(bufferInfo, 0)
        }
    }

    fun stop() {
        codec?.run {
            runCatching { stop() }
            runCatching { release() }
        }
        codec = null
    }
}
