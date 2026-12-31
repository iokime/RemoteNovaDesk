// SPDX-License-Identifier: Apache-2.0
package dev.remotenovadesk

/**
 * JNI bridge to the compiled Rust `rnova-core` (`librnova_core.so`, Apache-2.0).
 * Exposes live Noise+SIGMA + WebRTC P2P session control and H.264 Annex-B video NALU polling
 * for hardware `MediaCodec` (`KEY_LOW_LATENCY=1`). Falls back gracefully in JVM unit tests.
 */
object RnovaNativeBridge {
    val isNativeLoaded: Boolean = runCatching {
        System.loadLibrary("rnova_core")
        true
    }.getOrDefault(false)

    external fun nativeCoreVersion(): String
    external fun nativeListPresets(): String
    external fun nativeNormalizeHttpBase(relayWsUrl: String): String

    external fun nativeConnect(relayWsUrl: String, hostOrCode: String, stunServer: String): Long
    external fun nativeDisconnect(handle: Long)
    external fun nativePollVideoNalu(handle: Long): ByteArray?
    external fun nativeSendInputBytes(handle: Long, data: ByteArray)
    external fun nativeSetPreset(handle: Long, presetIndex: Int)
    external fun nativeSetLimits(handle: Long, maxBitrateKbps: Int, maxFps: Int)
    external fun nativeRequestKeyframe(handle: Long)
    external fun nativeGetStatusJson(handle: Long): String

    fun versionOrFallback(): String =
        if (isNativeLoaded) runCatching { nativeCoreVersion() }.getOrDefault("rnova-core (fallback)")
        else "JVM shell (native not loaded)"

    fun connect(relayWsUrl: String, hostOrCode: String, stunServer: String = "stun.cloudflare.com:3478"): Long =
        if (isNativeLoaded) runCatching { nativeConnect(relayWsUrl, hostOrCode, stunServer) }.getOrDefault(0L)
        else 0L

    fun disconnect(handle: Long) {
        if (isNativeLoaded && handle > 0L) runCatching { nativeDisconnect(handle) }
    }

    fun pollVideoNalu(handle: Long): ByteArray? =
        if (isNativeLoaded && handle > 0L) runCatching { nativePollVideoNalu(handle) }.getOrNull()
        else null

    fun sendInputBytes(handle: Long, data: ByteArray) {
        if (isNativeLoaded && handle > 0L) runCatching { nativeSendInputBytes(handle, data) }
    }

    fun setPreset(handle: Long, presetIndex: Int) {
        if (isNativeLoaded && handle > 0L) runCatching { nativeSetPreset(handle, presetIndex) }
    }

    fun setLimits(handle: Long, maxBitrateKbps: Int, maxFps: Int) {
        if (isNativeLoaded && handle > 0L) runCatching { nativeSetLimits(handle, maxBitrateKbps, maxFps) }
    }

    fun requestKeyframe(handle: Long) {
        if (isNativeLoaded && handle > 0L) runCatching { nativeRequestKeyframe(handle) }
    }

    fun getStatusJson(handle: Long): String =
        if (isNativeLoaded && handle > 0L) runCatching { nativeGetStatusJson(handle) }.getOrDefault("{}")
        else "{}"
}
