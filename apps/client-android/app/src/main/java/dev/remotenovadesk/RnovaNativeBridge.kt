// SPDX-License-Identifier: Apache-2.0
package dev.remotenovadesk

/**
 * JNI bridge to the compiled Rust `rnova-core` (`librnova_core.so`, Apache-2.0).
 * Falls back gracefully when native `.so` is absent (e.g., JVM unit tests).
 */
object RnovaNativeBridge {
    val isNativeLoaded: Boolean = runCatching {
        System.loadLibrary("rnova_core")
        true
    }.getOrDefault(false)

    external fun nativeCoreVersion(): String
    external fun nativeListPresets(): String
    external fun nativeNormalizeHttpBase(relayWsUrl: String): String

    fun versionOrFallback(): String =
        if (isNativeLoaded) runCatching { nativeCoreVersion() }.getOrDefault("rnova-core (fallback)")
        else "JVM shell (native not loaded)"
}
