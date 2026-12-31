// SPDX-License-Identifier: Apache-2.0
package dev.remotenovadesk.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

enum class Preset(val label: String, val maxMbps: Int, val maxFps: Int, val vfr: Boolean) {
    G1_COMPETITIVE("G1: Competitive (1080p 144 FPS)", 50, 144, false),
    G2_BALANCED("G2: Balanced (1440p 120 FPS)", 70, 120, false),
    G3_HDR_4K("G3: 4K HDR Showcase (2160p 60–120)", 120, 60, false),
    O1_OFFICE_CRISP("O1: Office Crisp Text (4:4:4 VFR)", 25, 60, true),
    O2_OFFICE_LOW_BW("O2: Office Low-BW / LTE (≤6 Mbps)", 6, 30, true),
}

/**
 * Pure Kotlin wire protocol helpers — strict SDP pinning and binary `"input-rt"`
 * codec matching Rust `rnova-proto` and TypeScript Web PWA byte-for-byte.
 */
object WireProtocol {
    fun encodeMouseMoveAbs(x: Int, y: Int): ByteArray =
        ByteBuffer.allocate(5).order(ByteOrder.LITTLE_ENDIAN)
            .put(0x01)
            .putShort(x.coerceIn(0, 65535).toShort())
            .putShort(y.coerceIn(0, 65535).toShort())
            .array()

    fun encodeMouseMoveRel(dx: Int, dy: Int): ByteArray =
        ByteBuffer.allocate(5).order(ByteOrder.LITTLE_ENDIAN)
            .put(0x02)
            .putShort(dx.coerceIn(-32768, 32767).toShort())
            .putShort(dy.coerceIn(-32768, 32767).toShort())
            .array()

    fun encodeMouseButton(button: Int, down: Boolean): ByteArray =
        byteArrayOf(0x03, (button and 0xFF).toByte(), if (down) 1 else 0)

    fun validateAndPinSdp(sdp: String, expectedFpHex: String, expectedRole: String, isAnswer: Boolean) {
        val normExpected = expectedFpHex.replace(":", "").lowercase()
        var fpCount = 0
        var setupCount = 0
        for (raw in sdp.lineSequence()) {
            val line = raw.trim()
            if (line.startsWith("a=fingerprint:")) {
                fpCount++
                val parts = line.removePrefix("a=fingerprint:").trim().split(Regex("\\s+"))
                require(parts.size == 2 && parts[0].equals("sha-256", ignoreCase = true)) {
                    "Disallowed DTLS fingerprint algorithm"
                }
                val clean = parts[1].replace(":", "").lowercase()
                require(constantTimeEquals(clean.toByteArray(), normExpected.toByteArray())) {
                    "DTLS fingerprint mismatch"
                }
            } else if (line.startsWith("a=setup:")) {
                setupCount++
                val role = line.removePrefix("a=setup:").trim().lowercase()
                require(!(isAnswer && role == "actpass")) { "actpass forbidden in answer" }
                require(role == expectedRole || (!isAnswer && role == "actpass")) {
                    "Unexpected DTLS role: $role"
                }
            }
        }
        require(fpCount > 0) { "Missing a=fingerprint attribute" }
        require(setupCount > 0) { "Missing a=setup attribute" }
    }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
        return diff == 0
    }
}
