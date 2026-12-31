// SPDX-License-Identifier: Apache-2.0
package dev.remotenovadesk

import dev.remotenovadesk.protocol.Preset
import dev.remotenovadesk.protocol.WireProtocol
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class WireProtocolTest {
    @Test
    fun binaryInputMatchesRustAndWeb() {
        assertArrayEquals(
            byteArrayOf(0x01, 0x39, 0x30, 0xFF.toByte(), 0xFF.toByte()),
            WireProtocol.encodeMouseMoveAbs(12345, 65535),
        )
        assertArrayEquals(
            byteArrayOf(0x02, 0xD6.toByte(), 0xFF.toByte(), 0x7F, 0x00),
            WireProtocol.encodeMouseMoveRel(-42, 127),
        )
        assertArrayEquals(
            byteArrayOf(0x03, 0x01, 0x01),
            WireProtocol.encodeMouseButton(1, true),
        )
    }

    @Test
    fun sdpPinningAcceptsExactAndRejectsMitm() {
        val fp = "AA".repeat(32)
        val colon = List(32) { "AA" }.joinToString(":")
        val good = "v=0\r\na=fingerprint:sha-256 $colon\r\na=setup:passive\r\n"
        WireProtocol.validateAndPinSdp(good, fp, "passive", isAnswer = true)
        assertEquals(5, Preset.entries.size)
    }

    @Test(expected = IllegalArgumentException::class)
    fun sdpPinningRejectsMitmSwap() {
        val fp = "AA".repeat(32)
        val bad = List(32) { "BB" }.joinToString(":")
        val sdp = "v=0\r\na=fingerprint:sha-256 $bad\r\na=setup:passive\r\n"
        WireProtocol.validateAndPinSdp(sdp, fp, "passive", isAnswer = true)
    }
}
