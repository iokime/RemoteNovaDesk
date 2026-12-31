// SPDX-License-Identifier: Apache-2.0
package dev.remotenovadesk.ui

import android.os.Bundle
import android.view.MotionEvent
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import dev.remotenovadesk.RnovaNativeBridge
import dev.remotenovadesk.crypto.KeystoreIdentity
import dev.remotenovadesk.media.VideoSurfacePlayer
import dev.remotenovadesk.protocol.Preset
import dev.remotenovadesk.protocol.WireProtocol

class MainActivity : ComponentActivity() {
    private var videoPlayer: VideoSurfacePlayer? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val securityLevel = runCatching { KeystoreIdentity.ensureIdentityKey() }
            .getOrDefault(KeystoreIdentity.SecurityLevel.SOFTWARE)
        val coreInfo = RnovaNativeBridge.versionOrFallback()

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    var selectedPreset by remember { mutableStateOf(Preset.O1_OFFICE_CRISP) }
                    var maxMbps by remember { mutableFloatStateOf(selectedPreset.maxMbps.toFloat()) }
                    var maxFps by remember { mutableFloatStateOf(selectedPreset.maxFps.toFloat()) }
                    var relayUrl by remember { mutableStateOf("wss://signal.example.com/v1/ws") }
                    var hostOrCode by remember { mutableStateOf("") }
                    var authTab by remember { mutableIntStateOf(0) }
                    var connected by remember { mutableStateOf(false) }
                    var statusText by remember { mutableStateOf("Ready · $coreInfo") }

                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState())
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text("RemoteNovaDesk", style = MaterialTheme.typography.headlineSmall)
                        Text("HW Identity: $securityLevel (ECDSA P-256) · Zero-Trust P2P")
                        Text(statusText, style = MaterialTheme.typography.bodySmall)

                        if (connected) {
                            AndroidView(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(220.dp),
                                factory = { ctx ->
                                    SurfaceView(ctx).apply {
                                        holder.addCallback(object : SurfaceHolder.Callback {
                                            override fun surfaceCreated(h: SurfaceHolder) {
                                                videoPlayer = VideoSurfacePlayer(
                                                    "video/avc",
                                                    1280,
                                                    720,
                                                    h.surface,
                                                    selectedPreset.maxFps.toFloat(),
                                                ).also { runCatching { it.start() } }
                                            }
                                            override fun surfaceChanged(h: SurfaceHolder, f: Int, w: Int, ht: Int) {}
                                            override fun surfaceDestroyed(h: SurfaceHolder) {
                                                videoPlayer?.stop()
                                                videoPlayer = null
                                            }
                                        })
                                        setOnTouchListener { v, ev ->
                                            val nx = ((ev.x / v.width.coerceAtLeast(1)) * 65535).toInt()
                                            val ny = ((ev.y / v.height.coerceAtLeast(1)) * 65535).toInt()
                                            when (ev.action) {
                                                MotionEvent.ACTION_MOVE -> WireProtocol.encodeMouseMoveAbs(nx, ny)
                                                MotionEvent.ACTION_DOWN -> WireProtocol.encodeMouseButton(0, true)
                                                MotionEvent.ACTION_UP -> WireProtocol.encodeMouseButton(0, false)
                                            }
                                            true
                                        }
                                    }
                                },
                            )
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("Code", "Google", "Email", "SMS").forEachIndexed { idx, label ->
                                FilterChip(
                                    selected = authTab == idx,
                                    onClick = { authTab = idx },
                                    label = { Text(label) },
                                )
                            }
                        }

                        OutlinedTextField(
                            value = relayUrl,
                            onValueChange = { relayUrl = it },
                            label = { Text("Signaling VPS / Direct Host WS") },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = hostOrCode,
                            onValueChange = { hostOrCode = it },
                            label = { Text("Host ID / Remote Assist Code") },
                            modifier = Modifier.fillMaxWidth(),
                        )

                        Text("Quality Preset")
                        Preset.entries.forEach { preset ->
                            FilterChip(
                                selected = selectedPreset == preset,
                                onClick = {
                                    selectedPreset = preset
                                    maxMbps = preset.maxMbps.toFloat()
                                    maxFps = preset.maxFps.toFloat()
                                },
                                label = { Text(preset.label) },
                            )
                        }

                        Text("Max Bitrate: ${maxMbps.toInt()} Mbps")
                        Slider(value = maxMbps, onValueChange = { maxMbps = it }, valueRange = 1f..150f)
                        Text("Max FPS: ${maxFps.toInt()}")
                        Slider(value = maxFps, onValueChange = { maxFps = it }, valueRange = 10f..240f)

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = {
                                connected = !connected
                                statusText = if (connected) "Connected (MediaCodec KEY_LOW_LATENCY=1)" else "Disconnected"
                            }) {
                                Text(if (connected) "Disconnect" else "Connect P2P")
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        videoPlayer?.stop()
        videoPlayer = null
        super.onDestroy()
    }
}
