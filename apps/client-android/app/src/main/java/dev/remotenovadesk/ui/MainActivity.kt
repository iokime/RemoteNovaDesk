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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    private var videoPlayer: VideoSurfacePlayer? = null
    private var nativeHandle: Long = 0L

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
                    var stunServer by remember { mutableStateOf("stun.cloudflare.com:3478") }
                    var authTab by remember { mutableIntStateOf(0) }
                    var sessionHandle by remember { mutableLongStateOf(0L) }
                    var connected by remember { mutableStateOf(false) }
                    var statusText by remember { mutableStateOf("Ready · $coreInfo") }

                    // Pump live H.264 NALUs from native rnova-core into hardware MediaCodec
                    LaunchedEffect(connected, sessionHandle) {
                        if (!connected || sessionHandle <= 0L) return@LaunchedEffect
                        var lastQosMs = 0L
                        withContext(Dispatchers.IO) {
                            while (isActive) {
                                val nalu = RnovaNativeBridge.pollVideoNalu(sessionHandle)
                                if (nalu != null && nalu.isNotEmpty()) {
                                    videoPlayer?.feedNalUnit(nalu, System.nanoTime() / 1000L)
                                } else {
                                    delay(4)
                                }
                                val nowMs = System.currentTimeMillis()
                                if (nowMs - lastQosMs >= 500L) {
                                    lastQosMs = nowMs
                                    val raw = RnovaNativeBridge.getStatusJson(sessionHandle)
                                    runCatching {
                                        val j = JSONObject(raw)
                                        val st = j.optString("status", "Connecting…")
                                        val w = j.optInt("width", 0)
                                        val h = j.optInt("height", 0)
                                        val fps = j.optDouble("fps", 0.0).toInt()
                                        val rtt = j.optInt("rtt_ms", 0)
                                        val relay = if (j.optBoolean("relayed", false)) " · TURN" else ""
                                        withContext(Dispatchers.Main) {
                                            statusText = if (w > 0) {
                                                "$st | ${w}x$h @ ${fps}fps | ${rtt}ms$relay"
                                            } else {
                                                "$st$relay"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState())
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text("RemoteNovaDesk", style = MaterialTheme.typography.headlineSmall)
                        Text("HW Identity: $securityLevel (ECDSA P-256) · Native JNI: ${RnovaNativeBridge.isNativeLoaded}")
                        Text(statusText, style = MaterialTheme.typography.bodySmall)

                        if (connected) {
                            AndroidView(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(240.dp),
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
                                            val pkt = when (ev.action) {
                                                MotionEvent.ACTION_MOVE -> WireProtocol.encodeMouseMoveAbs(nx, ny)
                                                MotionEvent.ACTION_DOWN -> WireProtocol.encodeMouseButton(0, true)
                                                MotionEvent.ACTION_UP -> WireProtocol.encodeMouseButton(0, false)
                                                else -> null
                                            }
                                            if (pkt != null && sessionHandle > 0L) {
                                                RnovaNativeBridge.sendInputBytes(sessionHandle, pkt)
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
                        OutlinedTextField(
                            value = stunServer,
                            onValueChange = { stunServer = it },
                            label = { Text("STUN Server (optional)") },
                            modifier = Modifier.fillMaxWidth(),
                        )

                        Text("Quality Preset")
                        Preset.entries.forEachIndexed { idx, preset ->
                            FilterChip(
                                selected = selectedPreset == preset,
                                onClick = {
                                    selectedPreset = preset
                                    maxMbps = preset.maxMbps.toFloat()
                                    maxFps = preset.maxFps.toFloat()
                                    if (sessionHandle > 0L) {
                                        RnovaNativeBridge.setPreset(sessionHandle, idx)
                                    }
                                },
                                label = { Text(preset.label) },
                            )
                        }

                        Text("Max Bitrate: ${maxMbps.toInt()} Mbps")
                        Slider(
                            value = maxMbps,
                            onValueChange = { maxMbps = it },
                            onValueChangeFinished = {
                                if (sessionHandle > 0L) {
                                    RnovaNativeBridge.setLimits(sessionHandle, (maxMbps * 1000).toInt(), maxFps.toInt())
                                }
                            },
                            valueRange = 1f..150f,
                        )
                        Text("Max FPS: ${maxFps.toInt()}")
                        Slider(
                            value = maxFps,
                            onValueChange = { maxFps = it },
                            onValueChangeFinished = {
                                if (sessionHandle > 0L) {
                                    RnovaNativeBridge.setLimits(sessionHandle, (maxMbps * 1000).toInt(), maxFps.toInt())
                                }
                            },
                            valueRange = 10f..240f,
                        )

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = {
                                if (!connected) {
                                    val h = RnovaNativeBridge.connect(relayUrl.trim(), hostOrCode.trim(), stunServer.trim())
                                    nativeHandle = h
                                    sessionHandle = h
                                    connected = true
                                    statusText = if (h > 0L) {
                                        "Connecting P2P via native rnova-core…"
                                    } else {
                                        "Native library not loaded (UI preview mode)"
                                    }
                                } else {
                                    RnovaNativeBridge.disconnect(sessionHandle)
                                    nativeHandle = 0L
                                    sessionHandle = 0L
                                    connected = false
                                    statusText = "Disconnected"
                                }
                            }) {
                                Text(if (connected) "Disconnect" else "Connect P2P")
                            }
                            if (connected && sessionHandle > 0L) {
                                OutlinedButton(onClick = { RnovaNativeBridge.requestKeyframe(sessionHandle) }) {
                                    Text("Keyframe")
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onDestroy() {
        if (nativeHandle > 0L) {
            RnovaNativeBridge.disconnect(nativeHandle)
            nativeHandle = 0L
        }
        videoPlayer?.stop()
        videoPlayer = null
        super.onDestroy()
    }
}
