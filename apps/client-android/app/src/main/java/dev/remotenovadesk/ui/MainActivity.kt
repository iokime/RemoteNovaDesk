// SPDX-License-Identifier: Apache-2.0
package dev.remotenovadesk.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.remotenovadesk.crypto.KeystoreIdentity
import dev.remotenovadesk.protocol.Preset

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val securityLevel = runCatching { KeystoreIdentity.ensureIdentityKey() }
            .getOrDefault(KeystoreIdentity.SecurityLevel.SOFTWARE)

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    var selectedPreset by remember { mutableStateOf(Preset.O1_OFFICE_CRISP) }
                    var maxMbps by remember { mutableFloatStateOf(selectedPreset.maxMbps.toFloat()) }
                    var hostOrCode by remember { mutableStateOf("") }

                    Column(
                        modifier = Modifier.fillMaxSize().padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text("RemoteNovaDesk", style = MaterialTheme.typography.headlineSmall)
                        Text("Hardware Identity: $securityLevel (ECDSA P-256) · Zero-Trust P2P")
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
                                },
                                label = { Text(preset.label) },
                            )
                        }
                        Text("Max Bitrate: ${maxMbps.toInt()} Mbps")
                        Slider(
                            value = maxMbps,
                            onValueChange = { maxMbps = it },
                            valueRange = 1f..150f,
                        )
                        Button(onClick = { /* Stage 1+ WebRTC connect via RnovaNativeBridge */ }) {
                            Text("Connect P2P (Noise + SIGMA)")
                        }
                    }
                }
            }
        }
    }
}
