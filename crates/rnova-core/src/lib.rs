// SPDX-License-Identifier: Apache-2.0
//! Shared client/host session coordinator used by Windows Desktop, Host workers,
//! and (via JNI) Android.

use rnova_audio::opus_sdp_fmtp;
use rnova_crypto::CryptoError;
use rnova_encode::{
    evaluate_quirks, load_default_quirks, probe_hardware_encoders, resolve_encode_plan,
    EffectiveQuirks, HardwareEncoderReport, ResolvedEncodePlan,
};
use rnova_input::MouseCoalescer;
use rnova_proto::{PresetId, RealtimeInput, StreamOverride};
pub use rnova_webrtc::{gather_local_ips, NatType};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("protocol error: {0}")]
    Proto(#[from] rnova_proto::ProtoError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionConfig {
    pub relay_wss_url: String,
    pub preset: PresetId,
    pub overrides: StreamOverride,
    pub strict_p2p_only: bool,
    pub client_supports_native_hevc_444: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            relay_wss_url: "wss://signal.example.com/v1/ws".into(),
            preset: PresetId::O1OfficeCrisp,
            overrides: StreamOverride::default(),
            strict_p2p_only: true,
            client_supports_native_hevc_444: false,
        }
    }
}

/// Active client session controller tracking preset, live slider overrides,
/// coalesced mouse deltas, and resolved encoder/audio configuration.
pub struct ClientSessionController {
    pub config: SessionConfig,
    pub mouse_coalescer: MouseCoalescer,
    pub host_caps: HardwareEncoderReport,
    pub quirks: EffectiveQuirks,
}

impl ClientSessionController {
    pub fn new(config: SessionConfig, gpu_name: &str) -> Self {
        let host_caps = probe_hardware_encoders();
        let quirks = evaluate_quirks(&load_default_quirks(), "windows", gpu_name);
        Self {
            config,
            mouse_coalescer: MouseCoalescer::default(),
            host_caps,
            quirks,
        }
    }

    pub fn set_preset(&mut self, preset: PresetId) {
        self.config.preset = preset;
    }

    pub fn set_overrides(&mut self, overrides: StreamOverride) -> Result<(), CoreError> {
        overrides.validate()?;
        self.config.overrides = overrides;
        Ok(())
    }

    pub fn current_video_plan(
        &self,
        bwe_kbps: Option<u32>,
        native_w: u32,
        native_h: u32,
    ) -> Result<ResolvedEncodePlan, CoreError> {
        Ok(resolve_encode_plan(
            self.config.preset,
            &self.config.overrides,
            &self.host_caps,
            &self.quirks,
            self.config.client_supports_native_hevc_444,
            bwe_kbps,
            native_w,
            native_h,
        )?)
    }

    pub fn current_audio_sdp(&self) -> (String, Option<String>) {
        opus_sdp_fmtp(self.config.preset.spec().audio)
    }

    pub fn push_relative_mouse(&mut self, dx: i16, dy: i16) {
        self.mouse_coalescer.push(dx, dy);
    }

    pub fn flush_mouse(&mut self) -> Option<RealtimeInput> {
        self.mouse_coalescer.flush()
    }

    pub fn local_network_candidates(&self) -> Vec<std::net::IpAddr> {
        gather_local_ips()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_controller_switches_presets_and_audio_profiles() {
        let mut ctrl =
            ClientSessionController::new(SessionConfig::default(), "NVIDIA GeForce RTX 4090");
        let (o_fmtp, o_red) = ctrl.current_audio_sdp();
        assert!(o_fmtp.contains("usedtx=1"));
        assert!(o_red.is_none());

        ctrl.set_preset(PresetId::G1Competitive);
        let (g_fmtp, g_red) = ctrl.current_audio_sdp();
        assert!(g_fmtp.contains("useinbandfec=0"));
        assert!(g_red.is_some());
    }
}
