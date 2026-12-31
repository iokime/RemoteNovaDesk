// SPDX-License-Identifier: Apache-2.0
//! Gaming and Office streaming preset definitions with live reconfiguration bounds.

use crate::codec::ProtoError;
use serde::{Deserialize, Serialize};

/// Built-in quality presets (3 gaming + 2 office).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetId {
    /// G1 — 1080p @ 120-144 FPS CFR, ultra-low latency CBR.
    G1Competitive,
    /// G2 — 1440p @ 60-120 FPS CFR, balanced latency & fidelity.
    G2Balanced,
    /// G3 — 2160p @ 60-120 FPS CFR, 10-bit BT.2020 PQ HDR10.
    G3Hdr4k,
    /// O1 — Native res @ VFR 1-60 FPS, 3-tier 4:4:4 crisp text.
    O1OfficeCrisp,
    /// O2 — 1080p/75% @ VFR 1-30 FPS, low-bandwidth mobile/LTE.
    O2OfficeLowBw,
}

impl PresetId {
    pub const ALL: [PresetId; 5] = [
        PresetId::G1Competitive,
        PresetId::G2Balanced,
        PresetId::G3Hdr4k,
        PresetId::O1OfficeCrisp,
        PresetId::O2OfficeLowBw,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            PresetId::G1Competitive => "G1: Competitive Gaming (1080p 120–144 FPS)",
            PresetId::G2Balanced => "G2: Balanced Gaming (1440p 60–120 FPS)",
            PresetId::G3Hdr4k => "G3: 4K HDR Showcase (2160p 60–120 FPS)",
            PresetId::O1OfficeCrisp => "O1: Office Crisp Text (Native 4:4:4 VFR)",
            PresetId::O2OfficeLowBw => "O2: Office Low-BW / Mobile (VFR ≤6 Mbps)",
        }
    }

    pub fn is_gaming(self) -> bool {
        matches!(
            self,
            PresetId::G1Competitive | PresetId::G2Balanced | PresetId::G3Hdr4k
        )
    }

    pub fn spec(self) -> PresetSpec {
        match self {
            PresetId::G1Competitive => PresetSpec {
                id: self,
                width: 1920,
                height: 1080,
                fps: 144,
                vfr: false,
                target_bitrate_kbps: 30_000,
                max_bitrate_kbps: 50_000,
                min_bitrate_kbps: 8_000,
                chroma: ChromaMode::Yuv420_8bit,
                hdr10: false,
                rate_control: RateControlMode::Cbr,
                vbv_frames_tenths: 10,
                intra_refresh_frames: 30,
                codec_priority: vec![VideoCodec::H264, VideoCodec::Hevc, VideoCodec::Av1],
                audio: AudioProfile::GamingLowDelayRed {
                    bitrate_kbps: 128,
                    ptime_ms: 10,
                },
                playout_delay_ms: 0,
                maintain_resolution: false,
            },
            PresetId::G2Balanced => PresetSpec {
                id: self,
                width: 2560,
                height: 1440,
                fps: 120,
                vfr: false,
                target_bitrate_kbps: 40_000,
                max_bitrate_kbps: 70_000,
                min_bitrate_kbps: 10_000,
                chroma: ChromaMode::Yuv420_8bit,
                hdr10: false,
                rate_control: RateControlMode::LatencyConstrainedVbr,
                vbv_frames_tenths: 12,
                intra_refresh_frames: 45,
                codec_priority: vec![VideoCodec::Hevc, VideoCodec::Av1, VideoCodec::H264],
                audio: AudioProfile::GamingLowDelayRed {
                    bitrate_kbps: 160,
                    ptime_ms: 10,
                },
                playout_delay_ms: 10,
                maintain_resolution: false,
            },
            PresetId::G3Hdr4k => PresetSpec {
                id: self,
                width: 3840,
                height: 2160,
                fps: 60,
                vfr: false,
                target_bitrate_kbps: 60_000,
                max_bitrate_kbps: 120_000,
                min_bitrate_kbps: 20_000,
                chroma: ChromaMode::Yuv420_10bit,
                hdr10: true,
                rate_control: RateControlMode::CappedVbr,
                vbv_frames_tenths: 15,
                intra_refresh_frames: 60,
                codec_priority: vec![VideoCodec::Hevc, VideoCodec::Av1],
                audio: AudioProfile::GamingLowDelayRed {
                    bitrate_kbps: 192,
                    ptime_ms: 10,
                },
                playout_delay_ms: 15,
                maintain_resolution: false,
            },
            PresetId::O1OfficeCrisp => PresetSpec {
                id: self,
                width: 0, // 0 = native monitor resolution
                height: 0,
                fps: 60,
                vfr: true,
                target_bitrate_kbps: 15_000,
                max_bitrate_kbps: 25_000,
                min_bitrate_kbps: 500,
                chroma: ChromaMode::Auto444ThreeTier,
                hdr10: false,
                rate_control: RateControlMode::Qvbr {
                    min_qp: 14,
                    max_qp: 26,
                },
                vbv_frames_tenths: 20,
                intra_refresh_frames: 60,
                codec_priority: vec![VideoCodec::Hevc, VideoCodec::Av1, VideoCodec::H264],
                audio: AudioProfile::OfficeAudioLbrrDtx {
                    bitrate_kbps: 64,
                    ptime_ms: 20,
                },
                playout_delay_ms: 30,
                maintain_resolution: true,
            },
            PresetId::O2OfficeLowBw => PresetSpec {
                id: self,
                width: 1920,
                height: 1080,
                fps: 30,
                vfr: true,
                target_bitrate_kbps: 3_000,
                max_bitrate_kbps: 6_000,
                min_bitrate_kbps: 500,
                chroma: ChromaMode::Yuv420_8bit,
                hdr10: false,
                rate_control: RateControlMode::Qvbr {
                    min_qp: 20,
                    max_qp: 34,
                },
                vbv_frames_tenths: 20,
                intra_refresh_frames: 60,
                codec_priority: vec![VideoCodec::Av1, VideoCodec::Hevc, VideoCodec::H264],
                audio: AudioProfile::OfficeAudioLbrrDtx {
                    bitrate_kbps: 48,
                    ptime_ms: 20,
                },
                playout_delay_ms: 50,
                maintain_resolution: true,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoCodec {
    H264,
    Hevc,
    Av1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChromaMode {
    Yuv420_8bit,
    Yuv420_10bit,
    /// Tier 1: Native hardware HEVC Main 4:4:4.
    NativeHevc444,
    /// Tier 2: Universal HW Split-Chroma 4:2:0 packing + client GPU shader.
    SplitChroma420,
    /// Auto-negotiate Tier 1 -> Tier 2 -> Tier 3 (10-bit 4:2:0).
    Auto444ThreeTier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateControlMode {
    Cbr,
    LatencyConstrainedVbr,
    CappedVbr,
    Qvbr { min_qp: u8, max_qp: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioProfile {
    /// 10 ms CELT RESTRICTED_LOWDELAY + RFC 2198 Audio RED (LBRR is inactive in CELT!).
    GamingLowDelayRed { bitrate_kbps: u32, ptime_ms: u16 },
    /// 20 ms AUDIO (Hybrid/SILK) + in-band LBRR FEC + DTX.
    OfficeAudioLbrrDtx { bitrate_kbps: u32, ptime_ms: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetSpec {
    pub id: PresetId,
    /// 0 means native host monitor width.
    pub width: u32,
    /// 0 means native host monitor height.
    pub height: u32,
    pub fps: u32,
    pub vfr: bool,
    pub target_bitrate_kbps: u32,
    pub max_bitrate_kbps: u32,
    pub min_bitrate_kbps: u32,
    pub chroma: ChromaMode,
    pub hdr10: bool,
    pub rate_control: RateControlMode,
    /// VBV buffer size in tenths of a frame (10 = 1.0 frame).
    pub vbv_frames_tenths: u16,
    pub intra_refresh_frames: u32,
    pub codec_priority: Vec<VideoCodec>,
    pub audio: AudioProfile,
    pub playout_delay_ms: u16,
    pub maintain_resolution: bool,
}

/// Live user slider overrides applied without tearing down the WebRTC session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamOverride {
    pub max_bitrate_kbps: Option<u32>,
    pub max_fps: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub force_codec: Option<VideoCodec>,
    pub force_chroma: Option<ChromaMode>,
}

impl StreamOverride {
    pub const MIN_BITRATE_KBPS: u32 = 250;
    pub const MAX_BITRATE_KBPS: u32 = 150_000;
    pub const MIN_FPS: u32 = 5;
    pub const MAX_FPS: u32 = 240;
    pub const MIN_DIM: u32 = 320;
    pub const MAX_WIDTH: u32 = 7680;
    pub const MAX_HEIGHT: u32 = 4320;

    pub fn validate(&self) -> Result<(), ProtoError> {
        if let Some(b) = self.max_bitrate_kbps {
            if !(Self::MIN_BITRATE_KBPS..=Self::MAX_BITRATE_KBPS).contains(&b) {
                return Err(ProtoError::InvalidOverride(format!(
                    "max_bitrate_kbps {b} out of range [{}..={}]",
                    Self::MIN_BITRATE_KBPS,
                    Self::MAX_BITRATE_KBPS
                )));
            }
        }
        if let Some(fps) = self.max_fps {
            if !(Self::MIN_FPS..=Self::MAX_FPS).contains(&fps) {
                return Err(ProtoError::InvalidOverride(format!(
                    "max_fps {fps} out of range [{}..={}]",
                    Self::MIN_FPS,
                    Self::MAX_FPS
                )));
            }
        }
        match (self.width, self.height) {
            (Some(w), Some(h)) => {
                if !(Self::MIN_DIM..=Self::MAX_WIDTH).contains(&w)
                    || !(Self::MIN_DIM..=Self::MAX_HEIGHT).contains(&h)
                    || w % 2 != 0
                    || h % 2 != 0
                {
                    return Err(ProtoError::InvalidOverride(format!(
                        "resolution {w}x{h} must be even and within bounds"
                    )));
                }
            }
            (None, None) => {}
            _ => {
                return Err(ProtoError::InvalidOverride(
                    "width and height overrides must be specified together".into(),
                ));
            }
        }
        Ok(())
    }

    /// Merge live slider overrides onto a base preset spec, clamping safely.
    pub fn apply_to(&self, base: &PresetSpec) -> Result<PresetSpec, ProtoError> {
        self.validate()?;
        let mut out = base.clone();
        if let Some(cap) = self.max_bitrate_kbps {
            out.max_bitrate_kbps = cap;
            out.target_bitrate_kbps = out.target_bitrate_kbps.min(cap);
            out.min_bitrate_kbps = out.min_bitrate_kbps.min(cap);
        }
        if let Some(fps) = self.max_fps {
            out.fps = fps;
        }
        if let (Some(w), Some(h)) = (self.width, self.height) {
            out.width = w;
            out.height = h;
        }
        if let Some(codec) = self.force_codec {
            out.codec_priority = vec![codec];
        }
        if let Some(chroma) = self.force_chroma {
            out.chroma = chroma;
        }
        Ok(out)
    }
}
