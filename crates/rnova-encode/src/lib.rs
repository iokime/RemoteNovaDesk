// SPDX-License-Identifier: Apache-2.0
//! Direct hardware encoder probing (dynamic DLL loading — zero proprietary SDK helper code!),
//! live H.264 encode/decode (`openh264` BSD-2-Clause), HLSL/WGSL Split-Chroma 4:4:4 shaders,
//! open `quirks.toml` engine, and 3-tier 4:4:4 negotiation.

#[cfg(windows)]
pub mod mf_hw;

use regex::Regex;
use rnova_proto::{ChromaMode, PresetId, PresetSpec, StreamOverride, VideoCodec};
use serde::{Deserialize, Serialize};

pub const DEFAULT_QUIRKS_TOML: &str = include_str!("../quirks.toml");

#[derive(Debug, thiserror::Error)]
pub enum EncodeError {
    #[error("codec error: {0}")]
    Codec(String),
    #[error("invalid dimensions {0}x{1}")]
    InvalidDimensions(u32, u32),
}

/// Encoded H.264 Annex-B video frame produced by `LiveVideoEncoder`.
#[derive(Debug, Clone)]
pub struct EncodedVideoFrame {
    pub width: u32,
    pub height: u32,
    pub is_keyframe: bool,
    pub split_chroma_444: bool,
    /// Annex-B H.264 byte stream (contains SPS/PPS/IDR on keyframes).
    pub nalus: Vec<u8>,
}

/// Decoded RGBA8 display frame produced by `LiveVideoDecoder`.
#[derive(Debug, Clone)]
pub struct DecodedRgbaFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

enum EncoderBackend {
    #[cfg(windows)]
    HwMf(mf_hw::MfHwH264Encoder),
    #[cfg(feature = "software-codec")]
    SwOpenH264(Box<openh264::encoder::Encoder>),
}

/// Live H.264 encoder: prefers Windows Hardware Media Foundation MFT (NVENC / AMF / Intel QSV)
/// and falls back seamlessly to OpenH264 (BSD-2-Clause) on non-Windows or headless GPU-less hosts.
#[cfg(feature = "software-codec")]
pub struct LiveVideoEncoder {
    backend: EncoderBackend,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    force_idr: bool,
}

#[cfg(feature = "software-codec")]
impl LiveVideoEncoder {
    fn build_sw_encoder(
        fps: u32,
        bitrate_kbps: u32,
    ) -> Result<openh264::encoder::Encoder, EncodeError> {
        use openh264::encoder::{
            BitRate, Complexity, Encoder, EncoderConfig, FrameRate, IntraFramePeriod, Profile,
            RateControlMode, SpsPpsStrategy, UsageType,
        };
        use openh264::OpenH264API;

        let config = EncoderConfig::new()
            .bitrate(BitRate::from_bps(bitrate_kbps.saturating_mul(1000)))
            .max_frame_rate(FrameRate::from_hz(fps.max(1) as f32))
            .usage_type(UsageType::ScreenContentRealTime)
            .rate_control_mode(RateControlMode::Bitrate)
            .sps_pps_strategy(SpsPpsStrategy::ConstantId)
            .profile(Profile::Baseline)
            .complexity(Complexity::Low)
            .skip_frames(false)
            .intra_frame_period(IntraFramePeriod::from_num_frames(fps.clamp(15, 120)))
            .num_threads(2);
        Encoder::with_api_config(OpenH264API::from_source(), config)
            .map_err(|e| EncodeError::Codec(e.to_string()))
    }

    fn build_backend(
        width: u32,
        height: u32,
        fps: u32,
        bitrate_kbps: u32,
    ) -> Result<EncoderBackend, EncodeError> {
        #[cfg(windows)]
        {
            let force_sw = std::env::var("RNOVA_FORCE_SW_ENCODE").as_deref() == Ok("1");
            if !force_sw && width >= 320 && height >= 180 {
                if let Ok(hw) = mf_hw::MfHwH264Encoder::new(width, height, fps, bitrate_kbps) {
                    return Ok(EncoderBackend::HwMf(hw));
                }
            }
        }
        #[cfg(not(windows))]
        let _ = (width, height);
        Ok(EncoderBackend::SwOpenH264(Box::new(
            Self::build_sw_encoder(fps, bitrate_kbps)?,
        )))
    }

    pub fn new(width: u32, height: u32, fps: u32, bitrate_kbps: u32) -> Result<Self, EncodeError> {
        let w = (width & !1).max(2);
        let h = (height & !1).max(2);
        let fps = fps.max(1);
        let kbps = bitrate_kbps.max(250);
        let backend = Self::build_backend(w, h, fps, kbps)?;
        Ok(Self {
            backend,
            width: w,
            height: h,
            fps,
            bitrate_kbps: kbps,
            force_idr: true,
        })
    }

    pub fn backend_name(&self) -> String {
        match &self.backend {
            #[cfg(windows)]
            EncoderBackend::HwMf(hw) => format!("HW: {}", hw.name),
            #[cfg(feature = "software-codec")]
            EncoderBackend::SwOpenH264(_) => "SW: OpenH264".into(),
        }
    }

    pub fn is_hardware(&self) -> bool {
        match &self.backend {
            #[cfg(windows)]
            EncoderBackend::HwMf(_) => true,
            #[cfg(feature = "software-codec")]
            EncoderBackend::SwOpenH264(_) => false,
        }
    }

    pub fn reconfigure(
        &mut self,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_kbps: u32,
    ) -> Result<(), EncodeError> {
        let w = (width & !1).max(2);
        let h = (height & !1).max(2);
        let fps = fps.max(1);
        let kbps = bitrate_kbps.max(250);
        #[cfg(windows)]
        if w == self.width && h == self.height && fps == self.fps && kbps != self.bitrate_kbps {
            if let EncoderBackend::HwMf(ref mut hw) = self.backend {
                hw.set_bitrate(kbps);
                self.bitrate_kbps = kbps;
                return Ok(());
            }
        }
        if w != self.width || h != self.height || fps != self.fps || kbps != self.bitrate_kbps {
            self.backend = Self::build_backend(w, h, fps, kbps)?;
            self.width = w;
            self.height = h;
            self.fps = fps;
            self.bitrate_kbps = kbps;
            self.force_idr = true;
        }
        Ok(())
    }

    pub fn force_keyframe(&mut self) {
        self.force_idr = true;
        match &mut self.backend {
            #[cfg(windows)]
            EncoderBackend::HwMf(hw) => hw.force_keyframe(),
            #[cfg(feature = "software-codec")]
            EncoderBackend::SwOpenH264(sw) => sw.force_intra_frame(),
        }
    }

    pub fn encode_bgra(
        &mut self,
        bgra: &[u8],
        src_width: u32,
        src_height: u32,
        split_chroma_444: bool,
    ) -> Result<EncodedVideoFrame, EncodeError> {
        use openh264::encoder::FrameType;
        use openh264::formats::YUVSlices;

        let target_w = self.width;
        let target_h = if split_chroma_444 {
            (self.height / 2).max(2) & !1
        } else {
            self.height
        };
        let scaled = rnova_capture::scale_bgra(bgra, src_width, src_height, target_w, target_h);
        let (packed, enc_w, enc_h) = if split_chroma_444 {
            rnova_capture::pack_split_chroma_bgra(&scaled, target_w, target_h)
        } else {
            (scaled, target_w, target_h)
        };
        if enc_w != self.width || enc_h != self.height {
            self.reconfigure(enc_w, enc_h, self.fps, self.bitrate_kbps)?;
        }

        let want_idr = self.force_idr;
        self.force_idr = false;

        #[cfg(windows)]
        if let EncoderBackend::HwMf(ref mut hw) = self.backend {
            let nv12 = rnova_capture::bgra_to_nv12(&packed, enc_w, enc_h);
            match hw.encode_nv12(&nv12, want_idr) {
                Ok((nalus, is_keyframe)) => {
                    return Ok(EncodedVideoFrame {
                        width: enc_w,
                        height: enc_h,
                        is_keyframe,
                        split_chroma_444,
                        nalus,
                    });
                }
                Err(_) => {
                    // Transparent fallback to OpenH264 if HW driver resets mid-session
                    self.backend = EncoderBackend::SwOpenH264(Box::new(Self::build_sw_encoder(
                        self.fps,
                        self.bitrate_kbps,
                    )?));
                }
            }
        }

        let i420 = rnova_capture::bgra_to_i420(&packed, enc_w, enc_h);
        let yuv = YUVSlices::new(
            (&i420.y, &i420.u, &i420.v),
            (i420.width, i420.height),
            (i420.width, i420.width / 2, i420.width / 2),
        );
        #[allow(unreachable_patterns)]
        let sw = match &mut self.backend {
            #[cfg(feature = "software-codec")]
            EncoderBackend::SwOpenH264(sw) => sw,
            _ => return Err(EncodeError::Codec("software encoder unavailable".into())),
        };
        if want_idr {
            sw.force_intra_frame();
        }
        let bs = sw
            .encode(&yuv)
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        let is_keyframe = matches!(bs.frame_type(), FrameType::IDR | FrameType::I);
        Ok(EncodedVideoFrame {
            width: enc_w,
            height: enc_h,
            is_keyframe,
            split_chroma_444,
            nalus: bs.to_vec(),
        })
    }
}

/// Live H.264 Annex-B decoder producing tightly packed RGBA8 display frames.
#[cfg(feature = "software-codec")]
pub struct LiveVideoDecoder {
    decoder: openh264::decoder::Decoder,
}

#[cfg(feature = "software-codec")]
impl LiveVideoDecoder {
    pub fn new() -> Result<Self, EncodeError> {
        use openh264::decoder::{Decoder, DecoderConfig, Flush};
        use openh264::OpenH264API;
        let cfg = DecoderConfig::new().flush_after_decode(Flush::NoFlush);
        let decoder = Decoder::with_api_config(OpenH264API::from_source(), cfg)
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        Ok(Self { decoder })
    }

    pub fn decode_annex_b(
        &mut self,
        nalus: &[u8],
        split_chroma_444: bool,
    ) -> Result<Option<DecodedRgbaFrame>, EncodeError> {
        use openh264::formats::YUVSource;
        let Some(yuv) = self
            .decoder
            .decode(nalus)
            .map_err(|e| EncodeError::Codec(e.to_string()))?
        else {
            return Ok(None);
        };
        let (w, h) = yuv.dimensions();
        let mut rgba = vec![0u8; w * h * 4];
        yuv.write_rgba8(&mut rgba);
        if split_chroma_444 && h >= 4 && h % 2 == 0 {
            let (out, ow, oh) = rnova_capture::unpack_split_chroma_rgba(&rgba, w as u32, h as u32);
            return Ok(Some(DecodedRgbaFrame {
                width: ow,
                height: oh,
                rgba: out,
            }));
        }
        Ok(Some(DecodedRgbaFrame {
            width: w as u32,
            height: h as u32,
            rgba,
        }))
    }
}

/// HLSL compute shader for zero-copy `BGRA8 -> NV12` (BT.709) conversion on Windows D3D11.
pub const HLSL_BGRA_TO_NV12: &str = r#"
// SPDX-License-Identifier: Apache-2.0
Texture2D<float4> SrcBgra : register(t0);
RWTexture2D<unorm float> OutY : register(u0);
RWTexture2D<unorm float2> OutUV : register(u1);

[numthreads(8, 8, 1)]
void CSMain(uint3 dtid : SV_DispatchThreadID) {
    uint2 p = dtid.xy * 2;
    float3 c00 = SrcBgra.Load(int3(p + uint2(0, 0), 0)).rgb;
    float3 c10 = SrcBgra.Load(int3(p + uint2(1, 0), 0)).rgb;
    float3 c01 = SrcBgra.Load(int3(p + uint2(0, 1), 0)).rgb;
    float3 c11 = SrcBgra.Load(int3(p + uint2(1, 1), 0)).rgb;

    float3 ry = float3(0.2126, 0.7152, 0.0722);
    OutY[p + uint2(0, 0)] = dot(c00, ry);
    OutY[p + uint2(1, 0)] = dot(c10, ry);
    OutY[p + uint2(0, 1)] = dot(c01, ry);
    OutY[p + uint2(1, 1)] = dot(c11, ry);

    float3 avg = 0.25 * (c00 + c10 + c01 + c11);
    float y = dot(avg, ry);
    float u = (avg.b - y) / 1.8556 + 0.5;
    float v = (avg.r - y) / 1.5748 + 0.5;
    OutUV[dtid.xy] = saturate(float2(u, v));
}
"#;

/// Client-side WGSL fragment shader reconstructing **Tier-2 Universal Split-Chroma 4:2:0**
/// into razor-sharp 4:4:4 RGB (works on AMD hosts, Apple Silicon, Android, Firefox, Safari).
pub const WGSL_SPLIT_CHROMA_444_DECODE: &str = r#"
// SPDX-License-Identifier: Apache-2.0
@group(0) @binding(0) var samp: sampler;
@group(0) @binding(1) var frameTex: texture_external;

@fragment
fn fs_main(@location(0) uv: vec2<f32>) -> @location(0) vec4<f32> {
    let baseUv = vec2<f32>(uv.x, uv.y * 0.5);
    let resUv = vec2<f32>(uv.x, 0.5 + uv.y * 0.5);
    let baseRgb = textureSampleBaseClampToEdge(frameTex, samp, baseUv).rgb;
    let resRgb = textureSampleBaseClampToEdge(frameTex, samp, resUv).rgb;
    let delta = (resRgb - vec3<f32>(0.5)) * 2.0;
    return vec4<f32>(clamp(baseRgb + delta * 0.5, vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
}
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareEncoderReport {
    pub nvenc_available: bool,
    pub nvenc_max_api_version: Option<String>,
    pub amf_available: bool,
    pub amf_runtime_version: Option<String>,
    pub onevpl_available: bool,
    pub supported_codecs: Vec<VideoCodec>,
    pub native_hevc_444: bool,
}

/// Probe hardware encoder runtimes dynamically without bundling any proprietary SDK files.
pub fn probe_hardware_encoders() -> HardwareEncoderReport {
    let (nvenc_available, nvenc_max_api_version) = probe_nvenc();
    let (amf_available, amf_runtime_version) = probe_amf();
    let onevpl_available = probe_onevpl();

    let mut supported_codecs = vec![VideoCodec::H264];
    if nvenc_available || amf_available || onevpl_available {
        supported_codecs.push(VideoCodec::Hevc);
        supported_codecs.push(VideoCodec::Av1);
    }
    let native_hevc_444 = nvenc_available || onevpl_available;

    HardwareEncoderReport {
        nvenc_available,
        nvenc_max_api_version,
        amf_available,
        amf_runtime_version,
        onevpl_available,
        supported_codecs,
        native_hevc_444,
    }
}

#[cfg(windows)]
fn probe_nvenc() -> (bool, Option<String>) {
    unsafe {
        let Ok(lib) = libloading::Library::new("nvEncodeAPI64.dll") else {
            return (false, None);
        };
        let ver_fn: Result<libloading::Symbol<unsafe extern "C" fn(*mut u32) -> i32>, _> =
            lib.get(b"NvEncodeAPIGetMaxSupportedVersion");
        if let Ok(func) = ver_fn {
            let mut version = 0u32;
            if func(&mut version) == 0 {
                let major = version >> 4;
                let minor = version & 0x0F;
                return (true, Some(format!("{major}.{minor}")));
            }
        }
        (true, None)
    }
}

#[cfg(not(windows))]
fn probe_nvenc() -> (bool, Option<String>) {
    (false, None)
}

#[cfg(windows)]
fn probe_amf() -> (bool, Option<String>) {
    unsafe {
        let Ok(lib) = libloading::Library::new("amfrt64.dll") else {
            return (false, None);
        };
        let qv: Result<libloading::Symbol<unsafe extern "C" fn(*mut u64) -> i32>, _> =
            lib.get(b"AMFQueryVersion");
        if let Ok(func) = qv {
            let mut v = 0u64;
            if func(&mut v) == 0 {
                let major = (v >> 48) & 0xFFFF;
                let minor = (v >> 32) & 0xFFFF;
                let rev = (v >> 16) & 0xFFFF;
                let build = v & 0xFFFF;
                return (true, Some(format!("{major}.{minor}.{rev}.{build}")));
            }
        }
        (true, None)
    }
}

#[cfg(not(windows))]
fn probe_amf() -> (bool, Option<String>) {
    (false, None)
}

#[cfg(windows)]
fn probe_onevpl() -> bool {
    unsafe {
        libloading::Library::new("libvpl.dll").is_ok()
            || libloading::Library::new("vpl.dll").is_ok()
            || libloading::Library::new("libmfx64-gen.dll").is_ok()
    }
}

#[cfg(not(windows))]
fn probe_onevpl() -> bool {
    false
}

// ---------- Open Community Quirk Profiles (`quirks.toml`) ----------

#[derive(Debug, Clone, Deserialize)]
pub struct QuirkRule {
    pub id: String,
    pub description: String,
    pub platform: String,
    pub gpu_regex: String,
    #[serde(default)]
    pub disable_hevc: bool,
    #[serde(default)]
    pub force_split_chroma_444: bool,
    #[serde(default)]
    pub max_fps: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QuirksFile {
    #[serde(default)]
    pub quirk: Vec<QuirkRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EffectiveQuirks {
    pub matched_ids: Vec<String>,
    pub disable_hevc: bool,
    pub force_split_chroma_444: bool,
    pub max_fps_cap: Option<u32>,
}

pub fn load_default_quirks() -> QuirksFile {
    toml::from_str(DEFAULT_QUIRKS_TOML).expect("embedded quirks.toml must be valid")
}

pub fn evaluate_quirks(quirks: &QuirksFile, platform: &str, gpu_name: &str) -> EffectiveQuirks {
    let mut eff = EffectiveQuirks::default();
    for rule in &quirks.quirk {
        if !rule.platform.eq_ignore_ascii_case(platform) && rule.platform != "any" {
            continue;
        }
        if let Ok(re) = Regex::new(&rule.gpu_regex) {
            if re.is_match(gpu_name) {
                eff.matched_ids.push(rule.id.clone());
                eff.disable_hevc |= rule.disable_hevc;
                eff.force_split_chroma_444 |= rule.force_split_chroma_444;
                if let Some(cap) = rule.max_fps {
                    eff.max_fps_cap = Some(eff.max_fps_cap.map_or(cap, |cur| cur.min(cap)));
                }
            }
        }
    }
    eff
}

/// Active resolved encoder configuration (updated zero-teardown on preset/slider changes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedEncodePlan {
    pub codec: VideoCodec,
    pub chroma: ChromaMode,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub target_bitrate_kbps: u32,
    pub max_bitrate_kbps: u32,
    pub hdr10: bool,
    pub vfr: bool,
}

/// Negotiate the best codec, 3-tier 4:4:4 mode, and live slider/BWE clamping.
#[allow(clippy::too_many_arguments)]
pub fn resolve_encode_plan(
    preset: PresetId,
    overrides: &StreamOverride,
    host_caps: &HardwareEncoderReport,
    quirks: &EffectiveQuirks,
    client_supports_native_hevc_444: bool,
    bwe_kbps: Option<u32>,
    native_width: u32,
    native_height: u32,
) -> Result<ResolvedEncodePlan, rnova_proto::ProtoError> {
    let spec: PresetSpec = overrides.apply_to(&preset.spec())?;
    let mut codec = spec
        .codec_priority
        .iter()
        .copied()
        .find(|c| {
            if *c == VideoCodec::Hevc && quirks.disable_hevc {
                return false;
            }
            host_caps.supported_codecs.contains(c)
        })
        .unwrap_or(VideoCodec::H264);

    let chroma = match spec.chroma {
        ChromaMode::Auto444ThreeTier => {
            if host_caps.native_hevc_444
                && !quirks.force_split_chroma_444
                && !quirks.disable_hevc
                && client_supports_native_hevc_444
            {
                codec = VideoCodec::Hevc;
                ChromaMode::NativeHevc444
            } else if host_caps.supported_codecs.contains(&VideoCodec::Hevc)
                || host_caps.supported_codecs.contains(&VideoCodec::Av1)
            {
                ChromaMode::SplitChroma420
            } else {
                ChromaMode::Yuv420_10bit
            }
        }
        other => other,
    };

    let width = if spec.width == 0 {
        native_width
    } else {
        spec.width
    };
    let height = if spec.height == 0 {
        native_height
    } else {
        spec.height
    };
    let mut fps = spec.fps;
    if let Some(cap) = quirks.max_fps_cap {
        fps = fps.min(cap);
    }
    let mut target = spec.target_bitrate_kbps;
    if let Some(bwe) = bwe_kbps {
        target = target
            .min(bwe)
            .max(spec.min_bitrate_kbps.min(spec.max_bitrate_kbps));
    }
    target = target.min(spec.max_bitrate_kbps);

    Ok(ResolvedEncodePlan {
        codec,
        chroma,
        width,
        height,
        fps,
        target_bitrate_kbps: target,
        max_bitrate_kbps: spec.max_bitrate_kbps,
        hdr10: spec.hdr10,
        vfr: spec.vfr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quirks_and_three_tier_444_resolution() {
        let q = load_default_quirks();
        let amd_q = evaluate_quirks(&q, "windows", "AMD Radeon 780M Graphics");
        assert!(amd_q.force_split_chroma_444);

        let caps = HardwareEncoderReport {
            nvenc_available: true,
            nvenc_max_api_version: Some("12.2".into()),
            amf_available: true,
            amf_runtime_version: None,
            onevpl_available: false,
            supported_codecs: vec![VideoCodec::H264, VideoCodec::Hevc, VideoCodec::Av1],
            native_hevc_444: true,
        };

        let no_q = evaluate_quirks(&q, "windows", "NVIDIA GeForce RTX 4090 Laptop GPU");
        let p_tier1 = resolve_encode_plan(
            PresetId::O1OfficeCrisp,
            &StreamOverride::default(),
            &caps,
            &no_q,
            true,
            None,
            2560,
            1440,
        )
        .unwrap();
        assert_eq!(p_tier1.chroma, ChromaMode::NativeHevc444);
        assert_eq!(p_tier1.width, 2560);

        let p_tier2 = resolve_encode_plan(
            PresetId::O1OfficeCrisp,
            &StreamOverride::default(),
            &caps,
            &amd_q,
            true,
            None,
            2560,
            1440,
        )
        .unwrap();
        assert_eq!(p_tier2.chroma, ChromaMode::SplitChroma420);

        let p_bwe = resolve_encode_plan(
            PresetId::G1Competitive,
            &StreamOverride::default(),
            &caps,
            &no_q,
            false,
            Some(12_000),
            1920,
            1080,
        )
        .unwrap();
        assert_eq!(p_bwe.target_bitrate_kbps, 12_000);
    }

    #[cfg(feature = "software-codec")]
    #[test]
    fn live_h264_encode_decode_reconfigure_and_split_chroma() {
        let mut cap = rnova_capture::SyntheticCapture::new(160, 96);
        let mut enc = LiveVideoEncoder::new(160, 96, 60, 4_000).unwrap();
        let mut dec = LiveVideoDecoder::new().unwrap();

        let frame = cap.next_frame();
        let bgra = frame.bgra_cpu.unwrap();
        let pkt = enc.encode_bgra(&bgra, 160, 96, false).unwrap();
        assert!(pkt.is_keyframe);
        assert!(!pkt.nalus.is_empty());
        let decoded = dec.decode_annex_b(&pkt.nalus, false).unwrap().unwrap();
        assert_eq!((decoded.width, decoded.height), (160, 96));

        // Live reconfigure + Split-Chroma 4:4:4 round-trip
        enc.reconfigure(128, 128, 30, 2_000).unwrap();
        let pkt_sc = enc.encode_bgra(&bgra, 160, 96, true).unwrap();
        assert!(pkt_sc.split_chroma_444);
        assert!(pkt_sc.is_keyframe);
        let decoded_sc = dec.decode_annex_b(&pkt_sc.nalus, true).unwrap().unwrap();
        assert_eq!((decoded_sc.width, decoded_sc.height), (128, 64));
    }

    #[cfg(feature = "software-codec")]
    #[test]
    fn live_hd_h264_prefers_hardware_with_sw_fallback() {
        let mut cap = rnova_capture::SyntheticCapture::new(640, 360);
        let mut enc = LiveVideoEncoder::new(640, 360, 60, 6_000).unwrap();
        let mut dec = LiveVideoDecoder::new().unwrap();
        let backend = enc.backend_name();
        assert!(!backend.is_empty());
        let bgra = cap.next_frame().bgra_cpu.unwrap();
        let pkt = enc.encode_bgra(&bgra, 640, 360, false).unwrap();
        assert!(!pkt.nalus.is_empty());
        let decoded = dec.decode_annex_b(&pkt.nalus, false).unwrap().unwrap();
        assert_eq!((decoded.width, decoded.height), (640, 360));
        println!(
            "Active HD H.264 encoder backend: {backend} (hw={})",
            enc.is_hardware()
        );
    }
}
