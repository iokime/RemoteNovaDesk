// SPDX-License-Identifier: Apache-2.0
//! Direct hardware encoder probing (dynamic DLL loading — zero proprietary SDK helper code!),
//! HLSL/WGSL Split-Chroma 4:4:4 shaders, open `quirks.toml` engine, and 3-tier 4:4:4 negotiation.

use regex::Regex;
use rnova_proto::{ChromaMode, PresetId, PresetSpec, StreamOverride, VideoCodec};
use serde::{Deserialize, Serialize};

pub const DEFAULT_QUIRKS_TOML: &str = include_str!("../quirks.toml");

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
    // Top half carries full-res Y + subsampled U/V; bottom half carries packed residual U/V.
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
                // Tier 2: Universal hardware-accelerated Split-Chroma 4:2:0!
                ChromaMode::SplitChroma420
            } else {
                // Tier 3: 10-bit 4:2:0 fallback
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

        // NVIDIA + native client -> Tier 1 HEVC 4:4:4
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

        // AMD host -> Tier 2 Split-Chroma 4:2:0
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

        // Live BWE clamp on Gaming preset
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
}
