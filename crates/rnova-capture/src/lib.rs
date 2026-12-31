// SPDX-License-Identifier: Apache-2.0
//! Zero-copy capture abstractions, Smart 3-state VFR pacing, BGRA->I420 / Split-Chroma 4:4:4
//! packing, fast scaling, and real Windows DXGI Desktop Duplication (+ GDI BitBlt fallback).

use rnova_proto::CursorFormat;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("DXGI error: {0}")]
    Dxgi(String),
    #[error("GDI capture error: {0}")]
    Gdi(String),
    #[error("capture access lost (desktop switch / mode change)")]
    AccessLost,
    #[error("unsupported on current GPU/OS: {0}")]
    Unsupported(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub index: u32,
    pub description: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub dedicated_vram_mb: u64,
    pub outputs: Vec<OutputInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputInfo {
    pub index: u32,
    pub device_name: String,
    pub width: u32,
    pub height: u32,
    pub desktop_x: i32,
    pub desktop_y: i32,
    pub primary: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[derive(Debug, Clone)]
pub struct CursorShape {
    pub shape_id: u64,
    pub format: CursorFormat,
    pub width: u32,
    pub height: u32,
    pub hotspot_x: u32,
    pub hotspot_y: u32,
    pub visible: bool,
    pub pixels: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub timestamp: Instant,
    pub dirty_rects: Vec<DirtyRect>,
    pub cursor: Option<CursorShape>,
    /// BGRA8 top-down tightly packed pixel buffer (`width * height * 4` bytes).
    pub bgra_cpu: Option<Vec<u8>>,
}

/// Fast planar YUV 4:2:0 (I420) image buffer used by software/hybrid video encoders.
#[derive(Debug, Clone)]
pub struct I420Frame {
    pub width: usize,
    pub height: usize,
    pub y: Vec<u8>,
    pub u: Vec<u8>,
    pub v: Vec<u8>,
}

/// Downscale or upscale a tightly packed BGRA8 frame to `(dst_w, dst_h)` (forced even dims).
pub fn scale_bgra(src: &[u8], src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
    let dw = (dst_w & !1).max(2) as usize;
    let dh = (dst_h & !1).max(2) as usize;
    let sw = src_w.max(1) as usize;
    let sh = src_h.max(1) as usize;
    if sw == dw && sh == dh && src.len() == sw * sh * 4 {
        return src.to_vec();
    }
    let mut dst = vec![0u8; dw * dh * 4];
    for y in 0..dh {
        let sy = (y * sh) / dh;
        let row_src = sy * sw * 4;
        let row_dst = y * dw * 4;
        for x in 0..dw {
            let sx = (x * sw) / dw;
            let si = row_src + sx * 4;
            let di = row_dst + x * 4;
            if si + 4 <= src.len() {
                dst[di..di + 4].copy_from_slice(&src[si..si + 4]);
            }
        }
    }
    dst
}

/// Convert tightly packed BGRA8 to BT.709 limited-range I420 (YUV 4:2:0).
pub fn bgra_to_i420(bgra: &[u8], width: u32, height: u32) -> I420Frame {
    let w = (width & !1).max(2) as usize;
    let h = (height & !1).max(2) as usize;
    let mut y_plane = vec![16u8; w * h];
    let mut u_plane = vec![128u8; (w / 2) * (h / 2)];
    let mut v_plane = vec![128u8; (w / 2) * (h / 2)];
    let stride = (width as usize) * 4;

    for row in 0..h {
        let src_row = row * stride;
        let dst_row = row * w;
        for col in 0..w {
            let i = src_row + col * 4;
            if i + 3 > bgra.len() {
                break;
            }
            let b = bgra[i] as i32;
            let g = bgra[i + 1] as i32;
            let r = bgra[i + 2] as i32;
            // BT.709 studio-range Y
            let y = ((47 * r + 157 * g + 16 * b + 128) >> 8) + 16;
            y_plane[dst_row + col] = y.clamp(16, 235) as u8;
        }
    }

    for row in (0..h).step_by(2) {
        let dst_uv_row = (row / 2) * (w / 2);
        for col in (0..w).step_by(2) {
            let mut r_sum = 0i32;
            let mut g_sum = 0i32;
            let mut b_sum = 0i32;
            let mut count = 0i32;
            for dy in 0..2 {
                for dx in 0..2 {
                    let i = (row + dy) * stride + (col + dx) * 4;
                    if i + 3 <= bgra.len() {
                        b_sum += bgra[i] as i32;
                        g_sum += bgra[i + 1] as i32;
                        r_sum += bgra[i + 2] as i32;
                        count += 1;
                    }
                }
            }
            if count > 0 {
                let r = r_sum / count;
                let g = g_sum / count;
                let b = b_sum / count;
                let u = ((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128;
                let v = ((112 * r - 102 * g - 10 * b + 128) >> 8) + 128;
                u_plane[dst_uv_row + (col / 2)] = u.clamp(16, 240) as u8;
                v_plane[dst_uv_row + (col / 2)] = v.clamp(16, 240) as u8;
            }
        }
    }

    I420Frame {
        width: w,
        height: h,
        y: y_plane,
        u: u_plane,
        v: v_plane,
    }
}

/// Convert tightly packed BGRA8 to BT.709 studio-range NV12 (Y plane `w*h` + interleaved UV `w*h/2`).
/// Used by hardware Media Foundation H.264 encoders (NVENC / AMF / Intel QSV).
pub fn bgra_to_nv12(bgra: &[u8], width: u32, height: u32) -> Vec<u8> {
    let w = (width & !1).max(2) as usize;
    let h = (height & !1).max(2) as usize;
    let y_size = w * h;
    let mut nv12 = vec![0u8; y_size + y_size / 2];
    nv12[..y_size].fill(16);
    nv12[y_size..].fill(128);
    let stride = (width as usize) * 4;

    for row in 0..h {
        let src_row = row * stride;
        let dst_row = row * w;
        for col in 0..w {
            let i = src_row + col * 4;
            if i + 3 > bgra.len() {
                break;
            }
            let b = bgra[i] as i32;
            let g = bgra[i + 1] as i32;
            let r = bgra[i + 2] as i32;
            let y = ((47 * r + 157 * g + 16 * b + 128) >> 8) + 16;
            nv12[dst_row + col] = y.clamp(16, 235) as u8;
        }
    }

    for row in (0..h).step_by(2) {
        let dst_uv_row = y_size + (row / 2) * w;
        for col in (0..w).step_by(2) {
            let mut r_sum = 0i32;
            let mut g_sum = 0i32;
            let mut b_sum = 0i32;
            let mut count = 0i32;
            for dy in 0..2 {
                for dx in 0..2 {
                    let i = (row + dy) * stride + (col + dx) * 4;
                    if i + 3 <= bgra.len() {
                        b_sum += bgra[i] as i32;
                        g_sum += bgra[i + 1] as i32;
                        r_sum += bgra[i + 2] as i32;
                        count += 1;
                    }
                }
            }
            if count > 0 {
                let r = r_sum / count;
                let g = g_sum / count;
                let b = b_sum / count;
                let u = ((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128;
                let v = ((112 * r - 102 * g - 10 * b + 128) >> 8) + 128;
                nv12[dst_uv_row + col] = u.clamp(16, 240) as u8;
                nv12[dst_uv_row + col + 1] = v.clamp(16, 240) as u8;
            }
        }
    }

    nv12
}

/// Pack a **Tier-2 Universal Split-Chroma 4:4:4** frame inside a double-height 4:2:0-compatible
/// BGRA image: top half carries the base RGB image, bottom half carries high-frequency RGB chroma
/// residual centered at 128 so any H.264/HEVC/AV1 4:2:0 encoder preserves crisp text edges.
pub fn pack_split_chroma_bgra(bgra: &[u8], width: u32, height: u32) -> (Vec<u8>, u32, u32) {
    let w = (width & !1).max(2) as usize;
    let h = (height & !1).max(2) as usize;
    let out_h = h * 2;
    let mut out = vec![0u8; w * out_h * 4];
    let stride = w * 4;

    // Top half: original RGB
    let copy_len = (w * h * 4).min(bgra.len());
    out[..copy_len].copy_from_slice(&bgra[..copy_len]);

    // Bottom half: difference between full-res pixel and its 2x2 chroma-blurred neighbor
    for row in (0..h).step_by(2) {
        for col in (0..w).step_by(2) {
            let mut sum = [0i32; 3];
            for dy in 0..2 {
                for dx in 0..2 {
                    let si = (row + dy) * stride + (col + dx) * 4;
                    if si + 3 <= bgra.len() {
                        sum[0] += bgra[si] as i32;
                        sum[1] += bgra[si + 1] as i32;
                        sum[2] += bgra[si + 2] as i32;
                    }
                }
            }
            let avg = [sum[0] / 4, sum[1] / 4, sum[2] / 4];
            for dy in 0..2 {
                for dx in 0..2 {
                    let si = (row + dy) * stride + (col + dx) * 4;
                    let di = (h + row + dy) * stride + (col + dx) * 4;
                    if si + 3 <= bgra.len() && di + 4 <= out.len() {
                        out[di] = (128 + (bgra[si] as i32 - avg[0])).clamp(0, 255) as u8;
                        out[di + 1] = (128 + (bgra[si + 1] as i32 - avg[1])).clamp(0, 255) as u8;
                        out[di + 2] = (128 + (bgra[si + 2] as i32 - avg[2])).clamp(0, 255) as u8;
                        out[di + 3] = 255;
                    }
                }
            }
        }
    }
    (out, w as u32, out_h as u32)
}

/// Reconstruct a crisp RGBA frame from a decoded Split-Chroma 4:4:4 double-height frame.
pub fn unpack_split_chroma_rgba(
    rgba: &[u8],
    width: u32,
    packed_height: u32,
) -> (Vec<u8>, u32, u32) {
    let w = width as usize;
    let h = (packed_height / 2) as usize;
    let stride = w * 4;
    let mut out = vec![255u8; w * h * 4];
    for row in 0..h {
        for col in 0..w {
            let bi = row * stride + col * 4;
            let ri = (h + row) * stride + col * 4;
            if ri + 3 <= rgba.len() {
                for c in 0..3 {
                    let base = rgba[bi + c] as i32;
                    let delta = rgba[ri + c] as i32 - 128;
                    out[bi + c] = (base + (delta / 2)).clamp(0, 255) as u8;
                }
                out[bi + 3] = 255;
            }
        }
    }
    (out, width, h as u32)
}

/// Smart 3-state VFR pacing state machine (prevents WebRTC tail-loss & HW decoder stalls).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfrState {
    Active,
    BurstTailSharpen,
    IdleHeartbeat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfrAction {
    Skip,
    EncodeNormal,
    EncodeSharpen { qp_target: u8 },
    EncodeSkipPFlush,
    EncodeIdleHeartbeat,
    EncodePliIdr,
}

pub struct VfrPacer {
    vfr_enabled: bool,
    max_fps: u32,
    last_dirty_at: Instant,
    last_emit_at: Instant,
    last_pli_idr_at: Option<Instant>,
    sharpen_sent: u8,
    flush_sent: u8,
    state: VfrState,
}

impl VfrPacer {
    pub const ACTIVE_WINDOW: Duration = Duration::from_millis(150);
    pub const TAIL_WINDOW: Duration = Duration::from_millis(400);
    pub const IDLE_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(500); // 2 FPS Skip-P
    pub const MIN_PLI_IDR_INTERVAL: Duration = Duration::from_millis(250);

    pub fn new(vfr_enabled: bool, max_fps: u32, now: Instant) -> Self {
        Self {
            vfr_enabled,
            max_fps: max_fps.max(1),
            last_dirty_at: now,
            last_emit_at: now - Duration::from_secs(1),
            last_pli_idr_at: None,
            sharpen_sent: 0,
            flush_sent: 0,
            state: VfrState::Active,
        }
    }

    pub fn set_mode(&mut self, vfr_enabled: bool, max_fps: u32) {
        self.vfr_enabled = vfr_enabled;
        self.max_fps = max_fps.max(1);
    }

    pub fn state(&self) -> VfrState {
        self.state
    }

    /// Decoupled PLI/FIR handler — responds even during idle heartbeat (rate-limited to 1/250ms).
    pub fn on_pli_request(&mut self, now: Instant) -> VfrAction {
        if let Some(prev) = self.last_pli_idr_at {
            if now.duration_since(prev) < Self::MIN_PLI_IDR_INTERVAL {
                return VfrAction::Skip;
            }
        }
        self.last_pli_idr_at = Some(now);
        self.last_emit_at = now;
        VfrAction::EncodePliIdr
    }

    /// Decide what frame action to take on the next tick.
    pub fn tick(&mut self, has_dirty_rects: bool, now: Instant) -> VfrAction {
        let min_frame_gap = Duration::from_micros(1_000_000 / self.max_fps as u64);
        if !self.vfr_enabled {
            if now.duration_since(self.last_emit_at) >= min_frame_gap {
                self.last_emit_at = now;
                self.state = VfrState::Active;
                return VfrAction::EncodeNormal;
            }
            return VfrAction::Skip;
        }

        if has_dirty_rects {
            self.last_dirty_at = now;
            self.sharpen_sent = 0;
            self.flush_sent = 0;
            self.state = VfrState::Active;
            if now.duration_since(self.last_emit_at) >= min_frame_gap {
                self.last_emit_at = now;
                return VfrAction::EncodeNormal;
            }
            return VfrAction::Skip;
        }

        let idle_for = now.duration_since(self.last_dirty_at);
        if idle_for < Self::ACTIVE_WINDOW {
            self.state = VfrState::Active;
            return VfrAction::Skip;
        }

        if idle_for < Self::TAIL_WINDOW {
            self.state = VfrState::BurstTailSharpen;
            if self.sharpen_sent < 2
                && now.duration_since(self.last_emit_at) >= Duration::from_millis(80)
            {
                self.sharpen_sent += 1;
                self.last_emit_at = now;
                return VfrAction::EncodeSharpen { qp_target: 14 };
            }
            if self.sharpen_sent >= 2
                && self.flush_sent < 2
                && now.duration_since(self.last_emit_at) >= Duration::from_millis(30)
            {
                self.flush_sent += 1;
                self.last_emit_at = now;
                return VfrAction::EncodeSkipPFlush;
            }
            return VfrAction::Skip;
        }

        self.state = VfrState::IdleHeartbeat;
        if now.duration_since(self.last_emit_at) >= Self::IDLE_HEARTBEAT_INTERVAL {
            self.last_emit_at = now;
            return VfrAction::EncodeIdleHeartbeat;
        }
        VfrAction::Skip
    }
}

/// Enumerate DXGI graphics adapters and attached outputs (works cleanly on Optimus/hybrid laptops).
#[cfg(windows)]
pub fn enumerate_dxgi_adapters() -> Result<Vec<AdapterInfo>, CaptureError> {
    use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory1, DXGI_ERROR_NOT_FOUND};

    let mut adapters = Vec::new();
    unsafe {
        let factory: IDXGIFactory1 =
            CreateDXGIFactory1().map_err(|e| CaptureError::Dxgi(e.to_string()))?;
        let mut idx = 0u32;
        loop {
            let adapter = match factory.EnumAdapters1(idx) {
                Ok(a) => a,
                Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(e) => return Err(CaptureError::Dxgi(e.to_string())),
            };
            let desc = adapter
                .GetDesc1()
                .map_err(|e| CaptureError::Dxgi(e.to_string()))?;
            let name_len = desc
                .Description
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(desc.Description.len());
            let description = String::from_utf16_lossy(&desc.Description[..name_len]);

            let mut outputs = Vec::new();
            let mut oidx = 0u32;
            loop {
                let output = match adapter.EnumOutputs(oidx) {
                    Ok(o) => o,
                    Err(e) if e.code() == DXGI_ERROR_NOT_FOUND => break,
                    Err(_) => break,
                };
                if let Ok(odesc) = output.GetDesc() {
                    let oname_len = odesc
                        .DeviceName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(odesc.DeviceName.len());
                    let device_name = String::from_utf16_lossy(&odesc.DeviceName[..oname_len]);
                    let r = odesc.DesktopCoordinates;
                    outputs.push(OutputInfo {
                        index: oidx,
                        device_name,
                        width: (r.right - r.left).max(0) as u32,
                        height: (r.bottom - r.top).max(0) as u32,
                        desktop_x: r.left,
                        desktop_y: r.top,
                        primary: r.left == 0 && r.top == 0,
                    });
                }
                oidx += 1;
            }

            adapters.push(AdapterInfo {
                index: idx,
                description,
                vendor_id: desc.VendorId,
                device_id: desc.DeviceId,
                dedicated_vram_mb: (desc.DedicatedVideoMemory / (1024 * 1024)) as u64,
                outputs,
            });
            idx += 1;
        }
    }
    Ok(adapters)
}

#[cfg(not(windows))]
pub fn enumerate_dxgi_adapters() -> Result<Vec<AdapterInfo>, CaptureError> {
    Ok(Vec::new())
}

/// Real Windows desktop capturer: DXGI `DuplicateOutput` primary path with automatic
/// Win32 GDI `BitBlt` fallback so capture succeeds on hybrid Optimus, RDP, and headless desktops.
#[cfg(windows)]
pub mod windows_capture {
    use super::*;
    use windows::core::Interface;
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
        D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    };
    use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
        DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
    };
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

    /// Capture the primary Windows monitor using fast GDI `BitBlt` (reliable universal fallback).
    pub fn capture_gdi_primary() -> Result<CapturedFrame, CaptureError> {
        unsafe {
            let width = GetSystemMetrics(SM_CXSCREEN).max(2) as u32;
            let height = GetSystemMetrics(SM_CYSCREEN).max(2) as u32;
            let hdc_screen = GetDC(None);
            if hdc_screen.is_invalid() {
                return Err(CaptureError::Gdi("GetDC(NULL) failed".into()));
            }
            let hdc_mem = CreateCompatibleDC(Some(hdc_screen));
            let hbmp = CreateCompatibleBitmap(hdc_screen, width as i32, height as i32);
            let old_obj = SelectObject(hdc_mem, hbmp.into());

            let blt_ok = BitBlt(
                hdc_mem,
                0,
                0,
                width as i32,
                height as i32,
                Some(hdc_screen),
                0,
                0,
                SRCCOPY,
            );
            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width as i32,
                    biHeight: -(height as i32), // top-down
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut bgra = vec![0u8; (width * height * 4) as usize];
            let rows = GetDIBits(
                hdc_mem,
                hbmp,
                0,
                height,
                Some(bgra.as_mut_ptr() as *mut _),
                &mut bmi,
                DIB_RGB_COLORS,
            );

            SelectObject(hdc_mem, old_obj);
            let _ = DeleteObject(hbmp.into());
            let _ = DeleteDC(hdc_mem);
            ReleaseDC(None, hdc_screen);

            if blt_ok.is_err() || rows == 0 {
                return Err(CaptureError::Gdi(
                    "BitBlt/GetDIBits returned no pixels".into(),
                ));
            }
            Ok(CapturedFrame {
                width,
                height,
                timestamp: Instant::now(),
                dirty_rects: vec![DirtyRect {
                    left: 0,
                    top: 0,
                    right: width as i32,
                    bottom: height as i32,
                }],
                cursor: None,
                bgra_cpu: Some(bgra),
            })
        }
    }

    /// Stateful DXGI Desktop Duplication capturer with multi-monitor selection,
    /// `DXGI_ERROR_ACCESS_LOST` Secure Desktop detection + auto-recovery, and GDI fallback.
    pub struct DxgiDesktopCapturer {
        device: Option<ID3D11Device>,
        ctx: Option<ID3D11DeviceContext>,
        dupl: Option<IDXGIOutputDuplication>,
        staging: Option<ID3D11Texture2D>,
        width: u32,
        height: u32,
        output_index: usize,
        pub secure_desktop_active: bool,
        last_dxgi_retry: Option<Instant>,
        last_frame: Option<Vec<u8>>,
        pub backend: &'static str,
    }

    impl Default for DxgiDesktopCapturer {
        fn default() -> Self {
            Self::new()
        }
    }

    impl DxgiDesktopCapturer {
        pub fn new() -> Self {
            Self::new_for_output(0)
        }

        pub fn new_for_output(output_index: usize) -> Self {
            let mut cap = Self {
                device: None,
                ctx: None,
                dupl: None,
                staging: None,
                width: 0,
                height: 0,
                output_index,
                secure_desktop_active: false,
                last_dxgi_retry: None,
                last_frame: None,
                backend: "gdi",
            };
            if cap.try_init_dxgi().is_ok() {
                cap.backend = "dxgi";
            }
            cap
        }

        pub fn list_outputs() -> Vec<String> {
            let Ok(adapters) = enumerate_dxgi_adapters() else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for a in adapters {
                for o in a.outputs {
                    let primary = if o.primary { " (Primary)" } else { "" };
                    out.push(format!(
                        "{}: {}x{}{} — {}",
                        out.len(),
                        o.width,
                        o.height,
                        primary,
                        a.description
                    ));
                }
            }
            out
        }

        pub fn set_output(&mut self, index: usize) {
            if self.output_index != index {
                self.output_index = index;
                self.dupl = None;
                self.staging = None;
                self.device = None;
                self.ctx = None;
                self.last_frame = None;
                if self.try_init_dxgi().is_ok() {
                    self.backend = "dxgi";
                    self.secure_desktop_active = false;
                } else {
                    self.backend = "gdi";
                }
            }
        }

        pub fn active_output(&self) -> usize {
            self.output_index
        }

        fn try_init_dxgi(&mut self) -> Result<(), CaptureError> {
            unsafe {
                let factory: IDXGIFactory1 =
                    CreateDXGIFactory1().map_err(|e| CaptureError::Dxgi(e.to_string()))?;
                let mut flat_idx = 0usize;
                let mut aidx = 0u32;
                while let Ok(adapter) = factory.EnumAdapters1(aidx) {
                    let mut oidx = 0u32;
                    while let Ok(output) = adapter.EnumOutputs(oidx) {
                        if flat_idx == self.output_index {
                            let odesc = output
                                .GetDesc()
                                .map_err(|e| CaptureError::Dxgi(e.to_string()))?;
                            let w = (odesc.DesktopCoordinates.right - odesc.DesktopCoordinates.left)
                                .max(2) as u32;
                            let h = (odesc.DesktopCoordinates.bottom - odesc.DesktopCoordinates.top)
                                .max(2) as u32;
                            let mut device: Option<ID3D11Device> = None;
                            let mut ctx: Option<ID3D11DeviceContext> = None;
                            D3D11CreateDevice(
                                &adapter,
                                D3D_DRIVER_TYPE_UNKNOWN,
                                Default::default(),
                                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                                None,
                                D3D11_SDK_VERSION,
                                Some(&mut device),
                                None,
                                Some(&mut ctx),
                            )
                            .map_err(|e| CaptureError::Dxgi(e.to_string()))?;
                            let device =
                                device.ok_or_else(|| CaptureError::Dxgi("no device".into()))?;
                            let ctx = ctx.ok_or_else(|| CaptureError::Dxgi("no ctx".into()))?;
                            let output1: IDXGIOutput1 = output
                                .cast()
                                .map_err(|e| CaptureError::Dxgi(e.to_string()))?;
                            let dupl = output1
                                .DuplicateOutput(&device)
                                .map_err(|e| CaptureError::Dxgi(e.to_string()))?;
                            let desc = D3D11_TEXTURE2D_DESC {
                                Width: w,
                                Height: h,
                                MipLevels: 1,
                                ArraySize: 1,
                                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                                SampleDesc: DXGI_SAMPLE_DESC {
                                    Count: 1,
                                    Quality: 0,
                                },
                                Usage: D3D11_USAGE_STAGING,
                                BindFlags: 0,
                                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                                MiscFlags: 0,
                            };
                            let mut staging: Option<ID3D11Texture2D> = None;
                            device
                                .CreateTexture2D(&desc, None, Some(&mut staging))
                                .map_err(|e| CaptureError::Dxgi(e.to_string()))?;
                            self.device = Some(device);
                            self.ctx = Some(ctx);
                            self.dupl = Some(dupl);
                            self.staging = staging;
                            self.width = w;
                            self.height = h;
                            self.secure_desktop_active = false;
                            return Ok(());
                        }
                        flat_idx += 1;
                        oidx += 1;
                    }
                    aidx += 1;
                }
                Err(CaptureError::Dxgi("requested DXGI output not found".into()))
            }
        }

        /// Capture next frame (returns `Ok((frame, had_dirty_update))`).
        pub fn capture_next(
            &mut self,
            timeout_ms: u32,
        ) -> Result<(CapturedFrame, bool), CaptureError> {
            // Auto-recover DXGI every 2 seconds after Secure Desktop / mode change
            if self.dupl.is_none() && self.secure_desktop_active {
                let due = self
                    .last_dxgi_retry
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(2));
                if due {
                    self.last_dxgi_retry = Some(Instant::now());
                    if self.try_init_dxgi().is_ok() {
                        self.backend = "dxgi";
                        self.secure_desktop_active = false;
                    }
                }
            }

            if let (Some(dupl), Some(ctx), Some(staging)) =
                (self.dupl.clone(), self.ctx.clone(), self.staging.clone())
            {
                unsafe {
                    let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
                    let mut res: Option<IDXGIResource> = None;
                    match dupl.AcquireNextFrame(timeout_ms, &mut info, &mut res) {
                        Ok(()) => {
                            let dirty = info.AccumulatedFrames > 0 || self.last_frame.is_none();
                            let mut copied = None;
                            if let Some(r) = res {
                                if let Ok(tex) = r.cast::<ID3D11Texture2D>() {
                                    ctx.CopyResource(&staging, &tex);
                                    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                                    if ctx
                                        .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                                        .is_ok()
                                    {
                                        let row_bytes = (self.width * 4) as usize;
                                        let mut bgra = vec![0u8; row_bytes * self.height as usize];
                                        let src_ptr = mapped.pData as *const u8;
                                        let pitch = mapped.RowPitch as usize;
                                        for y in 0..self.height as usize {
                                            std::ptr::copy_nonoverlapping(
                                                src_ptr.add(y * pitch),
                                                bgra.as_mut_ptr().add(y * row_bytes),
                                                row_bytes,
                                            );
                                        }
                                        ctx.Unmap(&staging, 0);
                                        copied = Some(bgra);
                                    }
                                }
                            }
                            let _ = dupl.ReleaseFrame();
                            if let Some(bgra) = copied {
                                self.last_frame = Some(bgra.clone());
                                return Ok((
                                    CapturedFrame {
                                        width: self.width,
                                        height: self.height,
                                        timestamp: Instant::now(),
                                        dirty_rects: vec![DirtyRect {
                                            left: 0,
                                            top: 0,
                                            right: self.width as i32,
                                            bottom: self.height as i32,
                                        }],
                                        cursor: None,
                                        bgra_cpu: Some(bgra),
                                    },
                                    dirty,
                                ));
                            }
                        }
                        Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                            if let Some(prev) = self.last_frame.clone() {
                                return Ok((
                                    CapturedFrame {
                                        width: self.width,
                                        height: self.height,
                                        timestamp: Instant::now(),
                                        dirty_rects: Vec::new(),
                                        cursor: None,
                                        bgra_cpu: Some(prev),
                                    },
                                    false,
                                ));
                            }
                        }
                        Err(e) if e.code() == DXGI_ERROR_ACCESS_LOST => {
                            // Secure Desktop / UAC / Lock Screen or display mode switch
                            self.dupl = None;
                            self.secure_desktop_active = true;
                            self.last_dxgi_retry = Some(Instant::now());
                            self.backend = "gdi";
                        }
                        Err(_) => {
                            self.dupl = None;
                            self.backend = "gdi";
                        }
                    }
                }
            }
            let frame = capture_gdi_primary()?;
            let changed = self.last_frame.as_deref() != frame.bgra_cpu.as_deref();
            self.last_frame = frame.bgra_cpu.clone();
            self.width = frame.width;
            self.height = frame.height;
            Ok((frame, changed))
        }
    }
}

/// Platform-independent desktop capture wrapper (DXGI/GDI on Windows, synthetic pattern on Linux/CI).
pub struct DesktopCapturer {
    #[cfg(windows)]
    inner: windows_capture::DxgiDesktopCapturer,
    #[cfg(not(windows))]
    synthetic: SyntheticCapture,
}

impl Default for DesktopCapturer {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopCapturer {
    pub fn new() -> Self {
        Self::new_for_monitor(0)
    }

    pub fn new_for_monitor(index: usize) -> Self {
        Self {
            #[cfg(windows)]
            inner: windows_capture::DxgiDesktopCapturer::new_for_output(index),
            #[cfg(not(windows))]
            synthetic: {
                let _ = index;
                SyntheticCapture::new(1280, 720)
            },
        }
    }

    pub fn list_monitors(&self) -> Vec<String> {
        #[cfg(windows)]
        {
            windows_capture::DxgiDesktopCapturer::list_outputs()
        }
        #[cfg(not(windows))]
        {
            vec!["0: 1280x720 (Synthetic)".into()]
        }
    }

    pub fn set_monitor(&mut self, index: usize) {
        #[cfg(windows)]
        self.inner.set_output(index);
        #[cfg(not(windows))]
        let _ = index;
    }

    pub fn is_secure_desktop_active(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.secure_desktop_active
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    pub fn backend_name(&self) -> &'static str {
        #[cfg(windows)]
        {
            self.inner.backend
        }
        #[cfg(not(windows))]
        {
            "synthetic"
        }
    }

    pub fn capture_next(&mut self, timeout_ms: u32) -> Result<(CapturedFrame, bool), CaptureError> {
        #[cfg(windows)]
        {
            self.inner.capture_next(timeout_ms)
        }
        #[cfg(not(windows))]
        {
            let _ = timeout_ms;
            Ok((self.synthetic.next_frame(), true))
        }
    }
}

/// Synthetic capture source for headless Linux/CI testing.
pub struct SyntheticCapture {
    pub width: u32,
    pub height: u32,
    frame_idx: u64,
}

impl SyntheticCapture {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            frame_idx: 0,
        }
    }

    pub fn next_frame(&mut self) -> CapturedFrame {
        self.frame_idx += 1;
        let len = (self.width * self.height * 4) as usize;
        let mut bgra = vec![0u8; len];
        let v = (self.frame_idx % 255) as u8;
        for px in bgra.as_chunks_mut::<4>().0 {
            px[0] = v;
            px[1] = v.wrapping_add(64);
            px[2] = 0x20;
            px[3] = 0xFF;
        }
        CapturedFrame {
            width: self.width,
            height: self.height,
            timestamp: Instant::now(),
            dirty_rects: vec![DirtyRect {
                left: 0,
                top: 0,
                right: self.width as i32,
                bottom: self.height as i32,
            }],
            cursor: None,
            bgra_cpu: Some(bgra),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vfr_pacer_three_state_machine_and_pli_rate_limit() {
        let t0 = Instant::now();
        let mut p = VfrPacer::new(true, 60, t0);
        assert_eq!(p.tick(true, t0), VfrAction::EncodeNormal);
        assert_eq!(p.state(), VfrState::Active);

        assert_eq!(
            p.tick(false, t0 + Duration::from_millis(200)),
            VfrAction::EncodeSharpen { qp_target: 14 }
        );
        assert_eq!(p.state(), VfrState::BurstTailSharpen);

        assert_eq!(
            p.tick(false, t0 + Duration::from_millis(800)),
            VfrAction::EncodeIdleHeartbeat
        );
        assert_eq!(p.state(), VfrState::IdleHeartbeat);

        assert_eq!(
            p.on_pli_request(t0 + Duration::from_millis(850)),
            VfrAction::EncodePliIdr
        );
        assert_eq!(
            p.on_pli_request(t0 + Duration::from_millis(900)),
            VfrAction::Skip
        );
        assert_eq!(
            p.on_pli_request(t0 + Duration::from_millis(1200)),
            VfrAction::EncodePliIdr
        );
    }

    #[test]
    fn synthetic_scale_i420_and_split_chroma_roundtrip() {
        let mut cap = SyntheticCapture::new(64, 36);
        let f = cap.next_frame();
        let bgra = f.bgra_cpu.unwrap();
        assert_eq!(bgra.len(), 64 * 36 * 4);

        let scaled = scale_bgra(&bgra, 64, 36, 32, 18);
        assert_eq!(scaled.len(), 32 * 18 * 4);

        let i420 = bgra_to_i420(&scaled, 32, 18);
        assert_eq!(i420.y.len(), 32 * 18);
        assert_eq!(i420.u.len(), 16 * 9);
        assert_eq!(i420.v.len(), 16 * 9);

        let (packed, pw, ph) = pack_split_chroma_bgra(&scaled, 32, 18);
        assert_eq!((pw, ph), (32, 36));
        let (unpacked, uw, uh) = unpack_split_chroma_rgba(&packed, pw, ph);
        assert_eq!((uw, uh), (32, 18));
        assert_eq!(unpacked.len(), 32 * 18 * 4);

        let nv12 = bgra_to_nv12(&scaled, 32, 18);
        assert_eq!(nv12.len(), 32 * 18 + (32 * 18) / 2);
        assert!((16..=235).contains(&nv12[0]));
        assert!((16..=240).contains(&nv12[32 * 18]));
        assert!((16..=240).contains(&nv12[32 * 18 + 1]));
    }
}
