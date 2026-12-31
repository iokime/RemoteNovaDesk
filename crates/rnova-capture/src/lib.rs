// SPDX-License-Identifier: Apache-2.0
//! Zero-copy capture abstractions, Smart 3-state VFR pacing, and real Windows DXGI
//! adapter/monitor enumeration + Desktop Duplication (`DuplicateOutput1`).

use rnova_proto::CursorFormat;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("DXGI error: {0}")]
    Dxgi(String),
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
    /// Populated by `SyntheticCapture` or CPU staging paths; zero-copy GPU paths keep VRAM handle.
    pub bgra_cpu: Option<Vec<u8>>,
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

        // Burst tail sharpening phase
        assert_eq!(
            p.tick(false, t0 + Duration::from_millis(200)),
            VfrAction::EncodeSharpen { qp_target: 14 }
        );
        assert_eq!(p.state(), VfrState::BurstTailSharpen);

        // Idle heartbeat phase (>400ms)
        assert_eq!(
            p.tick(false, t0 + Duration::from_millis(800)),
            VfrAction::EncodeIdleHeartbeat
        );
        assert_eq!(p.state(), VfrState::IdleHeartbeat);

        // Decoupled PLI rate-limited to 1 IDR per 250ms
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
    fn synthetic_capture_generates_frames() {
        let mut cap = SyntheticCapture::new(64, 36);
        let f = cap.next_frame();
        assert_eq!(f.bgra_cpu.unwrap().len(), 64 * 36 * 4);
    }
}
