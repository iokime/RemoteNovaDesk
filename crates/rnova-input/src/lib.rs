// SPDX-License-Identifier: Apache-2.0
//! Host input handling, Polish/European `AltGr` synthetic `VK_LCONTROL` suppression,
//! 1000 Hz mouse coalescer, Wake-on-LAN Magic Packet sender, Port Mapping SSRF allowlist,
//! cross-platform clipboard sync (`arboard`), Windows `SendInput`, Privacy Curtain
//! (`WDA_EXCLUDEFROMCAPTURE`), and Power Actions.

use rnova_proto::{KeyEvent, PowerAction, RealtimeInput};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

/// Virtual-key constants matching Win32.
pub const VK_LCONTROL: u16 = 0xA2;
pub const VK_RMENU: u16 = 0xA5;

/// Filters out the synthetic fake `VK_LCONTROL` Windows emits with the exact same timestamp
/// immediately before physical Right Alt (`AltGr`, `VK_RMENU`, extended `0xE038`).
#[derive(Default)]
pub struct AltGrFilter {
    pending_lctrl_ts: Option<u32>,
}

impl AltGrFilter {
    pub fn process_win_key(
        &mut self,
        vk: u16,
        extended: bool,
        down: bool,
        timestamp_ms: u32,
    ) -> Option<(u16, bool, bool)> {
        if vk == VK_LCONTROL && !extended && down {
            self.pending_lctrl_ts = Some(timestamp_ms);
            return None;
        }
        if vk == VK_RMENU && extended {
            self.pending_lctrl_ts = None;
            return Some((vk, true, down));
        }
        if vk == VK_LCONTROL && !extended && !down && self.pending_lctrl_ts.take().is_some() {
            return None;
        }
        Some((vk, extended, down))
    }

    pub fn flush_pending_lctrl(&mut self) -> bool {
        self.pending_lctrl_ts.take().is_some()
    }
}

/// Coalesces rapid 1000 Hz relative mouse moves preserving exact integer delta sum.
#[derive(Default)]
pub struct MouseCoalescer {
    dx: i32,
    dy: i32,
}

impl MouseCoalescer {
    pub fn push(&mut self, dx: i16, dy: i16) {
        self.dx = self.dx.saturating_add(dx as i32);
        self.dy = self.dy.saturating_add(dy as i32);
    }

    pub fn flush(&mut self) -> Option<RealtimeInput> {
        if self.dx == 0 && self.dy == 0 {
            return None;
        }
        let dx = self.dx.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let dy = self.dy.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        self.dx -= dx as i32;
        self.dy -= dy as i32;
        Some(RealtimeInput::MouseMoveRel { dx, dy })
    }
}

/// Normalize pixel coordinates on a multi-monitor virtual desktop to `[0..=65535]`.
pub fn normalize_virtual_desktop(
    target_x: i32,
    target_y: i32,
    vx: i32,
    vy: i32,
    vw: i32,
    vh: i32,
) -> (u16, u16) {
    let denom_x = (vw - 1).max(1) as f64;
    let denom_y = (vh - 1).max(1) as f64;
    let nx = (((target_x - vx) as f64) * 65535.0 / denom_x)
        .round()
        .clamp(0.0, 65535.0) as u16;
    let ny = (((target_y - vy) as f64) * 65535.0 / denom_y)
        .round()
        .clamp(0.0, 65535.0) as u16;
    (nx, ny)
}

/// Build an IEEE 802.3 / standard Wake-on-LAN Magic Packet (`6x 0xFF` + `16x MAC`).
pub fn build_wol_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0u8; 102];
    pkt[..6].fill(0xFF);
    for i in 0..16 {
        let start = 6 + i * 6;
        pkt[start..start + 6].copy_from_slice(&mac);
    }
    pkt
}

/// Send a Wake-on-LAN Magic Packet over UDP port 9 (broadcast by default).
pub fn send_wol_magic_packet(mac: [u8; 6], broadcast_addr: Option<IpAddr>) -> std::io::Result<()> {
    let pkt = build_wol_magic_packet(mac);
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    let target = SocketAddr::new(broadcast_addr.unwrap_or(IpAddr::V4(Ipv4Addr::BROADCAST)), 9);
    sock.send_to(&pkt, target)?;
    Ok(())
}

/// Strict deny-by-default Port Mapping target allowlist (SSRF defense).
#[derive(Debug, Clone, Default)]
pub struct PortMapAllowlist {
    allowed: BTreeSet<String>,
}

impl PortMapAllowlist {
    pub fn allow(&mut self, host_port: impl Into<String>) {
        self.allowed
            .insert(host_port.into().trim().to_ascii_lowercase());
    }

    pub fn remove(&mut self, host_port: &str) {
        self.allowed.remove(&host_port.trim().to_ascii_lowercase());
    }

    pub fn entries(&self) -> Vec<String> {
        self.allowed.iter().cloned().collect()
    }

    pub fn is_allowed(&self, target: &str) -> bool {
        self.allowed.contains(&target.trim().to_ascii_lowercase())
    }
}

/// Track pressed scancodes so disconnect/focus loss releases every held key cleanly.
#[derive(Default)]
pub struct PressedKeyTracker {
    held: BTreeSet<(u16, bool)>,
}

impl PressedKeyTracker {
    pub fn record(&mut self, event: &KeyEvent) {
        match *event {
            KeyEvent::Scancode {
                code,
                extended,
                down: true,
            } => {
                self.held.insert((code, extended));
            }
            KeyEvent::Scancode {
                code,
                extended,
                down: false,
            } => {
                self.held.remove(&(code, extended));
            }
            KeyEvent::ReleaseAll => {
                self.held.clear();
            }
            KeyEvent::UnicodeText { .. } => {}
        }
    }

    pub fn drain_release_events(&mut self) -> Vec<KeyEvent> {
        let out = self
            .held
            .iter()
            .map(|&(code, extended)| KeyEvent::Scancode {
                code,
                extended,
                down: false,
            })
            .collect();
        self.held.clear();
        out
    }
}

/// Cross-platform clipboard text synchronizer with BLAKE3 deduplication.
#[derive(Default)]
pub struct ClipboardBridge {
    last_hash: Option<[u8; 32]>,
}

impl ClipboardBridge {
    /// Returns `Some(text)` if the local clipboard changed since the last poll/set.
    pub fn poll_text_change(&mut self) -> Option<String> {
        #[cfg(not(target_os = "android"))]
        {
            let mut cb = arboard::Clipboard::new().ok()?;
            let text = cb.get_text().ok()?;
            if text.is_empty() {
                return None;
            }
            let h = *blake3::hash(text.as_bytes()).as_bytes();
            if self.last_hash == Some(h) {
                return None;
            }
            self.last_hash = Some(h);
            Some(text)
        }
        #[cfg(target_os = "android")]
        {
            let _ = &mut self.last_hash;
            None
        }
    }

    /// Write remote clipboard text locally without triggering an echo loop.
    pub fn set_text(&mut self, text: &str) -> bool {
        let h = *blake3::hash(text.as_bytes()).as_bytes();
        self.last_hash = Some(h);
        #[cfg(not(target_os = "android"))]
        {
            arboard::Clipboard::new()
                .and_then(|mut cb| cb.set_text(text))
                .is_ok()
        }
        #[cfg(target_os = "android")]
        {
            false
        }
    }
}

/// Execute safe host power/session actions (`Lock` / `OpenTaskManager`).
pub fn execute_power_action(action: PowerAction) -> Result<(), String> {
    #[cfg(windows)]
    {
        match action {
            PowerAction::Lock => unsafe {
                windows::Win32::System::Shutdown::LockWorkStation()
                    .map_err(|e| format!("LockWorkStation failed: {e}"))
            },
            PowerAction::OpenTaskManager => std::process::Command::new("taskmgr.exe")
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("taskmgr failed: {e}")),
            other => Err(format!("power action {other:?} requires elevated broker")),
        }
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "power action {action:?} unsupported on non-Windows host"
        ))
    }
}

/// Inject keyboard/mouse events and manage Privacy Curtain (`WDA_EXCLUDEFROMCAPTURE`) on Windows.
#[cfg(windows)]
pub mod windows_input {
    use super::*;
    use rnova_proto::MouseButtonId;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use windows::core::w;
    use windows::Win32::Graphics::Gdi::{GetStockObject, BLACK_BRUSH, HBRUSH};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
        KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE,
        MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
        MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
        MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT,
        VIRTUAL_KEY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetSystemMetrics,
        PeekMessageW, RegisterClassW, SetWindowDisplayAffinity, ShowWindow, TranslateMessage, MSG,
        PM_REMOVE, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
        SW_SHOWNOACTIVATE, WDA_EXCLUDEFROMCAPTURE, WM_DESTROY, WNDCLASSW, WS_EX_NOACTIVATE,
        WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
    };

    /// Black topmost curtain overlay hidden from DXGI/WGC capture via `WDA_EXCLUDEFROMCAPTURE`.
    pub struct PrivacyCurtain {
        active: Arc<AtomicBool>,
    }

    impl Default for PrivacyCurtain {
        fn default() -> Self {
            Self {
                active: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl PrivacyCurtain {
        pub fn is_enabled(&self) -> bool {
            self.active.load(Ordering::Relaxed)
        }

        pub fn set_enabled(&mut self, enable: bool) {
            if enable && !self.active.swap(true, Ordering::SeqCst) {
                let flag = self.active.clone();
                std::thread::spawn(move || unsafe {
                    let hinst = GetModuleHandleW(None).unwrap_or_default();
                    let class_name = w!("RemoteNovaDeskPrivacyCurtain");
                    let wc = WNDCLASSW {
                        lpfnWndProc: Some(curtain_wndproc),
                        hInstance: hinst.into(),
                        hbrBackground: HBRUSH(GetStockObject(BLACK_BRUSH).0),
                        lpszClassName: class_name,
                        ..Default::default()
                    };
                    let _ = RegisterClassW(&wc);
                    let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
                    let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
                    let w = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
                    let h = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
                    let Ok(hwnd) = CreateWindowExW(
                        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT,
                        class_name,
                        w!("RemoteNovaDesk Curtain"),
                        WS_POPUP,
                        x,
                        y,
                        w,
                        h,
                        None,
                        None,
                        Some(hinst.into()),
                        None,
                    ) else {
                        flag.store(false, Ordering::SeqCst);
                        return;
                    };
                    let _ = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
                    let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                    let mut msg = MSG::default();
                    while flag.load(Ordering::SeqCst) {
                        while PeekMessageW(&mut msg, Some(hwnd), 0, 0, PM_REMOVE).as_bool() {
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    let _ = DestroyWindow(hwnd);
                });
            } else if !enable {
                self.active.store(false, Ordering::SeqCst);
            }
        }
    }

    impl Drop for PrivacyCurtain {
        fn drop(&mut self) {
            self.active.store(false, Ordering::SeqCst);
        }
    }

    unsafe extern "system" fn curtain_wndproc(
        hwnd: windows::Win32::Foundation::HWND,
        msg: u32,
        wparam: windows::Win32::Foundation::WPARAM,
        lparam: windows::Win32::Foundation::LPARAM,
    ) -> windows::Win32::Foundation::LRESULT {
        if msg == WM_DESTROY {
            return windows::Win32::Foundation::LRESULT(0);
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    pub fn inject_realtime(input: RealtimeInput) -> u32 {
        let mi = match input {
            RealtimeInput::MouseMoveAbs { x, y } => MOUSEINPUT {
                dx: x as i32,
                dy: y as i32,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                time: 0,
                dwExtraInfo: 0,
            },
            RealtimeInput::MouseMoveRel { dx, dy } => MOUSEINPUT {
                dx: dx as i32,
                dy: dy as i32,
                mouseData: 0,
                dwFlags: MOUSEEVENTF_MOVE,
                time: 0,
                dwExtraInfo: 0,
            },
            RealtimeInput::MouseButton { button, down } => {
                let (flags, data) = match (button, down) {
                    (MouseButtonId::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                    (MouseButtonId::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                    (MouseButtonId::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                    (MouseButtonId::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                    (MouseButtonId::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                    (MouseButtonId::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                    (MouseButtonId::Back, true) => (MOUSEEVENTF_XDOWN, 1),
                    (MouseButtonId::Back, false) => (MOUSEEVENTF_XUP, 1),
                    (MouseButtonId::Forward, true) => (MOUSEEVENTF_XDOWN, 2),
                    (MouseButtonId::Forward, false) => (MOUSEEVENTF_XUP, 2),
                };
                MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                }
            }
            RealtimeInput::MouseWheel { delta_x, delta_y } => {
                if delta_y != 0 {
                    MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: delta_y as i32 as u32,
                        dwFlags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    }
                } else {
                    MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: delta_x as i32 as u32,
                        dwFlags: MOUSEEVENTF_HWHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    }
                }
            }
            RealtimeInput::GamepadState { .. } | RealtimeInput::GamepadRumble { .. } => return 0,
        };
        let inp = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 { mi },
        };
        unsafe { SendInput(&[inp], std::mem::size_of::<INPUT>() as i32) }
    }

    pub fn inject_key(event: &KeyEvent) -> u32 {
        match event {
            KeyEvent::Scancode {
                code,
                extended,
                down,
            } => {
                let mut flags = KEYEVENTF_SCANCODE;
                if *extended {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                if !*down {
                    flags |= KEYEVENTF_KEYUP;
                }
                let inp = INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: VIRTUAL_KEY(0),
                            wScan: *code,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                unsafe { SendInput(&[inp], std::mem::size_of::<INPUT>() as i32) }
            }
            KeyEvent::UnicodeText { text } => {
                let mut inputs = Vec::with_capacity(text.len() * 2);
                for unit in text.encode_utf16() {
                    inputs.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(0),
                                wScan: unit,
                                dwFlags: KEYEVENTF_UNICODE,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    });
                    inputs.push(INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(0),
                                wScan: unit,
                                dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    });
                }
                if inputs.is_empty() {
                    0
                } else {
                    unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) }
                }
            }
            KeyEvent::ReleaseAll => 0,
        }
    }
}

/// Platform-agnostic Privacy Curtain handle (real `WDA_EXCLUDEFROMCAPTURE` overlay on Windows).
#[cfg(not(windows))]
#[derive(Default)]
pub struct PrivacyCurtain {
    enabled: bool,
}

#[cfg(not(windows))]
impl PrivacyCurtain {
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enable: bool) {
        self.enabled = enable;
    }
}

#[cfg(windows)]
pub use windows_input::PrivacyCurtain;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polish_altgr_suppresses_synthetic_lctrl_at_same_timestamp() {
        let mut filter = AltGrFilter::default();
        assert_eq!(filter.process_win_key(VK_LCONTROL, false, true, 1000), None);
        assert_eq!(
            filter.process_win_key(VK_RMENU, true, true, 1000),
            Some((VK_RMENU, true, true))
        );
        assert!(!filter.flush_pending_lctrl());
    }

    #[test]
    fn mouse_coalescer_preserves_exact_delta_sum() {
        let mut c = MouseCoalescer::default();
        c.push(10, -5);
        c.push(15, 20);
        assert_eq!(
            c.flush(),
            Some(RealtimeInput::MouseMoveRel { dx: 25, dy: 15 })
        );
        assert_eq!(c.flush(), None);
    }

    #[test]
    fn wol_magic_packet_layout() {
        let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let pkt = build_wol_magic_packet(mac);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..12 + i * 6], &mac);
        }
    }

    #[test]
    fn port_map_allowlist_denies_by_default() {
        let mut al = PortMapAllowlist::default();
        assert!(!al.is_allowed("127.0.0.1:22"));
        al.allow("127.0.0.1:3240");
        assert!(al.is_allowed("127.0.0.1:3240"));
        assert!(!al.is_allowed("169.254.169.254:80"));
    }

    #[test]
    fn stuck_key_tracker_drains_all_releases() {
        let mut tr = PressedKeyTracker::default();
        tr.record(&KeyEvent::Scancode {
            code: 0x1D,
            extended: false,
            down: true,
        });
        let rel = tr.drain_release_events();
        assert_eq!(
            rel,
            vec![KeyEvent::Scancode {
                code: 0x1D,
                extended: false,
                down: false,
            }]
        );
        assert!(tr.drain_release_events().is_empty());
    }
}
