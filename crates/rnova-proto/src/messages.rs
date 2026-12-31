// SPDX-License-Identifier: Apache-2.0
//! Signaling, Noise/SIGMA handshake, and control DataChannel message schemas.

use crate::codec::ProtoError;
use crate::presets::{ChromaMode, PresetId, StreamOverride, VideoCodec};
use bitflags::bitflags;
use serde::{Deserialize, Serialize};
use std::path::Component;

/// Locked WebRTC DTLS role preventing RFC 8122 active/passive swaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DtlsRole {
    /// Host is always passive.
    Passive,
    /// Client is always active.
    Active,
}

impl DtlsRole {
    pub fn as_sdp_str(self) -> &'static str {
        match self {
            DtlsRole::Passive => "passive",
            DtlsRole::Active => "active",
        }
    }
}

bitflags! {
    /// Capability bitmask carried in `COSE_Sign1` delegated certificates.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub struct CapabilityFlags: u32 {
        const VIDEO          = 1 << 0;
        const AUDIO          = 1 << 1;
        const INPUT          = 1 << 2;
        const CLIPBOARD      = 1 << 3;
        const FILES          = 1 << 4;
        const TERMINAL       = 1 << 5;
        const PORT_MAP       = 1 << 6;
        const POWER_WAKE     = 1 << 7;
        const POWER_CTRL     = 1 << 8;
        const LOCK           = 1 << 9;
        const SECURE_DESKTOP = 1 << 10;
        const PAIR           = 1 << 11;
        const ADMIN          = 1 << 12;
        const ANNOTATE       = 1 << 13;

        /// Default maximum capabilities allowed on browser clients.
        const BROWSER_MAX = Self::VIDEO.bits()
            | Self::AUDIO.bits()
            | Self::INPUT.bits()
            | Self::CLIPBOARD.bits()
            | Self::FILES.bits()
            | Self::TERMINAL.bits()
            | Self::PORT_MAP.bits()
            | Self::POWER_WAKE.bits()
            | Self::LOCK.bits()
            | Self::ANNOTATE.bits();

        /// Full owner capabilities (native trusted devices only).
        const OWNER_ALL = Self::BROWSER_MAX.bits()
            | Self::POWER_CTRL.bits()
            | Self::SECURE_DESKTOP.bits()
            | Self::PAIR.bits()
            | Self::ADMIN.bits();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    OwnerAdmin,
    NativeClient,
    BrowserPersistent,
    BrowserEphemeral,
    GuestAssist,
}

impl DeviceClass {
    pub fn is_browser(self) -> bool {
        matches!(self, Self::BrowserPersistent | Self::BrowserEphemeral)
    }

    pub fn max_ttl_seconds(self) -> i64 {
        match self {
            Self::OwnerAdmin => 30 * 86_400,
            Self::NativeClient => 30 * 86_400,
            Self::BrowserPersistent => 24 * 3_600,
            Self::BrowserEphemeral => 2 * 3_600,
            Self::GuestAssist => 600,
        }
    }
}

/// Top-level JSON text frame exchanged with the untrusted `rnova-signal` WebSocket VPS.
///
/// SDP offers, answers, and ICE candidates NEVER appear in plaintext here —
/// they travel exclusively inside `CipherEnvelope.ciphertext`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalingMsg {
    /// Sent by VPS immediately upon WebSocket connect.
    Challenge {
        nonce_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pow_bits: Option<u8>,
    },
    /// Host proves possession of its ECDSA P-256 identity key to claim its routing ID.
    HostRegister {
        pubkey_sec1_hex: String,
        timestamp_unix: i64,
        signature_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pow_nonce: Option<u64>,
        /// Optional ephemeral Remote Assist room code (e.g. `XXXX-XXXX`) routed to this host.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assist_room_id: Option<String>,
    },
    HostRegistered {
        host_id: String,
    },
    /// Client opens a routed session mailbox to `target_host_id`.
    SessionOpen {
        target_host_id: String,
        session_id: String,
        /// Optional one-time assist/pairing code ID (opaque routing hint only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assist_room_id: Option<String>,
    },
    SessionOpened {
        session_id: String,
        peer_role: String,
    },
    /// Opaque Noise/SIGMA handshake or AEAD-encrypted signaling payload.
    CipherEnvelope {
        session_id: String,
        seq: u64,
        payload_b64: String,
    },
    /// Optional Stage-2 emergency TURN credential request (only after P2P ICE fails).
    EmergencyTurnReq {
        session_id: String,
    },
    EmergencyTurnResp {
        session_id: String,
        uris: Vec<String>,
        username: String,
        credential: String,
        ttl_secs: u64,
    },
    Heartbeat {
        ts_unix: i64,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Encrypted signaling inner messages transported strictly inside the Noise tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EncryptedSignal {
    SdpOffer {
        sdp: String,
    },
    SdpAnswer {
        sdp: String,
    },
    IceCandidate {
        candidate: String,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u32>,
    },
    IceRestart {
        sdp: String,
    },
    Hangup {
        reason: String,
    },
}

/// Client hello sent in Noise/SIGMA Msg 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigmaClientHello {
    pub proto_version: u8,
    pub eph_pubkey: [u8; 32],
    pub session_nonce: [u8; 16],
    pub timestamp_unix: i64,
}

/// Host auth payload encrypted inside Noise/SIGMA Msg 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigmaHostAuth {
    pub host_device_id: [u8; 16],
    pub host_pubkey_sec1: Vec<u8>,
    pub host_cert_cose: Option<Vec<u8>>,
    pub host_dtls_fp_sha256: [u8; 32],
    pub dtls_role: DtlsRole,
    pub timestamp_unix: i64,
    /// ECDSA P-256 signature (low-S) over transcript hash `h_2 || "RND-v1-host" || ...`.
    pub signature: Vec<u8>,
}

/// Client auth payload encrypted inside Noise/SIGMA Msg 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigmaClientAuth {
    pub client_device_id: [u8; 16],
    pub client_pubkey_sec1: Vec<u8>,
    pub client_cert_cose: Option<Vec<u8>>,
    pub client_dtls_fp_sha256: [u8; 32],
    pub dtls_role: DtlsRole,
    pub stapled_crl_cose: Option<Vec<u8>>,
    pub timestamp_unix: i64,
    /// ECDSA P-256 signature (low-S) over transcript hash `h_3 || "RND-v1-client" || ...`.
    pub signature: Vec<u8>,
}

/// Keyboard input event carried reliably over the `"control"` DataChannel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyEvent {
    /// Physical hardware scan code (PS/2 Set 1 / HID-mapped).
    Scancode {
        code: u16,
        extended: bool,
        down: bool,
    },
    /// Unicode text injection (Android IME or mismatched layout in office mode).
    UnicodeText { text: String },
    /// Release all held modifiers (focus loss / disconnect safety).
    ReleaseAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CursorFormat {
    Monochrome,
    ColorBgra,
    MaskedColor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerAction {
    Lock,
    Sleep,
    Reboot,
    Shutdown,
    OpenTaskManager,
    SendSas,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardPayload {
    Text { text: String },
    PngImage { data: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileTransferMsg {
    Offer {
        transfer_id: u64,
        relative_path: String,
        size_bytes: u64,
        blake3_hex: String,
    },
    Accept {
        transfer_id: u64,
        resume_offset: u64,
    },
    Reject {
        transfer_id: u64,
        reason: String,
    },
    Chunk {
        transfer_id: u64,
        offset: u64,
        data: Vec<u8>,
    },
    Complete {
        transfer_id: u64,
        blake3_hex: String,
    },
    Cancel {
        transfer_id: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PortMapMsg {
    OpenTcp { stream_id: u32, target: String },
    OpenUdp { stream_id: u32, target: String },
    Opened { stream_id: u32 },
    OpenFailed { stream_id: u32, reason: String },
    Data { stream_id: u32, bytes: Vec<u8> },
    Close { stream_id: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminalMsg {
    Open {
        session_id: u32,
        cols: u16,
        rows: u16,
    },
    Resize {
        session_id: u32,
        cols: u16,
        rows: u16,
    },
    Data {
        session_id: u32,
        bytes: Vec<u8>,
    },
    Close {
        session_id: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnnotationPoint {
    pub x: f32,
    pub y: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteAssistConsentMode {
    ViewOnly,
    FullControl,
    Denied,
}

/// Reliable ordered control DataChannel messages (`"control"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ControlMsg {
    /// Mandatory post-DTLS channel-binding confirmation BEFORE any video/input flows.
    PostDtlsConfirm {
        tag: [u8; 32],
    },
    PresetSwitch {
        preset: PresetId,
    },
    StreamOverride(StreamOverride),
    ModeSwitch {
        codec: VideoCodec,
        chroma: ChromaMode,
        hdr10: bool,
        width: u32,
        height: u32,
        fps: u32,
    },
    RequestKeyframe,
    Key(KeyEvent),
    CursorShape {
        shape_id: u64,
        format: CursorFormat,
        width: u32,
        height: u32,
        hotspot_x: u32,
        hotspot_y: u32,
        visible: bool,
        pixels: Vec<u8>,
    },
    Clipboard(ClipboardPayload),
    FileTransfer(FileTransferMsg),
    PortMap(PortMapMsg),
    WakeLan {
        target_device_id: [u8; 16],
        mac: [u8; 6],
        broadcast_hint: Option<String>,
    },
    Power(PowerAction),
    PrivacyScreen {
        enabled: bool,
    },
    Terminal(TerminalMsg),
    AnnotationStroke {
        stroke_id: u32,
        color_rgba: u32,
        points: Vec<AnnotationPoint>,
    },
    AnnotationClear,
    RemoteAssistConsent {
        mode: RemoteAssistConsentMode,
    },
    SelectMonitor {
        index: u32,
    },
    MonitorList {
        monitors: Vec<String>,
        active_index: u32,
    },
    SecureDesktopNotice {
        active: bool,
    },
    QosStats {
        rtt_ms: u32,
        bitrate_kbps: u32,
        fps: u32,
        loss_permille: u16,
        relayed: bool,
    },
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
}

/// Strict path-traversal sanitizer for remote file transfers.
/// Rejects absolute paths, `..`, drive prefixes, null bytes, and Windows reserved device names.
pub fn sanitize_relative_path(raw: &str) -> Result<String, ProtoError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(ProtoError::UnsafePath("empty or null byte".into()));
    }
    if raw.starts_with('/')
        || raw.starts_with('\\')
        || (raw.len() >= 2 && raw.as_bytes()[1] == b':')
    {
        return Err(ProtoError::UnsafePath("absolute path forbidden".into()));
    }
    let normalized = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(ProtoError::UnsafePath("parent traversal forbidden".into()));
        }
        // Check Windows Path component safety as well
        for comp in std::path::Path::new(part).components() {
            match comp {
                Component::Normal(_) => {}
                _ => {
                    return Err(ProtoError::UnsafePath(format!(
                        "disallowed path component: {part}"
                    )))
                }
            }
        }
        let upper = part.split('.').next().unwrap_or(part).to_ascii_uppercase();
        let reserved = matches!(
            upper.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        if reserved {
            return Err(ProtoError::UnsafePath(format!(
                "reserved Windows device name forbidden: {part}"
            )));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(ProtoError::UnsafePath("no valid path segments".into()));
    }
    Ok(parts.join("/"))
}

/// Format a 32-byte SHA-256 DTLS fingerprint as uppercase colon-separated hex (RFC 8122).
pub fn format_dtls_fingerprint(fp: &[u8; 32]) -> String {
    fp.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Parse a colon-separated or plain hex SHA-256 DTLS fingerprint into 32 bytes.
pub fn parse_dtls_fingerprint(s: &str) -> Result<[u8; 32], ProtoError> {
    let compact: String = s
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    let raw = hex::decode(&compact)
        .map_err(|e| ProtoError::InvalidInputFrame(format!("invalid hex fingerprint: {e}")))?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| {
        ProtoError::InvalidInputFrame("SHA-256 fingerprint must be 32 bytes".into())
    })?;
    Ok(arr)
}
