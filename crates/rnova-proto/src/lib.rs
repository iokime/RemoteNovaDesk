// SPDX-License-Identifier: Apache-2.0
//! RemoteNovaDesk canonical wire protocol, quality presets, and binary input framing.

pub mod codec;
pub mod input_wire;
pub mod messages;
pub mod presets;

pub use codec::{
    from_cbor_strict, to_cbor, ProtoError, MAX_CONTROL_FRAME_BYTES, MAX_SIGNALING_FRAME_BYTES,
    PROTOCOL_VERSION,
};
pub use input_wire::{MouseButtonId, RealtimeInput};
pub use messages::{
    format_dtls_fingerprint, parse_dtls_fingerprint, sanitize_relative_path, AnnotationPoint,
    CapabilityFlags, ClipboardPayload, ControlMsg, CursorFormat, DeviceClass, DtlsRole,
    EncryptedSignal, FileTransferMsg, KeyEvent, PortMapMsg, PowerAction, RemoteAssistConsentMode,
    SigmaClientAuth, SigmaClientHello, SigmaHostAuth, SignalingMsg, TerminalMsg,
};
pub use presets::{
    AudioProfile, ChromaMode, PresetId, PresetSpec, RateControlMode, StreamOverride, VideoCodec,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_cbor_roundtrip_and_trailing_rejection() {
        let msg = ControlMsg::PresetSwitch {
            preset: PresetId::O1OfficeCrisp,
        };
        let mut encoded = to_cbor(&msg).expect("encode");
        let decoded: ControlMsg = from_cbor_strict(&encoded).expect("decode");
        assert_eq!(msg, decoded);

        encoded.push(0x00);
        assert!(matches!(
            from_cbor_strict::<ControlMsg>(&encoded),
            Err(ProtoError::TrailingBytes(1))
        ));
    }

    #[test]
    fn realtime_input_binary_roundtrip_all_variants() {
        let cases = vec![
            RealtimeInput::MouseMoveAbs { x: 12345, y: 65535 },
            RealtimeInput::MouseMoveRel { dx: -42, dy: 127 },
            RealtimeInput::MouseButton {
                button: MouseButtonId::Right,
                down: true,
            },
            RealtimeInput::MouseWheel {
                delta_x: -120,
                delta_y: 240,
            },
            RealtimeInput::GamepadState {
                index: 0,
                buttons: 0x1055,
                left_trigger: 200,
                right_trigger: 12,
                lx: -12000,
                ly: 32000,
                rx: 0,
                ry: -1,
            },
            RealtimeInput::GamepadRumble {
                index: 1,
                strong_motor: 255,
                weak_motor: 80,
                duration_ms: 450,
            },
        ];
        for item in cases {
            let bytes = item.to_bytes();
            let decoded = RealtimeInput::decode(&bytes).expect("decode");
            assert_eq!(item, decoded);
        }
        assert!(RealtimeInput::decode(&[]).is_err());
        assert!(RealtimeInput::decode(&[0xFF]).is_err());
        assert!(RealtimeInput::decode(&[0x03, 0x00, 0x02]).is_err());
    }

    #[test]
    fn presets_and_live_overrides() {
        assert_eq!(PresetId::ALL.len(), 5);
        assert!(PresetId::G1Competitive.is_gaming());
        assert!(PresetId::G3Hdr4k.spec().hdr10);
        assert!(PresetId::O1OfficeCrisp.spec().vfr);
        assert_eq!(
            PresetId::O1OfficeCrisp.spec().chroma,
            ChromaMode::Auto444ThreeTier
        );

        let ov = StreamOverride {
            max_bitrate_kbps: Some(12_000),
            max_fps: Some(60),
            width: Some(1920),
            height: Some(1080),
            force_codec: Some(VideoCodec::Av1),
            force_chroma: None,
        };
        let applied = ov.apply_to(&PresetId::G1Competitive.spec()).expect("apply");
        assert_eq!(applied.max_bitrate_kbps, 12_000);
        assert_eq!(applied.target_bitrate_kbps, 12_000);
        assert_eq!(applied.fps, 60);
        assert_eq!(applied.codec_priority, vec![VideoCodec::Av1]);

        let bad = StreamOverride {
            width: Some(1921),
            height: Some(1080),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn path_traversal_sanitizer_blocks_attacks() {
        assert_eq!(
            sanitize_relative_path("docs/report.pdf").unwrap(),
            "docs/report.pdf"
        );
        assert_eq!(sanitize_relative_path("a\\b\\c.txt").unwrap(), "a/b/c.txt");
        assert!(sanitize_relative_path("../secret").is_err());
        assert!(sanitize_relative_path("docs/../../etc/passwd").is_err());
        assert!(sanitize_relative_path("/etc/shadow").is_err());
        assert!(sanitize_relative_path("C:\\Windows\\System32").is_err());
        assert!(sanitize_relative_path("sub/CON.txt").is_err());
        assert!(sanitize_relative_path("nul").is_err());
        assert!(sanitize_relative_path("foo\0bar").is_err());
    }

    #[test]
    fn dtls_fingerprint_roundtrip() {
        let fp = [0xABu8; 32];
        let formatted = format_dtls_fingerprint(&fp);
        assert_eq!(formatted.len(), 32 * 2 + 31);
        assert_eq!(parse_dtls_fingerprint(&formatted).unwrap(), fp);
    }

    #[test]
    fn signaling_json_roundtrip() {
        let msg = SignalingMsg::HostRegister {
            pubkey_sec1_hex: "02abcdef".into(),
            timestamp_unix: 1_700_000_000,
            signature_hex: "112233".into(),
            pow_nonce: None,
            assist_room_id: None,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let back: SignalingMsg = serde_json::from_str(&json).unwrap();
        assert_eq!(msg, back);
    }
}
