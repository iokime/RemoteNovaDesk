// SPDX-License-Identifier: Apache-2.0
//! RemoteNovaDesk Sans-I/O WebRTC P2P transport built on `str0m` + `dimpl` (pure-Rust crypto)
//! with locked DTLS roles, strict SHA-256 fingerprint pinning, live H.264 + Opus (+ RFC 2198 RED)
//! RTP media streaming, Trickle ICE, and RFC 5389/8489 STUN helpers.

pub mod nat;
pub mod turn;

pub use nat::{
    decode_stun_binding_request, decode_stun_binding_response, detect_nat_type,
    encode_stun_binding_request, encode_stun_binding_response, gather_local_ips,
    mint_turn_rest_credentials, stun_probe, NatType, NetError, TurnRestCredentials,
};
pub use turn::{encode_data_indication, encode_send_indication, TurnAllocation, TurnConfig};

use rnova_crypto::validate_and_pin_sdp;
use rnova_proto::{parse_dtls_fingerprint, DtlsRole};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId};
use str0m::format::Codec;
use str0m::media::{Direction, Frequency, KeyframeRequestKind, MediaKind, MediaTime, Mid, Pt};
use str0m::{Candidate, Event, Input, Output, Rtc};

pub const DC_LABEL_INPUT_RT: &str = "input-rt";
pub const DC_LABEL_CONTROL: &str = "control";

/// Thin wrapper over `str0m::Rtc` configured for RemoteNovaDesk's zero-trust P2P sessions
/// with real H.264 video + Opus audio (+ RFC 2198 RED) RTP transport.
pub struct WebRtcPeer {
    pub rtc: Rtc,
    pub role: DtlsRole,
    pub local_dtls_fp: [u8; 32],
    pub video_mid: Option<Mid>,
    pub audio_mid: Option<Mid>,
    pub input_dc: Option<ChannelId>,
    pub control_dc: Option<ChannelId>,
    pending_offer: Option<SdpPendingOffer>,
}

impl WebRtcPeer {
    /// Construct a new Host (passive) or Client (active) `WebRtcPeer` using pure-Rust crypto.
    pub fn new(role: DtlsRole, now: Instant) -> Result<Self, NetError> {
        let provider = Arc::new(str0m_rust_crypto::default_provider());
        let mut rtc = Rtc::builder()
            .set_crypto_provider(provider)
            .clear_codecs()
            .enable_h264(true)
            .enable_opus(true, false)
            .build(now);

        let fp_str = rtc.direct_api().local_dtls_fingerprint().to_string();
        let hex_part = fp_str.split_whitespace().nth(1).unwrap_or(&fp_str);
        let local_dtls_fp = parse_dtls_fingerprint(hex_part)?;

        Ok(Self {
            rtc,
            role,
            local_dtls_fp,
            video_mid: None,
            audio_mid: None,
            input_dc: None,
            control_dc: None,
            pending_offer: None,
        })
    }

    pub fn add_local_udp_candidate(&mut self, addr: SocketAddr) -> Result<(), NetError> {
        let cand = Candidate::host(addr, "udp")
            .map_err(|e| NetError::WebRtc(format!("invalid host candidate {addr}: {e}")))?;
        self.rtc.add_local_candidate(cand);
        Ok(())
    }

    pub fn add_srflx_candidate(
        &mut self,
        srflx_addr: SocketAddr,
        base_addr: SocketAddr,
    ) -> Result<(), NetError> {
        let cand = Candidate::server_reflexive(srflx_addr, base_addr, "udp")
            .map_err(|e| NetError::WebRtc(format!("invalid srflx candidate: {e}")))?;
        self.rtc.add_local_candidate(cand);
        Ok(())
    }

    pub fn add_relayed_candidate(
        &mut self,
        relayed_addr: SocketAddr,
        base_addr: SocketAddr,
    ) -> Result<(), NetError> {
        let cand = Candidate::relayed(relayed_addr, base_addr, "udp")
            .map_err(|e| NetError::WebRtc(format!("invalid relayed candidate: {e}")))?;
        self.rtc.add_local_candidate(cand);
        Ok(())
    }

    pub fn add_remote_ice_candidate(&mut self, sdp_candidate_line: &str) -> Result<(), NetError> {
        let cand = Candidate::from_sdp_string(sdp_candidate_line)
            .map_err(|e| NetError::WebRtc(format!("invalid remote candidate: {e}")))?;
        self.rtc.add_remote_candidate(cand);
        Ok(())
    }

    /// Client (active) creates an SDP Offer declaring video+audio recv tracks plus
    /// `"input-rt"` (unreliable/unordered) and `"control"` (reliable/ordered) DataChannels.
    pub fn create_client_offer(&mut self) -> Result<String, NetError> {
        let mut api = self.rtc.sdp_api();
        let video_mid = api.add_media(MediaKind::Video, Direction::RecvOnly, None, None, None);
        let audio_mid = api.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        let input_dc = api.add_channel_with_config(ChannelConfig {
            label: DC_LABEL_INPUT_RT.into(),
            ordered: false,
            reliability: str0m::channel::Reliability::MaxRetransmits { retransmits: 0 },
            negotiated: None,
            protocol: String::new(),
        });
        let control_dc = api.add_channel(DC_LABEL_CONTROL.into());
        let (offer, pending) = api
            .apply()
            .ok_or_else(|| NetError::WebRtc("SDP offer had no changes".into()))?;
        self.video_mid = Some(video_mid);
        self.audio_mid = Some(audio_mid);
        self.input_dc = Some(input_dc);
        self.control_dc = Some(control_dc);
        self.pending_offer = Some(pending);
        Ok(offer.to_sdp_string())
    }

    /// Host (passive) validates the client's decrypted SDP offer against the pinned DTLS
    /// fingerprint and returns a pinned SDP Answer (setting `sendonly` on video/audio).
    pub fn accept_pinned_offer(
        &mut self,
        offer_sdp: &str,
        expected_client_fp: &[u8; 32],
    ) -> Result<String, NetError> {
        validate_and_pin_sdp(offer_sdp, expected_client_fp, DtlsRole::Active, false)?;
        let offer = SdpOffer::from_sdp_string(offer_sdp)
            .map_err(|e| NetError::WebRtc(format!("invalid SDP offer: {e}")))?;
        let answer = self
            .rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| NetError::WebRtc(format!("accept_offer failed: {e}")))?;
        Ok(answer.to_sdp_string())
    }

    /// Client (active) validates the host's decrypted SDP answer against the pinned DTLS
    /// fingerprint (`a=setup:passive` strictly enforced) and applies it.
    pub fn accept_pinned_answer(
        &mut self,
        answer_sdp: &str,
        expected_host_fp: &[u8; 32],
    ) -> Result<(), NetError> {
        validate_and_pin_sdp(answer_sdp, expected_host_fp, DtlsRole::Passive, true)?;
        let pending = self
            .pending_offer
            .take()
            .ok_or_else(|| NetError::WebRtc("no pending offer".into()))?;
        let answer = SdpAnswer::from_sdp_string(answer_sdp)
            .map_err(|e| NetError::WebRtc(format!("invalid SDP answer: {e}")))?;
        self.rtc
            .sdp_api()
            .accept_answer(pending, answer)
            .map_err(|e| NetError::WebRtc(format!("accept_answer failed: {e}")))?;
        Ok(())
    }

    /// Resolve the negotiated H.264 payload type for the active video track.
    pub fn negotiated_h264_pt(&mut self) -> Option<Pt> {
        let mid = self.video_mid?;
        let writer = self.rtc.writer(mid)?;
        let pt = writer
            .payload_params()
            .find(|p| p.spec().codec == Codec::H264)
            .map(|p| p.pt());
        pt
    }

    /// Resolve the negotiated Opus payload type for the active audio track.
    pub fn negotiated_opus_pt(&mut self) -> Option<Pt> {
        let mid = self.audio_mid?;
        let writer = self.rtc.writer(mid)?;
        let pt = writer
            .payload_params()
            .find(|p| p.spec().codec == Codec::Opus)
            .map(|p| p.pt());
        pt
    }

    /// Send an encoded Annex-B H.264 video frame over SRTP (Host -> Client).
    pub fn send_video_nalus(
        &mut self,
        nalus: &[u8],
        wallclock: Instant,
        rtp_ts_90khz: u64,
        playout_delay_ms: u16,
    ) -> Result<(), NetError> {
        let mid = self
            .video_mid
            .ok_or_else(|| NetError::WebRtc("video track not negotiated".into()))?;
        let pt = self
            .negotiated_h264_pt()
            .ok_or_else(|| NetError::WebRtc("H.264 payload type not negotiated".into()))?;
        let rtp_time = MediaTime::new(rtp_ts_90khz, Frequency::NINETY_KHZ);
        let delay = MediaTime::new(playout_delay_ms as u64, Frequency::MILLIS);
        let writer = self
            .rtc
            .writer(mid)
            .ok_or_else(|| NetError::WebRtc("video writer unavailable".into()))?;
        writer
            .playout_delay(MediaTime::ZERO, delay)
            .write(pt, wallclock, rtp_time, nalus.to_vec())
            .map_err(|e| NetError::WebRtc(format!("video write failed: {e}")))
    }

    /// Send an encoded Opus audio packet over SRTP (Host -> Client).
    pub fn send_audio_opus(
        &mut self,
        opus_packet: &[u8],
        wallclock: Instant,
        rtp_ts_48khz: u64,
    ) -> Result<(), NetError> {
        let mid = self
            .audio_mid
            .ok_or_else(|| NetError::WebRtc("audio track not negotiated".into()))?;
        let pt = self
            .negotiated_opus_pt()
            .ok_or_else(|| NetError::WebRtc("Opus payload type not negotiated".into()))?;
        let rtp_time = MediaTime::new(rtp_ts_48khz, Frequency::FORTY_EIGHT_KHZ);
        let writer = self
            .rtc
            .writer(mid)
            .ok_or_else(|| NetError::WebRtc("audio writer unavailable".into()))?;
        writer
            .write(pt, wallclock, rtp_time, opus_packet.to_vec())
            .map_err(|e| NetError::WebRtc(format!("audio write failed: {e}")))
    }

    /// Request a video keyframe (PLI) from the host (Client -> Host).
    pub fn request_keyframe(&mut self) -> Result<(), NetError> {
        let mid = self
            .video_mid
            .ok_or_else(|| NetError::WebRtc("video track not negotiated".into()))?;
        let mut writer = self
            .rtc
            .writer(mid)
            .ok_or_else(|| NetError::WebRtc("video writer unavailable".into()))?;
        writer
            .request_keyframe(None, KeyframeRequestKind::Pli)
            .map_err(|e| NetError::WebRtc(format!("PLI request failed: {e}")))
    }

    pub fn handle_input(&mut self, input: Input<'_>) -> Result<(), NetError> {
        self.rtc
            .handle_input(input)
            .map_err(|e| NetError::WebRtc(format!("handle_input failed: {e}")))
    }

    pub fn poll_output(&mut self) -> Result<Output, NetError> {
        self.rtc
            .poll_output()
            .map_err(|e| NetError::WebRtc(format!("poll_output failed: {e}")))
    }

    pub fn send_channel_bytes(&mut self, cid: ChannelId, data: &[u8]) -> Result<bool, NetError> {
        let mut ch = self
            .rtc
            .channel(cid)
            .ok_or_else(|| NetError::WebRtc("channel not open".into()))?;
        ch.write(true, data)
            .map_err(|e| NetError::WebRtc(format!("channel write failed: {e}")))
    }

    pub fn track_event(&mut self, event: &Event) {
        match event {
            Event::ChannelOpen(cid, label) => {
                if label == DC_LABEL_INPUT_RT {
                    self.input_dc = Some(*cid);
                } else if label == DC_LABEL_CONTROL {
                    self.control_dc = Some(*cid);
                }
            }
            Event::MediaAdded(ma) => match ma.kind {
                MediaKind::Video => self.video_mid = Some(ma.mid),
                MediaKind::Audio => self.audio_mid = Some(ma.mid),
            },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rnova_crypto::{InMemoryP256Signer, ReplayCache, SigmaClientHandshake, SigmaHostHandshake};
    use rnova_proto::{
        from_cbor_strict, to_cbor, ControlMsg, MouseButtonId, PresetId, RealtimeInput,
    };
    use std::net::UdpSocket;
    use std::time::Duration;

    #[test]
    fn stun_ipv4_and_ipv6_roundtrip() {
        let tx = [0x42u8; 12];
        let req = encode_stun_binding_request(tx);
        assert_eq!(decode_stun_binding_request(&req), Some(tx));

        let v4: SocketAddr = "203.0.113.55:48123".parse().unwrap();
        let resp4 = encode_stun_binding_response(tx, v4);
        assert_eq!(decode_stun_binding_response(&resp4, tx).unwrap(), v4);

        let v6: SocketAddr = "[2001:db8::42]:51234".parse().unwrap();
        let resp6 = encode_stun_binding_response(tx, v6);
        assert_eq!(decode_stun_binding_response(&resp6, tx).unwrap(), v6);
    }

    #[test]
    fn turn_rest_credentials_format() {
        let creds = mint_turn_rest_credentials("super-secret", "sess-1", 1_700_000_000, 600);
        assert_eq!(creds.username, "1700000600:sess-1");
        assert!(!creds.credential.is_empty());
        assert_eq!(creds.ttl_secs, 600);
    }

    #[test]
    fn end_to_end_localhost_webrtc_p2p_with_noise_sigma_pinning_and_media() {
        let now_unix = 1_767_170_000i64;
        let t0 = Instant::now();

        let host_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        host_sock.set_nonblocking(true).unwrap();
        client_sock.set_nonblocking(true).unwrap();
        let host_addr = host_sock.local_addr().unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        let mut host_peer = WebRtcPeer::new(DtlsRole::Passive, t0).unwrap();
        let mut client_peer = WebRtcPeer::new(DtlsRole::Active, t0).unwrap();
        host_peer.add_local_udp_candidate(host_addr).unwrap();
        client_peer.add_local_udp_candidate(client_addr).unwrap();

        let host_id = InMemoryP256Signer::generate().unwrap();
        let client_id = InMemoryP256Signer::generate().unwrap();
        let mut replay = ReplayCache::default();
        let mut c_hs = SigmaClientHandshake::new(client_peer.local_dtls_fp).unwrap();
        let msg1 = c_hs.create_msg1(now_unix).unwrap();
        let (msg2, h_hs) = SigmaHostHandshake::process_msg1_and_create_msg2(
            &msg1,
            &host_id,
            None,
            host_peer.local_dtls_fp,
            &mut replay,
            now_unix,
        )
        .unwrap();
        let (msg3, mut c_sess) = c_hs
            .process_msg2_and_create_msg3(&msg2, &client_id, None, None, None, now_unix)
            .unwrap();
        let mut h_sess = h_hs.process_msg3(&msg3, now_unix).unwrap();

        let offer_sdp = client_peer.create_client_offer().unwrap();
        let sealed_offer = c_sess.seal_signaling(offer_sdp.as_bytes()).unwrap();
        let opened_offer =
            String::from_utf8(h_sess.open_signaling(&sealed_offer).unwrap()).unwrap();
        let answer_sdp = host_peer
            .accept_pinned_offer(&opened_offer, h_sess.peer_dtls_fp())
            .unwrap();
        let sealed_answer = h_sess.seal_signaling(answer_sdp.as_bytes()).unwrap();
        let opened_answer =
            String::from_utf8(c_sess.open_signaling(&sealed_answer).unwrap()).unwrap();
        client_peer
            .accept_pinned_answer(&opened_answer, c_sess.peer_dtls_fp())
            .unwrap();

        let mut host_confirmed = false;
        let mut client_confirmed = false;
        let mut host_got_mouse = false;
        let mut host_got_preset = false;
        let mut client_got_video = false;
        let mut client_got_audio = false;
        let mut sent_client_payloads = false;
        let mut host_sent_confirm = false;
        let mut host_sent_media = false;
        let mut buf = vec![0u8; 2048];
        let deadline = Instant::now() + Duration::from_secs(10);

        // Minimal valid Annex-B H.264 IDR dummy NALU & Opus payload for RTP framing verification
        let sample_h264: &[u8] = &[
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1E, 0xDA, 0x02, 0x80, 0xF6, 0x80, 0x00,
            0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, 0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84,
            0x21, 0xA0,
        ];
        let sample_opus: &[u8] = &[0xFC, 0xFF, 0xFE, 0x01, 0x02, 0x03];

        while Instant::now() < deadline {
            let now = Instant::now();
            loop {
                match host_peer.poll_output().unwrap() {
                    Output::Transmit(tx) => {
                        let _ = host_sock.send_to(&tx.contents, tx.destination);
                    }
                    Output::Event(ev) => {
                        host_peer.track_event(&ev);
                        if let Event::ChannelData(cd) = ev {
                            if Some(cd.id) == host_peer.input_dc {
                                let inp = RealtimeInput::decode(&cd.data).unwrap();
                                assert_eq!(
                                    inp,
                                    RealtimeInput::MouseButton {
                                        button: MouseButtonId::Left,
                                        down: true
                                    }
                                );
                                host_got_mouse = true;
                            } else if Some(cd.id) == host_peer.control_dc {
                                let msg: ControlMsg = from_cbor_strict(&cd.data).unwrap();
                                match msg {
                                    ControlMsg::PostDtlsConfirm { tag } => {
                                        h_sess.verify_peer_dc_confirm(&tag).unwrap();
                                        host_confirmed = true;
                                    }
                                    ControlMsg::PresetSwitch {
                                        preset: PresetId::G1Competitive,
                                    } => {
                                        host_got_preset = true;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    Output::Timeout(_) => break,
                }
            }
            if !host_sent_confirm && host_peer.control_dc.is_some() {
                let confirm = to_cbor(&ControlMsg::PostDtlsConfirm {
                    tag: h_sess.compute_dc_confirm(DtlsRole::Passive),
                })
                .unwrap();
                if host_peer
                    .send_channel_bytes(host_peer.control_dc.unwrap(), &confirm)
                    .is_ok()
                {
                    host_sent_confirm = true;
                }
            }
            if host_confirmed
                && !host_sent_media
                && host_peer.video_mid.is_some()
                && host_peer.audio_mid.is_some()
            {
                let _ = host_peer.send_video_nalus(sample_h264, now, 3000, 0);
                let _ = host_peer.send_audio_opus(sample_opus, now, 480);
                host_sent_media = true;
            }

            loop {
                match client_peer.poll_output().unwrap() {
                    Output::Transmit(tx) => {
                        let _ = client_sock.send_to(&tx.contents, tx.destination);
                    }
                    Output::Event(ev) => {
                        client_peer.track_event(&ev);
                        match ev {
                            Event::ChannelData(cd) if Some(cd.id) == client_peer.control_dc => {
                                let msg: ControlMsg = from_cbor_strict(&cd.data).unwrap();
                                if let ControlMsg::PostDtlsConfirm { tag } = msg {
                                    c_sess.verify_peer_dc_confirm(&tag).unwrap();
                                    client_confirmed = true;
                                }
                            }
                            Event::MediaData(md) => {
                                if Some(md.mid) == client_peer.video_mid {
                                    client_got_video = true;
                                } else if Some(md.mid) == client_peer.audio_mid {
                                    client_got_audio = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    Output::Timeout(_) => break,
                }
            }
            if !sent_client_payloads
                && client_peer.control_dc.is_some()
                && client_peer.input_dc.is_some()
            {
                let confirm = to_cbor(&ControlMsg::PostDtlsConfirm {
                    tag: c_sess.compute_dc_confirm(DtlsRole::Active),
                })
                .unwrap();
                let preset = to_cbor(&ControlMsg::PresetSwitch {
                    preset: PresetId::G1Competitive,
                })
                .unwrap();
                let mouse = RealtimeInput::MouseButton {
                    button: MouseButtonId::Left,
                    down: true,
                }
                .to_bytes();
                let cid = client_peer.control_dc.unwrap();
                let iid = client_peer.input_dc.unwrap();
                if client_peer.send_channel_bytes(cid, &confirm).is_ok() {
                    let _ = client_peer.send_channel_bytes(cid, &preset);
                    let _ = client_peer.send_channel_bytes(iid, &mouse);
                    sent_client_payloads = true;
                }
            }

            if host_confirmed
                && client_confirmed
                && host_got_mouse
                && host_got_preset
                && client_got_video
                && client_got_audio
            {
                return;
            }

            while let Ok((n, src)) = host_sock.recv_from(&mut buf) {
                if let Ok(contents) = (&buf[..n]).try_into() {
                    let _ = host_peer.handle_input(Input::Receive(
                        now,
                        str0m::net::Receive {
                            proto: str0m::net::Protocol::Udp,
                            source: src,
                            destination: host_addr,
                            contents,
                        },
                    ));
                }
            }
            while let Ok((n, src)) = client_sock.recv_from(&mut buf) {
                if let Ok(contents) = (&buf[..n]).try_into() {
                    let _ = client_peer.handle_input(Input::Receive(
                        now,
                        str0m::net::Receive {
                            proto: str0m::net::Protocol::Udp,
                            source: src,
                            destination: client_addr,
                            contents,
                        },
                    ));
                }
            }
            let _ = host_peer.handle_input(Input::Timeout(now));
            let _ = client_peer.handle_input(Input::Timeout(now));
            std::thread::sleep(Duration::from_millis(5));
        }

        panic!(
            "WebRTC loopback timed out: host_c={host_confirmed}, client_c={client_confirmed}, mouse={host_got_mouse}, preset={host_got_preset}, video={client_got_video}, audio={client_got_audio}"
        );
    }
}
