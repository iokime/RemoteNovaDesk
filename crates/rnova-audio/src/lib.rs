// SPDX-License-Identifier: Apache-2.0
//! Opus audio SDP profiles (RFC 6716 LBRR-vs-CELT rule) and RFC 2198 Audio RED framing.

use rnova_proto::AudioProfile;

/// Generate the exact WebRTC SDP `fmtp` and optional `audio/red` lines for the selected profile.
///
/// Important RFC 6716 rule: Opus In-Band FEC (LBRR) is INACTIVE in pure CELT mode
/// (`RESTRICTED_LOWDELAY`, used by gaming presets). Gaming therefore uses **RFC 2198 Audio RED**;
/// office presets use `OPUS_APPLICATION_AUDIO` with `useinbandfec=1` and `usedtx=1`.
pub fn opus_sdp_fmtp(profile: AudioProfile) -> (String, Option<String>) {
    match profile {
        AudioProfile::GamingLowDelayRed {
            bitrate_kbps,
            ptime_ms,
        } => {
            let max_bps = bitrate_kbps * 1000;
            let fmtp = format!(
                "minptime={ptime_ms};stereo=1;sprop-stereo=1;maxaveragebitrate={max_bps};cbr=0;useinbandfec=0;usedtx=0"
            );
            let red = Some("a=rtpmap:63 red/48000/2\r\na=fmtp:63 111/111".to_string());
            (fmtp, red)
        }
        AudioProfile::OfficeAudioLbrrDtx {
            bitrate_kbps,
            ptime_ms,
        } => {
            let max_bps = bitrate_kbps * 1000;
            let fmtp = format!(
                "minptime={ptime_ms};stereo=1;sprop-stereo=1;maxaveragebitrate={max_bps};useinbandfec=1;usedtx=1"
            );
            (fmtp, None)
        }
    }
}

/// Encode a single redundant RFC 2198 Audio RED packet combining `previous` (optional) + `primary`.
pub fn encode_audio_red(
    primary_pt: u8,
    timestamp_offset: u16,
    previous: Option<&[u8]>,
    primary: &[u8],
) -> Vec<u8> {
    match previous {
        Some(prev) if prev.len() <= 0x03FF && timestamp_offset <= 0x3FFF => {
            let mut out = Vec::with_capacity(5 + prev.len() + primary.len());
            // F=1 header (4 bytes): F(1)|PT(7), TS_offset(14)|len(10)
            out.push(0x80 | (primary_pt & 0x7F));
            let packed = ((timestamp_offset as u32) << 10) | (prev.len() as u32);
            out.push((packed >> 16) as u8);
            out.push((packed >> 8) as u8);
            out.push(packed as u8);
            // F=0 primary header (1 byte)
            out.push(primary_pt & 0x7F);
            out.extend_from_slice(prev);
            out.extend_from_slice(primary);
            out
        }
        _ => {
            let mut out = Vec::with_capacity(1 + primary.len());
            out.push(primary_pt & 0x7F);
            out.extend_from_slice(primary);
            out
        }
    }
}

/// Decode an RFC 2198 Audio RED payload into `(redundant_opt, primary)`.
pub fn decode_audio_red(packet: &[u8]) -> Option<(Option<&[u8]>, &[u8])> {
    if packet.is_empty() {
        return None;
    }
    let first = packet[0];
    if (first & 0x80) == 0 {
        return Some((None, &packet[1..]));
    }
    if packet.len() < 5 {
        return None;
    }
    let packed = ((packet[1] as u32) << 16) | ((packet[2] as u32) << 8) | (packet[3] as u32);
    let prev_len = (packed & 0x03FF) as usize;
    let body = &packet[5..];
    if body.len() < prev_len {
        return None;
    }
    Some((Some(&body[..prev_len]), &body[prev_len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaming_uses_red_and_office_uses_lbrr_dtx() {
        let (g_fmtp, g_red) = opus_sdp_fmtp(AudioProfile::GamingLowDelayRed {
            bitrate_kbps: 160,
            ptime_ms: 10,
        });
        assert!(g_fmtp.contains("useinbandfec=0"));
        assert!(g_fmtp.contains("maxaveragebitrate=160000"));
        assert!(g_red.is_some());

        let (o_fmtp, o_red) = opus_sdp_fmtp(AudioProfile::OfficeAudioLbrrDtx {
            bitrate_kbps: 64,
            ptime_ms: 20,
        });
        assert!(o_fmtp.contains("useinbandfec=1"));
        assert!(o_fmtp.contains("usedtx=1"));
        assert!(o_red.is_none());
    }

    #[test]
    fn rfc2198_audio_red_roundtrip() {
        let pkt = encode_audio_red(111, 480, Some(b"prev-frame"), b"curr-frame");
        let (prev, prim) = decode_audio_red(&pkt).expect("decode");
        assert_eq!(prev, Some(&b"prev-frame"[..]));
        assert_eq!(prim, b"curr-frame");
    }
}
