// SPDX-License-Identifier: Apache-2.0
//! Live pure-Rust Opus encoder/decoder (`opus-pure` BSD-3-Clause), SDP profiles
//! (RFC 6716 LBRR-vs-CELT rule), RFC 2198 Audio RED framing, and Windows WASAPI
//! loopback capture + playback.

use opus_pure::{Application, OpusDecoder, OpusEncoder, MAX_PACKET_BYTES};
use rnova_proto::AudioProfile;

pub const SAMPLE_RATE: i32 = 48_000;
pub const CHANNELS: usize = 2;

#[derive(Debug, thiserror::Error)]
pub enum AudioError {
    #[error("Opus error: {0}")]
    Opus(String),
    #[error("WASAPI error: {0}")]
    Wasapi(String),
}

/// Live 48 kHz stereo Opus encoder supporting zero-teardown switching between Gaming
/// (`RESTRICTED_LOWDELAY`, 10ms) and Office (`AUDIO`, 20ms).
pub struct LiveOpusEncoder {
    encoder: OpusEncoder,
    profile: AudioProfile,
    frame_samples_per_ch: usize,
    scratch: Vec<u8>,
}

impl LiveOpusEncoder {
    fn build(profile: AudioProfile) -> Result<(OpusEncoder, usize), AudioError> {
        let (app, bitrate_kbps, ptime_ms) = match profile {
            AudioProfile::GamingLowDelayRed {
                bitrate_kbps,
                ptime_ms,
            } => (Application::RestrictedLowDelay, bitrate_kbps, ptime_ms),
            AudioProfile::OfficeAudioLbrrDtx {
                bitrate_kbps,
                ptime_ms,
            } => (Application::Audio, bitrate_kbps, ptime_ms),
        };
        let mut enc = OpusEncoder::new(SAMPLE_RATE, CHANNELS, app)
            .map_err(|e| AudioError::Opus(e.to_string()))?;
        enc.bitrate_bps = (bitrate_kbps.clamp(16, 510) * 1000) as i32;
        enc.complexity = 5;
        let frame_samples = ((SAMPLE_RATE as u32) * (ptime_ms.max(10) as u32) / 1000) as usize;
        Ok((enc, frame_samples))
    }

    pub fn new(profile: AudioProfile) -> Result<Self, AudioError> {
        let (encoder, frame_samples_per_ch) = Self::build(profile)?;
        Ok(Self {
            encoder,
            profile,
            frame_samples_per_ch,
            scratch: vec![0u8; MAX_PACKET_BYTES],
        })
    }

    pub fn reconfigure(&mut self, profile: AudioProfile) -> Result<(), AudioError> {
        if profile != self.profile {
            let (enc, frame_samples) = Self::build(profile)?;
            self.encoder = enc;
            self.profile = profile;
            self.frame_samples_per_ch = frame_samples;
        }
        Ok(())
    }

    pub fn frame_samples_per_channel(&self) -> usize {
        self.frame_samples_per_ch
    }

    /// Encode one interleaved stereo `i16` frame (`frame_samples_per_ch * 2` samples).
    pub fn encode_s16(&mut self, pcm_interleaved: &[i16]) -> Result<Vec<u8>, AudioError> {
        let expected = self.frame_samples_per_ch * CHANNELS;
        if pcm_interleaved.len() < expected {
            return Err(AudioError::Opus(format!(
                "short PCM frame: got {}, need {expected}",
                pcm_interleaved.len()
            )));
        }
        let n = self
            .encoder
            .encode_s16(
                &pcm_interleaved[..expected],
                self.frame_samples_per_ch,
                &mut self.scratch,
            )
            .map_err(|e| AudioError::Opus(e.to_string()))?;
        Ok(self.scratch[..n].to_vec())
    }
}

/// Live 48 kHz stereo Opus decoder producing interleaved `i16` PCM samples.
pub struct LiveOpusDecoder {
    decoder: OpusDecoder,
    out_buf: Vec<i16>,
}

impl LiveOpusDecoder {
    pub fn new() -> Result<Self, AudioError> {
        let decoder =
            OpusDecoder::new(SAMPLE_RATE, CHANNELS).map_err(|e| AudioError::Opus(e.to_string()))?;
        Ok(Self {
            decoder,
            out_buf: vec![0i16; 5760 * CHANNELS],
        })
    }

    pub fn decode_s16(&mut self, packet: &[u8]) -> Result<Vec<i16>, AudioError> {
        let samples = self
            .decoder
            .decode_s16(packet, 960, &mut self.out_buf)
            .map_err(|e| AudioError::Opus(e.to_string()))?;
        Ok(self.out_buf[..samples * CHANNELS].to_vec())
    }
}

/// Generate the exact WebRTC SDP `fmtp` and optional `audio/red` lines for the selected profile.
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
            out.push(0x80 | (primary_pt & 0x7F));
            let packed = ((timestamp_offset as u32) << 10) | (prev.len() as u32);
            out.push((packed >> 16) as u8);
            out.push((packed >> 8) as u8);
            out.push(packed as u8);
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

/// Windows WASAPI loopback capture & stereo PCM renderer (`IAudioClient`).
#[cfg(windows)]
pub mod wasapi {
    use super::*;
    use windows::Win32::Media::Audio::{
        eConsole, eRender, IAudioCaptureClient, IAudioClient, IAudioRenderClient,
        IMMDeviceEnumerator, MMDeviceEnumerator, AUDCLNT_SHAREMODE_SHARED,
        AUDCLNT_STREAMFLAGS_LOOPBACK, WAVEFORMATEX,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CLSCTX_ALL, COINIT_MULTITHREADED,
    };

    /// Capture system playback audio via WASAPI loopback (returns interleaved stereo `i16` @ 48kHz).
    pub struct WasapiLoopbackCapture {
        audio_client: IAudioClient,
        capture_client: IAudioCaptureClient,
        channels: usize,
        bits_per_sample: u16,
        is_float: bool,
    }

    impl WasapiLoopbackCapture {
        pub fn start() -> Result<Self, AudioError> {
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                let enumerator: IMMDeviceEnumerator =
                    CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                        .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                let device = enumerator
                    .GetDefaultAudioEndpoint(eRender, eConsole)
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                let audio_client: IAudioClient = device
                    .Activate(CLSCTX_ALL, None)
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                let mix_ptr: *mut WAVEFORMATEX = audio_client
                    .GetMixFormat()
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                let wf = *mix_ptr;
                let channels = wf.nChannels as usize;
                let bits = wf.wBitsPerSample;
                // WAVE_FORMAT_IEEE_FLOAT (3) or extensible float (0xFFFE with 32-bit samples)
                let is_float = wf.wFormatTag == 3 || (wf.wFormatTag == 0xFFFE && bits == 32);

                let init = audio_client.Initialize(
                    AUDCLNT_SHAREMODE_SHARED,
                    AUDCLNT_STREAMFLAGS_LOOPBACK,
                    1_000_000, // 100 ms ring buffer
                    0,
                    mix_ptr,
                    None,
                );
                CoTaskMemFree(Some(mix_ptr as *const _));
                init.map_err(|e| AudioError::Wasapi(e.to_string()))?;

                let capture_client: IAudioCaptureClient = audio_client
                    .GetService()
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                audio_client
                    .Start()
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                Ok(Self {
                    audio_client,
                    capture_client,
                    channels: channels.max(1),
                    bits_per_sample: bits,
                    is_float,
                })
            }
        }

        /// Drain available captured audio packets into interleaved stereo `i16`.
        pub fn drain_stereo_s16(&mut self) -> Vec<i16> {
            let mut out = Vec::new();
            unsafe {
                while let Ok(pkt_len) = self.capture_client.GetNextPacketSize() {
                    if pkt_len == 0 {
                        break;
                    }
                    let mut data_ptr = std::ptr::null_mut();
                    let mut frames = 0u32;
                    let mut flags = 0u32;
                    if self
                        .capture_client
                        .GetBuffer(&mut data_ptr, &mut frames, &mut flags, None, None)
                        .is_err()
                    {
                        break;
                    }
                    let frame_count = frames as usize;
                    if (flags & 0x2) != 0 || data_ptr.is_null() {
                        // AUDCLNT_BUFFERFLAGS_SILENT
                        out.extend(std::iter::repeat_n(0i16, frame_count * 2));
                    } else if self.is_float && self.bits_per_sample == 32 {
                        let slice = std::slice::from_raw_parts(
                            data_ptr as *const f32,
                            frame_count * self.channels,
                        );
                        for f in 0..frame_count {
                            let l = slice[f * self.channels];
                            let r = if self.channels >= 2 {
                                slice[f * self.channels + 1]
                            } else {
                                l
                            };
                            out.push((l.clamp(-1.0, 1.0) * 32767.0) as i16);
                            out.push((r.clamp(-1.0, 1.0) * 32767.0) as i16);
                        }
                    } else if self.bits_per_sample == 16 {
                        let slice = std::slice::from_raw_parts(
                            data_ptr as *const i16,
                            frame_count * self.channels,
                        );
                        for f in 0..frame_count {
                            let l = slice[f * self.channels];
                            let r = if self.channels >= 2 {
                                slice[f * self.channels + 1]
                            } else {
                                l
                            };
                            out.push(l);
                            out.push(r);
                        }
                    }
                    let _ = self.capture_client.ReleaseBuffer(frames);
                }
            }
            out
        }
    }

    impl Drop for WasapiLoopbackCapture {
        fn drop(&mut self) {
            unsafe {
                let _ = self.audio_client.Stop();
            }
        }
    }

    /// Low-latency stereo PCM player via WASAPI shared-mode render endpoint.
    pub struct WasapiAudioPlayer {
        audio_client: IAudioClient,
        render_client: IAudioRenderClient,
        buffer_frames: u32,
        channels: usize,
        is_float: bool,
    }

    impl WasapiAudioPlayer {
        pub fn start() -> Result<Self, AudioError> {
            unsafe {
                let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
                let enumerator: IMMDeviceEnumerator =
                    CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                        .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                let device = enumerator
                    .GetDefaultAudioEndpoint(eRender, eConsole)
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                let audio_client: IAudioClient = device
                    .Activate(CLSCTX_ALL, None)
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                let mix_ptr: *mut WAVEFORMATEX = audio_client
                    .GetMixFormat()
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                let wf = *mix_ptr;
                let channels = wf.nChannels as usize;
                let is_float =
                    wf.wFormatTag == 3 || (wf.wFormatTag == 0xFFFE && wf.wBitsPerSample == 32);

                let init = audio_client.Initialize(
                    AUDCLNT_SHAREMODE_SHARED,
                    0,
                    600_000, // 60 ms low-latency ring buffer
                    0,
                    mix_ptr,
                    None,
                );
                CoTaskMemFree(Some(mix_ptr as *const _));
                init.map_err(|e| AudioError::Wasapi(e.to_string()))?;

                let buffer_frames = audio_client
                    .GetBufferSize()
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                let render_client: IAudioRenderClient = audio_client
                    .GetService()
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                audio_client
                    .Start()
                    .map_err(|e| AudioError::Wasapi(e.to_string()))?;
                Ok(Self {
                    audio_client,
                    render_client,
                    buffer_frames,
                    channels: channels.max(1),
                    is_float,
                })
            }
        }

        pub fn play_stereo_s16(&mut self, pcm_interleaved: &[i16]) {
            let frames_in = pcm_interleaved.len() / 2;
            if frames_in == 0 {
                return;
            }
            unsafe {
                let Ok(padding) = self.audio_client.GetCurrentPadding() else {
                    return;
                };
                let avail = self.buffer_frames.saturating_sub(padding) as usize;
                let to_write = frames_in.min(avail);
                if to_write == 0 {
                    return;
                }
                let Ok(ptr) = self.render_client.GetBuffer(to_write as u32) else {
                    return;
                };
                if self.is_float {
                    let out =
                        std::slice::from_raw_parts_mut(ptr as *mut f32, to_write * self.channels);
                    for f in 0..to_write {
                        let l = pcm_interleaved[f * 2] as f32 / 32768.0;
                        let r = pcm_interleaved[f * 2 + 1] as f32 / 32768.0;
                        out[f * self.channels] = l;
                        if self.channels >= 2 {
                            out[f * self.channels + 1] = r;
                        }
                    }
                } else {
                    let out =
                        std::slice::from_raw_parts_mut(ptr as *mut i16, to_write * self.channels);
                    for f in 0..to_write {
                        out[f * self.channels] = pcm_interleaved[f * 2];
                        if self.channels >= 2 {
                            out[f * self.channels + 1] = pcm_interleaved[f * 2 + 1];
                        }
                    }
                }
                let _ = self.render_client.ReleaseBuffer(to_write as u32, 0);
            }
        }
    }

    impl Drop for WasapiAudioPlayer {
        fn drop(&mut self) {
            unsafe {
                let _ = self.audio_client.Stop();
            }
        }
    }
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

    #[test]
    fn live_opus_gaming_10ms_and_office_20ms_roundtrip() {
        let gaming = AudioProfile::GamingLowDelayRed {
            bitrate_kbps: 128,
            ptime_ms: 10,
        };
        let office = AudioProfile::OfficeAudioLbrrDtx {
            bitrate_kbps: 64,
            ptime_ms: 20,
        };
        let mut enc = LiveOpusEncoder::new(gaming).unwrap();
        let mut dec = LiveOpusDecoder::new().unwrap();
        assert_eq!(enc.frame_samples_per_channel(), 480);

        let sine_10ms: Vec<i16> = (0..480)
            .flat_map(|i| {
                let s =
                    ((i as f32 * 440.0 * std::f32::consts::TAU / 48_000.0).sin() * 12_000.0) as i16;
                [s, s]
            })
            .collect();
        let pkt_g = enc.encode_s16(&sine_10ms).unwrap();
        assert!(!pkt_g.is_empty());
        let pcm_g = dec.decode_s16(&pkt_g).unwrap();
        assert_eq!(pcm_g.len(), 480 * 2);

        enc.reconfigure(office).unwrap();
        assert_eq!(enc.frame_samples_per_channel(), 960);
        let sine_20ms: Vec<i16> = (0..960)
            .flat_map(|i| {
                let s =
                    ((i as f32 * 440.0 * std::f32::consts::TAU / 48_000.0).sin() * 12_000.0) as i16;
                [s, s]
            })
            .collect();
        let pkt_o = enc.encode_s16(&sine_20ms).unwrap();
        let pcm_o = dec.decode_s16(&pkt_o).unwrap();
        assert_eq!(pcm_o.len(), 960 * 2);
    }
}
