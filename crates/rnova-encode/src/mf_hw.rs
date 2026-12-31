// SPDX-License-Identifier: Apache-2.0
//! Clean-room Windows Media Foundation hardware H.264 encoder (`NVENC` / `AMF` / `Intel QSV`).
//!
//! Uses only official public Win32 Media Foundation APIs (`MFTEnumEx`, `IMFTransform`,
//! `IMFMediaEventGenerator`, `ICodecAPI`) with zero proprietary SDK blobs.
//! Gracefully returns `Err` when no hardware encoder is available (e.g., headless CI VMs),
//! allowing `LiveVideoEncoder` to fall back seamlessly to OpenH264.

use crate::EncodeError;
use std::mem::size_of;
use windows::core::{Interface, GUID};
use windows::Win32::Media::MediaFoundation::{
    eAVEncH264VProfile_Base, CODECAPI_AVEncCommonMeanBitRate, CODECAPI_AVEncMPVGOPSize,
    CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVLowLatencyMode, ICodecAPI, IMFActivate,
    IMFMediaEventGenerator, IMFTransform, METransformHaveOutput, METransformNeedInput,
    MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video, MFShutdown,
    MFStartup, MFTEnumEx, MFT_FRIENDLY_NAME_Attribute, MFVideoFormat_H264, MFVideoFormat_NV12,
    MFVideoInterlace_Progressive, MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_ASYNCMFT,
    MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_END_OF_STREAM, MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_OUTPUT_DATA_BUFFER,
    MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MFT_REGISTER_TYPE_INFO, MF_API_VERSION, MF_MT_AVG_BITRATE,
    MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE,
    MF_MT_MPEG2_PROFILE, MF_MT_MPEG_SEQUENCE_HEADER, MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE,
    MF_TRANSFORM_ASYNC_UNLOCK,
};
use windows::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, COINIT_MULTITHREADED};
use windows::Win32::System::Variant::VARIANT;

fn pack_u64(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | (lo as u64)
}

fn contains_nal_type(annex_b: &[u8], target_type: u8) -> bool {
    let len = annex_b.len();
    let mut i = 0;
    while i + 4 < len {
        if annex_b[i] == 0 && annex_b[i + 1] == 0 {
            let hdr_idx = if annex_b[i + 2] == 1 {
                Some(i + 3)
            } else if i + 4 < len && annex_b[i + 2] == 0 && annex_b[i + 3] == 1 {
                Some(i + 4)
            } else {
                None
            };
            if let Some(h) = hdr_idx {
                if h < len && (annex_b[h] & 0x1F) == target_type {
                    return true;
                }
                i = h + 1;
                continue;
            }
        }
        i += 1;
    }
    false
}

/// Hardware-accelerated H.264 encoder backed by a Windows Media Foundation Hardware MFT
/// (NVIDIA NVENC MFT, AMD AMF MFT, or Intel Quick Sync MFT).
pub struct MfHwH264Encoder {
    transform: IMFTransform,
    events: IMFMediaEventGenerator,
    codec_api: Option<ICodecAPI>,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    cached_sps_pps: Vec<u8>,
    frame_index: i64,
    frame_duration_100ns: i64,
    provides_samples: bool,
    input_stream_id: u32,
    output_stream_id: u32,
}

impl MfHwH264Encoder {
    pub fn new(width: u32, height: u32, fps: u32, bitrate_kbps: u32) -> Result<Self, EncodeError> {
        let w = (width & !1).max(2);
        let h = (height & !1).max(2);
        if w < 320 || h < 180 {
            return Err(EncodeError::InvalidDimensions(w, h));
        }
        let fps = fps.max(1);
        let bitrate_kbps = bitrate_kbps.max(250);

        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            MFStartup(MF_API_VERSION, 0)
                .map_err(|e| EncodeError::Codec(format!("MFStartup failed: {e}")))?;

            let input_info = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_NV12,
            };
            let output_info = MFT_REGISTER_TYPE_INFO {
                guidMajorType: MFMediaType_Video,
                guidSubtype: MFVideoFormat_H264,
            };

            let mut activate_ptr: *mut Option<IMFActivate> = std::ptr::null_mut();
            let mut count = 0u32;
            let enum_res = MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                Some(&input_info),
                Some(&output_info),
                &mut activate_ptr,
                &mut count,
            );
            if let Err(e) = enum_res {
                let _ = MFShutdown();
                return Err(EncodeError::Codec(format!("MFTEnumEx failed: {e}")));
            }
            if count == 0 || activate_ptr.is_null() {
                if !activate_ptr.is_null() {
                    CoTaskMemFree(Some(activate_ptr as *const _));
                }
                let _ = MFShutdown();
                return Err(EncodeError::Codec(
                    "no hardware H.264 Media Foundation encoder found".into(),
                ));
            }

            let activates = std::slice::from_raw_parts(activate_ptr, count as usize);
            let mut last_err = String::from("failed to initialize hardware MFT");
            let mut built = None;

            for maybe_act in activates {
                let Some(act) = maybe_act.as_ref() else {
                    continue;
                };
                match Self::try_activate(act, w, h, fps, bitrate_kbps) {
                    Ok(enc) => {
                        built = Some(enc);
                        break;
                    }
                    Err(e) => {
                        last_err = e.to_string();
                    }
                }
            }

            // Release COM array returned by MFTEnumEx
            for idx in 0..count as usize {
                std::ptr::drop_in_place(activate_ptr.add(idx));
            }
            CoTaskMemFree(Some(activate_ptr as *const _));

            match built {
                Some(enc) => Ok(enc),
                None => {
                    let _ = MFShutdown();
                    Err(EncodeError::Codec(last_err))
                }
            }
        }
    }

    unsafe fn try_activate(
        act: &IMFActivate,
        width: u32,
        height: u32,
        fps: u32,
        bitrate_kbps: u32,
    ) -> Result<Self, EncodeError> {
        let mut name_buf = [0u16; 128];
        let mut name_len = 0u32;
        let name = if act
            .GetString(
                &MFT_FRIENDLY_NAME_Attribute,
                &mut name_buf,
                Some(&mut name_len),
            )
            .is_ok()
        {
            String::from_utf16_lossy(&name_buf[..name_len.min(name_buf.len() as u32) as usize])
        } else {
            "Hardware H.264 MFT".into()
        };

        let transform: IMFTransform = act
            .ActivateObject()
            .map_err(|e| EncodeError::Codec(format!("{name} ActivateObject: {e}")))?;

        if let Ok(attrs) = transform.GetAttributes() {
            let _ = attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1);
        }

        let events: IMFMediaEventGenerator = transform
            .cast()
            .map_err(|e| EncodeError::Codec(format!("{name} IMFMediaEventGenerator: {e}")))?;

        let codec_api: Option<ICodecAPI> = transform.cast().ok();
        if let Some(ref api) = codec_api {
            let v_low_lat = VARIANT::from(true);
            let _ = api.SetValue(&CODECAPI_AVLowLatencyMode, &v_low_lat);
            let v_br = VARIANT::from(bitrate_kbps.saturating_mul(1000));
            let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v_br);
            let v_gop = VARIANT::from(fps.clamp(30, 240));
            let _ = api.SetValue(&CODECAPI_AVEncMPVGOPSize, &v_gop);
        }

        let mut in_id = 0u32;
        let mut out_id = 0u32;
        if transform
            .GetStreamIDs(
                std::slice::from_mut(&mut in_id),
                std::slice::from_mut(&mut out_id),
            )
            .is_err()
        {
            in_id = 0;
            out_id = 0;
        }

        // Configure Output Type (H.264 Baseline low-latency)
        let out_type = MFCreateMediaType()
            .map_err(|e| EncodeError::Codec(format!("{name} MFCreateMediaType(out): {e}")))?;
        out_type
            .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        out_type
            .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        out_type
            .SetUINT32(&MF_MT_AVG_BITRATE, bitrate_kbps.saturating_mul(1000))
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        out_type
            .SetUINT64(&MF_MT_FRAME_SIZE, pack_u64(width, height))
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        out_type
            .SetUINT64(&MF_MT_FRAME_RATE, pack_u64(fps, 1))
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        out_type
            .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        out_type
            .SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pack_u64(1, 1))
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        let _ = out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32);
        transform
            .SetOutputType(out_id, &out_type, 0)
            .map_err(|e| EncodeError::Codec(format!("{name} SetOutputType: {e}")))?;

        // Configure Input Type (NV12)
        let in_type = MFCreateMediaType()
            .map_err(|e| EncodeError::Codec(format!("{name} MFCreateMediaType(in): {e}")))?;
        in_type
            .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        in_type
            .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        in_type
            .SetUINT64(&MF_MT_FRAME_SIZE, pack_u64(width, height))
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        in_type
            .SetUINT64(&MF_MT_FRAME_RATE, pack_u64(fps, 1))
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        in_type
            .SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        in_type
            .SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pack_u64(1, 1))
            .map_err(|e| EncodeError::Codec(e.to_string()))?;
        transform
            .SetInputType(in_id, &in_type, 0)
            .map_err(|e| EncodeError::Codec(format!("{name} SetInputType: {e}")))?;

        let mut cached_sps_pps = Vec::new();
        if let Ok(negotiated) = transform.GetOutputCurrentType(out_id) {
            if let Ok(blob_len) = negotiated.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) {
                if blob_len > 0 && blob_len < 4096 {
                    let mut buf = vec![0u8; blob_len as usize];
                    if negotiated
                        .GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut buf, None)
                        .is_ok()
                    {
                        cached_sps_pps = buf;
                    }
                }
            }
        }

        let provides_samples = transform
            .GetOutputStreamInfo(out_id)
            .map(|info| (info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32) != 0)
            .unwrap_or(false);

        transform
            .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
            .map_err(|e| EncodeError::Codec(format!("{name} BEGIN_STREAMING: {e}")))?;
        transform
            .ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)
            .map_err(|e| EncodeError::Codec(format!("{name} START_OF_STREAM: {e}")))?;

        Ok(Self {
            transform,
            events,
            codec_api,
            name,
            width,
            height,
            fps,
            bitrate_kbps,
            cached_sps_pps,
            frame_index: 0,
            frame_duration_100ns: (10_000_000i64 / fps as i64).max(1),
            provides_samples,
            input_stream_id: in_id,
            output_stream_id: out_id,
        })
    }

    pub fn set_bitrate(&mut self, bitrate_kbps: u32) {
        let kbps = bitrate_kbps.max(250);
        self.bitrate_kbps = kbps;
        if let Some(ref api) = self.codec_api {
            let v = VARIANT::from(kbps.saturating_mul(1000));
            unsafe {
                let _ = api.SetValue(&CODECAPI_AVEncCommonMeanBitRate, &v);
            }
        }
    }

    pub fn force_keyframe(&mut self) {
        if let Some(ref api) = self.codec_api {
            let v = VARIANT::from(1u32);
            unsafe {
                let _ = api.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &v);
            }
        }
    }

    pub fn encode_nv12(
        &mut self,
        nv12: &[u8],
        force_idr: bool,
    ) -> Result<(Vec<u8>, bool), EncodeError> {
        let expected_len = (self.width * self.height * 3 / 2) as usize;
        if nv12.len() < expected_len {
            return Err(EncodeError::Codec("NV12 buffer too small".into()));
        }
        if force_idr {
            self.force_keyframe();
        }

        unsafe {
            let mut input_sent = false;
            let mut output_bytes = Vec::new();
            let mut is_keyframe = false;

            // Pump async MFT events until we emit at least one encoded frame (bounded iterations)
            for _ in 0..32 {
                let ev = self
                    .events
                    .GetEvent(windows::Win32::Media::MediaFoundation::MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS(0))
                    .map_err(|e| EncodeError::Codec(format!("GetEvent failed: {e}")))?;
                let ev_type = ev
                    .GetType()
                    .map_err(|e| EncodeError::Codec(format!("event GetType failed: {e}")))?;

                if ev_type == METransformNeedInput.0 as u32 {
                    if input_sent && !output_bytes.is_empty() {
                        break;
                    }
                    let buf = MFCreateMemoryBuffer(expected_len as u32)
                        .map_err(|e| EncodeError::Codec(e.to_string()))?;
                    let mut ptr: *mut u8 = std::ptr::null_mut();
                    buf.Lock(&mut ptr, None, None)
                        .map_err(|e| EncodeError::Codec(e.to_string()))?;
                    std::ptr::copy_nonoverlapping(nv12.as_ptr(), ptr, expected_len);
                    let _ = buf.Unlock();
                    let _ = buf.SetCurrentLength(expected_len as u32);

                    let sample = MFCreateSample().map_err(|e| EncodeError::Codec(e.to_string()))?;
                    sample
                        .AddBuffer(&buf)
                        .map_err(|e| EncodeError::Codec(e.to_string()))?;
                    let _ = sample.SetSampleTime(self.frame_index * self.frame_duration_100ns);
                    let _ = sample.SetSampleDuration(self.frame_duration_100ns);
                    self.frame_index += 1;

                    self.transform
                        .ProcessInput(self.input_stream_id, &sample, 0)
                        .map_err(|e| EncodeError::Codec(format!("ProcessInput failed: {e}")))?;
                    input_sent = true;
                } else if ev_type == METransformHaveOutput.0 as u32 {
                    let sample_opt = if self.provides_samples {
                        None
                    } else {
                        let out_info = self
                            .transform
                            .GetOutputStreamInfo(self.output_stream_id)
                            .map_err(|e| EncodeError::Codec(e.to_string()))?;
                        let cap = out_info.cbSize.max(self.width * self.height).max(262_144);
                        let mb = MFCreateMemoryBuffer(cap)
                            .map_err(|e| EncodeError::Codec(e.to_string()))?;
                        let s = MFCreateSample().map_err(|e| EncodeError::Codec(e.to_string()))?;
                        s.AddBuffer(&mb)
                            .map_err(|e| EncodeError::Codec(e.to_string()))?;
                        Some(s)
                    };

                    let mut out_buf = MFT_OUTPUT_DATA_BUFFER {
                        dwStreamID: self.output_stream_id,
                        pSample: std::mem::ManuallyDrop::new(sample_opt),
                        dwStatus: 0,
                        pEvents: std::mem::ManuallyDrop::new(None),
                    };
                    let mut status = 0u32;
                    let proc_res = self.transform.ProcessOutput(
                        0,
                        std::slice::from_mut(&mut out_buf),
                        &mut status,
                    );
                    let produced = std::mem::ManuallyDrop::take(&mut out_buf.pSample);
                    let _ = std::mem::ManuallyDrop::take(&mut out_buf.pEvents);

                    if let Ok(()) = proc_res {
                        if let Some(s) = produced {
                            if let Ok(contiguous) = s.ConvertToContiguousBuffer() {
                                let mut p: *mut u8 = std::ptr::null_mut();
                                let mut len = 0u32;
                                if contiguous.Lock(&mut p, None, Some(&mut len)).is_ok() {
                                    let slice = std::slice::from_raw_parts(p, len as usize);
                                    if contains_nal_type(slice, 5) {
                                        is_keyframe = true;
                                        if !self.cached_sps_pps.is_empty()
                                            && !contains_nal_type(slice, 7)
                                        {
                                            output_bytes.extend_from_slice(&self.cached_sps_pps);
                                        }
                                    }
                                    output_bytes.extend_from_slice(slice);
                                    let _ = contiguous.Unlock();
                                }
                            }
                        }
                    }
                    if !output_bytes.is_empty() {
                        break;
                    }
                }
            }

            if output_bytes.is_empty() {
                return Err(EncodeError::Codec(format!(
                    "{} did not produce output frame",
                    self.name
                )));
            }
            let _ = size_of::<GUID>();
            Ok((output_bytes, is_keyframe))
        }
    }
}

impl Drop for MfHwH264Encoder {
    fn drop(&mut self) {
        unsafe {
            let _ = self
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            let _ = MFShutdown();
        }
    }
}
