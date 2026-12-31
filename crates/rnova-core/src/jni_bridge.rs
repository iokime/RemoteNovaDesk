// SPDX-License-Identifier: Apache-2.0
//! Full Android JNI bridge (`--features android-jni`) exposing `rnova-core`'s live
//! Noise+SIGMA + WebRTC P2P session engine to `dev.remotenovadesk.RnovaNativeBridge`
//! using safe `jni 0.22` `EnvUnowned`.

use crate::session::{
    spawn_client_engine_with_config, ClientCommand, ClientEngineConfig, RunningClientHandle,
};
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jbyteArray, jint, jlong, jstring};
use jni::EnvUnowned;
use rnova_proto::{PresetId, RealtimeInput, StreamOverride};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, OnceLock};

static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn sessions() -> &'static Mutex<HashMap<i64, RunningClientHandle>> {
    static MAP: OnceLock<Mutex<HashMap<i64, RunningClientHandle>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeCoreVersion<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jstring {
    let outcome = unowned_env.with_env(|env| -> jni::errors::Result<jstring> {
        let out = env.new_string(format!(
            "rnova-core v{} (Apache-2.0)",
            env!("CARGO_PKG_VERSION")
        ))?;
        Ok(out.into_raw())
    });
    outcome.resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeListPresets<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jstring {
    let outcome = unowned_env.with_env(|env| -> jni::errors::Result<jstring> {
        let names: Vec<&str> = PresetId::ALL.iter().map(|p| p.display_name()).collect();
        let json = serde_json::to_string(&names).unwrap_or_else(|_| "[]".into());
        Ok(env.new_string(json)?.into_raw())
    });
    outcome.resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeNormalizeHttpBase<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    relay_ws_url: JString<'local>,
) -> jstring {
    let outcome = unowned_env.with_env(|env| -> jni::errors::Result<jstring> {
        let raw: String = relay_ws_url.to_string();
        let base = crate::account::normalize_http_base(&raw);
        Ok(env.new_string(base)?.into_raw())
    });
    outcome.resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeConnect<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    relay_ws_url: JString<'local>,
    host_or_code: JString<'local>,
    stun_server: JString<'local>,
) -> jlong {
    let outcome = unowned_env.with_env(|_env| -> jni::errors::Result<jlong> {
        let relay: String = relay_ws_url.to_string();
        let target: String = host_or_code.to_string();
        let stun: String = stun_server.to_string();
        let stun_servers = if stun.trim().is_empty() {
            Vec::new()
        } else {
            vec![stun.trim().to_string()]
        };
        let handle = spawn_client_engine_with_config(ClientEngineConfig {
            relay_ws_url: relay,
            target_host_or_code: target,
            enable_audio_playback: false,
            split_chroma_444: false,
            stun_servers,
            turn: None,
        });
        let id = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut map) = sessions().lock() {
            map.insert(id, handle);
        }
        Ok(id)
    });
    outcome.resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeDisconnect<'local>(
    _unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    if let Ok(mut map) = sessions().lock() {
        if let Some(h) = map.remove(&handle) {
            h.disconnect();
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativePollVideoNalu<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jbyteArray {
    let popped = sessions()
        .lock()
        .ok()
        .and_then(|map| map.get(&handle).and_then(|h| h.nal_queue.pop()));
    let Some(bytes) = popped else {
        return std::ptr::null_mut();
    };
    let outcome = unowned_env.with_env(|env| -> jni::errors::Result<jbyteArray> {
        Ok(env.byte_array_from_slice(&bytes)?.into_raw())
    });
    outcome.resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeSendInputBytes<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    data: JByteArray<'local>,
) {
    let outcome = unowned_env.with_env(|env| -> jni::errors::Result<()> {
        let bytes = env.convert_byte_array(&data)?;
        if let Ok(inp) = RealtimeInput::decode(&bytes) {
            if let Ok(map) = sessions().lock() {
                if let Some(h) = map.get(&handle) {
                    h.send(ClientCommand::Realtime(inp));
                }
            }
        }
        Ok(())
    });
    outcome.resolve::<ThrowRuntimeExAndDefault>();
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeSetPreset<'local>(
    _unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    preset_index: jint,
) {
    if let Some(&preset) = PresetId::ALL.get(preset_index.max(0) as usize) {
        if let Ok(map) = sessions().lock() {
            if let Some(h) = map.get(&handle) {
                h.send(ClientCommand::SetPreset(preset));
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeSetLimits<'local>(
    _unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    max_bitrate_kbps: jint,
    max_fps: jint,
) {
    let ov = StreamOverride {
        max_bitrate_kbps: Some(max_bitrate_kbps.clamp(250, 150_000) as u32),
        max_fps: Some(max_fps.clamp(5, 240) as u32),
        ..Default::default()
    };
    if let Ok(map) = sessions().lock() {
        if let Some(h) = map.get(&handle) {
            h.send(ClientCommand::SetOverride(ov));
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeRequestKeyframe<'local>(
    _unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    if let Ok(map) = sessions().lock() {
        if let Some(h) = map.get(&handle) {
            h.send(ClientCommand::RequestKeyframe);
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_remotenovadesk_RnovaNativeBridge_nativeGetStatusJson<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jstring {
    let json = sessions()
        .lock()
        .ok()
        .and_then(|map| map.get(&handle).map(|h| h.qos_snapshot()))
        .and_then(|q| serde_json::to_string(&q).ok())
        .unwrap_or_else(|| "{}".into());
    let outcome = unowned_env
        .with_env(|env| -> jni::errors::Result<jstring> { Ok(env.new_string(json)?.into_raw()) });
    outcome.resolve::<ThrowRuntimeExAndDefault>()
}
