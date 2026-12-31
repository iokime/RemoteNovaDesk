// SPDX-License-Identifier: Apache-2.0
//! Optional Android JNI bridge (`--features android-jni`) exposing `rnova-core`
//! to `dev.remotenovadesk.RnovaNativeBridge` using safe `jni 0.22` `EnvUnowned`.

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::EnvUnowned;
use rnova_proto::PresetId;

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
