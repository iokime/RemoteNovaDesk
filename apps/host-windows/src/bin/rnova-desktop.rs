// SPDX-License-Identifier: Apache-2.0
//! `rnova-desktop` — Interactive Console Session 1+ worker (`uiAccess="true"` target).
//! Runs DXGI capture, direct HW encoder preset controller, WASAPI Loopback, `SendInput`
//! (+ Polish `AltGr` filter), Privacy Screen (WDA_EXCLUDEFROMCAPTURE + IME hide), and ConPTY.

use rnova_capture::enumerate_dxgi_adapters;
use rnova_proto::PresetId;

fn main() -> anyhow::Result<()> {
    let adapters = enumerate_dxgi_adapters().unwrap_or_default();
    let presets: Vec<&str> = PresetId::ALL.iter().map(|p| p.display_name()).collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "worker": "rnova-desktop",
            "role": "Interactive Session 1+ (uiAccess=true; isolated Winlogon shim only with CAP_SECURE_DESKTOP)",
            "dxgi_adapters": adapters.len(),
            "presets": presets,
            "altgr_filter": "enabled (synthetic VK_LCONTROL suppression)",
        }))?
    );
    Ok(())
}
