// SPDX-License-Identifier: Apache-2.0
//! Sandboxed startup hardware & GPU encoder probe (`rnova-probe`).
//! Runs in a short-lived child process so buggy GPU drivers can never crash `rnova-broker`.

use rnova_capture::{enumerate_dxgi_adapters, AdapterInfo};
use rnova_encode::{
    evaluate_quirks, load_default_quirks, probe_hardware_encoders, EffectiveQuirks,
    HardwareEncoderReport,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct ProbeReport {
    os: String,
    arch: String,
    adapters: Vec<AdapterInfo>,
    encoders: HardwareEncoderReport,
    quirks: Vec<GpuQuirkMatch>,
    tpm_available: bool,
    tpm_provider: String,
}

#[derive(Debug, Serialize)]
struct GpuQuirkMatch {
    gpu: String,
    effective: EffectiveQuirks,
}

fn main() {
    let adapters = enumerate_dxgi_adapters().unwrap_or_default();
    let encoders = probe_hardware_encoders();
    let quirks_file = load_default_quirks();
    let platform = if cfg!(windows) { "windows" } else { "linux" };
    let quirks = adapters
        .iter()
        .map(|a| GpuQuirkMatch {
            gpu: a.description.clone(),
            effective: evaluate_quirks(&quirks_file, platform, &a.description),
        })
        .collect();

    #[cfg(windows)]
    let (tpm_available, tpm_provider) = (
        rnova_crypto::identity::windows_cng::probe_tpm_available(),
        rnova_crypto::identity::windows_cng::default_provider_hint().to_string(),
    );
    #[cfg(not(windows))]
    let (tpm_available, tpm_provider) = (false, "Non-Windows (ephemeral/software)".to_string());

    let report = ProbeReport {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        adapters,
        encoders,
        quirks,
        tpm_available,
        tpm_provider,
    };

    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("serialize probe report")
    );
}
