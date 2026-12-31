// SPDX-License-Identifier: Apache-2.0
//! Embeds Windows PE VERSIONINFO metadata, application icon, and XML manifest into
//! `RemoteNovaDesk.exe` so Windows and AV engines see legitimate publisher/version info.

#[cfg(windows)]
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../packaging/windows/RemoteNovaDesk.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../packaging/windows/RemoteNovaDesk.ico");
    res.set("ProductName", "RemoteNovaDesk");
    res.set(
        "FileDescription",
        "RemoteNovaDesk - Zero-Trust P2P Remote Desktop (Client & Host)",
    );
    res.set("CompanyName", "RemoteNovaDesk Contributors");
    res.set(
        "LegalCopyright",
        "Copyright (c) RemoteNovaDesk Contributors (Apache-2.0)",
    );
    res.set("OriginalFilename", "RemoteNovaDesk.exe");
    res.set("InternalName", "RemoteNovaDesk");
    res.set_manifest(
        r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="RemoteNovaDesk.App" type="win32"/>
  <description>RemoteNovaDesk Zero-Trust P2P Remote Desktop</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>"#,
    );
    res.compile().expect("failed to compile Windows resources");
}

#[cfg(not(windows))]
fn main() {}
