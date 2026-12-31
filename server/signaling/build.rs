// SPDX-License-Identifier: Apache-2.0
//! Embeds Windows PE VERSIONINFO metadata and XML manifest into `rnova-signal.exe`.

#[cfg(windows)]
fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "RemoteNovaDesk");
    res.set(
        "FileDescription",
        "RemoteNovaDesk Untrusted Signaling & STUN Server",
    );
    res.set("CompanyName", "RemoteNovaDesk Contributors");
    res.set(
        "LegalCopyright",
        "Copyright (c) RemoteNovaDesk Contributors (Apache-2.0)",
    );
    res.set("OriginalFilename", "rnova-signal.exe");
    res.set("InternalName", "rnova-signal");
    res.set_manifest(
        r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="RemoteNovaDesk.SignalServer" type="win32"/>
  <description>RemoteNovaDesk Signaling and STUN Server</description>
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
</assembly>"#,
    );
    res.compile().expect("failed to compile Windows resources");
}

#[cfg(not(windows))]
fn main() {}
