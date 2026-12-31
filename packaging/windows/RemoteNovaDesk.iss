; SPDX-License-Identifier: Apache-2.0
; Inno Setup 6 installer script for RemoteNovaDesk Windows x86_64

#define MyAppName "RemoteNovaDesk"
#define MyAppVersion "1.1.0"
#define MyAppPublisher "RemoteNovaDesk Contributors (Apache-2.0)"
#define MyAppURL "https://github.com/iokime/RemoteNovaDesk"

[Setup]
AppId={{B7D2F5E1-8C44-4A1E-9E2D-51A7F0C94B10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist-release
OutputBaseFilename=RemoteNovaDesk-setup-windows-x86_64
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
SetupIconFile=RemoteNovaDesk.ico
UninstallDisplayIcon={app}\RemoteNovaDesk.exe
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=RemoteNovaDesk Setup
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}.0
VersionInfoCopyright=Copyright (c) RemoteNovaDesk Contributors (Apache-2.0)
#ifdef SignToolCommand
SignTool=rnovasign $f
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create Desktop shortcuts"; GroupDescription: "Additional icons:"
Name: "hostservice"; Description: "Register RemoteNovaDesk Host as Windows background service (requires Admin)"; GroupDescription: "Background hosting (optional):"; Flags: unchecked

[Files]
Source: "..\..\target\release\RemoteNovaDesk.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\rnova-broker.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\rnova-probe.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\rnova-net.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\rnova-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\rnova-signal.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "README-QUICKSTART.txt"; DestDir: "{app}"; Flags: ignoreversion isreadme

[Icons]
Name: "{group}\RemoteNovaDesk"; Filename: "{app}\RemoteNovaDesk.exe"
Name: "{group}\Hardware Probe (rnova-probe)"; Filename: "{cmd}"; Parameters: "/k ""{app}\rnova-probe.exe"""
Name: "{autodesktop}\RemoteNovaDesk"; Filename: "{app}\RemoteNovaDesk.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\rnova-broker.exe"; Parameters: "--install-service --direct-port 48200"; StatusMsg: "Registering RemoteNovaDesk Host background service..."; Flags: runhidden waituntilterminated; Tasks: hostservice
Filename: "{app}\RemoteNovaDesk.exe"; Description: "Launch RemoteNovaDesk"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\rnova-broker.exe"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveRnovaService"
