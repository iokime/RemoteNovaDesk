; SPDX-License-Identifier: Apache-2.0
; Inno Setup 6 installer script for RemoteNovaDesk Windows x86_64

#define MyAppName "RemoteNovaDesk"
#define MyAppVersion "1.0.0"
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
UninstallDisplayIcon={app}\rnova-client.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create Desktop shortcuts"; GroupDescription: "Additional icons:"

[Files]
Source: "..\..\target\release\rnova-host.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\rnova-client.exe"; DestDir: "{app}"; Flags: ignoreversion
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
Name: "{group}\RemoteNovaDesk Client"; Filename: "{app}\rnova-client.exe"
Name: "{group}\RemoteNovaDesk Host"; Filename: "{app}\rnova-host.exe"
Name: "{group}\Hardware Probe (rnova-probe)"; Filename: "{cmd}"; Parameters: "/k ""{app}\rnova-probe.exe"""
Name: "{autodesktop}\RemoteNovaDesk Client"; Filename: "{app}\rnova-client.exe"; Tasks: desktopicon
Name: "{autodesktop}\RemoteNovaDesk Host"; Filename: "{app}\rnova-host.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\rnova-client.exe"; Description: "Launch RemoteNovaDesk Client"; Flags: nowait postinstall skipifsilent
