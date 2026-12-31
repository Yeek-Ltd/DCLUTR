; DCLUTR — Windows x64 Installer Script (Inno Setup 6)
; Builds Dclutr-Setup-x64.exe for GitHub Releases (https://github.com/Yeek-Ltd/DCLUTR)

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif

#ifndef PublishDir
  #define PublishDir "..\apps\Dclutr.Desktop\bin\x64\Release\net9.0-windows10.0.22621.0\win-x64"
#endif

#define MyAppName "DCLUTR"
#define MyAppPublisher "Yeek Ltd"
#define MyAppURL "https://github.com/Yeek-Ltd/DCLUTR"
#define MyAppExeName "Dclutr.exe"

[Setup]
AppId={{7B6F5C42-3D2E-4C19-9E73-6E8E5A21B901}
AppMutex=Global\DCLUTR_App_Instance_7B6F5C42,Local\DCLUTR_App_Instance_7B6F5C42
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=Output
OutputBaseFilename=Dclutr-Setup-{#MyAppVersion}-win-x64
SetupIconFile=..\assets\app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=no
WizardStyle=modern
MinVersion=10.0.17763
CloseApplications=force
CloseApplicationsFilter=Dclutr.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.pdb"

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runascurrentuser

[Registry]
; Remove optional HKCU Windows Startup registration cleanly on uninstall without creating it on install
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "DCLUTR"; Flags: uninsdeletevalue dontcreatekey
