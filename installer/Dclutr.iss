; DCLUTR — Windows x64 Installer Script (Inno Setup 6)
; Builds Dclutr-Setup-x64.exe for GitHub Releases (https://github.com/yeekcay/DCLUTR)

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif

#ifndef PublishDir
  #define PublishDir "..\apps\Dclutr.Desktop\bin\x64\Release\net9.0-windows10.0.22621.0\win-x64"
#endif

#define MyAppName "DCLUTR"
#define MyAppPublisher "yeekcay"
#define MyAppURL "https://github.com/yeekcay/DCLUTR"
#define MyAppExeName "Dclutr.exe"

[Setup]
AppId={{7B6F5C42-3D2E-4C19-9E73-6E8E5A21B901}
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
Compression=lzma2/ultra64
SolidCompression=yes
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

[UninstallRun]
; Ensure any running or tray-hidden DCLUTR instance exits before files are removed
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#MyAppExeName}"; Flags: runhidden; RunOnceId: "KillDclutr"
; Remove optional HKCU Windows Startup registration on uninstall
Filename: "{sys}\reg.exe"; Parameters: "delete ""HKCU\Software\Microsoft\Windows\CurrentVersion\Run"" /v DCLUTR /f"; Flags: runhidden; RunOnceId: "CleanDclutrStartup"

[Code]
function InitializeSetup(): Boolean;
var
  ResultCode: Integer;
begin
  { Cleanly stop any running or tray-hidden Dclutr.exe before installing or upgrading }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM Dclutr.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := True;
end;
