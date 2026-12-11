#define AppName "NetLab"
#define AppVersion "0.4.0"
#define AppPublisher "NetLab"
#define BuildRoot GetEnv("LOCALAPPDATA") + "\NetLab-Build"
#define BundleDir BuildRoot + "\dist-0.4.0-20261211-launchfix\NetLab"

[Setup]
AppId={{A8D4C20F-6B91-4F37-9C25-2E6B7A1D5038}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\NetLab
DefaultGroupName=NetLab
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir={#BuildRoot}
OutputBaseFilename=NetLab-Setup-{#AppVersion}-x64
UninstallDisplayIcon={app}\NetLab.exe
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
CloseApplications=yes
RestartApplications=no
Uninstallable=yes

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "{#BundleDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "*.db;*.bak;netlab.portable"

[Icons]
Name: "{autoprograms}\NetLab"; Filename: "{app}\NetLab.exe"; Parameters: "--desktop"; WorkingDir: "{app}"
Name: "{autodesktop}\NetLab"; Filename: "{app}\NetLab.exe"; Parameters: "--desktop"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\NetLab.exe"; Parameters: "--desktop"; WorkingDir: "{app}"; Description: "Launch NetLab"; Flags: nowait postinstall skipifsilent

[Code]
function IsValidRuntimeVersion(const Version: string): Boolean;
begin
  Result := (Version <> '') and (Version <> '0.0.0.0');
end;

function IsWebView2RuntimeInstalled: Boolean;
var
  Version: string;
  RuntimeKey: string;
begin
  RuntimeKey :=
    'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

  Result := False;

  if RegQueryStringValue(HKLM32, RuntimeKey, 'pv', Version) then
    Result := IsValidRuntimeVersion(Version);

  if not Result then
    if RegQueryStringValue(HKLM64, RuntimeKey, 'pv', Version) then
      Result := IsValidRuntimeVersion(Version);

  if not Result then
    if RegQueryStringValue(HKCU32, RuntimeKey, 'pv', Version) then
      Result := IsValidRuntimeVersion(Version);

  if not Result then
    if RegQueryStringValue(HKCU64, RuntimeKey, 'pv', Version) then
      Result := IsValidRuntimeVersion(Version);
end;

function InitializeSetup: Boolean;
var
  ErrorCode: Integer;
begin
  Result := IsWebView2RuntimeInstalled;

  if not Result then
  begin
    MsgBox(
      'Microsoft Edge WebView2 Runtime is required by NetLab.' +
      Chr(13) + Chr(10) + Chr(13) + Chr(10) +
      'Install the free Evergreen Runtime from Microsoft, then run ' +
      'the NetLab installer again.',
      mbInformation,
      MB_OK
    );

    ShellExec(
      'open',
      'https://developer.microsoft.com/microsoft-edge/webview2/',
      '',
      '',
      SW_SHOWNORMAL,
      ewNoWait,
      ErrorCode
    );
  end;
end;
