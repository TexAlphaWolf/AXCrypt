; Inno Setup script for AXCrypt.
; Build with Inno Setup 6: open this file and press "Compile", or from a
; terminal:  "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\axcrypt.iss
;
; Build the binaries first:  cargo build --release
; The output is  installer\Output\AXCrypt-Setup.exe

#define AppName "AXCrypt"
; The version can be passed on the command line:  ISCC.exe /DAppVersion=1.2.0 ...
#ifndef AppVersion
  #define AppVersion "1.2.0"
#endif
#define Publisher "Tex"
#define CliExe "axcrypt.exe"
#define GuiExe "axcrypt-gui.exe"

[Setup]
AppId={{B8F2B1A4-5C3D-4E9A-9F21-AX0CRYPT0005}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#Publisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
; Lets the user choose between a per-user install (no admin) and an all-users install.
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=Output
OutputBaseFilename=AXCrypt-Setup
VersionInfoVersion={#AppVersion}
VersionInfoCompany={#Publisher}
VersionInfoProductName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes

[Languages]
; English first: it is the default when the system language is not listed.
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "italian"; MessagesFile: "compiler:Languages\Italian.isl"

[CustomMessages]
english.AddToPath=Add 'axcrypt' to PATH (to use it from a terminal)
italian.AddToPath=Aggiungi 'axcrypt' al PATH (per usarlo da terminale)
english.Options=Options:
italian.Options=Opzioni:

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "addtopath"; Description: "{cm:AddToPath}"; GroupDescription: "{cm:Options}"

[Files]
; Release binaries. Paths are relative to this .iss (installer\ folder),
; so they go up to the project root and down into target\release.
Source: "..\target\release\{#CliExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\{#GuiExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\FORMAT_SPEC.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\ARCHITECTURE.md"; DestDir: "{app}\docs"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#GuiExe}"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#GuiExe}"; Tasks: desktopicon

[Registry]
; Adds {app} to the user PATH, only if the task was selected and it is not there yet.
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
    ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath('{app}')

[Run]
Description: "{cm:LaunchProgram,{#AppName}}"; Filename: "{app}\{#GuiExe}"; Flags: nowait postinstall skipifsilent

[Code]
function NeedsAddPath(Param: string): Boolean;
var
  OrigPath: string;
  Expanded: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Expanded := ExpandConstant(Param);
  // true (= add) only if the path is not already in PATH
  Result := Pos(';' + Lowercase(Expanded) + ';', ';' + Lowercase(OrigPath) + ';') = 0;
end;
