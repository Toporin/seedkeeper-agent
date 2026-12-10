; Inno Setup script: per-user installer (no administrator rights) of the Seedkeeper Agent.
; Build: iscc /DVersion=0.1.0 package\windows\seedkeeper-agent.iss   (after PyInstaller: dist\seedkeeper-agent\)
; Install: registers the browsers' native messaging host (HKCU) and the start at login, then starts the agent.
; Uninstall: stops the agent and its shims, removes the registration, and optionally the user data.

#ifndef Version
  #define Version "0.0.0"
#endif

[Setup]
AppId={{6F2B8C3E-5D1A-4E7B-9C2F-8A4D3E1B7C60}
AppName=Seedkeeper Agent
AppVersion={#Version}
AppPublisher=Satochip
AppPublisherURL=https://satochip.io
AppSupportURL=https://github.com/Toporin/Seedkeeper-agent
DefaultDirName={localappdata}\Programs\Seedkeeper Agent
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist
OutputBaseFilename=Seedkeeper-Agent-{#Version}-windows-x64-setup
SetupIconFile=..\icons\seedkeeper-agent.ico
UninstallDisplayIcon={app}\seedkeeper-agent.exe
UninstallDisplayName=Seedkeeper Agent
WizardStyle=modern
; Upgrades: close the running agent (Restart Manager) before replacing its files
CloseApplications=force
RestartApplications=no

[Files]
Source: "..\..\dist\seedkeeper-agent\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\Seedkeeper Agent"; Filename: "{app}\seedkeeper-agent.exe"

[Run]
Filename: "{app}\seedkeeper-agent.exe"; Parameters: "register --autostart"; Flags: runhidden waituntilterminated
Filename: "{app}\seedkeeper-agent.exe"; Description: "Start Seedkeeper Agent"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM seedkeeper-agent.exe"; Flags: runhidden; RunOnceId: "StopAgent"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM seedkeeper-shim.exe"; Flags: runhidden; RunOnceId: "StopShims"
Filename: "{app}\seedkeeper-agent.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "Unregister"

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{userappdata}\seedkeeper-agent');
    if DirExists(DataDir) and not UninstallSilent() then
      if MsgBox('Also remove your Seedkeeper Agent settings and the database of derived password accounts?' + #13#10 +
                '(' + DataDir + ')' + #13#10#13#10 +
                'Keep them if you reinstall the agent later. The secrets on your card are not affected.',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
  end;
end;
