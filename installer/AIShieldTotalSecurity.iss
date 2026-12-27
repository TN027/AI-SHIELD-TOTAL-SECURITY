#ifndef AppVersion
  #define AppVersion "1.4.1"
#endif
#ifndef PublishUiDir
  #define PublishUiDir "..\artifacts\publish\ui"
#endif
#ifndef PublishServiceDir
  #define PublishServiceDir "..\artifacts\publish\service"
#endif
#ifndef StagedEnginesDir
  #define StagedEnginesDir "staged\engines"
#endif
#ifndef RequireEngines
  #define RequireEngines 0
#endif

[Setup]
AppId={{9A3E5D42-7C8F-4B21-A53D-1E2F3A4B5C6D}
AppName=AI Shield Total Security
AppVersion={#AppVersion}
AppVerName=AI Shield Total Security {#AppVersion}
AppPublisher=Ravi Patidar — AI Shield Total Security
AppPublisherURL=https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY
AppSupportURL=https://github.com/TN027/AI-SHIELD-TOTAL-SECURITY/issues
DefaultDirName={autopf}\AI Shield Total Security
DefaultGroupName=AI Shield Total Security
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir=output
OutputBaseFilename=AIShieldSetup
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
InfoBeforeFile=PRIVACY_AND_PERMISSIONS.txt
SetupIconFile=..\assets\aishield.ico
UninstallDisplayIcon={app}\AIShieldTotalSecurity.exe
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "startwithwindows"; Description: "Start AI Shield minimized to the system tray when Windows starts"; GroupDescription: "Startup:"
Name: "installservice"; Description: "Install AIShieldService background protection & scheduling service (recommended)"; GroupDescription: "Protection Service:"
Name: "contextmenu"; Description: "Add 'Scan with AI Shield' to File Explorer context menu"; GroupDescription: "Integration:"

[Files]
Source: "{#PublishUiDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PublishServiceDir}\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\tools\rules\*"; DestDir: "{app}\rules"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\browser-extension\*"; DestDir: "{app}\browser-extension"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\models\*"; DestDir: "{app}\models"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "PRIVACY_AND_PERMISSIONS.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
#if DirExists(StagedEnginesDir)
Source: "{#StagedEnginesDir}\*"; DestDir: "{app}\engines"; Excludes: "*.lib,*.pdb,*.h,*.exp"; Flags: ignoreversion recursesubdirs createallsubdirs
#elif RequireEngines == 1
  #error "Required antivirus engines not staged under installer\staged\engines"
#endif

[Dirs]
Name: "{commonappdata}\AIShield"; Permissions: admins-full system-full
Name: "{commonappdata}\AIShield\Database"; Permissions: admins-full system-full
Name: "{commonappdata}\AIShield\Logs"; Permissions: admins-full system-full
Name: "{commonappdata}\AIShield\Quarantine"; Permissions: admins-full system-full
Name: "{commonappdata}\AIShield\Config"; Permissions: admins-full system-full
Name: "{commonappdata}\AIShield\Reports"; Permissions: admins-full system-full
Name: "{commonappdata}\AIShield\Definitions"; Permissions: admins-full system-full users-readexec
Name: "{commonappdata}\AIShield\DefinitionsBackup"; Permissions: admins-full system-full
Name: "{commonappdata}\AIShield\DefinitionsStaging"; Permissions: admins-full system-full
Name: "{commonappdata}\AIShield\Models"; Permissions: admins-full system-full users-readexec
Name: "{commonappdata}\AIShield\Rules"; Permissions: admins-full system-full users-readexec

[Icons]
Name: "{group}\AI Shield Total Security"; Filename: "{app}\AIShieldTotalSecurity.exe"; IconFilename: "{app}\AIShieldTotalSecurity.exe"
Name: "{group}\Uninstall AI Shield Total Security"; Filename: "{uninstallexe}"
Name: "{autodesktop}\AI Shield Total Security"; Filename: "{app}\AIShieldTotalSecurity.exe"; IconFilename: "{app}\AIShieldTotalSecurity.exe"; Tasks: desktopicon

[Registry]
; Machine-wide startup (clean in admin installer, zero UsedUserAreasWarning!)
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "AIShieldTotalSecurity"; ValueData: """{app}\AIShieldTotalSecurity.exe"" --minimized"; Flags: uninsdeletevalue; Tasks: startwithwindows

; Optional File Explorer context menu
Root: HKCR; Subkey: "*\shell\AIShieldScan"; ValueType: string; ValueData: "Scan with AI Shield"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCR; Subkey: "*\shell\AIShieldScan\command"; ValueType: string; ValueData: """{app}\AIShieldTotalSecurity.exe"" --scan-path ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCR; Subkey: "Directory\shell\AIShieldScan"; ValueType: string; ValueData: "Scan with AI Shield"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCR; Subkey: "Directory\shell\AIShieldScan\command"; ValueType: string; ValueData: """{app}\AIShieldTotalSecurity.exe"" --scan-path ""%1"""; Flags: uninsdeletekey; Tasks: contextmenu

[Run]
; Strip inherited ProgramData ACEs so standard users CANNOT read/write Database, Quarantine, Config, Logs, or Reports
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"" ""*S-1-5-32-545:(RX)"""; Flags: runhidden waituntilterminated; StatusMsg: "Securing AI Shield data directories..."
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\Database"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\Quarantine"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\Config"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\Logs"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\Reports"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\DefinitionsBackup"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\DefinitionsStaging"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\Definitions"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"" ""*S-1-5-32-545:(OI)(CI)RX"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\Models"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"" ""*S-1-5-32-545:(OI)(CI)RX"""; Flags: runhidden waituntilterminated
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\AIShield\Rules"" /inheritance:r /grant:r ""*S-1-5-18:(OI)(CI)F"" ""*S-1-5-32-544:(OI)(CI)F"" ""*S-1-5-32-545:(OI)(CI)RX"""; Flags: runhidden waituntilterminated
Filename: "{app}\service\AIShield.Service.exe"; Parameters: "--init-db"; Flags: runhidden waituntilterminated; StatusMsg: "Initializing shared security database (security.db)..."
Filename: "{sys}\sc.exe"; Parameters: "stop AIShieldService"; Flags: runhidden waituntilterminated; StatusMsg: "Stopping previous service if running..."
Filename: "{sys}\sc.exe"; Parameters: "delete AIShieldService"; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{sys}\sc.exe"; Parameters: "create AIShieldService binPath= ""{app}\service\AIShield.Service.exe"" start= auto DisplayName= ""AI Shield Total Security Service"""; Flags: runhidden waituntilterminated; Tasks: installservice; StatusMsg: "Installing AIShieldService..."
Filename: "{sys}\sc.exe"; Parameters: "description AIShieldService ""Provides scheduled scans, real-time user-mode folder monitoring, and secure quarantine IPC for AI Shield Total Security."""; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{sys}\sc.exe"; Parameters: "failure AIShieldService reset= 86400 actions= restart/5000/restart/15000//"; Flags: runhidden waituntilterminated; Tasks: installservice
Filename: "{sys}\sc.exe"; Parameters: "start AIShieldService"; Flags: runhidden waituntilterminated; Tasks: installservice; StatusMsg: "Starting AIShieldService..."
Filename: "{app}\AIShieldTotalSecurity.exe"; Description: "Launch AI Shield Total Security"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\service\AIShield.Service.exe"; Parameters: "--cleanup-network"; Flags: runhidden waituntilterminated; RunOnceId: "CleanupAIShieldNetwork"
Filename: "{sys}\sc.exe"; Parameters: "stop AIShieldService"; Flags: runhidden waituntilterminated; RunOnceId: "StopAIShieldService"
Filename: "{sys}\sc.exe"; Parameters: "delete AIShieldService"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteAIShieldService"

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir, QDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{commonappdata}\AIShield');
    QDir := DataDir + '\Quarantine';
    if DirExists(DataDir) then
    begin
      if MsgBox('Remove AI Shield settings, reports, and logs?' + #13#10 +
                'Choose No to preserve them for a future reinstall.' + #13#10 +
                '(Quarantine vault is handled separately next.)',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(DataDir + '\Database', True, True, True);
        DelTree(DataDir + '\Logs', True, True, True);
        DelTree(DataDir + '\Reports', True, True, True);
        DelTree(DataDir + '\Config', True, True, True);
      end;
    end;
    if DirExists(QDir) then
    begin
      if MsgBox('Keep the encrypted Quarantine vault?' + #13#10 +
                'WARNING: Choosing No permanently deletes quarantined files inside ' + QDir + '.',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON1) = IDNO then
      begin
        DelTree(QDir, True, True, True);
      end;
    end;
  end;
end;
