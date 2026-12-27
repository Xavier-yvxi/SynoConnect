#define MyAppName "SynoConnect"
#define MyAppVersion "0.6.97"
#define MyAppPublisher "SynoConnect"
#define MyAppExeName "BtProximity.App.exe"
#ifndef StageDir
  #define StageDir "..\..\dist\btp_stage"
#endif

[Setup]
AppId={{8C9E5E8A-4D2B-4A31-9B1F-6D4C2A7E1B20}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL=https://github.com/Xavier-yvxi/SynoConnect
DefaultDirName={autopf}\BtProximity
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=License.rtf
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..
OutputBaseFilename=SynoConnect-Setup-{#MyAppVersion}
SetupIconFile={#StageDir}\app\Assets\AppIcon.ico
UninstallDisplayIcon={app}\app\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern dynamic
ShowLanguageDialog=yes
CloseApplications=yes
VersionInfoVersion=0.6.97.0
VersionInfoCompany=SynoConnect
VersionInfoDescription=SynoConnect Setup
VersionInfoProductName=SynoConnect
VersionInfoCopyright=MIT License - SynoConnect

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Default.isl,ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
english.LaunchApp=Launch SynoConnect now
english.CreateDesktopIcon=Create a desktop shortcut
english.AdditionalTasks=Additional tasks:
english.AppDesc=SynoConnect - Cross-Device Proximity & Interconnect Suite

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalTasks}"

[Dirs]
Name: "{commonappdata}\BtProximity"; Permissions: system-full admins-full

[Files]
Source: "{#StageDir}\app\*"; DestDir: "{app}\app"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\cp\*"; DestDir: "{app}\cp"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\uninstall-service.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\使用说明.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\app\{#MyAppExeName}"; Comment: "{cm:AppDesc}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\app\{#MyAppExeName}"; Comment: "{cm:AppDesc}"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "SOFTWARE\BtProximity"; ValueType: string; ValueName: "AppLanguage"; ValueData: "{code:GetAppLangCode}"; Flags: uninsdeletekey

[Run]
Filename: "sc.exe"; Parameters: "create BtProximity binPath= ""{app}\app\BtProximity.Service.exe"" start= auto obj= LocalSystem DisplayName= ""SynoConnect"""; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failure BtProximity reset= 86400 actions= restart/5000/restart/10000/restart/30000"; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""SynoConnect Service"""; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""SynoConnect Service"" dir=in action=allow program=""{app}\app\BtProximity.Service.exe"" enable=yes profile=any"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "start BtProximity"; Flags: runhidden waituntilterminated
Filename: "{app}\app\{#MyAppExeName}"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "sc.exe"; Parameters: "stop BtProximity"; Flags: runhidden waituntilterminated; RunOnceId: "StopSvc"
Filename: "taskkill.exe"; Parameters: "/F /IM BtProximity.Service.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillSvc"
Filename: "taskkill.exe"; Parameters: "/F /IM BtProximity.App.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillApp"
Filename: "sc.exe"; Parameters: "delete BtProximity"; Flags: runhidden waituntilterminated; RunOnceId: "DelSvc"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""SynoConnect Service"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFw"
Filename: "reg.exe"; Parameters: "delete ""HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{{B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}"" /f"; Flags: runhidden waituntilterminated; RunOnceId: "DelCp"
Filename: "reg.exe"; Parameters: "delete ""HKLM\SOFTWARE\Classes\CLSID\{{B7D1A0C2-5E3F-4A6B-9C8D-1F2E3A4B5C6D}"" /f"; Flags: runhidden waituntilterminated; RunOnceId: "DelClsid"

[Code]
function GetAppLangCode(Param: String): String;
begin
  if ActiveLanguage() = 'english' then
    Result := 'en-US'
  else
    Result := 'zh-CN';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode, I: Integer;
begin
  Result := '';
  Exec('sc.exe', 'failure BtProximity reset= 0 actions= ""', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('sc.exe', 'stop BtProximity', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  for I := 1 to 8 do
  begin
    Sleep(400);
  end;
  Exec('taskkill.exe', '/F /T /IM BtProximity.Service.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /T /IM BtProximity.App.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('sc.exe', 'delete BtProximity', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
end;
