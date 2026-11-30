; ABA-Setup.exe: the "Next, Next, Finish" way to install A Better Antivirus.
;
;
; This is a front end for ABA's own installer, not a second one. It asks no
; questions: it runs
;
;     aba.exe install --yes --keep-settings ...
;
; which protects the PC with the recommended baits, the Balanced response and
; automatic updates. The optional extras (phone alerts, the clipboard and
; miner traps, ransomware undo, NetShield) stay off: the ABA app's welcome tour offers them
; the first time it opens, which is what Setup's last page does (aba install
; leaves it what to ask: internal/tour). Options on Setup's command line
; (/NTFYTOPIC=, /MINERS=, /UNDO=, ...: for IT) are passed on, and the tour doesn't
; ask those again.
;
; from the copy it carries. ABA does everything itself: it copies itself to
; Program Files, creates the service, plants the baits, and adds its own entry
; to Windows' "Installed apps" list and the Start menu. So this program
; installs no files and registers no uninstaller: uninstalling is always
; `aba uninstall`, whichever way ABA was installed. (While it runs, it keeps
; what it runs in a folder of its own in Program Files: see Stage.)
;
; Build it with `go run ./installer/build` (see installer/README.md), which
; passes these:
;
;   /DAppVersion=v1.2.3         the version of the aba.exe inside
;   /DAppVersionNumeric=1.2.3   the same as numbers, for the file properties
;   /DBinDir=<folder>           holds aba-amd64.exe and aba-arm64.exe, and the
;                               desktop app: aba-app-amd64.exe, aba-app-arm64.exe
;   /DSha256_<file>_<arch>=...  the SHA-256 of each file in BinDir, and
;   /DSha256_pools=...          of miner-pools.txt: Setup checks its copies
;                               against them before running anything (RunAba)
;   /DOutDir=<folder>           where ABA-Setup.exe goes
;   /DPreview                   a look-only build: it carries no aba.exe and
;                               can't install anything (see README.md)

#ifndef AppVersion
  #error AppVersion is not set. Build with: go run ./installer/build
#endif
#ifndef AppVersionNumeric
  #define AppVersionNumeric "0.0.0"
#endif
#ifndef OutDir
  #define OutDir "."
#endif
#ifndef Preview
  #ifndef BinDir
    #error BinDir is not set. Build with: go run ./installer/build
  #endif
  #if !FileExists(AddBackslash(BinDir) + "aba-amd64.exe") || !FileExists(AddBackslash(BinDir) + "aba-arm64.exe")
    #error BinDir must hold aba-amd64.exe and aba-arm64.exe
  #endif
  #if !FileExists(AddBackslash(BinDir) + "aba-app-amd64.exe") || !FileExists(AddBackslash(BinDir) + "aba-app-arm64.exe")
    #error BinDir must hold aba-app-amd64.exe and aba-app-arm64.exe
  #endif
  #if !Defined(Sha256_aba_amd64) || !Defined(Sha256_aba_arm64) || !Defined(Sha256_aba_app_amd64) || !Defined(Sha256_aba_app_arm64) || !Defined(Sha256_pools)
    #error The files' SHA-256 aren't set. Build with: go run ./installer/build
  #endif
#endif

; The miner trap's list of mining pools: plain data, installed next to aba.exe
; (internal/minertrap/pools.go says why it isn't inside the program).
#define PoolsFile "..\internal\minertrap\miner-pools.txt"
#ifndef Preview
  #if !FileExists(AddBackslash(SourcePath) + PoolsFile)
    #error internal\minertrap\miner-pools.txt is missing
  #endif
#endif

#define AppName "A Better Antivirus"
#define AppURL "https://github.com/vulnix0x4/a-better-antivirus"
; Where ABA puts itself (internal/paths). Low-profile names, on purpose.
#define ProgramDir "{commonpf}\File Access Monitor"
#define InstalledExe ProgramDir + "\aba.exe"
#define InstalledApp ProgramDir + "\aba-app.exe"
#define DataDir "{commonappdata}\FileAccessMonitor"

[Setup]
AppId=ABA-Setup
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=A Better Antivirus contributors
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
VersionInfoVersion={#AppVersionNumeric}
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} Setup
VersionInfoProductTextVersion={#AppVersion}

OutputDir={#OutDir}
#ifdef Preview
OutputBaseFilename=ABA-Setup-preview
PrivilegesRequired=lowest
#else
OutputBaseFilename=ABA-Setup
PrivilegesRequired=admin
#endif

; ABA is built for 64-bit Windows 10 and 11, x64 and Arm64. Setup itself is a
; 32-bit program that runs on both; "64-bit install mode" makes {commonpf} the
; real Program Files folder.
MinVersion=10.0
ArchitecturesAllowed=x64os or arm64
ArchitecturesInstallIn64BitMode=x64os or arm64

; ABA installs and uninstalls itself. Nothing for Inno Setup to put on disk,
; nothing for it to undo.
CreateAppDir=no
Uninstallable=no
CreateUninstallRegKey=no
CloseApplications=no
RestartApplications=no

; The look of the ABA app: always dark, ABA's near-black page, its ice-blue
; gem in the corner and the tripwire web of glowing baits on the first and
; last page (installer/art, README.md there says how it's made). Several
; sizes of each picture: Setup picks the one that fits this screen's scaling,
; so it stays sharp from 100% to 250%. In a Windows high-contrast theme Inno
; Setup drops the custom colors and uses the theme's own.
WizardStyle=modern dark hidebevels includetitlebar
WizardBackColor=#0b0c0b
WizardImageFile=art\welcome-202.png,art\welcome-269.png,art\welcome-336.png,art\welcome-403.png,art\welcome-534.png
WizardImageBackColor=#0b0c0b
WizardSmallImageFile=art\header-58.png,art\header-77.png,art\header-97.png,art\header-116.png,art\header-159.png
WizardSmallImageBackColor=none
SetupIconFile=art\aba-setup.ico
DisableWelcomePage=no
DisableReadyPage=yes
ShowLanguageDialog=no
SetupMutex=ABA-Setup-Running,Global\ABA-Setup-Running
Compression=lzma2/max
; Each aba.exe is compressed on its own: only one of them is ever unpacked.
SolidCompression=no

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"

[Messages]
SetupAppTitle={#AppName} Setup
SetupWindowTitle={#AppName} Setup
WelcomeLabel1=Set up [name]
WizardPreparing=Setup didn't finish
PreparingDesc=[name] could not be set up on this PC.
CannotContinue=Click Cancel to close Setup.
WizardInstalling=Finishing
InstallingLabel=Almost done.
FinishedHeadingLabel=You're protected
FinishedLabelNoIcons=[name] is installed and running.
FinishedLabel=[name] is installed and running.
ClickFinish=Click Finish to close Setup.
ExitSetupMessage=Setup isn't finished. If you close it now, {#AppName} won't be set up.%n%nClose Setup?

#ifndef Preview
[Files]
; Byte for byte the aba_<version>_windows_<arch>.exe files of the same release.
Source: "{#AddBackslash(BinDir)}aba-amd64.exe"; Flags: dontcopy
Source: "{#AddBackslash(BinDir)}aba-arm64.exe"; Flags: dontcopy
; aba install puts it in place, from next to the aba.exe it runs.
Source: "{#PoolsFile}"; Flags: dontcopy
; The desktop app, byte for byte the aba-app_<version>_windows_<arch>.exe
; files; aba install puts it next to aba.exe, from next to the aba.exe it runs.
Source: "{#AddBackslash(BinDir)}aba-app-amd64.exe"; Flags: dontcopy
Source: "{#AddBackslash(BinDir)}aba-app-arm64.exe"; Flags: dontcopy

[Run]
; Offered on the last page. A first install opens the app: its welcome tour
; shows ABA, offers the extras Setup left off, and ends with the safe test.
; The app needs administrator rights, which Setup has: it opens without
; another prompt.
Filename: "{#InstalledApp}"; Description: "Open ABA"; Flags: postinstall nowait skipifsilent runascurrentuser; Check: AppReady and Fresh
Filename: "{#InstalledApp}"; Description: "Open ABA"; Flags: postinstall nowait skipifsilent unchecked runascurrentuser; Check: AppReady and not Fresh
; Without the app (or WebView2): the safe test in a terminal window
; (--elevated-pause keeps it open to read the result), and the dashboard.
Filename: "{#InstalledExe}"; Parameters: "test --elevated-pause"; Description: "Run the safe test: watch ABA catch a harmless fake stealer"; Flags: postinstall nowait skipifsilent runascurrentuser; Check: not AppReady
Filename: "{#InstalledExe}"; Description: "Open the dashboard"; Flags: postinstall nowait skipifsilent unchecked; Check: not AppReady
#else
[Run]
; Look-only build: the same boxes, wired to nothing.
Filename: "{sys}\cmd.exe"; Parameters: "/c rem"; Description: "Open ABA"; Flags: postinstall nowait skipifsilent runhidden; Check: AppReady
Filename: "{sys}\cmd.exe"; Parameters: "/c rem"; Description: "Run the safe test: watch ABA catch a harmless fake stealer"; Flags: postinstall nowait skipifsilent runhidden; Check: not AppReady
#endif

[Code]
const
  BundledVersion = '{#AppVersion}';
  // Microsoft Edge WebView2, which draws the app's window: its client key
  // (the same for every channel of the Evergreen runtime), and Microsoft's
  // link to the Evergreen bootstrapper, a small installer that fetches the
  // rest.
  WebView2Client = 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  WebView2Bootstrapper = 'https://go.microsoft.com/fwlink/p/?LinkId=2124703';
  // Where Windows keeps the state of Smart App Control and S mode (see
  // AppControlCheck).
  CIPolicyKey = 'SYSTEM\CurrentControlSet\Control\CI\Policy';
  // A release's place after its betas (ParseVersion): above any beta number.
  ReleaseRank = 1000000;

var
  // What's on this PC already (worked out once, in InitializeSetup).
  Existing: Boolean;        // ABA is set up here: keep its settings, change nothing
  ExistingVersion: String;  // '' if there is no aba.exe, '?' if it wouldn't say
  IsUpgrade: Boolean;       // the installed version is older than this one

  ChangesLink: TNewStaticText; // "What Setup changes on your PC", on the first page
  ProgressPage: TOutputProgressWizardPage;
  NeedWebView2: Boolean;    // no machine-wide WebView2 runtime (worked out in InitializeSetup)

  // Filled in while aba.exe install runs.
  StepsDone, StepsExpected: Integer;
  LastStepLine: String;  // the last "<mark> <step> <detail>" line
  Warnings: String;      // steps that didn't work but don't stop setup
  StageDir: String;      // where Setup's own programs are checked and run from (see Stage)

function BCryptGenRandom(hAlgorithm: Cardinal; var Buffer: Cardinal; cbBuffer, dwFlags: Cardinal): Integer;
  external 'BCryptGenRandom@bcrypt.dll stdcall';

// ---- small helpers ----

function YesNo(B: Boolean): String;
begin
  if B then Result := 'yes' else Result := 'no';
end;

function Param(const Name, Default: String): String;
begin
  Result := Trim(ExpandConstant('{param:' + Name + '|' + Default + '}'));
end;

// OnlyChars reports whether S is 1 to MaxLen characters, all of them in Allowed.
// Every answer that ends up on aba.exe's command line goes through this, so
// nothing typed into Setup (or passed to it) can add or change an option.
function OnlyChars(const S, Allowed: String; MaxLen: Integer): Boolean;
var
  I: Integer;
begin
  Result := (Length(S) >= 1) and (Length(S) <= MaxLen);
  if Result then
    for I := 1 to Length(S) do
      if Pos(S[I], Allowed) = 0 then begin
        Result := False;
        Exit;
      end;
end;

function ValidTopic(const S: String): Boolean;
begin
  Result := OnlyChars(S, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_', 64);
end;

// ParseVersion reads vX.Y.Z or vX.Y.Z-beta.N (the only forms releases use),
// numbers without leading zeros.
// D is N for a beta and ReleaseRank for the release itself, so a beta comes
// before its release (docs/beta.md). Anything else, like a development
// build, can't be compared.
function ParseVersion(S: String; var A, B, C, D: Integer): Boolean;
var
  P, I, N: Integer;
  Part, Pre: String;
  V: array[0..2] of Integer;
begin
  Result := False;
  S := Trim(S);
  if (Length(S) < 2) or (S[1] <> 'v') then
    Exit;
  Delete(S, 1, 1);
  D := ReleaseRank;
  P := Pos('-', S);
  if P > 0 then begin
    Pre := Copy(S, P + 1, Length(S));
    S := Copy(S, 1, P - 1);
    if Copy(Pre, 1, 5) <> 'beta.' then
      Exit;
    Delete(Pre, 1, 5);
    if not OnlyChars(Pre, '0123456789', 6) then
      Exit;
    if Copy(Pre, 1, 1) = '0' then
      Exit;
    D := StrToIntDef(Pre, 0);
    if D < 1 then
      Exit;
  end;
  for I := 0 to 2 do begin
    P := Pos('.', S);
    if I < 2 then begin
      if P = 0 then
        Exit;
      Part := Copy(S, 1, P - 1);
      Delete(S, 1, P);
    end else begin
      if P <> 0 then
        Exit;
      Part := S;
    end;
    if not OnlyChars(Part, '0123456789', 6) then
      Exit;
    if (Length(Part) > 1) and (Copy(Part, 1, 1) = '0') then
      Exit;
    N := StrToIntDef(Part, -1);
    if N < 0 then
      Exit;
    V[I] := N;
  end;
  A := V[0];
  B := V[1];
  C := V[2];
  Result := True;
end;

// CompareVersions: -1 if X is older than Y, 0 if the same, 1 if newer.
// Comparable is False if either isn't a release or beta version.
function CompareVersions(const X, Y: String; var Comparable: Boolean): Integer;
var
  A1, B1, C1, D1, A2, B2, C2, D2: Integer;
begin
  Result := 0;
  Comparable := ParseVersion(X, A1, B1, C1, D1) and ParseVersion(Y, A2, B2, C2, D2);
  if not Comparable then
    Exit;
  if A1 <> A2 then begin
    if A1 < A2 then Result := -1 else Result := 1;
  end else if B1 <> B2 then begin
    if B1 < B2 then Result := -1 else Result := 1;
  end else if C1 <> C2 then begin
    if C1 < C2 then Result := -1 else Result := 1;
  end else if D1 <> D2 then begin
    if D1 < D2 then Result := -1 else Result := 1;
  end;
end;

function ProgramDir: String;
begin
  Result := ExpandConstant('{#ProgramDir}');
end;

// InstalledVersion asks the installed aba.exe for its version ("A Better
// Antivirus v1.2.3"). It lives in Program Files, which only administrators can
// change, and --version needs no rights and changes nothing.
function InstalledVersion: String;
var
  Exe, Line: String;
  Code: Integer;
  Output: TExecOutput;
begin
  Result := '';
  Exe := ExpandConstant('{#InstalledExe}');
  if not FileExists(Exe) then
    Exit;
  Result := '?';
  try
    if ExecAndCaptureOutput(Exe, '--version', '', SW_SHOWNORMAL, ewWaitUntilTerminated, Code, Output) and
       (Code = 0) and (GetArrayLength(Output.StdOut) > 0) then begin
      Line := Trim(Output.StdOut[0]);
      if RPos(' ', Line) > 0 then
        Result := Copy(Line, RPos(' ', Line) + 1, Length(Line));
    end;
  except
    Log('Could not ask the installed aba.exe for its version: ' + GetExceptionMessage);
  end;
end;

// ---- Microsoft Edge WebView2, for the app ----

// WebView2Version is the version of the WebView2 runtime installed under
// Root, or '' if there is none. Microsoft's way to tell ("Detect if a
// WebView2 Runtime is already installed"): the pv value under the client key
// is there and isn't empty or 0.0.0.0. A machine-wide runtime is registered
// in the 32-bit part of HKLM (WOW6432Node), one for a single person in HKCU.
function WebView2Version(Root: Integer): String;
begin
  if not RegQueryStringValue(Root, WebView2Client, 'pv', Result) then
    Result := '';
  if Result = '0.0.0.0' then
    Result := '';
end;

// The app uses only the machine-wide runtime (in Program Files, which only
// administrators can change: see internal/appsec), so a runtime installed for
// one person doesn't count.
function MachineWebView2: String;
begin
  Result := WebView2Version(HKLM32);
end;

// AppReady: the app is installed and has its WebView2, so the last page can
// offer to open it.
function AppReady: Boolean;
begin
#ifdef Preview
  Result := not NeedWebView2;
#else
  Result := FileExists(ExpandConstant('{#InstalledApp}')) and (MachineWebView2 <> '');
#endif
end;

// ---- what Windows lets run ----

// CIPolicy reads one of Windows' code integrity settings (0 if it isn't set).
function CIPolicy(const Name: String): Cardinal;
var
  Root: Integer;
  Value: Cardinal;
begin
  Result := 0;
  Root := HKLM;
  if IsWin64 then
    Root := HKLM64;
  if RegQueryDWordValue(Root, CIPolicyKey, Name, Value) then
    Result := Value;
end;

// AppControlText is what to tell someone whose Windows refused to start one
// of ABA's programs: Smart App Control (or a company's app policy) blocks
// programs it doesn't know, and ABA's aren't signed yet.
function AppControlText: String;
begin
  Result :=
    'Windows blocked ABA''s programs. Smart App Control (Windows Security > App & browser control) only lets programs run ' +
    'that are signed or that Microsoft already knows, and ABA''s programs aren''t signed yet.' + #13#10#13#10 +
    'ABA can only run with Smart App Control off. Turning it off is your choice: it can''t be turned back on without ' +
    'resetting Windows. If this PC is managed by a company or school, its app policy is what blocked ABA: ask them.';
end;

// AppControlCheck runs before anything else: S mode can't run ABA at all,
// and Smart App Control will most likely block it. Said plainly, before
// Setup gets to a confusing failure. /PREVIEWSAC=1 (on) or 2 (evaluating)
// and /PREVIEWSMODE=1 pretend, in the look-only build.
function AppControlCheck: Boolean;
var
  SacState: Cardinal;
  SMode: Boolean;
begin
  Result := True;
#ifdef Preview
  SacState := StrToIntDef(Param('PREVIEWSAC', '0'), 0);
  SMode := Param('PREVIEWSMODE', '0') = '1';
#else
  SacState := CIPolicy('VerifiedAndReputablePolicyState');
  SMode := CIPolicy('SkuPolicyRequired') = 1;
#endif
  Log('Smart App Control: ' + IntToStr(SacState) + ' (0 off, 1 on, 2 evaluating). S mode: ' + YesNo(SMode) + '.');
  if SMode then begin
    SuppressibleMsgBox(
      'This PC runs Windows in S mode, which only runs apps from the Microsoft Store. ABA can''t run on it, so Setup stops here. Nothing was changed.' + #13#10#13#10 +
      'Leaving S mode is free (Settings > System > Activation), but it can''t be undone.',
      mbError, MB_OK, IDOK);
    Log('Stopping: S mode.');
    Result := False;
    Exit;
  end;
  if SacState = 1 then begin
    // Asked, not stopped: Windows may know ABA by now. A silent install tries.
    if SuppressibleMsgBox(
         'Smart App Control is on, so Windows will most likely block ABA.' + #13#10#13#10 +
         'It only lets programs run that are signed or that Microsoft already knows, and ABA''s programs aren''t signed yet. ' +
         'ABA can only run with Smart App Control off (Windows Security > App & browser control). Turning it off is your choice: ' +
         'it can''t be turned back on without resetting Windows.' + #13#10#13#10 +
         'Try to install anyway?',
         mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDYES) <> IDYES then begin
      Log('Stopping: Smart App Control is on and trying anyway was not chosen.');
      Result := False;
    end;
  end;
end;

// ---- what is on this PC already ----

function InitializeSetup: Boolean;
var
  Comparable: Boolean;
  Order: Integer;
#ifdef Preview
  State: String;
#endif
begin
  Result := AppControlCheck;
  Existing := False;
  IsUpgrade := False;
  if not Result then
    Exit;

#ifdef Preview
  // Look-only build: pretend, as told by /PREVIEWSTATE=fresh|upgrade|repair|newer|unknown.
  State := Lowercase(Param('PREVIEWSTATE', 'fresh'));
  ExistingVersion := '';
  if State = 'upgrade' then ExistingVersion := 'v0.0.1';
  if State = 'repair' then ExistingVersion := BundledVersion;
  if State = 'newer' then ExistingVersion := 'v999.0.0';
  if State = 'unknown' then ExistingVersion := 'dev';
  Existing := ExistingVersion <> '';
  NeedWebView2 := Lowercase(Param('PREVIEWWEBVIEW2', 'there')) = 'missing';
#else
  // ABA counts as set up when its settings file exists (the same test ABA
  // itself uses). `aba uninstall` removes that file.
  Existing := FileExists(ExpandConstant('{#DataDir}\config.json'));
  ExistingVersion := InstalledVersion;
  NeedWebView2 := MachineWebView2 = '';
  Log('WebView2 runtime: machine-wide "' + MachineWebView2 + '", for this user only "' + WebView2Version(HKCU) + '".');
#endif
  Log('Already set up: ' + YesNo(Existing) + '. Installed version: "' + ExistingVersion + '". This installer: ' + BundledVersion + '.');

  if ExistingVersion = '' then
    Exit; // no aba.exe on this PC: nothing to compare with

  Order := CompareVersions(ExistingVersion, BundledVersion, Comparable);
  if Comparable and (Order > 0) then begin
    // Never replace a newer version with an older one.
    SuppressibleMsgBox(
      'A newer version of {#AppName} is already on this PC.' + #13#10#13#10 +
      'Installed: ' + ExistingVersion + #13#10 +
      'This installer: ' + BundledVersion + #13#10#13#10 +
      'Setup won''t replace it with an older one. Nothing was changed.' + #13#10#13#10 +
      'To change your settings, open ABA from the Start menu: they''re all in its Settings.',
      mbInformation, MB_OK, IDOK);
    Log('Stopping: the installed version is newer.');
    Result := False;
    Exit;
  end;
  if not Comparable and (ExistingVersion <> BundledVersion) then begin
    // A development build on one side or the other. Don't guess: ask. With
    // message boxes switched off (a silent install) the answer is No.
    if SuppressibleMsgBox(
         '{#AppName} is already on this PC, in a version Setup can''t compare with its own.' + #13#10#13#10 +
         'Installed: ' + ExistingVersion + #13#10 +
         'This installer: ' + BundledVersion + #13#10#13#10 +
         'Replace the installed version with this one? Your settings are kept.',
         mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) <> IDYES then begin
      Log('Stopping: the versions can''t be compared and replacing was not confirmed.');
      Result := False;
      Exit;
    end;
  end;
  IsUpgrade := Comparable and (Order < 0);
end;


// Fresh: nothing is set up here yet (the last page opens the app's tour).
function Fresh: Boolean;
begin
  Result := not Existing;
end;

// ---- what Setup passes on ----
// Setup asks nothing. Whatever is on its command line (for IT: silent
// installs, but a double-click with options counts the same) is passed on;
// what isn't, aba install leaves off, and the app's welcome tour asks.

// WantWebView2: Setup fetches WebView2 for the app when it's missing, unless
// /WEBVIEW2=0.
function WantWebView2: Boolean;
begin
  Result := Param('WEBVIEW2', '1') = '1';
end;

// ShieldParam is /NETSHIELD= as given ('' when it isn't): lists separated by
// commas, or default, all, off (1 and 0 mean default and off).
function ShieldParam: String;
begin
  Result := Lowercase(Param('NETSHIELD', ''));
  if Result = '1' then
    Result := 'default'
  else if Result = '0' then
    Result := 'off';
end;

// OnOffArgument is --Flag=true or --Flag=false for /Name=1 or 0, and ''
// when /Name isn't given: left as it is (off on a first install, and the
// app's tour asks).
function OnOffArgument(const Flag, Name: String): String;
begin
  Result := '';
  if Param(Name, '') = '1' then
    Result := ' --' + Flag + '=true'
  else if Param(Name, '') = '0' then
    Result := ' --' + Flag + '=false';
end;

function ParamPreset: String;
begin
  Result := Lowercase(Param('PRESET', 'balanced'));
end;

function ParamLearning: String;
begin
  // The terminal setup's Recommended path starts without a learning period
  // (it only matters with the strict preset).
  Result := Param('LEARNING', '0');
end;

// AbaArguments is the command line for aba.exe install. --keep-settings is
// always there: if ABA turns out to be set up already, it keeps what it has
// and the rest is ignored, so Setup can never reset anyone's settings.
function AbaArguments: String;
begin
  Result := 'install --yes --keep-settings --preset ' + ParamPreset + ' --learning ' + ParamLearning;
  // Automatic updates are on unless /AUTOUPDATE=0 (given: the tour doesn't ask).
  Result := Result + OnOffArgument('auto-update', 'AUTOUPDATE');
  if Param('NTFYTOPIC', '') <> '' then
    Result := Result + ' --ntfy-topic ' + Param('NTFYTOPIC', '');
  Result := Result + OnOffArgument('clippers', 'CLIPPERS') + OnOffArgument('miners', 'MINERS');
  Result := Result + OnOffArgument('undo', 'UNDO');
  if ShieldParam <> '' then
    Result := Result + ' --netshield=' + ShieldParam;
  if Param('CANARYEMAIL', '') <> '' then
    Result := Result + ' --canary-email ' + Param('CANARYEMAIL', '');
  if Param('BAITS', '') <> '' then
    Result := Result + ' --baits ' + Param('BAITS', '');
  // /USER=: the account to protect, named by whoever runs Setup (IT, an
  // administrator). Without it: the person signed in where Setup runs, or
  // whom ABA protects already.
  if Param('USER', '') <> '' then
    Result := Result + ' --user "' + Param('USER', '') + '"';
end;

// CheckParameters refuses anything on Setup's command line that isn't plainly
// a preset name, a number, an email address or a list of bait names.
function CheckParameters: String;
var
  P: String;
begin
  Result := '';
  P := ParamPreset;
  if (P <> 'alert') and (P <> 'balanced') and (P <> 'strict') then
    Result := '/PRESET must be alert, balanced or strict.';
  if not OnlyChars(ParamLearning, '0123456789', 3) then
    Result := '/LEARNING must be a number of days, like 0 or 3.';
  P := Param('AUTOUPDATE', '');
  if (P <> '') and (P <> '0') and (P <> '1') then
    Result := '/AUTOUPDATE must be 1 (on) or 0 (off).';
  P := Param('CLIPPERS', '');
  if (P <> '') and (P <> '0') and (P <> '1') then
    Result := '/CLIPPERS must be 1 (detect clippers) or 0 (don''t).';
  P := Param('MINERS', '');
  if (P <> '') and (P <> '0') and (P <> '1') then
    Result := '/MINERS must be 1 (detect hidden miners) or 0 (don''t).';
  P := Param('UNDO', '');
  if (P <> '') and (P <> '0') and (P <> '1') then
    Result := '/UNDO must be 1 (keep copies to undo ransomware) or 0 (don''t).';
  P := ShieldParam;
  if (P <> '') and not OnlyChars(P, 'abcdefghijklmnopqrstuvwxyz,', 200) then
    Result := '/NETSHIELD must be lists separated by commas (malware,ads,telemetry,adult,gambling,social,piracy,bypass), default, all or off.';
  P := Param('WEBVIEW2', '1');
  if (P <> '0') and (P <> '1') then
    Result := '/WEBVIEW2 must be 1 (install it if missing) or 0 (don''t).';
  P := Param('NTFYTOPIC', '');
  if (P <> '') and not ValidTopic(P) then
    Result := '/NTFYTOPIC may only have letters, digits, - and _ in it (64 at most).';
  P := Param('CANARYEMAIL', '');
  if (P <> '') and (not OnlyChars(P, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._+-', 254) or (Pos('@', P) < 2) or (P[1] = '-')) then
    Result := '/CANARYEMAIL must be an email address.';
  P := Param('BAITS', '');
  if (P <> '') and (not OnlyChars(P, 'abcdefghijklmnopqrstuvwxyz0123456789-,', 2000) or (P[1] = '-')) then
    Result := '/BAITS must be bait names separated by commas (see: aba bait catalog).';
  P := Param('USER', '');
  if (P <> '') and (not OnlyChars(P, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ._-@\', 104) or (P[1] = '-')) then
    Result := '/USER must be an account name on this PC, like alex or PC\alex.';
end;

// ---- what changes ----

function RtfText(const S: String): String;
begin
  Result := S;
  StringChangeEx(Result, '\', '\\', True);
  StringChangeEx(Result, '{', '\{', True);
  StringChangeEx(Result, '}', '\}', True);
end;

// One "what changes" entry: a bold heading and a sentence or two under it.
function RtfItem(const Heading, Body: String): String;
begin
  Result := '\b ' + RtfText(Heading) + '\b0\par ' + RtfText(Body) + '\par\par ';
end;

// ChangesText is the README's "What gets changed on your PC" table in sentences.
function ChangesText: String;
begin
  Result := '{\rtf1\ansi ' +
    RtfText('Setup changes the things below. Uninstalling puts every one of them back.') + '\par\par ' +
    RtfItem('Program',
      'Copied to ' + ProgramDir + '. The folder and the service are called "File Access Monitor" on purpose, so they don''t tell malware what they are.') +
    RtfItem('Background service',
      '"File Access Monitor" starts with Windows and watches the baits. It uses no processor time while nothing happens.') +
    RtfItem('Baits',
      'Fake passwords, wallets and app data are placed in your Desktop, Documents and home folders, and in the data folders of apps you don''t have. They are harmless. Don''t open them yourself: that counts as a read.') +
    RtfItem('A Windows setting',
      'File auditing ("Audit File System") is switched on. That is how Windows tells ABA who opened a bait. Uninstalling sets it back to what it was.') +
    RtfItem('Settings, alerts and logs',
      'Kept in ' + ExpandConstant('{#DataDir}') + '. Only administrators can read that folder.') +
    RtfItem('Start menu, Installed apps and PATH',
      '"ABA" (the app) is added to the Start menu, and ABA to Windows'' list of installed apps. The program folder is added to PATH, so the aba command works in a terminal too.') +
    RtfItem('Firewall',
      'Nothing is blocked now. Only when ABA stops a threat does it add a Windows firewall rule that cuts that one program off from the internet.') +
    RtfItem('Mining pools, if you choose to detect miners',
      'A Windows name rule points the names of known crypto-mining pools at a fake pool on this PC. No other name changes. Turning the miner trap off, or uninstalling, removes the rule.') +
    RtfItem('Name lookups, if you turn NetShield on',
      'A Windows name rule sends DNS lookups to ABA''s filter on this PC, which passes every name that isn''t blocked to the DNS servers you use now. Windows drops the rule at every restart and whenever ABA stops; turning NetShield off, or uninstalling, removes it.') +
    RtfItem('Internet',
      'ABA sends nothing about you anywhere. It uses the internet for update checks (on to start with) and, only if you turn them on in the ABA app, for phone alerts and NetShield''s block lists (downloaded from GitHub).') +
    RtfText('Keep Windows Defender, or the antivirus you have, switched on. ABA works next to it.') + '\par }';
end;


// ---- the look (the colors and pictures are in [Setup]) ----

// The first and the last page open with a big headline, like the app's
// "Protected", with the text right under it. Called when the page shows:
// Setup lays these pages out again each time.
procedure Headline(Title, Body: TNewStaticText);
var
  Bottom: Integer;
begin
  Bottom := Body.Top + Body.Height;
  Title.Font.Name := 'Segoe UI Semibold';
  Title.Font.Style := [];
  Title.Font.Size := 18;
  // One line: every headline here is short ("Update A Better Antivirus" is
  // the longest). The label is laid out two lines tall: make it one.
  Title.Height := (-Title.Font.Height) * 4 / 3;
  Body.Top := Title.Top + Title.Height + ScaleY(10);
  Body.Height := Bottom - Body.Top;
end;

// ABA's green, for "You're protected". Only with Setup's own dark colors: a
// high-contrast theme turns them off, and its own colors must win then.
procedure MakeGreen(L: TNewStaticText);
begin
  if not IsDarkInstallMode then
    Exit;
  L.StyleElements := L.StyleElements - [seFont];
  L.Font.Color := $A0E76E; // #6ee7a0, written blue-green-red
end;


// ShowChanges is the "What Setup changes on your PC" window: the README's
// table of the same name in sentences.
procedure ShowChanges(Sender: TObject);
var
  Form: TSetupForm;
  Memo: TRichEditViewer;
  CloseButton: TNewButton;
begin
  Form := CreateCustomForm(ScaleX(560), ScaleY(460), False, True);
  try
    Form.Caption := 'What Setup changes on your PC';
    CloseButton := TNewButton.Create(Form);
    CloseButton.Parent := Form;
    CloseButton.Caption := 'Close';
    CloseButton.ModalResult := mrOk;
    CloseButton.Default := True;
    CloseButton.Cancel := True;
    CloseButton.Width := ScaleX(90);
    CloseButton.Height := ScaleY(26);
    CloseButton.Left := Form.ClientWidth - CloseButton.Width - ScaleX(12);
    CloseButton.Top := Form.ClientHeight - CloseButton.Height - ScaleY(12);
    Memo := TRichEditViewer.Create(Form);
    Memo.Parent := Form;
    Memo.Left := ScaleX(12);
    Memo.Top := ScaleY(12);
    Memo.Width := Form.ClientWidth - ScaleX(24);
    Memo.Height := CloseButton.Top - ScaleY(24);
    Memo.ReadOnly := True;
    Memo.ScrollBars := ssVertical;
    Memo.UseRichEdit := True;
    Memo.RTFText := ChangesText;
    Form.ActiveControl := CloseButton;
    Form.ShowModal;
  finally
    Form.Free;
  end;
end;

procedure InitializeWizard;
begin
  // ---- welcome: the only page before Setup works ----
  if not Existing then begin
    WizardForm.WelcomeLabel2.Caption :=
      'ABA puts fake passwords, wallets and app data around your PC. Nothing normal ever reads them. ' +
      'When something does, ABA freezes it, cuts its internet and tells you, before your real data leaves.' + #13#10#13#10 +
      'Setup takes about a minute and asks nothing. ABA protects this PC as soon as it''s done, then opens to show you around ' +
      'and to offer phone alerts, two more traps and NetShield.' + #13#10#13#10;
    if NeedWebView2 and WantWebView2 then
      WizardForm.WelcomeLabel2.Caption := WizardForm.WelcomeLabel2.Caption +
        'The ABA app needs Microsoft Edge WebView2, which this PC doesn''t have yet: Setup downloads it from microsoft.com.' + #13#10#13#10;
    WizardForm.WelcomeLabel2.Caption := WizardForm.WelcomeLabel2.Caption +
      'Keep Windows Defender on. ABA works next to your antivirus. It doesn''t replace it.' + #13#10#13#10 +
      'This is version ' + BundledVersion + '. Click Install to start.';
  end else begin
    if IsUpgrade then begin
      WizardForm.WelcomeLabel1.Caption := 'Update {#AppName}';
      WizardForm.WelcomeLabel2.Caption :=
        'Version ' + ExistingVersion + ' is set up on this PC. Setup will update it to ' + BundledVersion + '.';
    end else begin
      WizardForm.WelcomeLabel1.Caption := 'Repair {#AppName}';
      WizardForm.WelcomeLabel2.Caption :=
        '{#AppName} is already set up on this PC. Setup will put its program files back and check the service, the Windows setting and your baits.';
    end;
    WizardForm.WelcomeLabel2.Caption := WizardForm.WelcomeLabel2.Caption + #13#10#13#10 +
      'Nothing you chose is changed: your baits, your response, phone alerts, updates, trusted programs and alert history all stay.' + #13#10#13#10 +
      'To change settings, open ABA from the Start menu and go to Settings.';
    if NeedWebView2 and WantWebView2 then
      WizardForm.WelcomeLabel2.Caption := WizardForm.WelcomeLabel2.Caption + #13#10#13#10 +
        'The ABA app needs Microsoft Edge WebView2, which this PC doesn''t have yet: Setup downloads it from microsoft.com.';
  end;

  // "What Setup changes on your PC": a link under the text (placed in
  // CurPageChanged, once the text is laid out). An update or a repair
  // changes nothing new.
  ChangesLink := TNewStaticText.Create(WizardForm);
  ChangesLink.Parent := WizardForm.WelcomePage;
  ChangesLink.Caption := 'What Setup changes on your PC';
  ChangesLink.Cursor := crHand;
  ChangesLink.Font.Style := [fsUnderline];
  ChangesLink.TabStop := True;
  ChangesLink.OnClick := @ShowChanges;
  ChangesLink.Visible := not Existing;
  if IsDarkInstallMode then begin
    ChangesLink.StyleElements := ChangesLink.StyleElements - [seFont];
    ChangesLink.Font.Color := $FFDBA6; // ABA's ice blue, #a6dbff, written blue-green-red
  end;

  // ---- progress, shown while aba.exe works ----
  ProgressPage := CreateOutputProgressPage('Setting up {#AppName}', 'This takes about a minute. Please wait.');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Problem: String;
begin
  Result := True;
  if CurPageID = wpWelcome then begin
    // (Also reached on a silent install, before anything is done.)
    Problem := CheckParameters;
    if Problem <> '' then begin
      SuppressibleMsgBox('Setup was started with an option it can''t use.' + #13#10#13#10 + Problem + #13#10#13#10 + 'Nothing was changed.', mbError, MB_OK, IDOK);
      Log('Stopping: ' + Problem);
      Result := False;
    end;
  end;
end;

// ---- running aba.exe install ----

// StepLine picks ABA's step lines out of its output. Each step prints one line
// when it's done: a mark, a space, then the step and what it did:
//     <ok> Planting baits 14 in place
//     ! Sending a test to your phone: couldn't reach ...
//     <bad> Starting the background service: ...
// The marks aren't plain ASCII except "!", so they're recognised by position
// (one to three characters at the very start of the line, not a letter or
// digit) rather than by value. Everything else ABA prints is indented or
// starts with a word.
function StepLine(const S: String; var Mark, Rest: String): Boolean;
var
  P: Integer;
  C: Char;
begin
  Result := False;
  P := Pos(' ', S);
  if (P < 2) or (P > 4) or (Length(S) <= P) or (S[P + 1] = ' ') then
    Exit;
  C := S[1];
  if ((C >= 'a') and (C <= 'z')) or ((C >= 'A') and (C <= 'Z')) or ((C >= '0') and (C <= '9')) then
    Exit;
  Mark := Copy(S, 1, P - 1);
  Rest := Trim(Copy(S, P + 1, Length(S)));
  Result := True;
end;

procedure ShowStep(const Rest: String);
begin
  StepsDone := StepsDone + 1;
  if StepsDone > StepsExpected then
    StepsExpected := StepsDone;
  ProgressPage.SetText('Done so far:', Rest);
  ProgressPage.SetProgress(StepsDone, StepsExpected + 1);
end;

procedure OnAbaOutput(const S: String; const Error, FirstLine: Boolean);
var
  Mark, Rest: String;
begin
  Log('aba: ' + S);
  if Error or not StepLine(S, Mark, Rest) then
    Exit;
  LastStepLine := Rest;
  if Mark = '!' then begin
    if Warnings <> '' then
      Warnings := Warnings + #13#10;
    Warnings := Warnings + Rest;
  end;
  ShowStep(Rest);
end;

#ifdef Preview
// Look-only build: play back what a real run prints. Nothing is executed.
// /PREVIEWRESULT=ok|warn|fail picks the ending.
function RunAba(var Problem: String): Boolean;
var
  Lines: TArrayOfString;
  I: Integer;
  Ending, Ok, Bad: String;
begin
  Ending := Lowercase(Param('PREVIEWRESULT', 'ok'));
  Log('A real build would run: aba.exe ' + AbaArguments);
  SetArrayLength(Lines, 9);
  // The marks ABA prints: a tick and a cross.
  Ok := #$2713;
  Bad := #$2717;
  Lines[0] := 'Setting up A Better Antivirus';
  Lines[1] := Ok + ' Checking this PC protecting PC\you';
  Lines[2] := Ok + ' Installing program files ' + ProgramDir;
  Lines[3] := Ok + ' Saving your settings Balanced (recommended), 14 baits, automatic updates';
  Lines[4] := Ok + ' Turning on Windows file auditing how ABA sees who opens a bait';
  Lines[5] := Ok + ' Planting baits 14 in place';
  if Ending = 'fail' then
    Lines[6] := Bad + ' Starting the background service: the service did not start (preview)'
  else
    Lines[6] := Ok + ' Starting the background service "File Access Monitor", starts with Windows';
  Lines[7] := Ok + ' Installing the ABA app in the Start menu as "ABA"';
  if Ending = 'warn' then
    Lines[8] := '! Adding ABA to Installed apps and the Start menu: access is denied (preview)'
  else
    Lines[8] := Ok + ' Optional extras phone alerts, the clipboard and miner traps, NetShield and updates: the app asks when it opens';
  for I := 0 to GetArrayLength(Lines) - 1 do begin
    Sleep(350);
    OnAbaOutput(Lines[I], False, I = 0);
    if (Ending = 'fail') and (I = 6) then
      Break;
  end;
  Result := Ending <> 'fail';
  if not Result then
    Problem := LastStepLine;
end;
#else
// ---- running Setup's own programs ----
//
// Setup's temporary folder ({tmp}) is in your Temp folder. Setup makes it
// writable by administrators only, but Temp is yours: a program running as
// you can rename that folder away while Setup runs (tested: Inno Setup
// 6.7.4, on the welcome page) and put one of its own in its place, so what
// Setup unpacks there can't be trusted to be what it unpacked. Setup
// therefore copies what it runs into a new folder of its own in Program
// Files, where only administrators can make or change anything, checks each
// copy there against the SHA-256 it was built with (or, for Microsoft's
// WebView2 installer, its signature), and runs it from there. The folder is
// deleted when Setup closes.

// RemoveOldStageDirs takes away what an earlier Setup that didn't get to
// close (a crash, a restart) left in Program Files. Only one Setup runs at a
// time (SetupMutex), so none of these is in use.
procedure RemoveOldStageDirs;
var
  F: TFindRec;
  Dir: String;
begin
  if not FindFirst(ExpandConstant('{commonpf}\ABA Setup *'), F) then
    Exit;
  try
    repeat
      // Folders only, and not a junction or link (Program Files: only
      // administrators make anything there anyway).
      if (F.Attributes and $10 <> 0) and (F.Attributes and $400 = 0) then begin
        Dir := ExpandConstant('{commonpf}\') + F.Name;
        Log('Removing what an earlier Setup left: ' + Dir + ': ' + YesNo(DelTree(Dir, True, True, True)));
      end;
    until not FindNext(F);
  finally
    FindClose(F);
  end;
end;

function MakeStageDir: Boolean;
var
  R: Cardinal;
  I: Integer;
begin
  Result := StageDir <> '';
  if Result then
    Exit;
  RemoveOldStageDirs;
  for I := 1 to 5 do begin
    R := 0;
    if BCryptGenRandom(0, R, 4, 2 { use the system's preferred generator }) <> 0 then
      Exit;
    // CreateDir fails if it's there already: always a folder Setup made.
    if CreateDir(ExpandConstant('{commonpf}\ABA Setup ') + IntToStr(Integer(R and $7FFFFFFF))) then begin
      StageDir := ExpandConstant('{commonpf}\ABA Setup ') + IntToStr(Integer(R and $7FFFFFFF));
      Log('Setup''s own folder: ' + StageDir);
      Result := True;
      Exit;
    end;
  end;
end;

// Stage copies {tmp}\Name to StageDir\AsName and checks the copy is what
// Setup was built with (Sha256, '' for a file checked another way).
procedure Stage(const Name, AsName, Sha256: String);
var
  Dst: String;
begin
  if not MakeStageDir then
    RaiseException('couldn''t make a folder in ' + ExpandConstant('{commonpf}'));
  Dst := StageDir + '\' + AsName;
  if not FileCopy(ExpandConstant('{tmp}\') + Name, Dst, True) then
    RaiseException('couldn''t copy ' + Name + ' to ' + StageDir);
  if (Sha256 <> '') and (Lowercase(GetSHA256OfFile(Dst)) <> Lowercase(Sha256)) then begin
    DeleteFile(Dst);
    RaiseException(AsName + ' isn''t the file Setup carries (it was changed after Setup unpacked it), so it wasn''t run');
  end;
end;

procedure DeinitializeSetup;
begin
  if StageDir <> '' then
    DelTree(StageDir, True, True, True);
end;

function RunAba(var Problem: String): Boolean;
var
  Arch, Name, Exe: String;
  Code: Integer;
begin
  Result := False;
  // The copy built for this PC's processor.
  if IsArm64 then
    Arch := 'arm64'
  else
    Arch := 'amd64';
  Name := 'aba-' + Arch + '.exe';
  try
    ExtractTemporaryFile(Name);
    ExtractTemporaryFile('miner-pools.txt');
    ExtractTemporaryFile('aba-app-' + Arch + '.exe');
    if IsArm64 then begin
      Stage(Name, Name, '{#Sha256_aba_arm64}');
      // The app, named the way aba install looks for it (next to aba.exe).
      Stage('aba-app-' + Arch + '.exe', 'aba-app.exe', '{#Sha256_aba_app_arm64}');
    end else begin
      Stage(Name, Name, '{#Sha256_aba_amd64}');
      Stage('aba-app-' + Arch + '.exe', 'aba-app.exe', '{#Sha256_aba_app_amd64}');
    end;
    Stage('miner-pools.txt', 'miner-pools.txt', '{#Sha256_pools}');
  except
    Problem := 'Setup couldn''t unpack its files: ' + GetExceptionMessage;
    Exit;
  end;
  Exe := StageDir + '\' + Name;
  Log('Running ' + Name + ' install (already set up: ' + YesNo(Existing) + ')');
  try
    if not ExecAndLogOutput(Exe, AbaArguments, StageDir, SW_SHOWNORMAL, ewWaitUntilTerminated, Code, @OnAbaOutput) then begin
      Problem := 'Setup couldn''t start ABA''s installer: ' + SysErrorMessage(Code);
      // Refused by Windows itself: say why in words.
      if ((Code >= 4550) and (Code <= 4590)) or (Code = 1260) then
        Problem := Problem + #13#10#13#10 + AppControlText;
      if (Code = 225) or (Code = 226) then
        Problem := Problem + #13#10#13#10 + 'Windows Security (or another antivirus) took ABA''s program for a threat and stopped it. ' +
          'ABA is a tripwire that plants fake passwords and watches who opens them, which some antivirus programs mistake for malware. ' +
          'If you trust this download (it came from ' + '{#AppURL}' + '), allow it in your antivirus and run Setup again.';
      Exit;
    end;
  except
    Problem := 'Setup couldn''t start ABA''s installer: ' + GetExceptionMessage;
    Exit;
  end;
  Log('aba install ended with exit code ' + IntToStr(Code));
  if Code <> 0 then begin
    // On a failure the last step line is the step that failed, and why.
    if LastStepLine <> '' then
      Problem := LastStepLine
    else
      Problem := 'ABA''s installer stopped with exit code ' + IntToStr(Code) + '.';
    Exit;
  end;
  Result := True;
end;
#endif

// AddWarning notes something that didn't work but doesn't stop Setup: the
// last page lists it.
procedure AddWarning(const S: String);
begin
  if Warnings <> '' then
    Warnings := Warnings + #13#10;
  Warnings := Warnings + S;
end;

// InstallWebView2 downloads Microsoft's Evergreen bootstrapper over HTTPS
// from Microsoft, checks it's signed by Microsoft, and runs it from Setup's
// own folder (see Stage): being run as administrator, it installs the
// runtime for the whole PC. Anything that goes wrong is a warning: ABA
// protects the PC without the app.
procedure InstallWebView2;
var
  Exe: String;
  Code: Integer;
begin
  ProgressPage.SetText('Installing Microsoft Edge WebView2 for the ABA app...', 'This can take a few minutes.');
#ifdef Preview
  Log('A real build would download ' + WebView2Bootstrapper + ' and run it with /silent /install.');
  Sleep(1500);
#else
  try
    DownloadTemporaryFile(WebView2Bootstrapper, 'MicrosoftEdgeWebview2Setup.exe', '', nil);
  except
    Log('WebView2: the download failed: ' + GetExceptionMessage);
    AddWarning('Microsoft Edge WebView2 couldn''t be downloaded, so the ABA app can''t open yet (alerts show in a small window). Run Setup again later to retry.');
    Exit;
  end;
  // Run from Setup's own folder once ABA (just installed, in Program Files)
  // has checked it's signed by Microsoft (see Stage).
  Exe := StageDir + '\MicrosoftEdgeWebview2Setup.exe';
  try
    Stage('MicrosoftEdgeWebview2Setup.exe', 'MicrosoftEdgeWebview2Setup.exe', '');
  except
    Log('WebView2: ' + GetExceptionMessage);
    AddWarning('Microsoft Edge WebView2''s installer couldn''t be set aside to run, so the ABA app can''t open yet (alerts show in a small window). Run Setup again later to retry.');
    Exit;
  end;
  if not Exec(ExpandConstant('{#InstalledExe}'), 'signed-by-microsoft "' + Exe + '"', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then begin
    Log('WebView2: the downloaded installer isn''t signed by Microsoft (check exit code ' + IntToStr(Code) + ')');
    DeleteFile(Exe);
    AddWarning('The WebView2 installer Setup downloaded isn''t signed by Microsoft, so it wasn''t run and the ABA app can''t open yet (alerts show in a small window). Run Setup again later to retry.');
    Exit;
  end;
  if not Exec(Exe, '/silent /install', '', SW_HIDE, ewWaitUntilTerminated, Code) then begin
    Log('WebView2: the installer didn''t start: ' + SysErrorMessage(Code));
    AddWarning('Microsoft Edge WebView2''s installer didn''t start, so the ABA app can''t open yet (alerts show in a small window).');
    Exit;
  end;
  Log('WebView2: the installer ended with exit code ' + IntToStr(Code) + '; machine-wide runtime now "' + MachineWebView2 + '"');
  if MachineWebView2 = '' then
    AddWarning('Microsoft Edge WebView2 wasn''t installed (its installer''s exit code: ' + IntToStr(Code) + '), so the ABA app can''t open yet (alerts show in a small window). Run Setup again later to retry.');
#endif
end;

// Setup calls this after Install is clicked (and on a silent install). A text
// result stops Setup on a page showing it, with exit code 7.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Problem, Next: String;
begin
  Result := '';
  StepsDone := 0;
  LastStepLine := '';
  Warnings := '';
  Problem := '';
  // About how many steps ABA will report, for the bar (it grows if there are more).
  StepsExpected := 13;
  if not Existing and (Param('NTFYTOPIC', '') <> '') then
    StepsExpected := StepsExpected + 1;
  if not Existing and (Param('CANARYEMAIL', '') <> '') then
    StepsExpected := StepsExpected + 1;

  ProgressPage.SetText('Getting ready...', '');
  ProgressPage.SetProgress(0, StepsExpected + 1);
  ProgressPage.Show;
  try
    if not RunAba(Problem) then begin
      if WizardSilent then
        Next := 'run this installer again.'
      else
        Next := 'click Back and then Install to try again.';
      Result :=
        'Setup stopped at this step:' + #13#10#13#10 +
        Problem + #13#10#13#10 +
        'What to do next: ' + Next + ' If it stops at the same step, please report it at {#AppURL}/issues and include the text above.';
    end;
    if (Result = '') and NeedWebView2 and WantWebView2 then
      InstallWebView2;
    if Result = '' then
      ProgressPage.SetProgress(StepsExpected + 1, StepsExpected + 1);
  finally
    ProgressPage.Hide;
  end;
  if Result <> '' then
    Log('Setup did not finish: ' + Problem);
end;


// ---- the first and the last page ----

// ---- the last page's words, from what was given ----

// WhatItDoes is what ABA does now: the response chosen (/PRESET) and updates (/AUTOUPDATE).
function WhatItDoes: String;
begin
  Result := 'It watches the recommended baits';
  if Param('BAITS', '') <> '' then
    Result := 'It watches the baits you chose';
  if ParamPreset = 'alert' then
    Result := Result + ' and tells you what goes for them (Alert only)'
  else if ParamPreset = 'strict' then
    Result := Result + ', freezes what goes for them and cuts this PC off the network (Strict)'
  else
    Result := Result + ', freezes what goes for them (Balanced)';
  if Param('AUTOUPDATE', '') = '0' then
    Result := Result + '. You update it yourself (aba update).'
  else
    Result := Result + ' and updates itself.';
end;

// ExtrasOff names the optional extras left to the app's welcome tour: off,
// and not given on the command line (what was given, on or off, the tour
// doesn't ask: see internal/tour). Plural says whether it's more than one.
function ExtrasOff(var Plural: Boolean): String;
var
  Items: array of String;
  N, I: Integer;
begin
  SetArrayLength(Items, 4);
  N := 0;
  Plural := False;
  if Param('NTFYTOPIC', '') = '' then begin
    Items[N] := 'phone alerts';
    N := N + 1;
    Plural := True;
  end;
  if (Param('CLIPPERS', '') = '') and (Param('MINERS', '') = '') then begin
    Items[N] := 'two more traps';
    N := N + 1;
    Plural := True;
  end else if Param('CLIPPERS', '') = '' then begin
    Items[N] := 'the clipboard bait';
    N := N + 1;
  end else if Param('MINERS', '') = '' then begin
    Items[N] := 'the miner trap';
    N := N + 1;
  end;
  if ShieldParam = '' then begin
    Items[N] := 'NetShield';
    N := N + 1;
  end;
  Result := '';
  for I := 0 to N - 1 do begin
    if I > 0 then begin
      if I = N - 1 then
        Result := Result + ' and '
      else
        Result := Result + ', ';
    end;
    Result := Result + Items[I];
  end;
  if N > 1 then
    Plural := True;
end;

function Capital(const S: String): String;
begin
  Result := Uppercase(Copy(S, 1, 1)) + Copy(S, 2, Length(S));
end;

function IsAre(Plural: Boolean): String;
begin
  if Plural then Result := 'are' else Result := 'is';
end;

function ItThem(Plural: Boolean): String;
begin
  if Plural then Result := 'them' else Result := 'it';
end;

procedure CurPageChanged(CurPageID: Integer);
var
  Text, Off: String;
  Bottom: Integer;
  Plural: Boolean;
begin
  if CurPageID = wpWelcome then begin
    Headline(WizardForm.WelcomeLabel1, WizardForm.WelcomeLabel2);
    // The only page before Setup works: its button says what happens.
    if not Existing then
      WizardForm.NextButton.Caption := 'Install'
    else if IsUpgrade then
      WizardForm.NextButton.Caption := 'Update'
    else
      WizardForm.NextButton.Caption := 'Repair';
    // The link right under the text.
    WizardForm.AdjustLabelHeight(WizardForm.WelcomeLabel2);
    ChangesLink.Left := WizardForm.WelcomeLabel2.Left;
    ChangesLink.Top := WizardForm.WelcomeLabel2.Top + WizardForm.WelcomeLabel2.Height + ScaleY(4);
  end;
  if CurPageID <> wpFinished then
    Exit;
  if not Existing then begin
    Text := '{#AppName} is installed and running, and starts with Windows. ' + WhatItDoes + #13#10#13#10;
    Off := ExtrasOff(Plural);
    if AppReady and (Off <> '') then
      Text := Text + 'ABA opens next, to show you around. ' + Capital(Off) + ' ' + IsAre(Plural) + ' off until you turn ' + ItThem(Plural) + ' on there. ' +
        'Later: "ABA" in the Start menu.'
    else if AppReady then
      Text := Text + 'ABA opens next, to show you around and to run the safe test. Later: "ABA" in the Start menu.'
    else if Off <> '' then
      Text := Text + Capital(Off) + ' ' + IsAre(Plural) + ' off. The ABA app offers ' + ItThem(Plural) + ' once it can open (it needs Microsoft Edge WebView2); ' +
        'until then, run aba configure in a terminal as administrator.';
    Text := Text + #13#10#13#10 + 'Don''t open the bait files yourself: that counts as a read.';
  end else begin
    WizardForm.FinishedHeadingLabel.Caption := 'All set';
    if IsUpgrade then
      Text := '{#AppName} was updated to ' + BundledVersion + ' and is running. Your settings were kept.'
    else
      Text := '{#AppName} was checked and repaired, and is running. Your settings were kept.';
  end;
  if Warnings <> '' then
    Text := Text + #13#10#13#10 + 'One thing didn''t work:' + #13#10 + Warnings
  else if not Existing and (Param('NTFYTOPIC', '') <> '') then
    Text := Text + #13#10#13#10 + 'A test alert was sent to your phone. Check that it arrived.';
  WizardForm.FinishedLabel.Caption := Text;
  Headline(WizardForm.FinishedHeadingLabel, WizardForm.FinishedLabel);
  if Warnings = '' then
    MakeGreen(WizardForm.FinishedHeadingLabel);

  // The text is longer than the one Setup laid the page out for: move the
  // list of check boxes down to make room.
  Bottom := WizardForm.RunList.Top + WizardForm.RunList.Height;
  WizardForm.AdjustLabelHeight(WizardForm.FinishedLabel);
  WizardForm.RunList.Top := WizardForm.FinishedLabel.Top + WizardForm.FinishedLabel.Height + ScaleY(14);
  if Bottom - WizardForm.RunList.Top >= ScaleY(44) then
    WizardForm.RunList.Height := Bottom - WizardForm.RunList.Top;
end;
