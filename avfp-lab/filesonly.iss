; Lab only: the same five files as ABA-Setup.exe, installed the ordinary way, no [Code].
[Setup]
AppName=A Better Antivirus
AppVersion=0.10.3
AppPublisher=A Better Antivirus contributors
DefaultDirName={autopf}\A Better Antivirus
PrivilegesRequired=admin
ArchitecturesAllowed=x64os or arm64
ArchitecturesInstallIn64BitMode=x64os or arm64
Compression=lzma2/max
SolidCompression=no
OutputDir={#OutDir}
OutputBaseFilename=filesonly
[Files]
Source: "{#BinDir}\aba-amd64.exe"; DestDir: "{app}"
Source: "{#BinDir}\aba-arm64.exe"; DestDir: "{app}"
Source: "{#BinDir}\aba-app-amd64.exe"; DestDir: "{app}"
Source: "{#BinDir}\aba-app-arm64.exe"; DestDir: "{app}"
Source: "{#SourcePath}..\internal\minertrap\miner-pools.txt"; DestDir: "{app}"
