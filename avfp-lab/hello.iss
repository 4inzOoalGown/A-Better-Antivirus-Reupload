; Lab only: the plainest Inno Setup installer, nothing inside.
[Setup]
AppName=Hello Lab
AppVersion=1.0
DefaultDirName={autopf}\Hello Lab
PrivilegesRequired=lowest
OutputDir={#OutDir}
OutputBaseFilename=hello
[Files]
Source: "{#SourcePath}hello.iss"; DestDir: "{app}"
