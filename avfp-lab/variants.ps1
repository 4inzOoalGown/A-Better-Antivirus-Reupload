# Lab only: builds ABA-Setup.exe variants from the bins GoReleaser just made.
# Each variant takes ONE thing out of (or changes ONE thing in) installer/aba.iss.
$ErrorActionPreference = 'Stop'
$bin = (Resolve-Path dist/installer/bin).Path
$out = Join-Path (Get-Location) 'dist/variants'; New-Item -ItemType Directory -Force $out | Out-Null
function Sha($f) { (Get-FileHash $f -Algorithm SHA256).Hash.ToLower() }
$def = @('/Qp', '/DAppVersion=v0.10.3-lab', '/DAppVersionNumeric=0.10.3', "/DBinDir=$bin")
foreach ($w in 'aba', 'aba-app') { foreach ($a in 'amd64', 'arm64') { $def += "/DSha256_$($w -replace '-', '_')_$a=$(Sha "$bin\$w-$a.exe")" } }
$def += "/DSha256_pools=$(Sha internal/minertrap/miner-pools.txt)"
function Build($name, $script) {
  $d = Join-Path $out $name; New-Item -ItemType Directory -Force $d | Out-Null
  & $env:ISCC @def "/DOutDir=$d" $script
  if ($LASTEXITCODE) { throw "$name failed" }
}
function Variant($name, [scriptblock]$edit) {
  $src = Get-Content installer/aba.iss -Raw
  $new = & $edit $src
  if ($new -eq $src) { throw "$name changed nothing" }
  $p = "installer/aba-$name.iss"; Set-Content $p $new -NoNewline
  Build $name $p
}
Build base installer/aba.iss
Variant nocomp { param($s) $s -replace 'Compression=lzma2/max', 'Compression=none' }
Variant zip { param($s) $s -replace 'Compression=lzma2/max', 'Compression=zip/9' }
Variant solid { param($s) $s -replace 'SolidCompression=no', 'SolidCompression=yes' }
Variant noart { param($s) $s -replace 'WizardStyle=modern dark hidebevels includetitlebar', 'WizardStyle=modern' -replace '(?m)^(WizardBackColor|WizardImageFile|WizardImageBackColor|WizardSmallImageFile|WizardSmallImageBackColor|SetupIconFile)=.*$', '' }
Variant noversion { param($s) $s -replace '(?m)^VersionInfo\w+=.*$', '' }
Variant nowebview2 { param($s) $s -replace [regex]::Escape("DownloadTemporaryFile(WebView2Bootstrapper, 'MicrosoftEdgeWebview2Setup.exe', '', nil);"), "RaiseException('lab: no download');" -replace "WebView2Bootstrapper = 'https://[^']*';", "WebView2Bootstrapper = '';" }
Variant tmprun { param($s) $s -replace [regex]::Escape("ExpandConstant('{commonpf}\ABA Setup ')"), "ExpandConstant('{tmp}\ABA Setup ')" -replace [regex]::Escape("ExpandConstant('{commonpf}\ABA Setup *')"), "ExpandConstant('{tmp}\ABA Setup *')" }
Variant nobcrypt { param($s) $s -replace "external 'BCryptGenRandom@bcrypt.dll stdcall';", "external 'BCryptGenRandom@bcrypt.dll stdcall delayload';" }
Build hello avfp-lab/hello.iss
Build filesonly avfp-lab/filesonly.iss
Get-ChildItem $out -Recurse -Filter *.exe | % { "{0}  {1}  {2}" -f (Sha $_.FullName), $_.Length, $_.FullName.Substring($out.Length + 1) } | Tee-Object (Join-Path $out 'sums.txt')
