# get_compilers.ps1 — fetch the three Microsoft compilers fnv_decomp is built with and unpack them for
# fnv_decomp/tools/msvc.py, natively on Windows. Mirrors fnv_decomp/.github/ci/compilers.sh (which uses
# 7z + cabextract + msitools under Linux) using 7-Zip and `msiexec /a` (an "administrative install" only
# extracts an MSI's files into a folder; it installs nothing and touches no system state).
#
# Nothing here is ours to redistribute: the ISOs come from Microsoft's download servers, each checked
# against the SHA-256 pinned upstream before it is opened. The unpacked trees are checked against the
# digests fnv_decomp's CI pins (match.yml MSVC_*_DIGEST), so a tree that passes is exactly what CI builds with.
#
# usage: powershell -ExecutionPolicy Bypass -File tools\get_compilers.ps1 [-Dest C:\fnv-toolchain] [-Compilers sp1,rtm,vc8]
#                                                                        [-SkipDownload] [-SkipExtract] [-Digest <dir>]
# Result: $Dest\sp1 (VC\ + SDK\), $Dest\rtm (VC\), $Dest\vc8 (VC\). Point the environment variables at them:
#   FNV_MSVC9_ROOT=$Dest\sp1   FNV_MSVC9_RTM_ROOT=$Dest\rtm   FNV_MSVC8_ROOT=$Dest\vc8
# rtm and vc8 reuse sp1's SDK: msvc.py looks for <root>\SDK, so this script copies sp1\SDK into them too
# (CI symlinks it; the pinned digests cover each tree WITHOUT that SDK copy, so -Digest skips a non-sp1 SDK).

[CmdletBinding()]
param(
    [string]$Dest = $(if ($env:FNV_TOOLCHAIN) { $env:FNV_TOOLCHAIN } else { 'C:\fnv-toolchain' }),
    [string[]]$Compilers = @('sp1', 'rtm', 'vc8'),
    [switch]$SkipDownload,
    [switch]$SkipExtract,
    [string]$Digest
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$SevenZip = 'C:\Program Files\7-Zip\7z.exe'
if (-not (Test-Path $SevenZip)) { throw "7-Zip not found at $SevenZip (winget install 7zip.7zip)" }

$Isos = @{
    sp1 = @{ File = 'VS2008ExpressWithSP1ENUX1504728.iso'
             Url  = 'https://download.microsoft.com/download/E/8/E/E8EEB394-7F42-4963-A2D8-29559B738298/VS2008ExpressWithSP1ENUX1504728.iso'
             Sha  = '6d3b5eedfa461969c5d645871b53002d162a2e238486900d2fdf71774d53fb91' }
    rtm = @{ File = 'VS2008ExpressENUX1397868.iso'
             Url  = 'https://download.microsoft.com/download/8/B/5/8B5804AD-4990-40D0-A6AA-CE894CBBB3DC/VS2008ExpressENUX1397868.iso'
             Sha  = '632318ef0df5bad58fcb99852bd251243610e7a4d84213c45b4f693605a13ead' }
    vc8 = @{ File = '6.1.6000.16384.10.WindowsSDK_Vista_Feb2007Update_rtm.DVD.Rel.iso'
             Url  = 'https://download.microsoft.com/download/4/2/6/42684501-9ec5-43dd-9dfe-c8c9dfa6a66f/6.1.6000.16384.10.WindowsSDK_Vista_Feb2007Update_rtm.DVD.Rel.iso'
             Sha  = 'f544c8ec782921a64ffed4b41206aa3d6e16d0cf47c78a5bc26308ae0c2251ea' }
}
# From fnv_decomp/.github/workflows/match.yml — SHA-256 over every file (path + contents) of the unpacked tree.
$ExpectedDigest = @{
    sp1 = '8d83bb2bcb5682604d10f3ed2d23bca83d6375a1b5976b79ef178ed611a93a25'
    rtm = '3ac1c851b4d7eb3705d2401c965c28356bd7fe37ac03831e7ef331bec5f2191c'
    vc8 = '53f5254e11d649a7bd658f31eb282707bde6d6166fe064abbc3cd3aa04942960'
}

function Get-TreeDigest([string]$Root, [string[]]$ExcludeTop = @()) {
    # Same recipe as compilers.sh --digest:
    #   (cd DIR && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) | sha256sum
    # i.e. SHA-256 of the text "<sha256>  ./rel/path\n" per file, files in byte order of their paths.
    $root = (Resolve-Path $Root).Path.TrimEnd('\')
    $lines = New-Object System.Collections.Generic.List[string]
    $files = Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object {
        $rel = $_.FullName.Substring($root.Length + 1)
        -not ($ExcludeTop | Where-Object { $rel -like "$_\*" })
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $entries = foreach ($f in $files) {
        $rel = './' + $f.FullName.Substring($root.Length + 1).Replace('\', '/')
        $s = [IO.File]::OpenRead($f.FullName)
        try { $h = ($sha.ComputeHash($s) | ForEach-Object { $_.ToString('x2') }) -join '' } finally { $s.Dispose() }
        [pscustomobject]@{ Path = $rel; Line = "$h  $rel`n" }
    }
    # Ordinal (byte-wise) sort to match LC_ALL=C; paths are ASCII.
    $sorted = [System.Linq.Enumerable]::OrderBy([object[]]$entries, [Func[object, string]] { param($e) $e.Path }, [System.StringComparer]::Ordinal)
    $text = -join ($sorted | ForEach-Object { $_.Line })
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($text)
    (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join '')
}

if ($Digest) { Get-TreeDigest $Digest; exit 0 }

$IsoDir = Join-Path $Dest 'iso'; $Work = Join-Path $Dest 'work'
foreach ($d in $Dest, $IsoDir, $Work) { if (-not (Test-Path $d)) { New-Item -ItemType Directory $d | Out-Null } }

function Test-Sha([string]$Path, [string]$Expected) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower() -eq $Expected
}

function Get-Iso([string]$Name) {
    $i = $Isos[$Name]; $iso = Join-Path $IsoDir $i.File; $part = "$iso.part"
    if ((Test-Path $iso) -and (Test-Sha $iso $i.Sha)) { Write-Host "  [$Name] $($i.File) present, SHA-256 OK"; return $iso }
    if (Test-Path $iso) { Write-Warning "  [$Name] existing ISO has the wrong SHA-256; re-downloading"; Remove-Item $iso }
    Write-Host "  [$Name] downloading $($i.Url)"
    # curl.exe ships with Windows 10+. -C - resumes a partial file; --retry covers CDN hiccups.
    & curl.exe -fL --retry 5 --retry-delay 10 -C - -o $part $i.Url
    if ($LASTEXITCODE -ne 0) { throw "curl failed ($LASTEXITCODE) for $($i.File)" }
    if (-not (Test-Sha $part $i.Sha)) { Remove-Item $part; throw "SHA-256 mismatch for $($i.File): refusing to use it" }
    Move-Item $part $iso
    Write-Host "  [$Name] SHA-256 OK"
    return $iso
}

function Invoke-7z { & $SevenZip @args | Out-Null; if ($LASTEXITCODE -ne 0) { throw "7z $($args -join ' ') failed ($LASTEXITCODE)" } }

function Invoke-MsiExtract([string]$Msi, [string]$Target, [string]$DiscRoot) {
    # Administrative install: unpacks the package's files under TARGETDIR, laid out by their *source* directory names
    # (so Visual Studio's VC folder comes out as "Vc7"). /qn = no UI. The package may list loose files that the
    # bootstrapper would have put next to the MSI (vcredist_x86.exe sits in WCU\ on the disc): msiexec stops with
    # error 1308 for each one, so we satisfy each from the disc's own files and retry.
    $log = "$Target.log"; $srcDir = Split-Path $Msi
    for ($attempt = 1; $attempt -le 12; $attempt++) {
        if (Test-Path $Target) { Remove-Item -Recurse -Force $Target }
        $p = Start-Process msiexec.exe -ArgumentList @('/a', "`"$Msi`"", '/qn', "TARGETDIR=`"$Target`"", '/L*v', "`"$log`"") -Wait -PassThru
        if ($p.ExitCode -eq 0) { return }
        $missing = Select-String -LiteralPath $log -Pattern 'Error 1308\.Source file not found: (.+?)\.  Verify' | ForEach-Object { $_.Matches[0].Groups[1].Value } | Select-Object -Unique
        if (-not $missing) { throw "msiexec /a $Msi failed ($($p.ExitCode)); see $log" }
        foreach ($m in $missing) {
            $leaf = Split-Path $m -Leaf
            $found = Get-ChildItem -LiteralPath $DiscRoot -Recurse -File -Force | Where-Object { $_.Name -ieq $leaf } | Select-Object -First 1
            if (-not $found) { throw "msiexec needs $m and the disc has no $leaf" }
            New-Item -ItemType Directory (Split-Path $m) -Force | Out-Null
            Copy-Item -LiteralPath $found.FullName -Destination $m
            Write-Host "    supplied $leaf from $($found.FullName.Substring($DiscRoot.Length + 1))"
        }
    }
    throw "msiexec /a $Msi still failing after $attempt attempts; see $log"
}

function Copy-Tree([string]$From, [string]$To) {
    if (Test-Path $To) { Remove-Item -Recurse -Force $To }
    New-Item -ItemType Directory (Split-Path $To) -Force | Out-Null
    # robocopy keeps names exactly and is far faster than Copy-Item on thousands of files. Exit codes < 8 = success.
    & robocopy $From $To /E /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "robocopy $From -> $To failed ($LASTEXITCODE)" }
}

function Find-Dir([string]$Under, [string]$Name) {
    $d = Get-ChildItem -LiteralPath $Under -Recurse -Directory -Force | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    if (-not $d) { throw "no folder named '$Name' under $Under" }
    $d.FullName
}

function Expand-Vc9([string]$Name, [string]$Iso, [bool]$Sdk) {
    $tc = Join-Path $Work "$Name\tc"; $R = Join-Path $Dest $Name
    if (Test-Path $tc) { Remove-Item -Recurse -Force $tc }
    New-Item -ItemType Directory $tc | Out-Null
    # The whole VCExpress folder: vs_setup.msi lists loose files that sit next to it on the disc (vcredist_x86.exe,
    # ...). msitools' msiextract skips those; msiexec refuses to run without them (error 1308).
    Write-Host "  [$Name] 7z: VCExpress\"
    Invoke-7z x -y "-o$tc" $Iso 'VCExpress'
    # Ixpvc.exe is a self-extracting cabinet holding vs_setup.msi and its cabs; 7-Zip reads it directly.
    Invoke-7z x -y "-o$tc\VCExpress" "$tc\VCExpress\Ixpvc.exe"
    Write-Host "  [$Name] msiexec /a vs_setup.msi"
    Invoke-MsiExtract "$tc\VCExpress\vs_setup.msi" "$tc\vcx" "$tc\VCExpress"
    $V = Find-Dir "$tc\vcx" 'Microsoft Visual Studio 9.0'
    $vc = @("$V\Vc7", "$V\VC") | Where-Object { Test-Path "$_\bin\cl.exe" } | Select-Object -First 1
    if (-not $vc) { throw "no VC folder with bin\cl.exe under $V" }
    Copy-Tree $vc "$R\VC"
    foreach ($f in 'mspdb80.dll', 'msobj80.dll', 'mspdbcore.dll', 'mspdbsrv.exe') {
        $src = Get-ChildItem -LiteralPath "$V\Common7" -Recurse -File -Force | Where-Object { $_.Name -ieq $f } | Select-Object -First 1
        if (-not $src) { throw "$f not found under $V\Common7" }
        Copy-Item -LiteralPath $src.FullName -Destination "$R\VC\bin\$f"
    }
    if ($Sdk) {
        Write-Host "  [$Name] SDK: WinSDK_Build.exe -> VistaClientHeadersLibs-x86.msi"
        Invoke-7z x -y "-o$tc\sdkx" "$tc\VCExpress\WCU\WinSDK\WinSDK_Build.exe"
        Invoke-MsiExtract "$tc\sdkx\VistaClientHeadersLibs-x86.msi" "$tc\sdko" "$tc\sdkx"
        $S = @(Get-Item -LiteralPath "$tc\sdko") + @(Get-ChildItem -LiteralPath "$tc\sdko" -Recurse -Directory -Force) |
            Where-Object { (Test-Path "$($_.FullName)\Include\windows.h") -and (Test-Path "$($_.FullName)\Lib") } | Select-Object -First 1
        if (-not $S) { throw "no SDK folder with Include\windows.h and Lib under $tc\sdko" }
        Copy-Tree "$($S.FullName)\Include" "$R\SDK\Include"
        Copy-Tree "$($S.FullName)\Lib" "$R\SDK\Lib"
    }
}

function Expand-Vc8([string]$Iso) {
    $tc = Join-Path $Work "vc8\tc"; $R = Join-Path $Dest 'vc8'
    if (Test-Path $tc) { Remove-Item -Recurse -Force $tc }
    New-Item -ItemType Directory $tc | Out-Null
    Write-Host "  [vc8] 7z: Setup\WinSDKCompiler* + VC8 CRT cab"
    Invoke-7z x -y "-o$tc" $Iso 'Setup\WinSDKCompiler*' 'Setup\WinSDK-WinSDK_BIN_VC8_Runtime_X86_CRT-common.0.cab'
    Write-Host "  [vc8] msiexec /a WinSDKCompiler-x86.msi"
    Invoke-MsiExtract "$tc\Setup\WinSDKCompiler-x86.msi" "$tc\vcx" "$tc\Setup"
    $V = Get-ChildItem -LiteralPath "$tc\vcx" -Recurse -Directory -Force | Where-Object { Test-Path "$($_.FullName)\Bin\cl.exe" } | Select-Object -First 1
    if (-not $V) { throw "no folder with Bin\cl.exe under $tc\vcx" }
    $V = $V.FullName
    Copy-Tree "$V\Bin" "$R\VC\bin"
    Copy-Tree "$V\INCLUDE" "$R\VC\include"
    Copy-Tree "$V\LIB" "$R\VC\lib"
    # cl.exe 14.00 needs the VC80 CRT as a side-by-side assembly; a private copy next to it will do.
    Invoke-7z x -y "-o$tc\crt" "$tc\Setup\WinSDK-WinSDK_BIN_VC8_Runtime_X86_CRT-common.0.cab"
    $A = "$R\VC\bin\Microsoft.VC80.CRT"; New-Item -ItemType Directory $A -Force | Out-Null
    foreach ($d in 'msvcr80', 'msvcp80', 'msvcm80') {
        $src = Get-ChildItem -LiteralPath "$tc\crt" -File | Where-Object { $_.Name -like "nosxs_$d.dll.*" } | Select-Object -First 1
        if (-not $src) { throw "nosxs_$d.dll.* not in the CRT cab" }
        Copy-Item -LiteralPath $src.FullName -Destination "$A\$d.dll"
    }
    $manifest = "<?xml version=`"1.0`" encoding=`"UTF-8`" standalone=`"yes`"?>`n<assembly xmlns=`"urn:schemas-microsoft-com:asm.v1`" manifestVersion=`"1.0`">`n<assemblyIdentity type=`"win32`" name=`"Microsoft.VC80.CRT`" version=`"8.0.50608.0`" processorArchitecture=`"x86`" publicKeyToken=`"1fc8b3b9a1e18e3b`"/>`n<file name=`"msvcr80.dll`"/><file name=`"msvcp80.dll`"/><file name=`"msvcm80.dll`"/>`n</assembly>`n"
    [IO.File]::WriteAllBytes("$A\Microsoft.VC80.CRT.manifest", [System.Text.Encoding]::ASCII.GetBytes($manifest))  # LF, no BOM, as CI's printf
}

Write-Host "== fnv-spellcraft: Microsoft compilers -> $Dest ==" -ForegroundColor Cyan
$isoPaths = @{}
if (-not $SkipDownload) {
    foreach ($c in $Compilers) { $isoPaths[$c] = Get-Iso $c }
} else {
    foreach ($c in $Compilers) {
        $iso = Join-Path $IsoDir $Isos[$c].File
        if (-not (Test-Path $iso)) { throw "-SkipDownload but $iso is missing" }
        if (-not (Test-Sha $iso $Isos[$c].Sha)) { throw "$iso has the wrong SHA-256" }
        $isoPaths[$c] = $iso
    }
}
if ($SkipExtract) { Write-Host "Downloads done (-SkipExtract)."; exit 0 }

foreach ($c in $Compilers) {
    switch ($c) {
        'sp1' { Expand-Vc9 'sp1' $isoPaths['sp1'] $true }
        'rtm' { Expand-Vc9 'rtm' $isoPaths['rtm'] $false }
        'vc8' { Expand-Vc8 $isoPaths['vc8'] }
    }
    $got = Get-TreeDigest (Join-Path $Dest $c) -ExcludeTop @('SDK' | Where-Object { $c -ne 'sp1' })
    $ok = $got -eq $ExpectedDigest[$c]
    Write-Host ("  [{0}] digest {1}  {2}" -f $c, $got, $(if ($ok) { 'MATCHES fnv_decomp CI' } else { "DIFFERS from CI ($($ExpectedDigest[$c]))" })) -ForegroundColor $(if ($ok) { 'Green' } else { 'Yellow' })
}
# msvc.py expects <root>\SDK for every compiler; CI symlinks sp1's. Copy it (symlinks need privileges on Windows).
foreach ($c in $Compilers | Where-Object { $_ -ne 'sp1' }) {
    if ((Test-Path "$Dest\sp1\SDK") -and -not (Test-Path "$Dest\$c\SDK")) { Copy-Tree "$Dest\sp1\SDK" "$Dest\$c\SDK" }
}
Write-Host "`nNext (docs/rebuild.md, step 2): point the tools at them in the shell you build from:" -ForegroundColor Cyan
Write-Host "  . tools\toolchain_env.ps1 -Root $Dest"
Write-Host "  sets FNV_MSVC9_ROOT=$Dest\sp1, FNV_MSVC9_RTM_ROOT=$Dest\rtm, FNV_MSVC8_ROOT=$Dest\vc8 and FNV_TOOLCHAIN=$Dest;"
Write-Host "  add -Persist to store them for your user (a terminal opened afterwards sees them)."
Write-Host "  The unpacking scratch $Dest\work is not needed once the three digests above match."
