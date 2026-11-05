# get_ghidra.ps1 — fetch Ghidra (the version CLAUDE.md expects at ~\ghidra_12.1.4_PUBLIC) and a portable JDK 21
# for it (Ghidra 12 needs Java 21; this machine's PATH Java is 11). Both are zips: nothing is installed, no PATH or
# registry change. Every download is checked against a SHA-256 pinned here (Ghidra's from its GitHub release notes,
# the JDK's from the Adoptium API) before it is opened.
#
# usage: powershell -ExecutionPolicy Bypass -File tools\get_ghidra.ps1 [-HomeDir $env:USERPROFILE] [-Downloads $env:USERPROFILE\Downloads\_ghidra_dl]
# Result: $HomeDir\ghidra_12.1.4_PUBLIC\   $HomeDir\jdk-21\   and tools\ghidra_env.ps1 to dot-source before using Ghidra.

[CmdletBinding()]
param(
    [string]$HomeDir = $env:USERPROFILE,
    [string]$Downloads = (Join-Path $env:USERPROFILE 'Downloads\_ghidra_dl')
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$SevenZip = 'C:\Program Files\7-Zip\7z.exe'

$Files = @(
    @{ Name = 'ghidra_12.1.4_PUBLIC_20260921.zip'
       Url  = 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip'
       Sha  = 'ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db'
       Top  = 'ghidra_12.1.4_PUBLIC'; Dest = 'ghidra_12.1.4_PUBLIC' },
    @{ Name = 'OpenJDK21U-jdk_x64_windows_hotspot_21.0.13_9.zip'
       Url  = 'https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/OpenJDK21U-jdk_x64_windows_hotspot_21.0.13_9.zip'
       Sha  = 'a4dbaa05fca4bd89d84584e58c459bd732efebb1722af80ab13c6516832004f9'
       Top  = 'jdk-21.0.13+9'; Dest = 'jdk-21' }
)

if (-not (Test-Path $Downloads)) { New-Item -ItemType Directory $Downloads | Out-Null }
if (-not (Test-Path $HomeDir)) { New-Item -ItemType Directory $HomeDir | Out-Null }
foreach ($f in $Files) {
    $zip = Join-Path $Downloads $f.Name
    if (-not ((Test-Path $zip) -and (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower() -eq $f.Sha)) {
        if (Test-Path $zip) { Remove-Item $zip }
        Write-Host "downloading $($f.Url)"
        & curl.exe -fL --retry 5 --retry-delay 10 -o "$zip.part" $f.Url
        if ($LASTEXITCODE -ne 0) { throw "curl failed ($LASTEXITCODE) for $($f.Name)" }
        if ((Get-FileHash "$zip.part" -Algorithm SHA256).Hash.ToLower() -ne $f.Sha) { Remove-Item "$zip.part"; throw "SHA-256 mismatch for $($f.Name): refusing to open it" }
        Move-Item "$zip.part" $zip
    }
    Write-Host "  $($f.Name): SHA-256 OK"
    $dest = Join-Path $HomeDir $f.Dest
    if (Test-Path $dest) { Write-Host "  $dest exists; leaving it"; continue }
    $stage = Join-Path $Downloads ("x_" + $f.Dest)
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    & $SevenZip x -y "-o$stage" $zip | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "7z failed on $($f.Name)" }
    Move-Item (Join-Path $stage $f.Top) $dest
    Remove-Item -Recurse -Force $stage
    Write-Host "  -> $dest"
}

# Ghidra's launcher finds Java through JAVA_HOME (else it prompts). Keep that scoped to a dot-sourced env file.
$envFile = Join-Path $PSScriptRoot 'ghidra_env.ps1'
@"
# dot-source this (. tools\ghidra_env.ps1) before running Ghidra from this shell. Written by tools\get_ghidra.ps1.
`$env:JAVA_HOME = '$(Join-Path $HomeDir 'jdk-21')'
`$env:PATH = "`$env:JAVA_HOME\bin;`$env:PATH"
`$env:GHIDRA_HOME = '$(Join-Path $HomeDir 'ghidra_12.1.4_PUBLIC')'
# GUI:      & "`$env:GHIDRA_HOME\ghidraRun.bat"
# headless: & "`$env:GHIDRA_HOME\support\analyzeHeadless.bat" <projectDir> <projectName> -import <file> [-postScript x.py]
"@ | Set-Content -Encoding ascii $envFile
Write-Host "wrote $envFile"
& (Join-Path $HomeDir 'jdk-21\bin\java.exe') -version
