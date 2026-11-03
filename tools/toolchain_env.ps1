# dot-source this (. tools\toolchain_env.ps1) to point fnv_decomp/tools/msvc.py at the compilers that
# tools\get_compilers.ps1 unpacked. Pass -Persist to also store them as User environment variables so new
# terminals and the Claude desktop app see them without this file.
param([string]$Root = 'C:\fnv-toolchain', [switch]$Persist)
$vars = @{
    FNV_MSVC9_ROOT     = Join-Path $Root 'sp1'   # VC++ 2008 SP1  15.00.30729.01 (2713 units) + the SDK
    FNV_MSVC9_RTM_ROOT = Join-Path $Root 'rtm'   # VC++ 2008 RTM  15.00.21022.08 (274 units)
    FNV_MSVC8_ROOT     = Join-Path $Root 'vc8'   # VC++ 2005 SP1  14.00.50727.762 (1 unit)
}
foreach ($k in $vars.Keys) {
    if (-not (Test-Path (Join-Path $vars[$k] 'VC\bin\cl.exe'))) { Write-Warning "$k=$($vars[$k]) has no VC\bin\cl.exe; run tools\get_compilers.ps1" }
    Set-Item -Path "Env:$k" -Value $vars[$k]
    if ($Persist) { [Environment]::SetEnvironmentVariable($k, $vars[$k], 'User') }
}
if ($Persist) { Write-Host "Stored FNV_MSVC9_ROOT, FNV_MSVC9_RTM_ROOT, FNV_MSVC8_ROOT as User environment variables." }
