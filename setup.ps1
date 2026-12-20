# setup.ps1: clone the upstream decomp and check prerequisites. Run from this folder in PowerShell.
# Idempotent: safe to re-run.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

Write-Host "== fnv-spellcraft setup ==" -ForegroundColor Cyan

# 1. Prerequisites
foreach ($tool in @('git', 'python')) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Write-Warning "$tool not found on PATH. Install it (scoop install $tool) and re-run."
    } else {
        Write-Host ("  {0,-8} {1}" -f $tool, (& $tool --version 2>&1 | Select-Object -First 1))
    }
}
$py = & python -c "import sys; print(sys.version_info >= (3,10))" 2>$null
if ($py -ne 'True') { Write-Warning "Python 3.10 or later is needed: fnv_decomp/tools require it since upstream's November changes, and the kit was rebased and run with 3.10 (docs/rebuild.md, section 2)." }

# 2. Upstream clone (shallow; deepen later if you need blame/log)
if (Test-Path 'fnv_decomp\.git') {
    Write-Host "  fnv_decomp already cloned; fetching."
    git -C fnv_decomp fetch --depth 50 origin main
} else {
    git clone --depth 50 https://github.com/momusdigital/fnv_decomp fnv_decomp
}
$upstream = git -C fnv_decomp log -1 --format='%h %ad %s' --date=short origin/main
$checkedOut = git -C fnv_decomp log -1 --format='%h %ad %s' --date=short
Write-Host "  upstream HEAD: $upstream"
if ($checkedOut -ne $upstream) { Write-Host "  checked out:   $checkedOut" }

# 3. Our folders
foreach ($d in @('patches', 'tools', 'plugin', 'data', 'docs')) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory $d | Out-Null }
}

# 4. Compiler roots: tell the user what is missing (we do NOT download ~1 GB ISOs automatically).
$toolchain = if ($env:FNV_TOOLCHAIN) { "$env:FNV_TOOLCHAIN (FNV_TOOLCHAIN)" } else { 'C:\fnv-toolchain (the default: FNV_TOOLCHAIN is not set)' }
Write-Host "`nToolchain root (compilers, your image, the objects, the link): $toolchain"
$roots = @{
    FNV_MSVC9_ROOT     = 'VC++ 2008 Express SP1   (15.00.30729.01) - needed for 2713 units'
    FNV_MSVC9_RTM_ROOT = 'VC++ 2008 Express RTM   (15.00.21022.08) - needed for 274 units'
    FNV_MSVC8_ROOT     = 'VC++ 2005 SP1 (Feb 2007 Vista SDK)       - needed for 1 unit'
}
Write-Host "`nCompiler roots (set as environment variables; folder must contain VC\bin\cl.exe):"
foreach ($k in $roots.Keys) {
    $v = [Environment]::GetEnvironmentVariable($k)
    $state = if ($v -and (Test-Path (Join-Path $v 'VC\bin\cl.exe'))) { 'OK ' } else { 'MISSING' }
    Write-Host ("  [{0}] {1,-20} {2}" -f $state, $k, $roots[$k])
}
Write-Host "  Download URLs + SHA-256 for all three ISOs: fnv_decomp\.github\ci\compilers.sh"
Write-Host "  (the SP1 ISO also provides the Windows SDK headers/libs the other two reuse)."

Write-Host "`nNext:" -ForegroundColor Cyan
Write-Host "  1. Follow docs\rebuild.md, section 3: pin the decomp, get the compilers (tools\get_compilers.ps1),"
Write-Host "     capture your plain executable (tools\dump_image.py: the installed Steam FalloutNV.exe is encrypted"
Write-Host "     and fails the decomp's image check), then build, link and run."
Write-Host "  2. Read docs\findings.md and docs\plan.md for what the project found."
Write-Host "  3. Open this folder in Claude Code; CLAUDE.md carries the context."
