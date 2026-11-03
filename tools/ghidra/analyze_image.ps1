# Import the plain FalloutNV.exe into a Ghidra project outside the repo, auto-analyse it once, and export every
# function and the code/data coverage of .text to tools/out/ghidra_functions.json (read by tools/out_of_scope.py).
#
# The first run imports and analyses (20-40 minutes for 12 MB of x86 code; the project is kept under
# C:\fnv-toolchain\ghidra so later runs only re-export). -Reanalyze re-imports from scratch (-overwrite).
#
# usage: powershell -File tools\ghidra\analyze_image.ps1 [-Image <exe>] [-ProjectDir C:\fnv-toolchain\ghidra]
#        [-Out tools\out\ghidra_functions.json] [-Reanalyze] [-MaxCpu 12] [-TimeoutSeconds 7200]
param(
    [string]$Image = 'C:\fnv-toolchain\image\FalloutNV_1.4.0.525_plain.exe',
    [string]$ProjectDir = 'C:\fnv-toolchain\ghidra',
    [string]$ProjectName = 'fnv',
    [string]$Out = '',
    [switch]$Reanalyze,
    [int]$MaxCpu = 12,
    [int]$TimeoutSeconds = 7200,
    [string]$HeapSize = '12G'
)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
if (-not $Out) { $Out = Join-Path $root 'tools\out\ghidra_functions.json' }
if (-not (Test-Path $Image)) { throw "image not found: $Image (make it with tools\dump_image.py; keep it outside every repo)" }
. (Join-Path $root 'tools\ghidra_env.ps1')
$headless = Join-Path $env:GHIDRA_HOME 'support\analyzeHeadless.bat'
if (-not (Test-Path $headless)) { throw "no analyzeHeadless.bat under GHIDRA_HOME=$env:GHIDRA_HOME; run tools\get_ghidra.ps1" }
$env:GHIDRA_HEADLESS_MAXMEM = $HeapSize
New-Item -ItemType Directory -Force $ProjectDir | Out-Null
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
$log = Join-Path $ProjectDir 'headless.log'
$scriptLog = Join-Path $ProjectDir 'script.log'
$imported = Test-Path (Join-Path $ProjectDir "$ProjectName.gpr")
$name = [IO.Path]::GetFileName($Image)

$common = @('-scriptPath', $PSScriptRoot, '-postScript', 'ExportFunctions.java', $Out,
            '-log', $log, '-scriptlog', $scriptLog, '-max-cpu', $MaxCpu)
if (-not $imported -or $Reanalyze) {
    Write-Host "Importing and analysing $Image into $ProjectDir\$ProjectName (heap $HeapSize, $MaxCpu cores, timeout ${TimeoutSeconds}s)..."
    $args = @($ProjectDir, $ProjectName, '-import', $Image, '-overwrite',
              '-preScript', 'ConfigureAnalysis.java', '-analysisTimeoutPerFile', $TimeoutSeconds) + $common
} else {
    Write-Host "Project exists; re-exporting from the analysed program $name (no new analysis; pass -Reanalyze to redo it)..."
    $args = @($ProjectDir, $ProjectName, '-process', $name, '-noanalysis') + $common
}
$sw = [Diagnostics.Stopwatch]::StartNew()
& $headless @args
$code = $LASTEXITCODE
Write-Host ("analyzeHeadless exit {0} after {1:n0} s; log {2}" -f $code, $sw.Elapsed.TotalSeconds, $log)
if (Test-Path $Out) { Write-Host ("wrote {0} ({1:n0} bytes)" -f $Out, (Get-Item $Out).Length) } else { Write-Warning "no output at $Out; see $scriptLog" }
exit $code
