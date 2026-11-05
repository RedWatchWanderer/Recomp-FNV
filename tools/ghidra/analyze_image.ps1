# Import the plain FalloutNV.exe into a Ghidra project outside the repo, auto-analyse it once, and export every
# function and the code/data coverage of .text to a JSON file (tools/out/ghidra_functions*.json, read by
# tools/out_of_scope.py). tools/ghidra/README.md explains the procedure, docs/ghidra_reanalysis.md what it changed.
#
# Two headless runs (the default since 2026-11-04):
#   1. import, no analysis, with ConfigureAnalysis.java: the compiler is set to Visual Studio and "Decompiler Parameter
#      ID" is switched off;
#   2. analyse the saved program, then export (ExportFunctions.java).
# Why two: Ghidra runs its Microsoft analyzers (Windows x86 PE RTTI Analyzer, PE Exception Handling, Thread Environment
# Block) only on a program whose compiler is Visual Studio, and it recognises Visual Studio output by the Rich header
# and the Microsoft DOS stub. The plain image keeps the Steam wrapper's header ("VLV" where the DOS stub's text was, no
# Rich header), so Ghidra records the compiler as "unknown": the A1.3 analysis (project C:\fnv-toolchain\ghidra\fnv)
# found 0 vftables and 2 exception funclets where these analyzers find 3,269 and 12,491. And headless Ghidra asks
# every analyzer whether it can analyse the program when it sets up the analysis, before the pre-scripts of that run,
# so the compiler must be set in a run of its own that saves the program before the run that analyses.
#
# -Legacy keeps the A1.3 procedure for comparison: one run, the compiler as Ghidra detects it. The two-run procedure
# is the analysis the link's inventory uses: it writes C:\fnv-toolchain\ghidra_v2 and tools\out\ghidra_functions.json,
# the file tools\out_of_scope.py reads, whose out_of_scope.json the link reads. -Legacy writes
# C:\fnv-toolchain\ghidra_legacy and tools\out\ghidra_functions_legacy.json, which no tool reads by default.
# The A1.3 project (C:\fnv-toolchain\ghidra) and the static check's projects (C:\fnv-toolchain\ghidra_relink) are
# records: this script refuses to open them (copy
# a project elsewhere to re-export it). A project that exists is only re-exported (-noanalysis -readOnly: the program
# is not saved); -Reanalyze imports and analyses again (-overwrite). The export goes to <Out>.partial first and
# replaces <Out> only if the program was analysed (an interrupted run 2 leaves an imported, unanalysed program) and,
# outside -Legacy, its compiler is Visual Studio.
#
# A first analysis takes about 20 minutes for 12 MB of x86 code (8-12 cores, 8-12 GB of heap).
#
# usage: powershell -ExecutionPolicy Bypass -File tools\ghidra\analyze_image.ps1 [-Image <exe>] [-ProjectDir <dir>] [-Out <json>]
#        [-Legacy] [-Reanalyze] [-MaxCpu 12] [-TimeoutSeconds 7200] [-HeapSize 12G]
param(
    [string]$Image = $(if ($env:FNV_TOOLCHAIN) { $env:FNV_TOOLCHAIN } else { 'C:\fnv-toolchain' }) + '\image\FalloutNV_1.4.0.525_plain.exe',
    [string]$ProjectDir = '',
    [string]$ProjectName = 'fnv',
    [string]$Out = '',
    [switch]$Legacy,
    [switch]$Reanalyze,
    [int]$MaxCpu = 12,
    [int]$TimeoutSeconds = 7200,
    [string]$HeapSize = '12G'
)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$toolchain = if ($env:FNV_TOOLCHAIN) { $env:FNV_TOOLCHAIN } else { 'C:\fnv-toolchain' }
if (-not $ProjectDir) { $ProjectDir = if ($Legacy) { "$toolchain\ghidra_legacy" } else { "$toolchain\ghidra_v2" } }
if (-not $Out) {
    $Out = Join-Path $root ('tools\out\' + $(if ($Legacy) { 'ghidra_functions_legacy.json' } else { 'ghidra_functions.json' }))
}
$records = @{
    'C:\fnv-toolchain\ghidra' = 'the A1.3 analysis (tools\out\ghidra_functions_a13.json came from it)'
    'C:\fnv-toolchain\ghidra_relink' = "the static check's analyses (tools\image_diff\ghidra_run.py)"
}
$full = [IO.Path]::GetFullPath($ProjectDir).TrimEnd('\')
foreach ($r in $records.Keys) {
    if ($full -ieq $r) {
        throw "$full holds $($records[$r]), a record this script never opens; copy $ProjectName.gpr and $ProjectName.rep elsewhere and pass that folder as -ProjectDir"
    }
}
if (-not (Test-Path $Image)) { throw "image not found: $Image (make it with tools\dump_image.py; keep it outside every repo)" }
$envFile = Join-Path $root 'tools\ghidra_env.ps1'
if (-not (Test-Path $envFile)) {
    throw "no $envFile (it names Ghidra and its JDK): install them with tools\get_ghidra.ps1, which writes it, or write its three lines yourself (docs/rebuild.md, section 2)"
}
. $envFile
$headless = Join-Path $env:GHIDRA_HOME 'support\analyzeHeadless.bat'
if (-not (Test-Path $headless)) { throw "no analyzeHeadless.bat under GHIDRA_HOME=$env:GHIDRA_HOME; run tools\get_ghidra.ps1" }
$env:GHIDRA_HEADLESS_MAXMEM = $HeapSize
New-Item -ItemType Directory -Force $ProjectDir | Out-Null
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
$log = Join-Path $ProjectDir 'headless.log'
$scriptLog = Join-Path $ProjectDir 'script.log'
$imported = Test-Path (Join-Path $ProjectDir "$ProjectName.gpr")
$name = [IO.Path]::GetFileName($Image)
$partial = "$Out.partial"
if (Test-Path $partial) { Remove-Item $partial }
$logs = @('-log', $log, '-scriptlog', $scriptLog)
$export = @('-scriptPath', $PSScriptRoot, '-postScript', 'ExportFunctions.java', $partial)

function Invoke-Headless([string]$what, [string[]]$arguments) {
    Write-Host $what
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & $headless @arguments
    $code = $LASTEXITCODE
    Write-Host ("analyzeHeadless exit {0} after {1:n0} s; log {2}" -f $code, $sw.Elapsed.TotalSeconds, $log)
    if ($code -ne 0) { exit $code }
}

if ($imported -and -not $Reanalyze) {
    Invoke-Headless "Project exists; re-exporting $name read-only (no new analysis; -Reanalyze redoes it)..." `
        (@($ProjectDir, $ProjectName, '-process', $name, '-noanalysis', '-readOnly') + $export + $logs)
} elseif ($Legacy) {
    Invoke-Headless "Legacy (A1.3): importing and analysing $Image into $ProjectDir\$ProjectName in one run, the compiler as Ghidra detects it..." `
        (@($ProjectDir, $ProjectName, '-import', $Image, '-overwrite', '-scriptPath', $PSScriptRoot,
           '-preScript', 'ConfigureAnalysis.java', 'legacy', '-analysisTimeoutPerFile', $TimeoutSeconds,
           '-max-cpu', $MaxCpu) + $export + $logs)
} else {
    Invoke-Headless "Run 1 of 2: importing $Image into $ProjectDir\$ProjectName, compiler set to Visual Studio, no analysis..." `
        (@($ProjectDir, $ProjectName, '-import', $Image, '-overwrite', '-noanalysis', '-scriptPath', $PSScriptRoot,
           '-preScript', 'ConfigureAnalysis.java') + $logs)
    Invoke-Headless "Run 2 of 2: analysing (heap $HeapSize, $MaxCpu cores, timeout ${TimeoutSeconds}s) and exporting..." `
        (@($ProjectDir, $ProjectName, '-process', $name, '-scriptPath', $PSScriptRoot, '-preScript',
           'ConfigureAnalysis.java', '-analysisTimeoutPerFile', $TimeoutSeconds, '-max-cpu', $MaxCpu) + $export + $logs)
}
if (-not (Test-Path $partial)) { Write-Warning "no export at $partial; see $scriptLog"; exit 1 }
# ExportFunctions.java writes the program's header fields first: read those, not the whole file.
$reader = New-Object IO.StreamReader($partial)
try { $buf = New-Object char[] 4096; $n = $reader.Read($buf, 0, $buf.Length); $head = [string]::new($buf, 0, $n) }
finally { $reader.Close() }
$compiler = if ($head -match '"compiler":"([^"]*)"') { $Matches[1] } else { '?' }
if ($head -notmatch '"analyzed":true') {
    throw "$name in $ProjectDir was never analysed (an interrupted run 2 leaves the imported program): pass -Reanalyze; $Out is unchanged"
}
if (-not $Legacy -and $compiler -notlike 'visualstudio*') {
    throw "$name in $ProjectDir has the compiler '$compiler', so the Microsoft analyzers did not run: pass -Reanalyze; $Out is unchanged"
}
Move-Item -Force $partial $Out
Write-Host ("wrote {0} ({1:n0} bytes); compiler {2}, analysed" -f $Out, (Get-Item $Out).Length, $compiler)
exit 0
