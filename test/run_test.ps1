# Headless test of the Go Tamper Recovery extension. Installs dist\*.zip into a throwaway Ghidra
# settings dir (APPDATA/LOCALAPPDATA redirected under test\work), so your Ghidra profile is untouched.
# usage: powershell -File test\run_test.ps1 -Exe <file> -Tag <name> [-Fix] [-Off] [-NoNames] [-Fidb <file>]
#        [-Ghidra <dir>]
#   -Fix  also run GoTamperFixProgram.java after analysis (switch to golang + re-analyze)
#   -Off  disable the analyzer (baseline: what plain Ghidra recovers)
#   -NoNames  analyzer on, but it does not name functions from the pclntab
#   -Fidb  make this .fidb the only active Function ID database for the run
# Output: test\work\<Tag>.funcs.txt (+ .log)
param([string]$Exe, [string]$Tag, [switch]$Fix, [switch]$Off, [switch]$NoNames, [string]$Fidb = '',
      [string]$Ghidra = $(if ($env:GHIDRA_INSTALL_DIR) { $env:GHIDRA_INSTALL_DIR } else { throw 'set GHIDRA_INSTALL_DIR or pass -Ghidra' }))
$ErrorActionPreference = 'Continue'
$Exe = (Resolve-Path $Exe).Path
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root 'test\work'
$tmp = Join-Path $work 'tmp'; $proj = Join-Path $work 'proj'
New-Item -ItemType Directory -Force $tmp, $proj | Out-Null
$env:TMP = $tmp; $env:TEMP = $tmp
$env:APPDATA = Join-Path $work 'appdata\Roaming'; $env:LOCALAPPDATA = Join-Path $work 'appdata\Local'
$ext = Join-Path $env:APPDATA "ghidra\$(Split-Path -Leaf $Ghidra)\Extensions"
New-Item -ItemType Directory -Force $ext | Out-Null
if (Test-Path (Join-Path $ext 'GoTamperRecovery')) { Remove-Item -Recurse -Force (Join-Path $ext 'GoTamperRecovery') }
$zip = Get-ChildItem (Join-Path $root 'dist\*.zip') | Sort-Object LastWriteTime | Select-Object -Last 1
Expand-Archive $zip.FullName -DestinationPath $ext -Force
# compiled-script cache can go stale across rebuilds
Remove-Item -Recurse -Force (Join-Path (Split-Path -Parent $ext) 'osgi') -ErrorAction SilentlyContinue
Set-Location $work
$H = Join-Path $Ghidra 'support\analyzeHeadless.bat'
$S = Join-Path $work 'scripts'; New-Item -ItemType Directory -Force $S | Out-Null
Copy-Item (Join-Path $root 'test\scripts\*.java') $S -Force
$dump = Join-Path $work "$Tag.funcs.txt"; $log = Join-Path $work "$Tag.log"
Remove-Item $dump -ErrorAction SilentlyContinue
$pre = @()
if ($Off) { $pre = @('-preScript', 'GoTamperTestOptions.java', 'enabled:false') }
elseif ($NoNames) { $pre = @('-preScript', 'GoTamperTestOptions.java', 'names:false') }
if ($Fidb) { $Fidb = (Resolve-Path $Fidb).Path; $pre += @('-preScript', 'GoTamperTestFid.java', "fidb:$Fidb") }
else { $pre += @('-preScript', 'GoTamperTestFid.java', 'none:true') }
$post = @()
if ($Fix) { $post += @('-postScript', 'GoTamperFixProgram.java') }
$post += @('-postScript', 'GoTamperTestDump.java', "out:$dump")
if ($Fidb) { $post += @('-postScript', 'GoTamperTestFid.java', "fidb:$Fidb", 'remove:true') }
& $H $proj $Tag -import $Exe -overwrite -deleteProject -scriptPath $S @pre @post *>&1 | Out-File -Encoding utf8 $log
Select-String $log -Pattern 'Go Tamper Recovery|GoTamper|Golang|ERROR|Exception' | Select-Object -First 25 | ForEach-Object { $_.Line.Trim() }
