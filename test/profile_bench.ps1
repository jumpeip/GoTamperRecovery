# Headless Ghidra over every tamper profile: plain Ghidra vs. Go Tamper Recovery (+ FixProgram).
# usage: powershell -Command "& test\profile_bench.ps1 [-Bins a.exe,b.exe] [-Profiles p,q] [-NoPlain]"
#        (-File does not split comma lists into arrays)
# Scores land in test\work\profile_bench.txt. Needs GHIDRA_INSTALL_DIR.
param([string[]]$Bins = @(), [string[]]$Profiles = @('random', 'magic', 'ptr', 'header', 'poison', 'decoy'),
      [switch]$NoPlain)
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root 'test\work'; $tdir = Join-Path $work 'tampered'
New-Item -ItemType Directory -Force $tdir | Out-Null
if (-not $Bins) {
  $Bins = @("$root\test\bins\hello_go1.22.12_win_amd64.exe", "$root\test\bins\hello_go1.27.4_linux_amd64")
}
$out = Join-Path $work 'profile_bench.txt'; Remove-Item $out -ErrorAction SilentlyContinue
foreach ($exe in $Bins) {
  $exe = (Resolve-Path $exe).Path
  $name = [IO.Path]::GetFileNameWithoutExtension($exe)
  foreach ($p in $Profiles) {
    $tag = "$name.$p"
    $t = Join-Path $tdir ($tag + [IO.Path]::GetExtension($exe))
    python "$root\tools\gotamper.py" tamper $exe $t --profile $p
    if (-not $NoPlain) {
      & "$root\test\run_test.ps1" -Exe $t -Tag "$tag.plain" -Off | Out-Null
      python "$root\test\score.py" (Join-Path $work "$tag.plain.funcs.txt") $exe | Tee-Object -Append $out
    }
    & "$root\test\run_test.ps1" -Exe $t -Tag "$tag.plugin" -Fix | Out-Null
    python "$root\test\score.py" (Join-Path $work "$tag.plugin.funcs.txt") $exe | Tee-Object -Append $out
    Select-String (Join-Path $work "$tag.plugin.log") -Pattern 'Go go1|repaired|contradicts|replaced|go version|Golang.*version' |
      Select-Object -First 6 | ForEach-Object { '    ' + $_.Line.Trim() } | Tee-Object -Append $out
  }
}
