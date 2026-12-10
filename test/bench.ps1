# Ghidra benchmark: plain Ghidra on the original, plain Ghidra on the tampered copy, and the
# tampered copy with Go Tamper Recovery (+ GoTamperFixProgram). Scores land in test\work\bench.txt
# usage: powershell -Command "& test\bench.ps1 [-Extra a.exe,b.exe]"   (more Go binaries to include;
#        -File does not split comma lists into arrays)
# needs GHIDRA_INSTALL_DIR and the hello builds in test\bins (see README)
param([string[]]$Extra = @())
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root 'test\work'; $tdir = Join-Path $work 'tampered'
New-Item -ItemType Directory -Force $tdir | Out-Null
$set = @(
  @('h122w64', "$root\test\bins\hello_go1.22.12_win_amd64.exe"),
  @('h126w64', "$root\test\bins\hello_go1.26.11_win_amd64.exe"),
  @('h127w32', "$root\test\bins\hello_go1.27.4_win_386.exe"),
  @('h127lin', "$root\test\bins\hello_go1.27.4_linux_amd64")
)
foreach ($e in $Extra) {
  $set += ,@([IO.Path]::GetFileNameWithoutExtension($e), (Resolve-Path $e).Path)
}
$out = Join-Path $work 'bench.txt'; Remove-Item $out -ErrorAction SilentlyContinue
foreach ($s in $set) {
  $tag, $exe = $s
  $t = Join-Path $tdir ($tag + [IO.Path]::GetExtension($exe))
  python "$root\tools\gotamper.py" tamper $exe $t --hard
  & "$root\test\run_test.ps1" -Exe $exe -Tag "$tag.orig" -Off | Out-Null
  & "$root\test\run_test.ps1" -Exe $t -Tag "$tag.tampered" -Off | Out-Null
  & "$root\test\run_test.ps1" -Exe $t -Tag "$tag.plugin" -Fix | Out-Null
  foreach ($k in 'orig', 'tampered', 'plugin') {
    python "$root\test\score.py" (Join-Path $work "$tag.$k.funcs.txt") $exe | Tee-Object -Append $out
  }
}
