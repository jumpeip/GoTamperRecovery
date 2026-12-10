#!/bin/bash
# Build the garble test matrix: 4 programs x 4 targets x 4 garble modes = 64 binaries.
# Needs garble v0.18.0 and Go 1.27 on PATH (garble v0.18 supports only Go 1.27).
# usage: test/garble/build.sh <outdir>
# Garbled output can trip antivirus heuristics; build into a folder your AV excludes.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:?usage: build.sh <outdir>}"
mkdir -p "$out"; out="$(cd "$out" && pwd)"
export CGO_ENABLED=0
fail=0
for t in windows/amd64 windows/386 linux/amd64 linux/arm64; do
  os=${t%/*}; ar=${t#*/}; ext=; [ "$os" = windows ] && ext=.exe
  for p in httpfetch cryptotool workers jsonstore; do
    for m in default tiny literals literals-tiny; do
      case $m in default) fl=();; tiny) fl=(-tiny);; literals) fl=(-literals);; literals-tiny) fl=(-literals -tiny);; esac
      # build to a neutral name: garble misreads an -o path ending in "-tiny" (no extension) as a flag
      if (cd "$here/src/$p" && GOOS=$os GOARCH=$ar garble "${fl[@]}" -seed=random build -trimpath -o "$out/tmp.bin" . >/dev/null); then
        mv "$out/tmp.bin" "$out/${p}_${os}_${ar}_${m}$ext"
      else
        echo "FAIL ${p}_${os}_${ar}_${m}"; fail=$((fail+1))
      fi
    done
  done
done
echo "built $(ls "$out" | wc -l) binaries, $fail failed"
