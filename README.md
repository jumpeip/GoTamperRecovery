# GoTamperRecovery

Ghidra 12.2 extension that recovers Go runtime metadata after a protector has tampered with it,
so stripped, protected Go binaries get function names, types and full Ghidra Go analysis again.

## The problem

Ghidra (and most Go tooling) finds a Go binary's metadata through a chain of signatures:

| What tools look for | What protectors do to it |
|---|---|
| `\xff Go buildinf:` at the start of `.data` / `.go.buildinfo`, `\xff Go build ID:` in `.text` | wipe them, so the loader doesn't mark the program as Go (compiler spec `golang`) |
| pclntab magic `0xFFFFFFF1` (or `F0`/`FA`), pads, `minLC`, `ptrSize` | zero the pcHeader, so the pclntab search fails |
| `moduledata.pcHeader` pointing at that header | clear it, so the moduledata search fails |
| ELF section names `.gopclntab`, `.go.buildinfo`, `.note.go.buildid` | rename them |
| `go1.x.y` version strings | wipe them, so the struct layouts can't be chosen |

None of these are needed at run time once the protector has patched the runtime's own check
(`moduledataverify1`). The tables the runtime does use (funcnametab, cutab, filetab, pctab,
pclntable, ftab, text bounds, textsectmap, types) can't be touched without breaking the program.
This extension finds the metadata through those tables.

## How it works

1. **Finding moduledata by structure.** It scans every initialized, non-executable block for a
   record whose six slices are well formed (`len <= cap`, mapped, back to back in pclntab order,
   `ftab == pclntable`), whose `text <= minpc < maxpc <= etext`, and whose textsectmap starts at
   offset 0 with `baseaddr == text`. Word 0 (the pcHeader pointer) is not trusted.
2. **Choosing a layout.** The fields after `enoptrbss` differ between releases. There are five
   layout families: 1.16-17, 1.18-19, 1.20-25, 1.26 and 1.27+ (`typedesclen`/`itaboffset`, no
   typelinks). Each family is checked against its own invariants.
3. **Recovering the version.** It tries, in order: intact buildinfo, `go1.N[.M]` strings that fit
   the layout family, and then runtime functions that first appeared in a given release
   (`runtime.wbZero` 1.21, `runtime.rand` 1.22, `runtime.itabInit` 1.23,
   `runtime.buildGCMask` 1.24, `runtime.getCPUCount` 1.25, `runtime.scanSpan` 1.26,
   `runtime.mutexevent` 1.27). You can also set the version yourself.
4. **Rebuilding the pcHeader** exactly as the linker writes it: magic, `minLC`, `ptrSize`,
   `nfunc = len(ftab)-1`, `nfiles` (distinct cutab entries), `textStart` (0 from 1.26 on) and the
   five table offsets. On all 79 test binaries the result was byte-identical to the original
   header. If the header was wiped completely, its start can't be told apart from the alignment
   padding, so it is rebuilt at `funcnametab - sizeof(pcHeader)`. That is consistent, and it only
   covers header and padding bytes.
5. **Fixing the rest:** the moduledata.pcHeader pointer, the buildinfo header (just the magic if
   the version string survived, otherwise a minimal record with the recovered version, and only
   when the area clearly is a wiped buildinfo record), and renamed ELF section blocks. A
   buildinfo version that the moduledata layout rules out (a planted decoy) is ignored, and
   replaced in buildinfo with the recovered one so Ghidra's Go analyzers don't pick it up.
6. **Encrypted `_func.entryOff`.** Every `_func` record repeats its function's entry offset from
   ftab, and only the ftab copy is needed at run time. garble stores the `_func` copy as
   `entryOff ^ (nameOff * key)` and patches `runtime.funcInfo.entry()` to decrypt it. Any
   `_func.entryOff` that disagrees with ftab is restored from ftab, and the key is worked out
   from the data (and reported) when one key explains every changed value.

## Contents

| Piece | What it does |
|---|---|
| **Go Tamper Recovery** analyzer | Runs in auto-analysis before Ghidra's "Golang Symbols". It repairs the metadata in memory and bookmarks each repaired spot with its original bytes. It creates and names every pclntab function, labels `runtime.firstmoduledata`, `runtime.pclntab` and `go:buildinfo`, adds `type:NAME` labels (typelinks) and `go:itab.T,I` labels (itablinks), and writes a report to Program Information. It is enabled by default when `runtime.goexit` is in the binary. |
| `GoTamperFixProgram.java` (Analysis > Go Tamper Recovery) | Repairs the metadata, switches the compiler spec to `golang`, and runs Ghidra's **Golang Symbols / Golang Strings** analyzers on the repaired program: Go calling conventions, function signatures from the API snapshots, RTTI types, closures and strings. |
| `GoTamperExportRepaired.java` | Writes a repaired copy of the original file. You can re-import that copy normally, or use it with other Go tools (redress, GoReSym, `go version -m`). |
| `tools/gotamper.py` | The same logic as a standalone CLI (`scan`, `funcs`, `repair`, `tamper`). `tamper` simulates a protector to build test sets. |

Analyzer options: *Repair metadata in memory*, *Name functions from pclntab*, *Replace other
analysis names* (user and imported names are never replaced), *Label types and itabs*, *Go
version override*.

## Typical use

1. Import the protected binary and auto-analyze. The analyzer names everything from pclntab
   and repairs the metadata in memory.
2. If the loader didn't recognise the program as Go (its report says so), run
   **Analysis > Go Tamper Recovery > Repair and switch to Go** to get Ghidra's full Go analysis on top.

Headless:

```
analyzeHeadless <proj> <name> -import sample.exe -postScript GoTamperFixProgram.java
analyzeHeadless <proj> <name> -import sample.exe -noanalysis -postScript GoTamperExportRepaired.java out:/path/to/sample.fixed.exe
```

CLI without Ghidra:

```
python tools/gotamper.py scan sample.exe
python tools/gotamper.py repair sample.exe sample.fixed.exe
python tools/gotamper.py funcs sample.exe names.txt
python tools/gotamper.py tamper sample.exe sample.tampered.exe --profile decoy
```

Tamper profiles (`--profile`, for building test sets):

| Profile | What it does |
|---|---|
| `zero` (default) | zeroes the pcHeader, moduledata.pcHeader, buildinfo header and build ID magic; renames ELF Go sections |
| `hard` (`--hard`) | `zero`, plus the inline buildinfo version and every `go1.x` string |
| `random` | fills the pcHeader, moduledata.pcHeader, buildinfo header and build ID with random bytes |
| `magic` | replaces only the 4-byte pclntab magic with a random value (garble-style) |
| `ptr` | zeroes only moduledata.pcHeader |
| `header` | zeroes only the pcHeader |
| `poison` | keeps a valid magic but corrupts nfunc, nfiles and the five table offsets |
| `decoy` | `hard`, then plants a valid buildinfo naming a release from another layout family |
| `entryoff` | encrypts every `_func.entryOff` as `entryOff ^ (nameOff * key)` (garble's scheme) |
| `garble` | `magic` + `entryoff`: what garble v0.18 does to the pclntab, minus removing names |

## Build / install

```
gradle -PGHIDRA_INSTALL_DIR=<path to ghidra_12.2_PUBLIC>
```

Then in Ghidra: File > Install Extensions > `+` > `dist\ghidra_12.2_PUBLIC_*_GoTamperRecovery.zip`,
and restart Ghidra.

## Testing

Test binaries are not in the repository. Build the hello-world program in `test/hello` into
`test/bins` with Go's toolchain switching, for example:

```
cd test/hello
GOTOOLCHAIN=go1.22.12 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o ../bins/hello_go1.22.12_win_amd64.exe
```

Name them `hello_go1.N.M_<os>_<arch>[.exe]`. The benchmark uses 1.22.12, 1.26.11 and 1.27.4.

* `python test/corpus_test.py` runs every binary through tamper (normal and `--hard`), recovery
  and repair: the `test/bins` builds, plus an optional corpus of release binaries pointed to by
  `GO_CORPUS` (the script header describes its format). Each binary must match the untampered
  function list (and the truth files), the recovered version, a consistent header, and parsable
  buildinfo. During development this passed 79/79 over Go 1.20-1.27 release binaries (gh,
  restic, lazygit, httpx, ...; PE amd64/386 and ELF amd64) and hello builds for 1.22-1.27.
* `test/bench.ps1` runs headless Ghidra in a throwaway profile. For each binary it compares plain
  Ghidra on the original file, plain Ghidra on the tampered copy, and the tampered copy with the
  extension. It scores the function names against the original pclntab. Add more binaries with
  `powershell -Command "& test\bench.ps1 -Extra a.exe,b.exe"` (with `-File` PowerShell passes the
  list as one string). Needs `GHIDRA_INSTALL_DIR`.

Benchmark results (% of pclntab functions named; tampered copies made with `gotamper.py tamper --hard`):

| Binary | Ghidra, original | Ghidra, tampered | Tampered + extension |
|---|---|---|---|
| Go 1.20 fzf (PE amd64) | 99.9 | 0 | 99.9 |
| Go 1.22 hello (PE amd64) | 99.8 | 0 | 99.9 |
| Go 1.26 hello (PE amd64) | 98.7 | 0 | 98.7 |
| Go 1.27 hello (PE 386) | 0 (12.2 has no 1.27 support) | 0 | 99.0 |
| Go 1.27 hello (ELF amd64) | 0 (12.2 has no 1.27 support) | 0 | 99.0 |
| Go 1.25 age (PE amd64, keeps COFF symbols) | 97.8 | 97.7 | 97.8 |

* `python test/profile_test.py [bin ...]` runs every tamper profile through recovery and repair
  (180/180 over the hello builds, 40/40 over four release binaries).
* `test/profile_bench.ps1` does the same in headless Ghidra. On Go 1.22 (PE amd64) and Go 1.27
  (ELF amd64) hello builds the extension named 99.0-99.9% of functions for every profile up to
  `decoy`. Plain Ghidra 12.2 named none; on the 1.22 build it aborted with a `StackOverflowError`
  in `GoTypeManager` for `magic`, `ptr`, `header`, `poison` and `decoy`.
* `entryoff` and `garble` on Go 1.22 and 1.26 hello builds (PE amd64): the extension repaired every
  function's `_func.entryOff` and found the key, naming 98.6-99.8%. Plain Ghidra 12.2 aborted the
  same way on `garble` (because of the magic). Encrypted `entryOff` on its own does not hurt
  Ghidra 12.2's naming: it takes addresses from ftab. The repair matters for tools that read
  `_func`, and for the exported repaired file.

### Real garble builds

`test/garble` holds four small test programs (`httpfetch`, `cryptotool`, `workers`, `jsonstore`)
and the scripts used to test against real garble builds. `build.sh` uses the `garble` and `go` on
`PATH`; garble refuses to run unless it was built with the same Go version, so install one garble
per Go version (`GOBIN=<dir> go install mvdan.cc/garble@<version>` with that Go toolchain):

```
test/garble/build.sh <outdir>                 # 4 programs x 4 targets x 4 modes = 64 binaries
python test/garble/check.py <outdir> <repdir> # scan + repair each one with tools/gotamper.py
```

The targets are windows/amd64, windows/386, linux/amd64 and linux/arm64. The modes are default,
`-tiny`, `-literals` and `-literals -tiny`, all with `-seed=random`, so each binary has its own
pclntab magic and `entryOff` key. Garbled binaries can trip antivirus heuristics, so build into
a folder your antivirus excludes. `check.py` found moduledata, the version, the magic and the
`entryOff` key in all 64, and repaired all 64.

Headless Ghidra 12.2 on eight of them (% of pclntab functions named). `-tiny` deletes the names
of many functions from the binary, so the last column counts only functions that still have one:

| Sample | Plain Ghidra | With extension | Of named functions |
|---|---|---|---|
| httpfetch PE amd64, default | 0 | 98.1 | 98.1 |
| httpfetch PE amd64, `-tiny` | 0 | 58.4 | 99.0 |
| httpfetch PE amd64, `-literals` | 0 | 99.3 | 99.3 |
| httpfetch PE amd64, `-literals -tiny` | 0 | 22.4 | 99.0 |
| cryptotool PE 386, default | 0 | 99.0 | 99.0 |
| workers ELF amd64, `-literals` | 0 | 99.5 | 99.5 |
| jsonstore ELF arm64, `-tiny` | 0 | 67.3 | 99.1 |
| jsonstore PE amd64, `-literals -tiny` | 0 | 28.9 | 98.7 |

Plain Ghidra 12.2 finds 49-97% of the functions but names none: it has no Go 1.27 support, and
it rejects the random magic. The extension still can't give back the names garble removed, or
the obfuscated names garble writes in their place.

Older garble releases use the same three linker patches (random magic, unexported names removed,
`entryOff ^ (nameOff * key)`) back to v0.13.0. The same 64-binary set was built with each of:

| garble | Go | `check.py` | Version found |
|---|---|---|---|
| v0.13.0 | 1.22.12 | 64/64 | 64/64 |
| v0.13.0 | 1.23.12 | 64/64 | 64/64 |
| v0.14.2 | 1.24.13 | 64/64 | 64/64 |
| v0.15.0 | 1.25.14 | 64/64 | 64/64 |
| v0.17.0 | 1.26.11 | 64/64 | 64/64 |
| v0.18.0 | 1.27.4 | 64/64 | 64/64 |

Headless Ghidra 12.2, which does support Go 1.22-1.26, on two of each (% of pclntab functions
named; for `-tiny` also % of the functions that still have a name):

| garble / Go | httpfetch PE amd64, default: plain / extension | workers ELF amd64, `-tiny`: plain / extension / of named |
|---|---|---|
| v0.13.0 / 1.22 | 0 / 99.7 | 0 / 12.1 / 99.5 |
| v0.13.0 / 1.23 | 0 / 98.8 | 0 / 12.5 / 97.8 |
| v0.14.2 / 1.24 | 0 / 98.1 | 0 / 12.4 / 97.4 |
| v0.15.0 / 1.25 | 0 / 98.1 | 0 / 12.7 / 97.6 |
| v0.17.0 / 1.26 | 0 / 97.9 | 0 / 11.9 / 97.5 |

Old garble's `-tiny` keeps only about one name in eight. It also removes `runtime.goexit` and
the unexported runtime names the version check relied on. Before v1.1.2 the analyzer did not
switch itself on for those builds, and Go 1.22-1.25 `-tiny` builds were read as Go 1.20. The
analyzer now also looks for the buildinfo magic, and the version check also uses exported
runtime names that `-tiny` keeps (checked against all 448 test binaries). Ghidra's own Golang
Symbols analyzer still stops with "Name is null or empty" on `-tiny` builds (a method with no
name); the extension names the functions before it runs.

## Limits

* Only little-endian, 32/64-bit binaries. Tested on x86, x86-64 and arm64 (garble builds);
  32-bit ARM is implemented (`minLC` 4) but untested.
* The Go 1.16-1.19 layouts come from the runtime sources but have not been tested (no binaries
  for them in the corpus).
* Names come from the binary's funcnametab. A protector that renames symbols there (garble)
  still leaves you with its names. This extension undoes header/pointer tampering, not name
  obfuscation.
* The file export doesn't undo ELF section renames. The in-memory path renames the Ghidra
  blocks instead, and the Python `repair` command fixes the section names when the lengths match.
* Only the first module is handled (no plugins / shared Go libraries).

## License

Apache License 2.0, see [LICENSE](LICENSE).
