# tools/ghidra: the project's own Ghidra analysis of the original

Plan A1.3 uses Ghidra for one job. `tools/out_of_scope.py` explains every byte of the original `.text` that no unit of
the recipe compiles. Library code, import thunks, NVAPI, DirectInput, EH and initialisers are found from bytes,
relocations and tables. Whatever is still unexplained is cut at Ghidra's function entries and described by what
Ghidra made of it (a Function ID name, how many bytes it disassembled as code). These scripts make that analysis and
export it as `tools/out/ghidra_functions*.json`.

The link never reads the Ghidra export. It reads `tools/out/out_of_scope.json`, which `out_of_scope.py` writes from
`tools/out/ghidra_functions.json`. Since 2026-11-04 that is the export of the analysis described here; the A1.3
export, made without the Microsoft analyzers, is kept as `tools/out/ghidra_functions_a13.json`.
`docs/ghidra_reanalysis.md` says what the switch changed: three items of the inventory, re-cut into eight adjustor
thunks.

| file | what it does |
|---|---|
| `analyze_image.ps1` | the procedure: two headless runs (import, then analysis and export), or a read-only re-export |
| `ConfigureAnalysis.java` | pre-script: sets the compiler to Visual Studio (not with the argument `legacy`) and switches "Decompiler Parameter ID" off |
| `ExportFunctions.java` | post-script: every function, every non-function label in executable memory, the blocks and a coverage map of code, data and undefined bytes, plus the compiler and whether the program was analysed. Layout and names only, no bytes |
| `diff_analyses.py` | two exports side by side, and the two inventories `out_of_scope.py` makes from them: functions added, removed, resized, split, merged; items re-cut; the link's code islands those touch (`docs/ghidra_reanalysis.md`) |

## Running it

```
powershell -ExecutionPolicy Bypass -File tools\ghidra\analyze_image.ps1 -MaxCpu 8 -HeapSize 8G
```

With no project at `C:\fnv-toolchain\ghidra_v2` it imports and analyses the plain image (about 20 minutes on 8 cores)
and writes `tools\out\ghidra_functions.json`, the file `tools/out_of_scope.py` reads. With the project there it only
re-exports it, read-only (a minute).
Ghidra 12.1.4 and JDK 21 come from `tools\ghidra_env.ps1` (written by `tools\get_ghidra.ps1`; a git worktree needs
its own copy, the file is per machine and not tracked).

| flag | effect |
|---|---|
| (none) | two runs into `C:\fnv-toolchain\ghidra_v2`, export `tools\out\ghidra_functions.json` (the inventory's input) |
| `-Reanalyze` | import and analyse again (`-overwrite`), even if the project exists |
| `-Legacy` | the A1.3 procedure, for comparison: one run, the compiler as Ghidra detects it, into `C:\fnv-toolchain\ghidra_legacy`, export `tools\out\ghidra_functions_legacy.json` |
| `-ProjectDir`, `-Out`, `-Image` | other places; `-MaxCpu`, `-HeapSize`, `-TimeoutSeconds` for the analysis |

The export goes to `<Out>.partial` first. It replaces `<Out>` only if the program was analysed and, outside `-Legacy`,
its compiler is Visual Studio. A second run that was interrupted leaves an imported, unanalysed program in the
project, and a later re-export of it would otherwise look like an analysis.

Two folders are records and the script refuses to open them: `C:\fnv-toolchain\ghidra` (the A1.3 analysis, the source
of `tools\out\ghidra_functions_a13.json`, which was `ghidra_functions.json` until the switch) and
`C:\fnv-toolchain\ghidra_relink` (the static check's analyses,
`tools/image_diff/ghidra_run.py`). Even a read-only open may write to a project's folder (Ghidra locks a project
while it has it open), so these are never opened at all. To re-export one, copy `fnv.gpr` and `fnv.rep` elsewhere and
pass that folder as `-ProjectDir`.

## Why the compiler is set, and why that takes two runs

**What Ghidra decides from the header.** A PE built by Microsoft's linker carries a *Rich header*, a block between
the DOS stub and the PE header that lists the compiler and linker builds that made each object. Ghidra's PE loader
reads it, and the DOS stub's text, to record the program's compiler as Visual Studio. The plain image is the game as
Steam's wrapper (SteamStub) left it once decrypted: its header has `VLV` where the DOS stub's text was and no Rich
header, so Ghidra records the compiler as `unknown`.

**What that costs.** Three analyzers only run on Visual Studio output, because what they parse is Microsoft's own
format:

- *Windows x86 PE RTTI Analyzer*: run-time type information, the records `dynamic_cast` and `typeid` use. Each
  vftable is preceded by a pointer to a complete object locator, which names a type descriptor (the decorated class
  name) and a class hierarchy. The analyzer labels 3,269 vftables of the original, with their locators, descriptors
  and hierarchies.
- *Windows x86 PE Exception Handling*: the C++ EH tables. Each function with a `try` or with destructors to run
  during unwinding registers a handler stub that loads a `FuncInfo`. Its unwind map and try map point at the
  compiler-made *funclets*: unwind actions and catch blocks. The analyzer makes each funclet a function (`Unwind@...`,
  `Catch@...`, 12,491 of them).
- *Windows x86 Thread Environment Block (TEB) Analyzer*: models `fs:` as a block (`tdb` at 0xffdff000), so
  thread-local accesses become references.

The A1.3 analysis ran without them: 0 vftables and 2 exception funclets.

**Why one run is not enough.** Headless Ghidra builds its list of analyzers when it sets the analysis up, asking each
analyzer whether it can analyse the program, and it does that before the run's pre-scripts. A pre-script that sets
the compiler in the same run changes the program but not the list, and the Microsoft analyzers stay out. So run 1
imports with `-noanalysis`, the pre-script sets the compiler, and the program is saved. Run 2 opens the saved
program, whose compiler is now Visual Studio, and analyses it with the full list. The static-check worker W3 found
this (`docs/image_diff/ghidra.md`, `tools/image_diff/ghidra_run.py`).

"Decompiler Parameter ID" is off in both modes. It decompiles every function to recover parameter types: hours on
79,000 functions, and nothing A1.3 reads.

## Checking a run

- `headless.log` in the project folder ends with the analysis table, and it lists the three Microsoft analyzers above.
  The two-run analysis of the plain image runs 35 analyzers in about 1,150 s on 8 cores. The table of
  `C:\fnv-toolchain\ghidra_relink\analyze_original.log` is the reference.
- The export starts with `"compiler":"visualstudio:unknown"` and `"analyzed":true` (`analyze_image.ps1` checks both).
- Counts: 79,112 functions, 12,489 of them named `Unwind@`, `Catch@` or `Catch_All@`; 3,269 vftables. The analysis of
  2026-11-04 (`C:\fnv-toolchain\ghidra_v2`) and W3's (`C:\fnv-toolchain\ghidra_relink\export\original\`) are
  identical file for file (`docs/ghidra_reanalysis.md`).
