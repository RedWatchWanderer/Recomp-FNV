# The Ghidra analysis of the original, redone with the Microsoft analyzers (A1.3 follow-up)

Plan A1.3 analysed the plain image once with Ghidra (`tools/ghidra/`, project `C:\fnv-toolchain\ghidra\fnv`). That
analysis ran without Ghidra's RTTI, exception-handling and TEB analyzers. This document records the cause, the
corrected procedure, what the corrected analysis ("v2") finds, what it changes in the A1.3 inventory, and what it would
change in the link if it replaced the A1.3 files. Measured 2026-11-04; nothing here was linked or launched.

**In short.**

- The corrected analysis has 79,112 functions where A1.3 had 62,976: 12,489 exception-handling funclets and 3,651
  other functions, almost all virtual functions reached only through vftables. It also has 3,269 vftables with their
  RTTI, where A1.3 had none.
- The A1.3 inventory hardly moves, because it never rested on Ghidra's function discovery. Of 10,634 items, 10,631
  are identical in every field. The runtime placements and their same-bytes choices are among them, and so are the
  EH, initialiser, atexit, thunk and third-party items. Three items that A1.3 took for one unlisted function each are
  runs of 2, 2 and 4 adjustor thunks, 8 items in all.
- Those three items are code islands of the link. Nothing else the link reads changes.
- Recommendation: switch the link to the v2 files after the current link-rules work lands, as one small step: one
  link, one boot and a rerun of the static checks that read the inventory (below). It is not urgent.

## Why the A1.3 analysis was incomplete

Ghidra decides from a PE's header which compiler built it. Microsoft's linker writes a *Rich header* (the list of
compiler and linker builds that made the objects) between the DOS stub and the PE header. Ghidra's PE loader reads it,
and the DOS stub's text, to record the compiler as Visual Studio. The plain image is the game as Steam's wrapper
(SteamStub) left it once decrypted. Its header has `VLV` where the DOS stub's text was and no Rich header, so Ghidra
recorded the compiler as `unknown`. Three analyzers parse Microsoft's own formats and run only on Visual Studio output,
so all three were skipped:

- **Windows x86 PE RTTI Analyzer**: the run-time type information `dynamic_cast` and `typeid` use. Slot -1 of a
  vftable points at a complete object locator, which names a type descriptor (the decorated class name) and a class
  hierarchy. The analyzer labels the vftables, and Ghidra then makes a function at every slot.
- **Windows x86 PE Exception Handling**: the C++ EH tables. A function with a `try`, or with objects to destroy
  during unwinding, registers a handler stub that loads its `FuncInfo`. The FuncInfo's unwind map and try map point at
  compiler-made *funclets*: the unwind actions and the catch blocks. The analyzer makes each funclet a function
  (`Unwind@<address>`, `Catch@`, `Catch_All@`).
- **Windows x86 Thread Environment Block (TEB) Analyzer**: models `fs:` so that thread-local accesses become
  references.

The static-check worker W3 found this when its analysis of the relink (which has link.exe's header) ran these
analyzers and its analysis of the original did not (`docs/image_diff/ghidra.md`).

## The procedure (now the default of `tools/ghidra/analyze_image.ps1`)

Setting the compiler takes two headless runs. Headless Ghidra builds its list of analyzers when it sets the analysis
up, asking each analyzer whether it can analyse the program, and it does that before the run's pre-scripts. A
pre-script that sets the compiler in the run that analyses comes too late. So:

1. import with `-noanalysis`; the pre-script `ConfigureAnalysis.java` sets the compiler to Visual Studio and switches
   "Decompiler Parameter ID" off (as A1.3 did); the program is saved with that compiler;
2. `-process` the saved program with analysis, then export with `ExportFunctions.java`.

`tools/ghidra/README.md` has the flags. `-Legacy` keeps A1.3's one-run procedure for comparison, in a project of its
own. The script refuses to open the A1.3 project and W3's projects (records), and it installs an export only if the
program was analysed with the Visual Studio compiler.

**How v2 was made.** W3 committed this procedure (f9f4838, branch `a1-ghidra-reanalysis`) and started its second run
into `C:\fnv-toolchain\ghidra_v2` at 01:28. The run was then taken over here. That commit's procedure is this branch's
procedure; this branch added only the guards around it. The run finished at 01:45 (1,049 s on 8 cores, 8 GB heap).
Both exports were then made read-only from the saved project: `ExportFunctions.java` by this branch's script, and
`tools/image_diff/ghidra_export.java` into `C:\fnv-toolchain\ghidra_v2\export\` for exact bodies of several ranges
and W3's counts. W3's handover commit be51d88 held a draft of this document and of `diff_analyses.py`; this branch
supersedes it. Its preview counted 169 splits and 20 merges by treating each body as [min, max], which over-counts
when a body has several ranges. Exact bodies give 153 and 3.

**Checks.**

- The analysis table in `C:\fnv-toolchain\ghidra_v2\headless.log` lists the same 35 analyzers as W3's analysis of the
  original. A1.3's run had 32, and the three it lacks are exactly the ones above.
- The export's header reads `"compiler":"visualstudio:unknown"` (the string Ghidra's own detection writes for Visual
  Studio output) and `"analyzed":true`.
- v2 is W3's analysis exactly. All 15 files of `ghidra_export.java` are byte-identical to W3's
  `C:\fnv-toolchain\ghidra_relink\export\original\`, and the JSON equals the one W3 exported from its project apart
  from the two provenance fields. The same image with the same options gives the same analysis.
- Both runs log one `EHDataTypeUtilities` error, "Failed to disassemble at 00444d57". Both have the same two error
  bookmarks, in the Steam stub's `.bind` code.

## Counts side by side

| | A1.3 (`ghidra\fnv`) | v2 (`ghidra_v2\fnv`) | W3 (`ghidra_relink\original`) |
|---|---:|---:|---:|
| compiler | unknown | visualstudio:unknown | visualstudio:unknown |
| analyzers / analysis time | 32 / 740 s | 35 / 1,049 s | 35 / 1,154 s |
| functions | 62,976 | 79,112 | 79,112 |
| exception-handling funclets (`Unwind@`, `Catch@`, `Catch_All@`) | 0 | 12,489 | 12,489 |
| Function ID names | 1,299 | 1,299 | 1,299 |
| thunks | 180 | 314 | 314 |
| default names (`FUN_`) | 61,496 | 65,009 | 65,009 |
| functions with several ranges | 2,119 | 2,063 | 2,063 |
| `.text` disassembled / undefined / data bytes | 11,615,023 / 765,733 / 60,332 | 11,781,492 / 599,252 / 60,344 | same as v2 |
| data items | 522,144 | 483,695 | 483,695 |
| memory references | 895,866 | 966,703 | 966,703 |
| vftables, locators | 0, 0 | 3,269, 3,269 | 3,269, 3,269 |
| type descriptors, hierarchies | 0, 0 | 3,000, 2,683 | 3,000, 2,683 |
| error bookmarks | 2 | 2 | 2 |

A1.3's column comes from `tools/out/ghidra_functions.json` and from W3's export of a copy of the A1.3 project
(`export\original_fnv`). W3's README counts 12,491 funclets for its analysis; the funclet names give 12,489, and the
files are identical.

## What changed in the functions

`tools/ghidra/diff_analyses.py` measured this (output `tools/out/ghidra_reanalysis_diff_v2.json`). References are
counted in the image, not by either analysis: base relocations that hold the address plus E8/E9 branches that land on
it.

- **Added: 16,140** (463,326 bytes).
  - **12,489 funclets**. 12,488 of them were undefined bytes in A1.3: it never disassembled them, because only the EH
    tables point at them.
  - **3,651 others** (3,516 `FUN_`, 134 thunks, `__purecall`). 3,283 of them are referenced from a vftable slot, and
    3,227 were already disassembled in A1.3, as code outside every function. Without RTTI, a vftable was just pointers
    to Ghidra, so no function was made there.
  - Most referenced: `__purecall` (0x00ec60fa, 1,013 slots in 339 classes' vftables, every pure virtual function)
    and tiny shared virtual functions such as 0x00a5d310 (7 bytes, 447 slots) and 0x00c90350 (3 bytes, 412 slots).
  - Largest: 0x0093e860 (22,603 bytes, one slot of `PlayerCharacter`'s vftable), 0x0094cae0 (4,255 bytes, also
    `PlayerCharacter`) and 0x00886cb0 (3,346 bytes, `Actor` and `Character`).
- **Removed: 4**, all now second ranges of a longer body in v2. 0x00ea9e2e takes in 0x00ea96d5 and 0x00ea97b3.
  0x00ec6940 and 0x00ec9e10, in the runtime span, take in Function ID's `__floor_default` (0x00ed4563) and
  `__ceil_default` (0x00ed969d). These three are the only functions that grew.
- **Split: 153 functions shrank** (32,677 bytes in all, median 28; 152 start a recipe function). 205 added entries now
  lie inside their old bodies. Example, 0x00ab1800: A1.3's body was 0x00ab1800-0x00ab1af2, 0x00ab1b7c-0x00ab1e16
  and 0x00ab1eb0-0x00ab2145. It ran over two `catch (...)` blocks, which it never disassembled, to the code behind
  them. v2 has the catch blocks (`Catch_All@00ab1af2`, `Catch_All@00ab1e16`) and functions at the code behind them
  (0x00ab1b7c, 0x00ab1eb0), and the jumps over the catch blocks (0x00ab1aed, 0x00ab1e11) now read as tail calls that
  end 0x00ab1800 at 754 bytes. Which analyzer made those entries was not traced. Ghidra's bodies are not function
  extents: the recipe lists 0x00ab1800 with all of it.
- **Renamed: 1**, 0x00ecf44c, now `__set_abort_behavior` (Function ID).

## What changed in the A1.3 inventory

**The control.** `tools/out_of_scope.py` with the A1.3 export and today's inputs (the recipe, the SP1 libraries, the
image, `tools/out/eh_check.json`) reproduces the link's `tools/out/out_of_scope.json` byte for byte (SHA-256
1e33ebb9...7b8fed). Every difference below therefore comes from the Ghidra export alone.
`tools/out/out_of_scope_v2.json` is the same command with `--ghidra tools/out/ghidra_functions_v2.json`, run without
`--doc`.

**Why so little moves.** The inventory consults Ghidra only for unexplained bytes nothing else claimed. It cuts them
at Ghidra's function entries and describes the pieces. Here is where the 16,140 new entries fall against the A1.3
inventory:

| where | entries |
|---|---:|
| inside a recipe function or a listed EH tail (not inventory) | 9,975 |
| at the start of an EH item: the FuncInfo walk had already cut there | 6,130 |
| at the start of an unknown item: already a cut | 19 |
| inside runtime code: placed from bytes, never cut by Ghidra | 11 |
| inside an unknown item: **a new cut** | **5** |

**Items.** 10,631 of 10,634 items have the same extent, class and every other field (names, provider, Ghidra's byte
kinds, references, `compiled`). By class, only `unknown` changes:

| class | A1.3 items / bytes | v2 items / bytes |
|---|---:|---:|
| library | 702 / 146,453 | same |
| eh | 8,614 / 141,400 | same |
| initializer | 534 / 51,682 | same |
| atexit | 286 / 14,709 | same |
| third-party (NVAPI, DirectInput) | 362 / 7,278 | same |
| import-thunk | 11 / 66 | same |
| **unknown** (unlisted game functions) | **125 / 4,781** | **130 / 4,741** |

The five new cuts split three items:

| A1.3 item | v2 items | what they are |
|---|---|---|
| 0x00cafea0, 24 B | 0x00cafea0, 0x00cafeb0 (8 B each) | slots of `hkpCharacterProxy`'s vftables: `sub ecx, 8` / `0xC`, then `jmp` 0x00cac120 (`hkpcharacterproxy.cpp`) |
| 0x00d63430, 24 B | 0x00d63430, 0x00d63440 | `hkpWorldMemoryViewer`: `sub ecx, 0x20` / `8`, then `jmp` 0x00d63450 (`blk_00d60000_o2.cpp`) |
| 0x00e012b0, 56 B | 0x00e012b0, 0x00e012c0, 0x00e012d0, 0x00e012e0 | `hkpCollisionFilterList`: `sub ecx, 8` / `0xC` / `0x10` / `0x14`, then `jmp` 0x00e012f0 (`hkpcollisionfilterlistclass.cpp`) |

These are **adjustor thunks**. A class with several bases that have virtual functions has one vftable per such base,
each at its own offset in the object. A call through a secondary base's vftable passes `this` pointing at that base's
part of the object. When the function is implemented once for the whole class, the compiler puts a small thunk in
that slot: it moves `this` back (`sub ecx, N`) and jumps to the real function. Each of these eight is referenced only
from one vftable slot. A1.3 had no function at any of them, so each run was one item described as "1 virtual
function". The 40 bytes of INT3 between the thunks become fill (488,224 to 488,264). The unlisted game code of
findings section 11 becomes 130 functions and 4,741 bytes, with 34 virtual functions instead of 29.

In the rest of the file, the summary's `by_class` and `int3_fill_bytes` change, and so do the three rows of
`ranges_16_or_more` around these items (now "2, 2 and 4 virtual functions"). The other summary keys and tables are
identical: `init_tables`, `placement_rounds`, `library_members`, `recipe_names_that_disagree_with_the_library`,
`recipe_functions_with_library_names` and `gaps`.

## What this says about the A1.3 inventory

The first inventory was built on a Ghidra analysis that saw no RTTI and none of the exception-handling tables (12,488
of the 12,489 funclets were undefined bytes to it). Yet 10,631 of its 10,634 items come out identical. The inventory
never rested on Ghidra's function discovery:

- runtime code is placed by comparing bytes with the SP1 libraries, checked through their relocations;
- EH pieces, initialisers and atexit destructors are found by walking the image's own tables from its base
  relocations (FuncInfo, `__xc_a..__xc_z`);
- NVAPI, DirectInput and the import thunks are found by their structure;
- everything else is the recipe.

Ghidra only cuts what is left and names the pieces. So the inventory depends on Ghidra exactly where unlisted code
holds several functions with nothing but Ghidra's entries between them: the three runs of adjustor thunks. Each thunk
is referenced only from a vftable slot, the one kind of reference the A1.3 analysis could not follow without RTTI.
The image itself marks those starts too, since each thunk is the target of one base relocation. But the inventory
takes its cut points from Ghidra and its own anchors, not from relocation targets, which inside unlisted code can also
be switch-table cases.

## What the link would see if the v2 files replaced the A1.3 files

The link never reads the Ghidra export. It reads `tools/out/out_of_scope.json` through `undefined_symbols.Survey`
(`link.py`, `gen_code.py`, `gen_globals.py`), and `eh_check.py` reads it too. Input by input:

- **Runtime code naming, and the A1.3 choice among same-bytes runtime functions** (`docs/link.md` step 2, findings
  section 11): unchanged. All 702 library items are identical, including the 9 `chosen_over` choices (`_stricmp` over
  `_wcscoll`, ...) and the 30 recorded `ties`. That covers `lib_code_at`, the runtime's data and the runtime spans.
- **Import thunks, NVAPI, DirectInput formats**: identical items.
- **The C++ initialiser table** (`docs/link.md` step 3): `init_tables` is identical, and it is the only summary key
  the link reads (`link.py`, `gen_globals.py`).
- **Code islands** (`docs/link.md` step 3, `tools/gen_code.py`, the debt table): **changed, for the three items
  above**. They are islands of the current link (`tools/out/code_islands.json`): 0x00cafea0 exports
  `_fnv_code_00cafea0` and `_fnv_code_00cafeb0`, 0x00d63430 exports `_fnv_code_00d63430` and `_fnv_code_00d63440`,
  and 0x00e012b0 exports `_fnv_code_00e012c0` and `_fnv_code_00e012d0`. Islands are made of whole inventory items,
  and the link binds the same six addresses either way. From reading `gen_code.py`, a v2 link would copy six islands
  of 8 bytes instead of three of 104 bytes. The thunks at 0x00e012b0 and 0x00e012e0 would drop out, because nothing
  binds them. The exports stay the same, and so do the jump targets and the vftable slots bound to them. The debt
  line "unlisted game functions" would read 92 items and 4,194 bytes instead of 89 and 4,250 (86 islands today).
  This is predicted, not measured. The other 1,990 copied items are identical.
- **The prune** (`docs/link.md` step 4): the generated objects' references are roots. The two thunks that drop out
  jump to 0x00e012f0, and the two kept thunks of the same group jump there too, so no root is lost.
- **`eh_check.json`** is made from `out_of_scope.json` and read by `out_of_scope.py`. The v2 run used the existing
  one (made from the A1.3 inventory), which is the comparison wanted here. EH items are identical, so a rerun should
  give the same file. A real switch reruns it anyway.
- **The A1.4 survey** (`tools/undefined_symbols.py`, `docs/undefined_symbols.md`): references to 0x00d63440,
  0x00e012d0 and 0x00e012e0 are listed today as `interior-code` (inside an unlisted function). With v2 they are
  function starts (`unlisted`). `link.py` treats both resolutions alike; the counts in that document would shift.
- **The static checks** (`docs/image_diff/`) are not the link, but three of them read these files. W1
  (`tools/image_diff/reloc.py`) and W5 (`bytes.py`) read `out_of_scope.json`. W8 (`reach.py`) reads it too, and takes
  Ghidra's functions from W3's export by default (identical to v2); with `--ghidra-export none` it reads
  `tools/out/ghidra_functions.json`. Their verdicts can move only around the three islands.
- **Documents**: the generated part of `docs/out_of_scope.md` and findings section 11 (125 functions, 4,781 bytes,
  29 virtual functions; INT3 fill) would take the new numbers.

What was not done: no link, launch or eh_check run with the v2 files. The island prediction comes from reading
`gen_code.py`.

## Recommendation

Switch after the current link-rules work lands. Not sooner, because one thing the link reads does change: three code
islands. The link-rules session owns `tools/link.py` and the link folder, and a switch needs a link run. Do it as one
step:

1. keep the A1.3 export as `tools/out/ghidra_functions_a13.json`, and install `ghidra_functions_v2.json` as
   `tools/out/ghidra_functions.json`;
2. `python tools/out_of_scope.py --doc docs/out_of_scope.md`, then `python tools/eh_check.py`, then
   `out_of_scope.py` again (expect `eh_check.json` unchanged);
3. link. Expect `tools/out/code_islands.json` to differ in exactly the three islands above, with the same exports.
   Then boot to the main menu once;
4. rerun the static checks that read the inventory against the new relink: W1 `reloc.py`, W5 `bytes.py` and W8
   `reach.py` (also with `--ghidra-export none`). Expect their counts unchanged except around the three islands.

It is not urgent: the A1.3 inventory is right apart from eight thunks it took for three functions. The v2 analysis is
worth more to the static checks than to the inventory: RTTI for 3,269 vftables, the EH tables and their funclets,
and virtual functions as functions. It is also what `analyze_image.ps1` now makes by default.

## Reproducing, and where the files are

```
powershell -File tools\ghidra\analyze_image.ps1 -MaxCpu 8 -HeapSize 8G      # ~20 min; re-export only if the project exists
python tools/out_of_scope.py --ghidra tools/out/ghidra_functions_v2.json --eh-check <checkout>/tools/out/eh_check.json --out tools/out/out_of_scope_v2.json
python tools/ghidra/diff_analyses.py --old-ghidra <checkout>/tools/out/ghidra_functions.json \
    --old-bodies C:/fnv-toolchain/ghidra_relink/export/original_fnv/functions.tsv \
    --new-bodies C:/fnv-toolchain/ghidra_v2/export/functions.tsv \
    --reference-bodies C:/fnv-toolchain/ghidra_relink/export/original/functions.tsv \
    --old-scope <checkout>/tools/out/out_of_scope.json --islands <checkout>/tools/out/code_islands.json
```

- Project: `C:\fnv-toolchain\ghidra_v2\fnv`. `ghidra_export.java`'s files are in `C:\fnv-toolchain\ghidra_v2\export\`,
  and copies of the three JSON files below are in `C:\fnv-toolchain\ghidra_v2\out\`. All of it is outside every
  repository, being layout and names derived from the owner's image.
- `tools/out/ghidra_functions_v2.json`, `tools/out/out_of_scope_v2.json` and `tools/out/ghidra_reanalysis_diff_v2.json`
  are in this branch's worktree (gitignored). The A1.3 files beside them are untouched.
