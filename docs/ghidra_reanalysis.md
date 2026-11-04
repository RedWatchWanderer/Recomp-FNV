# The Ghidra analysis of the original, redone with the Microsoft analyzers (A1.3 follow-up)

Plan A1.3 analysed the plain image once with Ghidra (`tools/ghidra/`, project `C:\fnv-toolchain\ghidra\fnv`). That
analysis ran without Ghidra's RTTI, exception-handling and TEB analyzers. This document records the cause, the
corrected procedure, what the corrected analysis ("v2") finds, what it changes in the A1.3 inventory, and what it would
change in the link if it replaced the A1.3 files. Measured 2026-11-04; nothing up to "Recommendation" was linked or
launched. The switch was then made the same day, and "The switch, measured" records it.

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
- **Done 2026-11-04** ("The switch, measured"): the inventory, the link's code islands and the three checks moved
  exactly around the three items, and the relink boots to the main menu. Beyond the prediction, link.exe kept other
  copies of identical code (its folding), and the layout behind them moved.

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

A1.3's column comes from `tools/out/ghidra_functions.json` (in a checkout that made the switch below,
`ghidra_functions_a13.json`: `ghidra_functions.json` is v2 there) and from W3's export of a copy of the A1.3 project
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
1e33ebb9...7b8fed; in a checkout that made the switch below, `out_of_scope_a13.json`). Every difference below
therefore comes from the Ghidra export alone.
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
  This is predicted, not measured (measured since: exactly so, "The switch, measured"). The other 1,990 copied items
  are identical.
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

What was not done here: no link, launch or eh_check run with the v2 files. The island prediction comes from reading
`gen_code.py`. The switch below did all three.

## Recommendation

**Done 2026-11-04**, as written here: "The switch, measured" below has the results.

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

## The switch, measured (2026-11-04)

The four steps above, done on branch `claude/a1-ghidra-switch-f9987e`: the inventory regenerated from the v2 export,
one link, one boot, and the three static checks that read the inventory rerun against the new relink. Every
prediction of this document held. The link moved more than predicted, in which copy of identical code link.exe
keeps and the layout behind it (below).

**The inventory** (steps 1 and 2). `tools/out/ghidra_functions.json` is the v2 export now; the A1.3 files are kept
beside it as `tools/out/*_a13.json` (gitignored like the rest). `analyze_image.ps1` still writes its export as
`ghidra_functions_v2.json`, which `out_of_scope.py` does not read: its default output name is being changed to
`ghidra_functions.json` on the kit-trial branch (`claude/a4-kit-trial-6aa6e8`, with `docs/rebuild.md` step 6), and
until then `docs/out_of_scope.md`'s re-running steps copy the file.

- Controls: in this worktree the A1.3 export reproduces the link's `out_of_scope.json` byte for byte (1e33ebb9...);
  the first v2 run equals `out_of_scope_v2.json` above (0b7e545d...); `eh_check.json` made from the v2 inventory
  equals A1.3's byte for byte (a5df44be..., 470 units); the second `out_of_scope.py` run equals the first.
- Item by item, 10,634 items become 10,639: 10,631 identical in every field, 3 changed and 5 added, all of class
  `unknown`, exactly the three rows of the table above; none removed. Unlisted game code 125 items / 4,781 bytes
  becomes 130 / 4,741 (34 virtual functions instead of 29), INT3 fill 488,224 becomes 488,264, and three rows of
  `ranges_16_or_more` read "2, 2 and 4 virtual functions". Every other summary key and table is identical.
- The A1.4 survey (`tools/undefined_symbols.py`) against a control run on the A1.3 inventory with today's objects:
  exactly the three names predicted move from `interior-code` to `unlisted` (0x00d63440, 0x00e012d0, 0x00e012e0).
  `interior-code` goes from 38 names at 27 addresses to 35 at 24, `unlisted` from 245 at 53 to 248 at 56.
  `docs/undefined_symbols.md` was last generated at 8d79337, so its regeneration also carries what changed since, not
  the switch: 174,379 names (was 174,378: `__imp__BinkPause@8`), interior hazards 95 (109), names the libraries
  resolve 263 (271), and no import name a library resolves to another function than its slot (12; the clone's
  import-name patch).

**The link** (step 3). `python tools/link.py`: 0 unresolved, 0 LNK2005, the one LNK4078 as before. link.py's own
checks are identical (the headers, the entry point, 271 imports, the TLS template equal to the original's 708 bytes),
and so is `tools/check_inittab.py` (61,684 slots, 17,741 entries, every one a function start). `globals.obj`,
`aliases.obj`, `link_globals_map.json` and `link_rtti.json` are byte-identical to the final relink's.

- The code islands moved exactly as predicted: 1,993 items become 1,996, 1,384 islands 1,387, 87,977 bytes 87,921,
  2,615 rel32 fixups 2,613; the 2,011 exports are the same. The islands of 24, 24 and 56 bytes became six of 8, and
  the thunks at 0x00e012b0 and 0x00e012e0 dropped out, since nothing binds them. The debt line "unlisted game
  functions" reads 92 items, 4,194 bytes, 89 islands (it read 89, 4,250 and 86).
- Beyond the prediction, the map. Its public names are the same set (the two thunks never had a name: the 56-byte
  island exported `_fnv_code_00e012c0` and `_fnv_code_00e012d0` only). But 3,260 static symbols are now named from
  another object's copy, 84 publics sit at another distance from the next public, and section groups changed size:
  `.text` by -18 bytes and the islands by -56 (the section by -48, 11,762,873 bytes now 11,762,825: alignment takes
  the rest), `.rdata` by -16 and `.xdata$x` by +8 (the section 1,872,290, now 1,872,282). `WinMain` is at
  0x00751580, was 0x007516c0. The names and the spacing read as link.exe's identical-COMDAT folding (`/OPT:ICF`, one
  of link.py's options) keeping other members of groups of identical copies: `__matherr`, `___init_dummy`,
  `___init_collate` and four more share one address in both maps, and the four `?CB1030ToLower@@YADD@Z` of
  `blk_00ca0000_o2.obj` are now those of its `_gs_ehsc_nogs_noehsc_variant` twin. Folding merges only sections with
  the same bytes and relocations, so there what moved is which copy carries the name, and the layout behind it, not
  the code. The `.xdata$x` +8 has no explanation yet.
- Controls: a second v2 link (into `C:\fnv-toolchain\link\control_v2b`) gives the same map, and today's link.py on
  the A1.3 inventory (`control_a13`) gives the final relink's map exactly, and its `code.obj` byte for byte (both
  folders were deleted once compared: they held executables). The link is deterministic, and every move above comes
  from the new `code.obj`. That link.exe's choice of a representative
  depends on the list of sections is how this reads; it was not traced inside link.exe.

**The boot** (step 4), launch 106 (`docs/link.md`, "Launches"): `tools/launch_probe.py --no-debugger --windowed
--seconds 120`, with one picture at 90 s. The picture shows the main menu (Continue, New, Load, Settings, Credits,
Downloadable Content, Quit); the game was alive at the time limit, its window in front, 0 exceptions; your files
as they were.

**The checks** (step 5). The relink is snapshotted in `C:\fnv-toolchain\image_diff\snapshot_v2\` (SHA-256
eb216714..., the layout of `snapshot_rules`, with a `SNAPSHOT.txt`). Each check ran by its own command with
`--snapshot` pointed there, into `tools/out/image_diff_<method>_v2.json`; no tool was edited. W1 reads the snapshot's
copy of the inventory, W5 and W8 the checkout's `tools/out/out_of_scope.json`: the same v2 file. Before is the final
acceptance on `snapshot_rules` (`docs/rebuild.md` section 5, "after rules"):

| check | before: stop, debt, note, OK | after: stop, debt, note, OK | every item that moved |
|---|---|---|---|
| W1 reloc | 4, 279, 7,642, 140,651 | 4, 279, 7,642, 140,654 | the islands: 0x00e012b0's (56 B) gone; 0x00cafeb0, 0x00d63440, 0x00e012c0 and 0x00e012d0 added, 0x00cafea0 and 0x00d63430 at 8 B, all OK. Three data items reach to another relink extent, their verdicts unchanged (0x01140cb0 and 0x0117327c notes, 0x01170384 OK) |
| W5 bytes | 6, 12, 6,948, 167,320 | 6, 12, 6,946, 167,327 | the same islands, OK. The decomp's own adjustor thunks now stand for 0x00e012b0 and 0x00e012e0 (`??_EFUN_00e49f40@@W7AEPAXI@Z`, `??_EFUN_00e49f40@@WBE@AEPAXI@Z`, OK). `hkpCollisionFilterList`'s two vftables (0x010e90b0, 0x010e90dc) go from note to OK: their first slot "reaches" that thunk "instead of the placement" the 56-byte island had made |
| W8 reach (W3's export) | 0, 146, 250, 85,288 | 0, 146, 248, 85,295 | the same islands and thunks (5 added, 3 at 8 B; 0x00e012b0 and 0x00e012e0 now "twin", the relink's own equivalent); the two vftables from note to OK, "every slot the same". 53 debt rows (vftables of classes without RTTI) name another class: W8's pick among the names of identical vftables, which also differs between two runs on one snapshot (below) |
| W8 reach (`--ghidra-export none`) | 0, 146, 250, 85,288 (A1.3's `ghidra_functions.json` and inventory) | 0, 146, 248, 85,295 (the v2 export) | the same items as the row above (54 debt rows name another class) |

- W8 `--ghidra-export none` is the one check that reads `tools/out/ghidra_functions.json` itself. With the v2 file it
  reaches exactly the verdicts of W8 on W3's export (the same graph, decode and counts; 49 debt rows name another of
  the identical vftables). Its output labels the source "A1.3 tools/out/ghidra_functions.json" whatever the file
  holds: the tool's own text. The before of that row is a run of this branch on `snapshot_rules` with the A1.3
  copies (a wrapper pointing reach.py's `tools_out()` at them); the final acceptance ran W8 on W3's export only.
- No stop moved. The two notes that went are the cost of the A1.3 cut: the 56-byte island copied the thunks at
  0x00e012b0 and 0x00e012e0, which nothing bound because the vftables' owner (an object, by rule 2) has its own, so
  W5 and W8 saw the slots reach the "wrong" copy. With v2 there is no second copy.
- `docs/rebuild.md` section 5's other checks (W2, W3, W4, W6, W7) were not rerun; their "after rules" column is
  `snapshot_rules`'.

## Reproducing, and where the files are

```
powershell -File tools\ghidra\analyze_image.ps1 -MaxCpu 8 -HeapSize 8G      # ~20 min; re-export only if the project exists
python tools/out_of_scope.py --ghidra tools/out/ghidra_functions_v2.json --eh-check <checkout>/tools/out/eh_check.json --out tools/out/out_of_scope_v2.json
python tools/ghidra/diff_analyses.py --old-ghidra <checkout>/tools/out/ghidra_functions_a13.json \
    --old-bodies C:/fnv-toolchain/ghidra_relink/export/original_fnv/functions.tsv \
    --new-bodies C:/fnv-toolchain/ghidra_v2/export/functions.tsv \
    --reference-bodies C:/fnv-toolchain/ghidra_relink/export/original/functions.tsv \
    --old-scope <checkout>/tools/out/out_of_scope_a13.json --islands <checkout>/tools/out/code_islands_a13.json
```

(`<checkout>` is a checkout whose `tools/out` holds the A1.3 files. Where the switch below was made, they carry the
`_a13` names used here; where it was not, they are still `ghidra_functions.json`, `out_of_scope.json` and
`code_islands.json`. `diff_analyses.py`'s own defaults read `ghidra_functions.json` as the old export, so after the
switch they would compare v2 with itself.)

- Project: `C:\fnv-toolchain\ghidra_v2\fnv`. `ghidra_export.java`'s files are in `C:\fnv-toolchain\ghidra_v2\export\`,
  and copies of the three JSON files below are in `C:\fnv-toolchain\ghidra_v2\out\`. All of it is outside every
  repository, being layout and names derived from the owner's image.
- `tools/out/ghidra_functions_v2.json`, `tools/out/out_of_scope_v2.json` and `tools/out/ghidra_reanalysis_diff_v2.json`
  are in this branch's worktree (gitignored). The A1.3 files beside them are untouched.
- The switch (branch `claude/a1-ghidra-switch-f9987e`, all gitignored or outside the repository):
  `tools/out/ghidra_functions.json` is the v2 export, the A1.3 files are `tools/out/*_a13.json`, and the v2 link's
  outputs are kept as `*_v2.json` too; the checks wrote `tools/out/image_diff_{reloc,bytes,reach,reach_none}_v2.json`
  and the before of W8 `none` `image_diff_reach_none_a13_rules.json`. The relink is snapshotted in
  `C:\fnv-toolchain\image_diff\snapshot_v2`; the two control links (`C:\fnv-toolchain\link\control_v2b` and
  `control_a13`) were deleted once compared.
