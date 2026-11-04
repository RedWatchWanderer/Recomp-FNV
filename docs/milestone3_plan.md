# Milestone 3: the byte-identical relink, planned (Track A)

Milestone 3 of `docs/plan.md` is "byte-identical": the relink's `.text`, then the whole image, equals your plain image,
so that a modified build differs only where the source changed, and everything sits at its original address. NVSE,
plugins and scripts that use addresses then work on the relink, and the code and data islands copied from your image
sit where the original has them. Today nothing is at its original address.

This document is the plan, not the implementation: the gap measured (Part 1), the linker's mechanisms tested on trial
links (Part 2), what cannot match (Part 3), and the stages with their acceptance numbers (Part 4). No game ran for it.

Inputs, as of 2026-11-04: main at `a72b56f`; the inventory made the documented way (`docs/rebuild.md` step 6 without
the Ghidra run: `out_of_scope.json` `0b7e545d...`, `eh_check.json` `a5df44be...`); one link of the current
`tools/link.py` into `C:/fnv-toolchain/link_m3/base` (`code_islands.json` `285a8e2e...`, the relink `13786611...` with
its two header stamps zeroed: the checkpoint of `docs/rebuild.md` step 7). Every number below is measured on that
baseline or on a trial link made from it, all under `C:/fnv-toolchain/link_m3/` (outside the repository).

## How a stage measures itself: `tools/layout_diff.py`

```
python tools/layout_diff.py --relink C:/fnv-toolchain/link_m3/base/FalloutNV_relink.exe \
    --islands C:/fnv-toolchain/link_m3/base/code_islands.json --globals-map C:/fnv-toolchain/link_m3/base/link_globals_map.json \
    --out C:/fnv-toolchain/link_m3/base/layout_diff.json --label base
```

It reads your plain image, the relink and its map, the recipe, the inventory, the objects' manifest and the link's two
records, prints a table and writes `layout_diff.json`: addresses, names, sizes and counts only (8 seconds). Run with no
options it measures the current relink in `C:/fnv-toolchain/link/` against `tools/out/`'s records. What it measures:

- **Sections**: each section's address and sizes, and its raw bytes compared at the same address, **with no masking**:
  bytes equal, the equal prefix, the first difference, the longest equal run. A relocated field that points elsewhere
  is a difference here (the matcher would mask it): milestone 3 needs the addresses to be the original's too. These
  are the acceptance numbers of every stage. `file` does the same for the whole file, the link's time stamp and
  checksum (8 bytes) set aside. As a diagnostic only, it also counts the bytes that differ outside the dwords both
  images relocate: code in place whose data is not yet differs only there.
- **Listed functions**: every address the recipe lists, against the relink's address of that function's own symbol.
  A function counts as placed when its symbol is in the map from its unit's object (or under link.py's rename
  `<name>$fnv<address>`), or, for 17 names, from the copy link.exe kept from another object that defines the name.
- **The order, three measures.** The placed listed functions are taken in original address order, each with its
  displacement d = relink address - original address. *Runs*: maximal stretches of consecutive functions with one d,
  that is blocks already laid out right relative to each other (d = 0 for the ones in place). *LIS*: the longest
  subsequence whose relink addresses rise, the functions already in the original's relative order (n - LIS is the
  fewest that must move). *Inversions*: the pairs in the opposite order (0 when the order is the original's), also as a
  share of all pairs. *Breaks*: every change of d between two placed neighbours, by its cause (what the original has
  between them that the relink lacks, or what the relink has there that the original lacks): this is "the first place
  it stops working" of every experiment below, and a stage is done when its kind of break is gone.
- **Groups**: the relink's section groups from its map; the original's `.text` groups inferred from the inventory (the
  original has no map): `.text$x` from the first EH piece to the end of the last library `.text$x` section, then
  `.text$yc` to the end of the last library `.text$yc`, then `.text$yd`. A group holds the objects' contributions
  first and the libraries' after, so the last library section of a name ends its group.
- **Code attribution**: the relink's code bytes by what the map names there: a listed function, code.obj, a runtime
  member, an import thunk, or another symbol of an object (EH funclets; code the original does not have).
- **Islands**, **runtime** (the original's 318 members against the relink's, each placed section), **data** (every
  data symbol with a known original address: globals.obj's names, an object's names through its unit's map,
  `_fnv_data_<address>`), **folds** (one relink address standing for two listed addresses), **fill** (the original
  `.text`'s INT3 between pieces: alignment of the next piece, or a hole), **relocations** (the two base relocation sets,
  both ways), **imports** (slot by slot, also counted from the start of each IAT, and the DLL order), **resources**
  (each resource's data address and size, the directory's layout), **debug** and **TLS** directories.

## Part 1. The gap, measured

### The sections

| section | original VA | virtual size | raw size | relink VA | virtual size | raw size | raw bytes equal at the same address |
|---|---|---:|---:|---|---:|---:|---|
| `.text` | 0x00401000 | 12,440,971 | 12,441,088 | 0x00401000 | 11,762,825 | 11,763,200 | 323,503 of 11,763,200 (chance: INT3 and zeros); equal prefix 2 bytes |
| `.rdata` | 0x00fdf000 | 1,716,300 | 1,716,736 | 0x00f39000 | 1,872,282 | 1,872,384 | 131,962 of the 1,192,448 that overlap; prefix 0 |
| `.data` | 0x01183000 | 977,564 | 262,656 | 0x01103000 | 1,057,200 | 272,384 | none overlap |
| `.tls` | 0x01272000 | 709 | 1,024 | 0x01206000 | 709 | 1,024 | none overlap (the template's 708 bytes are the original's, at another address) |
| `CONST` | 0x01273000 | 31 | 512 | - | | | the relink has no `CONST`: globals.obj holds its 31 bytes in `.rdata` |
| `.rsrc` | 0x01274000 | 834,184 | 834,560 | 0x01207000 | 834,208 | 834,560 | 1,924 of 388,096 |
| `.reloc` | 0x01340000 | 821,732 | 821,760 | 0x012d3000 | 981,522 | 982,016 | 14,461 of 535,552 |
| `.bind` | 0x01409000 | 466,944 | 464,896 | - | | | Steam's wrapper, not the link's (Part 3) |
| file | | 16,549,704 | | | 15,726,592 | | 542,308 equal at the same offset; the first difference at 0x3c, `e_lfanew`: 0x120 in the original, 0x108 in the relink. The relink's 200 bytes from 0x40 are link.exe's DOS stub and Rich header (11 compiler-build records counting our objects); the original's 224 hold neither the stub's text nor a Rich signature (Part 3) |

### The headers and directories

Equal: linker version 9.0, image base, alignments, OS and subsystem versions, subsystem, DLL characteristics
(0x8000, terminal-server aware only), stack and heap, file characteristics (0x102), size of headers 0x400, 16
directories, no exports, no load config, no exception directory. Different:

| field | original | relink | why |
|---|---|---|---|
| sections | 8 | 6 | no `CONST`, no `.bind` |
| entry point | 0x014092ee (Steam's stub in `.bind`) | 0x00e54858 | the runtime's `_WinMainCRTStartup` is at 0x00ecc4db in the original (Part 3) |
| size of code, of initialised data, of image, base of data | | | follow the sections |
| checksum, time stamp | | | the link's own (the kit's checkpoint zeroes them) |
| import directory | 0x0118062c, 360 | 0x01100834, 360 | follows `.rdata` |
| IAT | 0x00fdf000, 1,188 (297 slots) | 0x00f39000, 1,152 (288) | 9 imports fewer (below); at the start of `.rdata` in both |
| debug directory | 0x01011410, 28: one CodeView record, 80 bytes, `D:\_Fallout3\Platforms\Common\build\win32\FalloutNV.pdb`, age 1, its own GUID | none | the original was linked with `/DEBUG` (Part 2, "ICF"); the record is Part 3 |
| TLS directory | 0x0110147c (template 0x01272000..0x012722c4, index 0x0126fd98, callbacks table 0x010113f0, none) | 0x010bbd40 (0x01206000..0x012062c4) | follows the layout; the template's bytes are the original's |
| security directory | file offset 0x00fc7200, 5,448 bytes, past the end of the file | none | the stripped Authenticode signature of the pre-wrap file (Part 3) |
| base relocations | 0x01340000, 734,888 | 0x012d3000, 726,756 | 351,931 HIGHLOW entries against 348,577; 41,952 at the same address, by chance |

### The pieces

| what | count | at the original address | order (runs; LIS; inversions) | other |
|---|---:|---:|---|---|
| listed functions (recipe addresses) | 68,657 | **0** | 44,643 runs, the longest 4 functions; LIS 11,512 of 65,795 placed; inversions 624,078,076 (0.288 of all pairs: random order is 0.5) | 65,795 placed (65,778 from their unit's object, 17 from another object's copy of the name); **2,862 not placed** (the documents count 2,860 by link.py's records and 2,863 by W5: link.py leaves out the 2 it gives to libcmt and counts `_tr_static_init`, a static another object defines) |
| the folds | 350 relink addresses carry 1,380 listed addresses | | | `/OPT:ICF` folds functions the original keeps apart (Part 2) |
| code islands (`code.obj`) | 1,996 items, 1,387 sections | 0 | | 1,995 placed by their `_fnv_code_<address>` name |
| runtime sections (the inventory's library placements) | 702 of 318 members | 0 | 254 runs; LIS 171 of 581 placed | relink span 0x00e546b1..0x00e7b19c against the original's **0x00ec3093..0x00ee6d43** (the brief's Part 2 writes 0x00ec6d86 once; the documents' 0x00ee6d86 is right: it includes the 11 WSOCK32 thunks) |
| runtime members with code | 318 original, 317 relink | | | 17 only in the original (`_wopen`, `wfopen`, `strtod`, `qsort_s`, `wcsftime`, `wclog`, `wcout`, `fiopen`, `uncaught`, ...), 16 only in the relink (`cin`, `cout`, `regex`, `wlocale`, `fgetwc`, `fputwc`, `_filwbuf`, ...); 35 more relink members carry data only |
| data symbols with a known original address | `.rdata` 28,387, `.data` 27,979, `.tls` 28, `CONST` 2 | 0 | `.rdata`: 4,516 runs, LIS 22,003, inversions 75,029,730; `.data`: 274 runs, LIS 27,882, inversions 44,929 | 5,220 `.rdata`, 9,658 `.data` and 498 `.tls` symbols of the relink have no known original address; globals.obj's 2,033 islands hold 917,399 bytes of `.rdata`, 247,076 of `.data`, 707,469 of `.bss`, the 707 of `.tls` and `CONST`'s 512 |
| imports | 280 original, 271 relink | 0 slots (8 equal counted from each IAT's start) | DLL order: original comctl32, d3d9, xinput1_3, kernel32, user32, gdi32, advapi32, shell32, ole32, steam_api, wsock32, d3dx9_38, dinput8, winmm, dsound, binkw32, libvorbisfile; relink advapi32, kernel32, ole32, user32, wsock32, winmm, d3d9, shell32, dinput8, binkw32, d3dx9_38, libvorbisfile, steam_api, comctl32, gdi32, dsound, xinput1_3 | missing: kernel32 `CreateFileW`, `GlobalMemoryStatus`; user32 `CallNextHookEx`, `EnumChildWindows`, `GetClassNameA`, `GetWindowTextA`, `SetWindowsHookExA`, `UnhookWindowsHookEx`; wsock32 #12; none extra |

### The original's `.text` as link.exe laid it out

The inventory reads as link.exe's standard grouping, which the trial links below reproduce: one group per section
name, sorted by the name after `$`; in each group the objects' contributions in command-line order, then the library
members' in the order they were pulled.

| group (inferred) | span | bytes | holds |
|---|---|---:|---|
| `.text` | 0x00401000..0x00eea770 | 11,442,032 | game code to 0x00ec2fed; libcpmt 0x00ec3093.., libcmt ..0x00ee6d43; 11 WSOCK32 import thunks to 0x00ee6d86; the recipe's 47 import-thunk "functions" and DirectInput's data formats (`dinput8.lib`, data in a code section, 0x00ee6e60..0x00ee81e0); 94 game functions 0x00ee81e0..0x00eea770 (Gamebryo's `nigpuprogramcache`, `nirendertargetgroup`, `blk_00ee0000`): pulled after the runtime, so a library of the original's |
| `.text$x` | 0x00eea770..0x00f34eab | 304,955 | the objects' EH funclets, then libcpmt's and libcmt's |
| `.text$yc` | 0x00f34eab..0x00fc7948 | 600,733 | dynamic initialisers (the recipe's `generated/*` units and 534 unlisted), then libcpmt's three |
| `.text$yd` | 0x00fc7948..0x00fde58b | 93,251 | atexit destructors, then libcpmt's three |

The relink's map: `.text` 0x00401000..0x00e7b316 (10,986,262 bytes: game code, then the runtime, then 22 import
thunks), the 1,387 islands `.text$fnv<address>` after it, `.text$x` 310,084, `.text$yc` 289,654, `.text$yd` 75,897.
Of the listed functions, 10,926 that the original has in `.text$yc` (the generated initialisers, plain functions in the
decomp's objects) sit in the relink's `.text`.

What the relink's code is, by the map (bytes): listed functions 11,134,906; the runtime 160,127; code.obj 88,118;
import thunks 132; and 366,732 of other object symbols: 309,123 the units' own EH funclets in `.text$x` and **56,914
in `.text` and `.text$yd` that are neither listed nor runtime** (decomp-only functions that something still reaches:
`??1ArrayView@@QAE@XZ` of `bsaudiomanager_ob1_variant.obj`, a placement `operator delete` of `skyshader.obj`, ...).
Byte identity needs that to be 0.

### The INT3 fill: alignment, no holes

The original `.text` has 488,264 bytes between its pieces (listed functions, listed EH tails, inventory items), the
inventory's INT3 fill exactly. Every gap is shorter than the alignment of the piece after it: 488,250 bytes pad to a
16-byte boundary, 2 to 8, 12 to 4. **There is no hole**: nothing the original's linker removed or padded beyond
alignment, so the fill needs no provider beyond each piece's alignment. Some pieces are aligned to less than 16 (the
library's packed code, import thunks, and a few listed functions: Part 2, "Alignment").

### `.rsrc`: the 24 bytes

The same 17 resources with the same sizes (833,164 bytes of data) and the same directory (704 bytes of tables, 36 of
name strings, 17 data entries: 1,012 bytes). The original's data starts right after the directory, at `.rsrc` + 0x3f4,
and each resource is aligned to 4 (6 bytes of padding in all). The relink's starts at + 0x400 (link.exe begins
`.rsrc$02`, cvtres's data, on a 16-byte boundary: 12 bytes) and aligns each resource to 8 (18 bytes). 12 + 12 = 24.
The original's layout is not what link.exe 9.0's cvtres writes from a `.res`; it reads like a resource section
written by another tool after the link [unverified guess: the `SPAFILE` RCDATA is a Games for Windows LIVE title file,
which a post-build step embeds]. Part 2, "The rest of the image", has the provider.

## Part 2. The mechanisms, tested

Each mechanism ran on a trial link of its own under `C:/fnv-toolchain/link_m3/<name>/`, measured by
`tools/layout_diff.py`. Most trials are link.exe alone on the baseline's inputs (its response file copied and edited:
options, input order; 8 to 66 seconds instead of link.py's 146), some on copies of the inputs edited by scratch
scripts (section names, alignment, extracted library members), one on a link.py run with an uncommitted change that
writes where link.py knows each object section stands in the original (`places.json`). Every trial's commands and
scripts are in the hand-over folder `m3-experiments/` (outside the repository); `tools/link.py` is unchanged in every
commit. The comparison that decides is the raw bytes and the addresses, nothing masked; since no trial puts a stage's
pieces at their original addresses yet, the numbers here are about order and completeness, the precondition.

| trial | what changed | `.text` bytes | listed placed | runs | longest run (functions / bytes) | LIS | inversions | breaks | folds | runtime sections in order | `.rdata` LIS / inversions | imports missing / extra |
|---|---|---:|---:|---:|---|---:|---:|---:|---:|---|---|---|
| `base` | none | 11,762,825 | 65,795 | 44,643 | 4 / 47,140 | 11,512 | 0.2883 | 44,642 | 1,380 | 171 of 581 | 22,003 / 75,029,730 | 9 / 0 |
| `noicf` | `/OPT:NOICF` | 11,894,169 | 65,797 | 44,374 | 4 / 47,140 | 11,656 | 0.2881 | 44,373 | **0** | 171 of 581 | 22,003 / 75,028,896 | 9 / 0 |
| `noref` | `/OPT:NOREF,NOICF` | 15,807,653 | **68,657** | 47,587 | 3 / 36,734 | 12,289 | 0.2899 | 47,586 | 0 | 171 of 599 | 20,158 / 96,434,332 | **0** / 8 |
| `order` | NOICF, `/ORDER` of 61,064 public names | 11,894,153 | 65,797 | 3,550 | 2,776 / 894,109 | 58,694 | 0.0200 | 3,549 | 0 | 171 of 581 | as `noicf` | 9 / 0 |
| `order_statics` | `order` with C names fixed, statics listed | 11,894,169 | 65,797 | 3,356 | 5,142 / 1,536,851 | 58,836 | 0.0184 | 3,355 | 0 | 171 of 581 | as `noicf` | 9 / 0 |
| `liborder` | NOICF, libraries in the original's order | 11,894,153 | 65,797 | 44,374 | 4 / 47,140 | 11,656 | 0.2881 | 44,373 | 0 | 211 of 581 | as `noicf` | 9 / 0 |
| `objorder` | `liborder` with objects by lowest address | | 65,797 | 44,253 | 4 / 47,140 | 18,508 | 0.0853 | | 0 | 214 of 581 | | 9 / 0 |
| `importorder` | `liborder` + an object naming the original's imports in IAT order | | | | | | | | | | | 9 / 0 (DLL order the original's) |
| `secnames` | NOICF, each listed function's section `.text$<address>`, islands too | 11,894,185 | 65,797 | 1,415 | 2,575 / 1,027,915 | 65,780 | **0.0001** | 1,414 | 0 | 171 of 581 | as `noicf` | 9 / 0 |
| `secnames_noref` | `secnames` + NOREF + alignment of 50 sections | 15,807,141 | 68,657 | **83** | **8,048 / 1,909,978** | **68,640** | 0.0001 | **82** | 0 | 171 of 599 | as `noref` | 0 / 8 |
| `runtime_keyed` | + the 318 runtime members extracted, sections keyed | 15,812,397 | 68,657 | 84 | 8,048 / 1,909,978 | 68,640 | 0.0001 | 83 | 0 | **602 of 602** | as `noref` | 0 / 11 |
| `keyed` | everything link.py places keyed: code, funclets, data, literals | 15,807,547 | 68,657 | 211 | 2,052 / 895,165 | 68,640 | 0.0001 | 210 | 0 | 602 of 602 | **28,127 / 714,700** | 0 / 11 |
| `debug` | `noref` + `/DEBUG` | 15,807,653 | | | | | | | | | | debug directory and record in the original's places |
| `const` | `noicf` + globals.obj's `CONST` island named `CONST` | | | | | | | | | | | a `CONST` section between `.tls` and `.rsrc` |

### Identical-code folding (`/OPT:ICF`): the original folded nothing

The relink folds 1,380 listed functions into 350 addresses. In the original, 232 of those groups (1,101 functions)
are byte for byte identical, raw bytes, and still sit at distinct addresses; the other 118 groups differ only where
their rel32 fields do (one target, two call sites). link.exe with `/OPT:ICF` would have folded the 232: **the original
was linked without identical-code folding.** With `/OPT:NOICF` the relink folds nothing (0 relink addresses carry two
listed ones), at a cost of 131,344 bytes of `.text` and 85,680 of `.rdata` (ICF also folds identical read-only data:
literals, vftables). The fold at 0x0045cec0 that `docs/image_diff/compiled.md` names (W4) is one of the 118. The 10
addresses the recipe lists twice are one function under two names, not folds, and need nothing.

This also settles the switch's finding (`docs/ghidra_reanalysis.md`, "The switch, measured"): with nothing folded,
link.exe chooses no representative, so the 3,260 statics named from another copy and the 320 bytes `WinMain` moved
cannot recur. **Verdict: `/OPT:NOICF`.** Together with the next section and the CodeView record (Part 1), the
original's options were those `/DEBUG` implies when `/OPT` is not given: `/OPT:NOREF,NOICF`.

### Unreferenced code (`/OPT:REF`): the original pruned nothing

With `/OPT:NOREF` every one of the 68,657 listed addresses is placed by its own symbol (2,862 missing before), and the
9 missing imports come back. So what kept the 2,799 functions nothing reaches was no reference and no shared section:
**the original's linker pruned nothing**, and its objects held exactly what its image holds. Ours hold more: the
`noref` image has 15.8 MB of code against 12.4, made of 350,923 bytes of link.py's renamed duplicate copies
(`<name>$fnvdup<object>`), 3,161,812 of other decomp-only COMDATs (unlisted compiles, the decomp's own helpers), and
the runtime's members pulled whole (351,826 bytes against 160,127, 65 members more than the original's, 8 imports
more).

So the kept set must be decided by link.py, by address, not by link.exe by reference: every section that is an
original piece (a listed function, its funclets and EH tables, data at a verified address, a kept literal, an island,
a runtime section the original has) stays, one copy per original address; every other section leaves the image
(`IMAGE_SCN_LNK_REMOVE`, which link.py already sets on the objects' emptied TLS copies), and link.py's prune stops
emptying listed functions. Two consequences measured: NOREF keeps a dead section of `blk_00d80000_o2.obj` whose SECREL
relocations name an absolute symbol (`?tlsArr@@3PAIA`), and link.exe stops there (LNK2016, LNK1165; the trials drop
those 3 relocations, the kept-set rule removes the section); and the 17 runtime members only the original has
(`_wopen`, `wfopen`, `strtod`, `qsort_s`, `wcsftime`, `wclog`, ...) are pulled by references from the dead functions:
in `noref` only 7 are missing. The alternative, `/OPT:REF` with the 2,799 as roots (`/INCLUDE`), keeps whatever they
reach and still lets link.exe drop what the original has and nothing reaches; it is not needed once link.py decides.
**Verdict: `/OPT:NOREF` with an explicit kept set.**

### The order file (`/ORDER`)

An order file of every placed listed function's name in original address order. link.exe honours it: the inversions
fall from 0.288 to 0.018, the longest run of one displacement grows from 4 functions to 5,142 (1.54 MB), and **the
first 25 functions sit at their original addresses** (0x00401000..0x00401500, 941 bytes: the only trial with anything
in place). What it taught, each measured:

- link.exe decorates an order file's C names itself: for `_FUN_005b9260` it looked for `__FUN_005b9260` (142
  LNK4037). C names are written without their leading underscore.
- **Static functions cannot be ordered**: all 4,733 static listed functions give LNK4037 "does not exist". They would
  need unique public names first (link.py can promote and rename).
- Only COMDATs are ordered: code.obj's islands (plain sections) cannot be, and the runtime's assembly members are not
  COMDATs at all.
- Ordered COMDATs come first in their group, in the file's order; everything unordered follows in input order. So the
  runtime lands after the game code as in the original, but nothing ordered can go after it (the 94 game functions,
  the thunk functions and DirectInput's data the original has there), and the funclets, initialisers and destructors
  stay in their own groups.

The first place it stops working is 0x00401460, where the original has two islands (0x00401460 and 0x00401480, 25
and 115 bytes) that the relink sorts after the whole `.text` group: everything after shifts by 160 bytes. Then the
statics, the islands, the dead functions and the initialisers. **Verdict: works for public COMDATs of one group;
superseded by section names, which have none of these limits.**

### Object and library order on the link line

The order of the inputs moves only what nothing else orders: unordered contributions, and the order in which
link.exe pulls library members (the runtime's layout, the import table). With the libraries in the original's order
(libcpmt before libcmt, as the original pulled them; import libraries in the original's DLL order) the runtime's
sections improve from 171 to 211 of 581 in order (inversions 43,450 to 20,520), and with the objects sorted by their
lowest listed address too, to 214; the listed functions' inversions fall to 0.085. Neither moves the runtime into its
span, which follows all objects in any input order. The pull order follows the order link.exe resolves names in,
and link.py's weak externals resolve only after the library search fails: comctl32, xinput1_3, gdi32 and dsound came
out last. **Verdict: input order cannot reproduce the runtime; the import table's DLL order can be fixed this way
(below, "Imports").**

### Section-name sorting: the mechanism

link.exe sorts the contributions of one output section by their full section name (the group, `.text` before
`.text$x`, then by the text after `$`), and keeps input order only among equal names. globals.obj (`.rdata$G<address>`)
and code.obj (`.text$fnv<address>`) already use this among themselves. The trials extend it to everything:

- `secnames`: each listed function's section renamed `.text$<original address>` (68,657 sections), code.obj's islands
  `.text$<address>`. LIS 65,780 of 65,797, inversions 0.0001, 1,415 runs. Statics and the generated initialisers sort
  with the rest: a section name is not a symbol name.
- `secnames_noref`: with `/OPT:NOREF,NOICF` and the alignment of the 50 sections at an address that is not a multiple
  of 16 lowered to what the address allows. **68,640 of 68,657 listed functions in the original's relative order, 82
  displacement changes left (from 44,642), the longest run 8,048 functions (1.91 MB).** Every one of the 82 is a known
  kind: 33 are the 17 names link.exe takes from another object's copy, whose section is not renamed (link.py must make
  the listed unit's copy the one kept); 20 are islands the original has and code.obj does not provide (code.obj makes
  only the islands something references; the original keeps dead ones too), and 5 more initialiser and destructor
  islands of that kind; 10 alignment; 5 NVAPI's stubs and DirectInput's data; 9 runtime pieces, which still sat in
  plain `.text`, before every keyed section.
- `runtime_keyed`: the 318 members of the original extracted from the SP1 `libcmt.lib`/`libcpmt.lib` into objects,
  their 604 placed sections renamed by original address, linked before the libraries: **the runtime's 602 placed
  sections are in the original's order, inversions 0**, interleaved by address with the game code. 98 sections the
  inventory places name nothing their member defines and stayed unkeyed.
- `keyed`: every section link.py itself places (`places.json`): 75,149 code sections (listed functions, funclets,
  handler stubs), 34,374 `.rdata`, 2,005 `.data`, 577 `.bss`, and the literals link.py keeps at an original address.
  `.rdata`: LIS 22,003 to 28,127 of 28,637, inversions 75,029,730 to 714,700. Two rules found: 520 data sections hold
  items of several original places (non-COMDAT `.rdata` of 268 objects among them: 138,521 bytes) and must be split
  into one section per item before they can be keyed; and copies link.py verified at the owner's address (`$fnvdup`
  copies, another unit's identical COMDAT) got the owner's key and lay next to it (156 breaks): only the owner of an
  address gets its key, the copies leave.
- Cost: link.exe takes 48 to 66 seconds with about 110,000 distinct section names (8 seconds without).
- Mechanics: `tools/coff_edit.py`'s `set_section_name` takes 8 bytes; the trials wrote COFF long names (`/<offset>`
  into the string table, which the COFF format allows in objects and link.exe reads), as gen_code's writer does.
- What it does to grouped names: a library's plain `.text` sorts before every key unless its member is extracted;
  link.exe's own groups stay where it puts them (`.idata$5` first in `.rdata`, `.CRT$X*`, the debug directory at the
  head of plain `.rdata`, `.rdata$T`, `.rdata$debug`, `.rdata$r`, `.rtc$*`, `.xdata$x`, `.idata$2..6`), so a key must
  carry the prefix of the group the original has the piece in (`.xdata$x<address>` for an EH table) to land on the
  right side of them. The `.CRT$X*` names are not needed by the runtime (it reads `__xc_a` and the other bounds by
  address), only their order is.

**Verdict: section names keyed by original address are the mechanism.** They order code, statics, initialisers,
funclets, data, literals and the runtime in one rule, and leave link.exe nothing to decide. /ORDER and input order
become unnecessary.

### Alignment and the INT3 fill

All 488,264 bytes of fill are alignment (Part 1), so a section's alignment and its key are all the linker needs. In
`keyed` 564 code sections sit at an original address that is not a multiple of 16 (the runtime's own keep the
libraries' alignment); lowered to the largest power of two that divides the address, 10 or 11 breaks remain where a
section at a 16-aligned address is packed closer to its predecessor than the original has it (0x00be0b20,
`NiD3DPixelShader::SetD3DPixelShader`, 4 bytes after its predecessor where the original leaves 16; the decomp's
section is aligned to 4). The rule that covers both: **a piece's alignment is the smallest power of two that divides
its original address and exceeds the gap before it** (at most 16). It needs no image bytes: the recipe and the
inventory give every start and size.

### String pooling and the literals

330 units compile with `/GF` and 1,718 with `/O2` (which implies it), so their string literals are pooled COMDATs
(`??_C@...`); the 1,268 `/Od` units without `/GF` put theirs in their object's `.rdata` (`$SG` symbols) among other
items. link.py keeps a literal only where its bytes are what the original points at, and so knows each kept literal's
original address: 9,708 sections in `keyed`. Keyed by it, they sort into the original's order. The relink holds
48,068 read-only COMDAT copies with no known address (every object that uses a literal has its own copy; link.exe
keeps one): with NOICF and NOREF they must leave by the kept-set rule, one copy per original address. The `$SG`
literals of `/Od` units are part of the 520 sections that need a split.

### The rest of the image

- **`.rsrc`**: the original's directory differs from what link.exe's cvtres writes in three fields only: every
  directory table has version 4.0 (cvtres: 0), every data entry code page 1252 (cvtres: 0), and the data starts at
  the directory's end and is aligned to 4 (cvtres: 16, then 8). The tables, strings and entries are otherwise laid
  out alike (24 tables, 2 name strings, 17 entries, at the same offsets). Provider: a resource writer of ours that
  emits one `.rsrc$01` section with the directory and data laid out that way and DIR32NB relocations at the 17 data
  entries, instead of `original.res` through cvtres. Not linked in this plan; its acceptance is `.rsrc` equal byte for
  byte at the original's address.
- **`.reloc`**: link.exe builds it from the relocations of what it links, so it follows the layout; the two base
  relocation sets (layout_diff's `relocations`) are the gauge, 41,952 at the same address by chance today.
- **The debug directory**: `debug` shows link.exe 9.0 with `/DEBUG` placing the 28-byte directory at the head of plain
  `.rdata` (right after `.CRT$XTZ`) and the CodeView record in `.rdata$debug` right after `.rdata$T`: exactly the
  original's places (0x01011410 and 0x01101494). The record's contents are the link's own (GUID, age, our PDB path: 76
  bytes against the original's 80): Part 3.
- **`CONST`**: an object section named `CONST` becomes an image section between `.tls` and `.rsrc`, as in the
  original. Its contribution must be NVAPI's two strings, 31 bytes (`const` made it 512: globals.obj's island holds
  the raw section's padding), and writable like the original's (characteristics 0xc0000040; globals.obj's `.rdata`
  flags made it 0x40000040).
- **Imports**: the original's kept set brings back the 9 missing imports (`noref`). The IAT's DLL order is the order
  of first pulls: with the import libraries in the original's order and a generated object linked first that names
  every original import, in slot order, as an undefined external, the DLL order is exactly the original's
  (`importorder`). The order inside a DLL is not yet pinned: link.exe did not take it from that object (winmm came out
  exactly reversed, ole32 and comctl32 rotated by one, steam_api right), nor from the import library's member order.
  An open item for the imports stage, with three candidates to try in this order: the object's names reversed; one
  generated import library per DLL holding only the original's imports in slot order; one object per import.
- **TLS**: the directory is tlssup.obj's `.rdata$T`, an extracted member's section like any other; the template's
  bytes are already the original's (rule 1).
- **Exports**: none in either.

## Part 3. What cannot match, stated up front

Your plain image is the Steam file with only `.text` replaced from memory (`tools/dump_image.py`), so it carries what
Steam's wrapper changed after the original's link. And a link writes a few values of its own every time. Neither can
be rebuilt from source.

| what | why it cannot match | fallback |
|---|---|---|
| `.bind` (466,944 bytes) | Steam's wrapper, added after the link | left out of the comparison (layout_diff compares sections by name) |
| the wrapper's header fields: entry point 0x014092ee (its stub), 8 sections, size of image | the wrapper's | compared with what a link without the wrapper writes: entry point 0x00ecc4db (libcmt's `_WinMainCRTStartup`, named by the library match and by the stub's own header), 7 sections, the image ending with `.reloc`. Facts link.exe writes itself, not copies |
| the security directory (file offset 0x00fc7200, 5,448 bytes, past the end of the file) | the stripped Authenticode signature of the file before the wrapper | a known difference of 8 header bytes |
| the bytes from 0x40 to the PE header | link.exe writes its DOS stub and a Rich header that counts our objects by compiler build (11 records for 2,988 objects); the original's 224 bytes hold neither, and its PE header starts at 0x120, ours at 0x108. By our reading the wrapper's; unverified: an unwrapped executable (the GOG build) would show what the original's link wrote | a known difference for 0x40..0x120; a `/STUB` of ours of the right size puts the PE header at 0x120, so every field after it is at the original's offset (decision c) |
| the time stamp, the checksum | the link's own | zeroed, as the kit's checkpoint does |
| the debug directory's time stamp (4 bytes), the CodeView record's GUID (16) and age (4) | the link's own; the GUID is random per link | zeroed in the comparison like the header's stamp. `/DEBUG` puts the directory and the record at the original's places (Part 2) |
| the PDB path in the record | the original's is 55 characters (`D:\_Fallout3\...\FalloutNV.pdb`), ours names where we write the PDB | a `/PDB:` path of ours of the same length keeps the record's size and everything after it in place; the path's bytes stay a known difference (decision b) |
| the IAT's order inside a DLL (not yet pinned) | link.exe's own resolution order | three candidates (Part 2, imports); failing those, a post-link step that reorders the IAT's slots and the references to them: it only moves bytes our objects produced |
| `.rsrc` as cvtres writes it | three fields and the alignment (Part 2) | a resource writer of ours that lays out the user's resources the original's way |

**Where the line runs.** Legitimate: whatever link.exe writes from our objects and generated objects; generated
objects that write the original's facts (an address, an alignment, a layout rule, a list of names) without its bytes;
a post-link step that only moves bytes our objects produced; and the debt, the islands of code nothing compiles and
data nothing defines, copied from your image at build time into `code.obj` and `globals.obj`, outside the repository.
Not legitimate: copying any other bytes of the image into the relink, which would be the CodeView record, the header
area from 0x40, the security entry, `.bind`. A relink made that way would match by construction and prove nothing.

**The debt grows a little.** Byte identity needs every unlisted code item of the original in place, not only the ones
something references: about 97 KB in place of today's 87,921 bytes (the EH that compiles differently 11,447, the
initialisers, destructors and their EH 73,548, the unlisted functions 4,741, NVAPI's stubs and loader 2,302, and
DirectInput's data formats 4,976, which move from globals.obj's `.rdata` into code). The runtime's members are not
debt: they come from the user's own toolchain libraries, extracted at link time like today's library search, and are
Microsoft's code, not the game's.

**Decisions for the manager** (asked at G2): (a) the design of Part 2: link.py keys every contribution by original
address, extracts the 318 runtime members, links `/OPT:NOREF,NOICF` and removes non-original sections itself; (b)
`/DEBUG` with the record's contents a known difference, and whether to give `/PDB:` a path of the original's length;
(c) whether to give link.exe a `/STUB` of ours so the PE header starts at 0x120.

## Part 4. The stages

Every stage is measured by `tools/layout_diff.py` on its own relink, raw bytes, no masking (the column "differ
outside the dwords both relocate" is a diagnostic: code in place whose data is not yet differs only there). Every
stage changes what runs, so each ends with the manager's boot and play test (`docs/rebuild.md` steps 8 and 9), and the
static checks of `docs/image_diff/` are rerun where the stage touches what they read. Each is sized for one worker
session; 3b and 3c are split in two. The numbers in brackets are the baseline's.

The order differs from the sketch in the brief that asked for this plan (functions at their addresses first, the
functions nothing reaches after) for two measured reasons. Every listed function the relink drops shifts everything
after it: in `secnames` 1,302 of the 1,414 breaks were dropped functions, so the kept set comes first. And `.text`
cannot equal the original byte for byte before the data does, because its relocated dwords hold data addresses: code
in place is checked outside those dwords until 3d, and raw from there on.

### 3a. The original's kept set, and the original's link options

- **What changes**: `tools/link.py` links `/OPT:NOREF /OPT:NOICF`. Its prune (`--step final`) becomes a kept set: the
  owners of original addresses stay (listed functions, their funclets and EH tables, data verified at an address, the
  literals kept at one, the islands, the runtime), one section per original address; every other object section
  leaves the image (`IMAGE_SCN_LNK_REMOVE`, its associative sections with it), the renamed duplicates among them. No
  listed function is emptied any more. The 17 names link.exe takes from another object's copy keep the listed unit's
  copy.
- **Done when**: listed functions placed 68,657 [65,795]; folds 0 [350 addresses, 1,380 functions]; code attribution:
  renamed duplicate copies 0, other object symbols outside `.text$x` 0 bytes [56,914]; runtime members with code 318
  and 318, none only on one side [17 and 16]; imports 280, none missing or extra [9 missing]; link.exe 0 unresolved, 0
  LNK2005; the static checks' stop counts not up.
- **First**: whether a removed section's relocations still pull library members (if they do, the 16 extra members
  stay); then each kept piece that reaches a removed section is a rule, a source patch or a reason to keep it.
- **Depends on**: nothing. **Risk**: code that runs today reaching decomp-only code (the 56,914 bytes): each case is
  found by the link (an unresolved name) or by the attribution. **Boot**: yes.

### 3b1. Game code at its original addresses

- **What changes**: `tools/coff_edit.py` writes long section names (`/<offset>`). `tools/link.py` names every kept code
  section `.text$<original address>`: listed functions (statics and the generated initialisers included), funclets and
  handler stubs by their own address, and sets each section's alignment by the rule (the smallest power of two that
  divides the address and exceeds the gap before it, at most 16). `tools/gen_code.py` writes one island per unlisted
  code item of the inventory (every one, referenced or not), each unpadded, named and aligned the same way.
- **Done when**: listed functions at their original address 68,657 [0]; islands at theirs, all [0]; displacement
  breaks 0 [44,642]; `.text` virtual size and the code before the runtime (0x00401000..0x00ec3093) equal outside the
  relocated dwords.
- **Depends on**: 3a. **Risk**: the keys' prefix around the runtime (next stage); link time (66 s measured with
  110,000 names). **Boot**: yes.

### 3b2. The runtime and the rest of `.text`

- **What changes**: `tools/link.py` extracts the original's 318 members from the user's SP1 `libcmt.lib` and
  `libcpmt.lib` into its out-dir at link time, keys their sections by the inventory's placements and links them as
  objects before the libraries (the 98 sections the trial could not key need their member's own section numbers); the
  11 WSOCK32 import thunks become generated code at 0x00ee6d44 (`jmp dword ptr [slot]`, so link.exe makes none and
  nothing sits in plain `.text`); DirectInput's data formats move from globals.obj into a code contribution at
  0x00ee6e60; NVAPI's stubs keep their 2-byte alignment; the game's own definitions of runtime names (operator new and
  delete, the 15 `basic_string` members) are reconciled with the members now linked as objects (LNK2005 otherwise).
- **Done when**: runtime sections at their original address 702 of 702 [0]; plain `.text` empty; `.text` 12,440,971
  bytes at 0x00401000, every byte equal outside the relocated dwords that point into data [11,431,008 differ]; the
  rest waits for 3c and 3d.
- **Depends on**: 3b1. **Risk**: the members as objects (every section of a member is linked, not only what is
  pulled); same-bytes runtime functions (findings section 11) placed by evidence, as the inventory does. **Boot**: yes.

### 3c1. Read-only data at its original addresses

- **What changes**: `tools/link.py` keys every kept read-only data section by its original address with the prefix of
  the group the original has it in (`.rdata$G` between the debug directory and `.rdata$T`, `.rdata$r` after the
  CodeView record, `.xdata$x` for EH tables; the CRT tables keep their `.CRT$X*` names), the inferred groups anchored
  like `.text`'s (the IAT, the CRT tables, the debug directory, the TLS directory, the record, the import directory);
  the 520 sections that hold items of several original places are split into one section per item (a new
  `coff_edit` operation: bytes, symbols and relocations moved, references through the section symbol rebased); each
  literal keyed by the address link.py keeps it at, one copy per address; globals.obj's islands keyed with the same
  prefixes (`tools/gen_globals.py`); the runtime's read-only data keyed (the extracted members); `/DEBUG` and `/PDB`
  (decision b).
- **Done when**: `.rdata` data symbols at their original address, all [0 of 28,387]; `.rdata` at 0x00fdf000, 1,716,300
  bytes, every byte equal but the relocated dwords that point into `.data`, `.bss` and `.tls` and the record's GUID
  and age; the debug directory at 0x01011410, the TLS directory at 0x0110147c, the import directory at 0x0118062c.
- **Depends on**: 3b2 (`.rdata` starts where `.text` ends). **Risk**: the split (the largest new edit); RTTI records
  and vftables that link.py copies from the image already sit in globals.obj's islands and must keep their owners
  (rules 2 and 3). **Boot**: yes.

### 3c2. The import table and `CONST`

- **What changes**: the import libraries in the original's DLL order and a generated object naming the original's 280
  imports in slot order, linked first (`importorder`); the order inside each DLL by the first of the three candidates
  that works (the names reversed; one import library per DLL holding the original's imports in slot order; one object
  per import), else the post-link reordering of Part 3; `CONST` as a writable section of NVAPI's 31 bytes.
- **Done when**: imports at the same slot 280 of 280 [0]; the IAT at 0x00fdf000, 1,188 bytes, and the import
  directory, lookup table and names equal; `CONST` at 0x01273000, 31 bytes, equal.
- **Depends on**: 3c1. **Risk**: the order inside a DLL is open. **Boot**: yes (imports bind at load).

### 3d. Writable data: `.data`, `.bss`, `.tls`

- **What changes**: the same keys for writable sections (`.data$G`, `.bss$G`), split where a section holds several
  items; the runtime's writable data keyed; globals.obj's `.bss$Gplaceholders` (7,616 bytes after all `.bss` today)
  given original addresses or removed; the TLS template's section at the original's place (its bytes are already the
  original's).
- **Done when**: `.data` at 0x01183000, 977,564 bytes virtual and 262,656 raw, equal; `.tls` 709 bytes at 0x01272000,
  equal; data symbols at their original address, all [0 of 27,979]; with 3c, the relocated dwords that differ are 0 in
  every section; the base relocation sets equal (351,931 both, none on one side only) [41,952 common].
- **Depends on**: 3c2. **Boot**: yes.

### 3e. Headers, `.rsrc`, `.reloc`

- **What changes**: `tools/link.py` writes the resource section itself (one `.rsrc$01` with the directory in the
  original's layout: version 4.0 in every table, code page 1252 in every entry, data from the directory's end aligned
  to 4, DIR32NB relocations at the 17 entries) in place of `original.res`; `/STUB` (decision c).
- **Done when**: `.rsrc` at 0x01274000, 834,184 bytes, equal [17 of the same size, 0 at the same offset]; `.reloc`
  821,732 bytes equal; every directory but the security directory equal; every header field equal but the wrapper's,
  the stamps and the checksum.
- **Depends on**: 3d. **Boot**: yes, short.

### 3f. The whole image

- **What changes**: `tools/layout_diff.py` learns the known differences of Part 3 and prints one checkpoint: the
  SHA-256 of the relink and of your plain image with those bytes zeroed and `.bind` left out, which must be equal.
  `docs/rebuild.md` gets the new checkpoint, `docs/plan.md` the milestone.
- **Done when**: every byte of the file equal at the same offset except the time stamp (4), the checksum (4), the debug
  time stamp (4), the record's GUID and age (20, and the path if decision b keeps ours), the bytes 0x40..0x120 (if
  decision c), the security entry (8), the wrapper's header fields, and `.bind` with its section header.
- **Depends on**: 3e. **Boot**: the manager's full play test, and the static checks rerun on the new relink.

## The trial links and their records

Under `C:/fnv-toolchain/link_m3/` (outside the repository; 1.24 GB in all; each holds an executable or objects of your
bytes, never shared): `base` (the baseline, 148 MB with its edited and generated objects), `noicf`, `noref` (with its
one edited object), `order`, `order_statics`, `liborder`, `objorder`, `importorder`, `importorder_noref` (42 to 57 MB
each: an executable, a map and a response file), `secnames` and `secnames_noref` (122 and 137 MB, with a renamed copy
of every object), `runtime_keyed` (65 MB, with the 318 extracted members), `places` (115 MB: a link.py run with the
places dump, no link), `keyed` (143 MB), `debug` (92 MB, with its PDB), `const` (49 MB). The scripts that made each (`rsp_link.py`,
`secnames.py`, `runtime_keyed.py`, `keyed.py`, `make_order.py`, `make_input_order.py`, `import_order.py`,
`drop_bad_secrel.py`, `rename_section.py`) and the one change to `tools/link.py` (`places_dump.diff`: the places dump)
are in the hand-over folder `m3-experiments/` with a README of the commands, so an implementation session can replay
any trial.
