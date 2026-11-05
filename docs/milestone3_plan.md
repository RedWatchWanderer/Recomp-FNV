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
- **Code attribution and the kept set**: the relink's code bytes by what the map names there: a listed function,
  code.obj, a runtime member, an import thunk, or another symbol of an object (EH funclets; code the original does not
  have); and the data symbols by provider, with and without an original address (`kept_data_symbols`).
- **EH**: per parent, the original's first EH piece against the relink's (code.obj's island, else the parent's own
  funclets), with the same order measures.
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
| `objorder` | `liborder` with objects by lowest address | 11,894,156 | 65,797 | 44,253 | 4 / 47,140 | 18,508 | 0.0853 | 44,252 | 0 | 214 of 581 | as `noicf` | 9 / 0 |
| `importorder` | `liborder` + an object naming the original's imports in IAT order | 11,894,153 | 65,797 | 44,374 | 4 / 47,140 | 11,656 | 0.2881 | 44,373 | 0 | 211 of 581 | as `noicf` | 9 / 0 (DLL order the original's) |
| `importorder_noref` | `importorder` with NOREF | | 68,657 | | | | | | 0 | | | 0 / 7 (DLL order the original's) |
| `secnames` | NOICF, each listed function's section `.text$<address>`, islands too | 11,894,185 | 65,797 | 1,415 | 2,575 / 1,027,915 | 65,780 | **0.0001** | 1,414 | 0 | 171 of 581 | as `noicf` | 9 / 0 |
| `secnames_noref` | `secnames` + NOREF + alignment of 50 sections | 15,807,141 | 68,657 | **83** | **8,048 / 1,909,978** | **68,640** | 0.0001 | **82** | 0 | 171 of 599 | as `noref` | 0 / 8 |
| `runtime_keyed` | + the 318 runtime members extracted, sections keyed | 15,812,397 | 68,657 | 84 | 8,048 / 1,909,978 | 68,640 | 0.0001 | 83 | 0 | **602 of 602** | as `noref` | 0 / 11 |
| `keyed` | everything link.py places keyed: code, funclets, data, literals | 15,807,547 | 68,657 | 211 | 2,052 / 895,165 | 68,640 | 0.0001 | 210 | 0 | 602 of 602 | **28,127 / 714,700** | 0 / 11 |
| `debug` | `noref` + `/DEBUG` | 15,807,653 | | | | | | | | | | debug directory and record in the original's places |
| `pdbalt` | `debug` + `/PDBALTPATH:<the original's path>` | | | | | | | | | | | the record holds the original's path, 80 bytes, age 1 |
| `stub` | `noref` + `/STUB` of 152 bytes | | | | | | | | | | | e_lfanew 0x120, the original's |
| `const` | `noicf` + globals.obj's `CONST` island named `CONST` | | | | | | | | | | | a `CONST` section between `.tls` and `.rsrc` |
| `modbuild_mid` | `secnames_noref` + a new 64-byte function keyed after 0x0040a140's | | 68,657 | 84 | 8,048 / 1,909,978 | 68,640 | 0.0001 | 83 | 0 | | | one break more; 199,076 names after it move by 64, none before |
| `modbuild_end` | the same function keyed at the end of `.text` | | 68,657 | 83 | 8,048 / 1,909,978 | 68,640 | 0.0001 | 82 | 0 | | | nothing moves |

### Identical-code folding (`/OPT:ICF`): the original folded no code

The relink folds 1,380 listed functions into 350 addresses. In the original, 232 of those groups (1,101 functions)
are byte for byte identical, raw bytes, and still sit at distinct addresses; the other 118 groups differ only where
their rel32 fields do (one target, two call sites). link.exe with `/OPT:ICF` would have folded the 232: **the original
was linked without identical-code folding.** With `/OPT:NOICF` the relink folds nothing (0 relink addresses carry two
listed ones), at a cost of 131,344 bytes of `.text` and 85,680 of `.rdata` (ICF also folds identical read-only data:
literals, vftables). The fold at 0x0045cec0 that `docs/image_diff/compiled.md` names (W4) is one of the 118. The 10
addresses the recipe lists twice are one function under two names, not folds, and need nothing.

This also settles the switch's finding (`docs/ghidra_reanalysis.md`, "The switch, measured"): with nothing folded,
link.exe chooses no representative, so the 3,260 statics named from another copy and the 320 bytes `WinMain` moved
cannot recur. **Verdict: `/OPT:NOICF`.**

Corrected by stage 3a: the original's link had ICF semantics for COMDATs. libcmt's `L"\0"` and the units'
`__real@00000000`, four zero bytes under two names, are one item at 0x01011d78 (`docs/link.md`, "What `link.py`
does", step 5, rule 7), which only folding identical read-only COMDATs gives. Its code shows none because the listed
functions are not COMDATs, or none that folding could merge. The verdict stands: the relink folds nothing, and
link.py gives each original address one storage (rule 7 for that item).

### Unreferenced code (`/OPT:REF`): the original pruned no listed function

With `/OPT:NOREF` every one of the 68,657 listed addresses is placed by its own symbol (2,862 missing before), and the
9 missing imports come back. So what kept the 2,799 functions nothing reaches was no reference and no shared section:
**the original's linker pruned no listed function** (COMDATs it did prune: the correction below). Ours hold more: the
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

Corrected by stage 3a: "pruned nothing" holds for the listed functions only. The original's link had REF semantics for
COMDATs: 155 of its 318 runtime members are partial in its image (`wcerr.obj` 1 of 240 code sections, `vsprintf.obj`
2 of 7; whole they are 237,057 bytes, the original holds 146,453), `__vscprintf` is absent, and so are the 2.3 MB of
decomp-only COMDATs (the unlisted compiles: out-of-line inlines, template instances), which a NOREF link would keep.
Its listed functions survive because they are not COMDATs, or are COMDATs a dead non-COMDAT section still
references: link.exe prunes by relocation from kept sections, not by reachability, which is why the 2,799 functions
nothing reaches prove nothing about REF. The verdict stands: the relink's options need not be the original's, its
layout must be, and NOREF with the kept set by address reproduces a pruned original deterministically. The library
code the original pruned (23 members, 6 imports) leaves in 3b2, which links each of the 318 members as an object with
only its placed sections.

### The order file (`/ORDER`)

An order file of every placed listed function's name in original address order. link.exe honours it: the inversions
fall from 0.288 to 0.018, the longest run of one displacement grows from 4 functions to 5,142 (1.54 MB), and **the
first 25 functions sit at their original addresses** (0x00401000..0x00401500, 941 bytes: the only trial with anything
in place). What it taught, each measured:

- link.exe decorates an order file's C names itself: for `_FUN_005b9260` it looked for `__FUN_005b9260` (142
  LNK4037). C names are written without their leading underscore.
- **Static functions cannot be ordered**: all 4,733 static listed functions give LNK4037 "does not exist". They would
  need unique public names first (link.py can promote and rename).
- Only COMDATs are ordered: code.obj's islands (plain sections) cannot be, and neither can 62 of the runtime's 702
  placed sections (25,378 bytes: `memcpy`, `memset`, `strlen`, `strcat`, `ftol2`, `alloca16`, the Pentium 4 math
  members: assembly, not COMDATs; 542 are COMDATs, 98 the trials could not name). Every unit of the recipe compiles
  with `/Gy`, so every game function is a COMDAT.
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

### The funclets

Measured per parent (the EH pieces of each listed function: the recipe's 1,954 EH tails and the inventory's other
pieces, 4,189 parents): the relink's first piece is code.obj's island at that address for 247 parents (the EH that
compiles differently), else the lowest of the parent's own funclets in its unit's object. In order among themselves:
502 of 4,189 in the baseline (`.text$x` in input order), 3,930 of 4,189 in `keyed` (inversions 4,131,654 to 508,814).
What is left is the funclet sections whose places name several original bases (left unkeyed, they sort after every
key) and the same copies rule as for code. Same mechanism, same two rules: key the owner's section by its own original
address, split nothing (a parent's funclets are one contiguous piece in the original; where they are not, one key per
piece needs the split of the data side).

### The data side

The same keys order data too (`keyed`: `.rdata` LIS 22,003 to 28,127 of 28,637), and the breaks that remain show the
harder questions, by the providers of the two neighbours (`keyed`, `.rdata`): 1,482 and 584 at a change between an
object's item and globals.obj's island, 477 + 31 + 2 out of order, 468 and 309 inside one provider. Three causes, each
seen in the examples:

- **Sections that hold several original items** (520): left unkeyed, they sort before every key; `caravanmenu.obj`'s
  `DAT_01012054` sits 218,948 bytes early. The split.
- **Alignment and packing**: the original packs its literals (`Turbo`, `Paralysis` and `Open` are 4, 16 and 16 bytes
  apart where the relink leaves 16 more each): the objects' literal sections are aligned and padded to 4 or more. The
  alignment rule applies to data as to code, and a literal's section must end at its terminator (link.py already
  computes literal extents that way).
- **Extents**: an object's item longer than the original's moves everything after it (a vftable of
  `bgsdehydration.obj` 40 bytes longer than the original's item before globals.obj's next island). link.py already
  counts 14,134 placement ends that are not the original's and 168 addresses inside an object's item past its original
  bytes. One owner per original item, with the original's extent: an object's section only where its bytes over that
  extent are the original's and it ends there; else the original's bytes from globals.obj (data debt) or a source fix
  (the declaration's size).

globals.obj's islands and the objects' own data are then one sequence: both keyed `$G<address>`, one owner per
address, by the rule link.py already applies to every placement (rules 2 to 7: vftables, RTTI records, literals,
statics). The RTTI records are the clearest case: the objects define 26,254 RTTI sections (587,295 bytes) that no kept
piece reaches once option A gives every placed class the original's records from globals.obj: they leave by the
kept-set rule, and globals.obj's copies take the original's places in `.rdata$r`.

### The kept set, counted

Every object section of the link (the `places` run), by whether link.py knows its original address:

| | code sections | code bytes | data sections | data bytes | rule |
|---|---:|---:|---:|---:|---|
| with an original address (a verified place or a kept literal) | 75,320 | 11,818,053 | 37,278 | 1,159,648 | kept, one per original address (the owner; copies verified at the owner's address leave) |
| decomp-only helpers and data (unlisted compiles) | 27,946 | 1,008,170 | 247 | 29,890 | removed |
| the same, in `_variant` twins | 19,310 | 1,287,729 | 806 | 33,083 | removed |
| the objects' own initialisers and atexit destructors (`??__E`, `??__F`) | 7,292 | 162,366 | | | removed (the original's table and its initialisers are listed functions or islands) |
| link.py's renamed duplicates (`<name>$fnvdup<object>`) | 2,603 | 331,108 | 3,743 | 21,215 | removed |
| copies of a name an addressed section defines (inline COMDATs, `_variant` twins) | 321 | 13,180 | 970 | 15,791 | removed |
| the decomp's own RTTI records, vftables, EH tables, literals | | | 26,254 + 2,353 + 1,209 + 101 | 587,295 + 27,516 + 69,532 + 6,341 | removed (globals.obj holds the original's, rules 2-7 and option A) |

The rule for every removed kind is the same: a section without an original address leaves the image unless a kept
section reaches it, and in the unmodified build that "unless" must never happen (the baseline's 56,914 bytes of
decomp-only code still reached are each a binding to fix). `tools/layout_diff.py` reports the kept set as the
attribution of code (`code`) and of data symbols (`data`, `kept_data_symbols`: by provider, with or without an
original address), and a stage is done with "without" at zero for the objects.

### The runtime's members

The extraction links the original's 318 members, all of them, from the user's own SP1 libraries: Microsoft's code
from the user's toolchain, not the game's, so not debt (nothing of it is shipped). That settles both one-sided lists:

- **The 17 the original has and the relink lacks** (`noref` still lacks 7: `qsort_s`, `stati64`, `wcsftime`,
  `wsetenv`, `wstati64`, `wclog`, `wcout`). No object of ours references a name only they define; the original pulled
  them through its own references. Linked as objects they are present by construction. `wclog.obj` brings `wflog`'s
  initialiser, and with the runtime's data keyed, `codecvt<char>::id` sits at the original's address: the game's
  initialiser and libcpmt then use one storage, as in the original, and the R8 and wflog items of `docs/link.md`
  ("Hazards", copies of data and initialiser order) should close by layout, provided the runtime's own initialiser
  entries take their original slots in the C++ table (slots 3, 7 and 51,133: the table's pieces keyed by slot,
  code.obj's and the members' `.CRT$XCU` alike). [Measured in 3b2, before any data layout; the static checks and a
  boot decided.
  - R8 closed by step 1's runtime-owner rule (objects first): one storage, globals.obj's.
  - The filebuf closed by the binding of writable storage that the objects' code uses where the member's own
    variable starts in the original. A `.bss` variable has no bytes by which data could be placed.
  - The initialiser order closed with the runtime's 3 entries named in code.obj's table at their slots, and the
    members' own registrations deleted.
  - The filebuf is `wcerr.cpp`'s, not `wclog`'s: 3b2, inventory follow-up.]
- **The 16 the relink has and the original lacks**: 6 define names no object references (`_filwbuf`, `fgetwc`,
  `initcoll`, `nomemoryh`, `rmtmp`, `xgetwctype`: other members pulled them); `cin`, `cout`, `regex` and `wlocale`
  define 262 to 1,032 common template names each, referenced from 2 to 450 objects, which link.exe resolved to them
  first. With the 318 linked ahead of the libraries those names resolve to the extracted members, and no member more
  is pulled unless a name only it defines is referenced: the stage's number is 0 members pulled from the libraries.
  The 15 `.CRT$XCC` initialiser entries the relink runs today (cout, cin, xlock, wcerr, iosptrs) are the members' own
  registrations: each either takes the slot the original has for it or leaves with its member.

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
  original's places (0x01011410 and 0x01101494). `pdbalt`: link.exe 9.0 accepts `/PDBALTPATH` (its `/?` does not list
  it; no warning): with `/PDB:<our PDB in the link folder>` and `/PDBALTPATH:<the original's 55-character path>` the
  record holds the original's path and is 80 bytes like the original's, and its age is 1 like the original's (a new
  PDB; an existing one would raise it). Left to differ: the GUID and the directory's time stamp (Part 3).
- **The headers**: `stub`: with `/STUB:` a stub of 152 bytes (link.exe's own default stub, padded with zeros), link.exe
  writes its Rich header at 0x98..0x108 and the PE header at **0x120, the original's e_lfanew**. The length follows from
  the Rich header's size, 16 + 8 per record + 8, and link.exe's 24 bytes of zeros before the PE header: 0x120 - 24 -
  (24 + 8 x 11 records) = 152. The record count is a property of the inputs (11 today), so link.py computes the length
  from them. [Corrected by stage 3e: link.exe writes 8, 16 or 24 zeros by its Rich header's checksum, not 24 always,
  so the length is computed at every link from a probe and the records' tally: 184 bytes with 7 records today;
  section 3e.]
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
  bytes are already the original's (rule 1). But under NOREF `.tls` grows to 2,094 bytes (raw 2,560) against 709
  (`noref`, `keyed`): rule 1's template is the original's only because `/OPT:REF` drops the objects' emptied TLS
  copies; NOREF keeps whatever link.py emptied without marking it removed (`.data`'s raw size goes from 272,384 to
  497,152 the same way). Emptied is not removed: 3a's acceptance checks it.
- **Exports**: none in either.

### A modified build

`modbuild_mid` and `modbuild_end` add one new function of 64 bytes to `secnames_noref`, with no original address. Keyed
right after the function at 0x0040a140 (`.text$0040a140_1`: a suffix after the 8 digits sorts after that key and
before the next), it lands there: no name before it moves, all 199,076 after it in `.text` move by exactly 64 bytes,
and the order measures are unchanged but for one break (83 to 84 runs; LIS 68,640, inversions the same). Keyed after
every other piece of its group (`.text$~0001`), nothing moves at all. Part 4 states the rule this shows.

## Part 3. What cannot match, stated up front

Your plain image is the Steam file with only `.text` replaced from memory (`tools/dump_image.py`), so it carries what
Steam's wrapper changed after the original's link. And a link writes a few values of its own every time. Neither can
be rebuilt from source.

| what | why it cannot match | fallback |
|---|---|---|
| `.bind` (466,944 bytes) | Steam's wrapper, added after the link | left out of the comparison (layout_diff compares sections by name) |
| the wrapper's header fields: entry point 0x014092ee (its stub), 8 sections, size of image | the wrapper's | compared with what a link without the wrapper writes: entry point 0x00ecc4db (libcmt's `_WinMainCRTStartup`, named by the library match and by the stub's own header), 7 sections, the image ending with `.reloc`. Facts link.exe writes itself, not copies |
| the security directory (file offset 0x00fc7200, 5,448 bytes, past the end of the file) | the stripped Authenticode signature of the file before the wrapper | a known difference of 8 header bytes |
| the bytes 0x40..0x120 | link.exe writes its DOS stub and a Rich header that counts our objects by compiler build (11 records for 2,988 objects). The original's 224 bytes there are **no constant pattern**: 87 zeros and 105 distinct byte values, no repeat up to a period of 32; the first 144 bytes are nonzero, the last 80 (0xd0..0x11f) all zero; neither link.exe's stub code (1 byte of 64 equal) nor a Rich signature. Its 60-byte DOS header before e_lfanew is link.exe's own, equal to ours. By our reading the wrapper rewrote the stub area; unverified: an unwrapped executable (the GOG build) would show what the original's link wrote | **a known difference of 224 bytes**, not a pattern a post-link step could write as a record (decision c). The PE header itself starts at the original's 0x120: `/STUB` with a stub of computed length (Part 2; stage 3e corrected the 152: 184 bytes with 7 records), so every field after it sits at the original's offset |
| the time stamp (4 bytes at 0x128), the checksum (4 at 0x178) | the link's own | zeroed, as the kit's checkpoint does (at e_lfanew + 8 and + 88: 0x128 and 0x178 once e_lfanew is 0x120) |
| the debug directory's time stamp (4 bytes at file offset 0xc0fe14), the CodeView record's GUID (16 at 0xcffe98) and age (4 at 0xcffea8) | the link's own; the GUID is random per link; the age is 1 for a new PDB, the original's 1 too | zeroed by the checkpoint like the header's stamps (decision b). `/DEBUG` puts the directory and the record at the original's places (Part 2) |
| the PDB path in the record | | **not a difference**: `/PDBALTPATH:<the original's 55-character path>` writes it as a record, like a name (decision b), while the PDB itself goes to the link folder (`/PDB:`) |
| SizeOfInitializedData (4 bytes at 0x140) | Windows' resource updater rewrote it after the original's link, as the sum of the initialized sections' raw sizes; link.exe writes the sum of their virtual sizes rounded to the file alignment, `.data`'s `.bss` tail included, under every input form (stage 3e) | a known difference of 4 bytes (stage 3e's D3b), zeroed by the checkpoint. `.reloc`'s raw size is in the updater's sum, so its rule would still differ |
| `.reloc`'s size: its VirtualSize and SizeOfRawData (8 bytes at 0x310 and 0x318), and the original's 76,288 bytes of zeros past the relink's end | link.exe's estimate, 2c + 10 × min(c, P), which reproduces every stage's size from its inputs; the original's 821,732 needs about 38,000 fixups no input of its kind supplies, and the updater keeps `.reloc`'s size when it moves the section (stage 3e) | a known difference (D4): no padding, no fitted object. The base relocation directory is equal, and the checkpoint ends where it ends (stage 3f) |
| the IAT's order inside a DLL (not yet pinned) | link.exe's own resolution order | three candidates (Part 2, imports); failing those, a post-link step that reorders the IAT's slots and the references to them: it only moves bytes our objects produced |
| `.rsrc` as cvtres writes it | three fields and the alignment (Part 2) | a resource writer of ours that lays out the user's resources the original's way |

**Where the line runs.** Legitimate: whatever link.exe writes from our objects and generated objects; generated
objects that write the original's facts (an address, an alignment, a layout rule, a list of names) without its bytes;
a post-link step that only moves bytes our objects produced; and the debt, the islands of code nothing compiles and
data nothing defines, copied from your image at build time into `code.obj` and `globals.obj`, outside the repository.
Not legitimate: copying any other bytes of the image into the relink, which would be the CodeView record's GUID, the
header area from 0x40, the security entry, `.bind`. A relink made that way would match by construction and prove
nothing. Records, written by link.exe or by our own writers from facts: the PDB path (`/PDBALTPATH`), the stub's length
(`/STUB`), the import order (a list of names), the resource directory's layout (version, code page, alignment), every
address key and alignment.

**The debt does not grow by more than 192 items.** The 2,799 functions the original keeps that nothing reaches come
from the objects, compiled by their units (`noref` places all 68,657 by their own symbols), not from the image. What
byte identity needs and nothing provides today (the baseline's code.obj holds only items something references):

| what | items | bytes | provider |
|---|---:|---:|---|
| NVAPI's lazily bound stubs nothing references | 355 | 2,130 | **generated, not copied**: each is `jmp dword ptr [slot]` through its `.data` slot, written from the slot's address like the linker's import thunks (the loader and the 3 stubs code.obj copies today can follow) |
| EH pieces of listed functions whose units compile them differently | 154 | 1,665 | their units, once they match (a unit can: the parent compiles, its EH differs); else islands: debt |
| unlisted game functions the baseline does not need (32 that recipe code calls from functions the baseline does not place: link.py makes an island for every address a placed piece reaches; 3 virtual functions; 3 one-byte ones nothing references) | 38 | 547 | no unit compiles them: islands, debt, until they are decompiled |
| DirectInput's data formats | 3 | 4,976 | already debt (globals.obj's `.rdata`); they move into code, the debt does not grow |

So the debt grows by at most 192 items, 2,212 bytes, and only for as long as those units do not match; the other 7,380
EH pieces of listed functions (122,571 bytes) come from their units byte for byte. The runtime's members are not debt:
they come from the user's own toolchain libraries, extracted at link time like today's library search, and are
Microsoft's code, not the game's; nothing of them is shipped.

**Decisions (the manager's, at G2).** (a) link.py keys every contribution by original address, extracts the 318
runtime members from the user's own libcmt and libcpmt at link time, links `/OPT:NOREF,NOICF` and removes every
non-original section itself, by address, with the exceptions listed (Part 2, "The kept set, counted"): link.py decides
the layout, link.exe only sorts. (b) `/DEBUG` with `/PDB:<our PDB in the link folder>` and `/PDBALTPATH:<the original's
path>`; the GUID and the age join the time stamp and the checksum as known differences, zeroed by the kit's checkpoint
command; no copy of the original's record. (c) e_lfanew must be the original's 0x120: `/STUB` with a stub of the right
length; what link.exe writes between 0x40 and 0x120 is a known difference, since the original's bytes there are no
constant pattern.

## Part 4. The stages

Every stage is measured by `tools/layout_diff.py` on its own relink, raw bytes, no masking (the column "differ
outside the dwords both relocate" is a diagnostic: code in place whose data is not yet differs only there). Every
stage changes what runs, so each ends with the manager's boot and play test (`docs/rebuild.md` steps 8 and 9), and the
static checks of `docs/image_diff/` are rerun where the stage touches what they read. Each is sized for one worker
session; 3b and 3c are split in two, and 3c1 may be split once more (below). The numbers in brackets are the
baseline's.

**Every stage that merges changes the relink, so every stage's "done when" includes the kit's checkpoint**: the
implementer runs `docs/rebuild.md` step 7's own one-line command on the stage's relink and updates the value in step 7
in the same merge; 3f replaces it with the final one. From the stage that first links with `/DEBUG` (3c1b) on, every
link carries a new GUID and debug time stamp, so that stage extends the command to zero the record's GUID and age and
the debug directory's time stamp too (Part 3), finding them through the debug directory rather than at fixed offsets:
the offsets 3f names are the original's layout and hold only once `.rdata` is in place.

The order differs from the sketch in the brief that asked for this plan (functions at their addresses first, the
functions nothing reaches after) for two measured reasons. Every listed function the relink drops shifts everything
after it: in `secnames` 1,302 of the 1,414 breaks were dropped functions, so the kept set comes first. And `.text`
cannot equal the original byte for byte before the data does, because its relocated dwords hold data addresses: code
in place is checked outside those dwords until 3d, and raw from there on.

The stages take the 82 breaks of `secnames_noref` as their first acceptance, kind by kind, down to zero for `.text`:
33 (17 names link.exe takes from another object's copy) in 3a; 25 (dead islands code.obj does not provide) and 10
(alignment) in 3b1; 5 (NVAPI's stubs, DirectInput's data) and 9 (runtime pieces in plain `.text`) in 3b2. Then the data
side (3c1, 3c2, 3d), then the headers, directories, `.rsrc`, `.reloc` and the record (3e, 3f).

### The rule for a modified build (Track B's patches depend on it)

Byte identity is for the unmodified build only. A modified build must still link and run, and the keys make that a
rule, measured by `modbuild_mid` and `modbuild_end` (Part 2):

1. **The keys and the order hold.** A piece's key is its original address, a name, not a position: link.exe sorts by
   it, so every piece keeps its place relative to the others whatever their sizes.
2. **A piece that grows shifts only what follows it in its group**, by its growth rounded up to the next piece's
   alignment; nothing before it moves. A group that grows past its last page shifts the image's later sections by
   whole pages (the original's `.text` ends 2,677 bytes before the page of `.rdata`).
3. **Alignment**: an unchanged piece keeps the alignment the rule gave it (a property of the piece, so the unchanged
   runs after a change keep their own layout and only move); a changed or new piece, whose original address no longer
   applies, takes 16, the compiler's own for code (data: its compiler's own). The rule for data (stage 3c1, accepted at
   its G1): a piece takes its own alignment as far as its original address allows, never less than the smallest power
   of two that exceeds the gap after the piece before it; a gap no alignment can make is a hole, which the link holds
   (an island) rather than let what follows move, since data off its original alignment can fault (launch 113).
4. **A changed function is still an owner**: its key is its original address, and it stays in the kept set.
5. **A new piece with no original address** takes a key by one of two policies, chosen by the patch. The default puts
   it after every original piece it can follow without moving one, and what that moves depends on the group:
   - code: `.text$~<n>` sorts after every key, and moves nothing while `.text` stays within its last page (2,677 bytes
     of slack before `.rdata`'s page; `modbuild_end`);
   - uninitialised data: `.bss$G~<n>` moves nothing while `.data` stays within its page (1,380 bytes before `.tls`);
   - initialised writable data: `.data$G~<n>` moves all of `.bss`, which follows it in the same section;
   - read-only data: `.xdata$x~<n>`, which moves only the import directory, its lookup table and names. No key is no
     option since stage 3c1: link.exe lays plain `.rdata` (the debug directory alone in the original) before every
     keyed group, so an unkeyed piece moves all of G and everything after it. `.rdata$G~<n>` moves the TLS directory,
     the record, every RTTI record and EH table and the import directory.

   The other policy keys it right after its unit's last piece of the group (that piece's key + `_<n>`), when a patch
   wants it beside its unit's, at the price of shifting what follows in the group (`modbuild_mid`). A new piece is kept
   because a kept piece reaches it: the kept-set rule removes only sections without an original address that nothing
   kept reaches.

### 3a. The original's kept set, and the original's link options

- **What changes**: `tools/link.py` links `/OPT:NOREF /OPT:NOICF`. Its prune (`--step final`) becomes a kept set, by
  original address only: a section with an original address in the recipe or the inventory (a verified place, a kept
  literal, an island, a runtime placement) stays, one per address (the owner; copies verified at the owner's address
  leave); a section without one leaves the image (`IMAGE_SCN_LNK_REMOVE`, its associative sections with it) unless a
  kept section reaches it. The cases without an address and their counts are Part 2's table ("The kept set, counted"):
  decomp-only helpers 47,256 code sections (2.3 MB, 1.3 MB of it in `_variant` twins), the objects' own initialisers
  7,292, link.py's `$fnvdup` duplicates 6,346, copies of addressed names 1,291, the decomp's own RTTI records,
  vftables, EH tables and literals 29,917 data sections. Emptied is not removed: every section link.py empties today
  (the TLS copies, dead pieces) is marked removed, or NOREF keeps it. No listed function is emptied any more. The 17
  names link.exe takes from another object's copy keep the listed unit's copy (the other copies are removed).
- **Done when**: listed functions placed 68,657 [65,795]; folds 0 [350 addresses, 1,380 functions]; the 33 breaks of
  those 17 names gone; the kept set (layout_diff's `code` and `data`): renamed duplicate copies 0, other object symbols
  outside `.text$x` 0 bytes [56,914], kept object data symbols without an original address 0 [3,897 in `.rdata`, 641
  in `.data`]; runtime members with code 318 and 318, none only on one side [17 and 16]; imports 280, none missing or
  extra [9 missing]; `.tls` 709 bytes [2,094 under plain NOREF],
  link.py's own TLS check passing (the template equal to the original's 708 bytes, its 596 names at their offsets) and
  `tools/check_inittab.py` unchanged (61,684 slots, 17,741 entries, every one a function start); link.exe 0
  unresolved, 0 LNK2005; the static checks' stop counts not up; the kit's checkpoint updated.
- **First**: whether a removed section's relocations still pull library members (if they do, the 16 extra members
  stay); then each kept piece that reaches a removed section is a rule, a source patch or a reason to keep it.
- **Depends on**: nothing. **Risk**: code that runs today reaching decomp-only code (the 56,914 bytes): each case is
  found by the link (an unresolved name) or by the attribution; a dead section NOREF keeps with a fixup link.exe
  refuses (the SECREL of `blk_00d80000_o2.obj`): the kept-set rule removes it. **Boot**: yes.
- **Measured** (the stage relink, `link_m3a/k21`, commit f09978a; `docs/link.md`, "What `link.py` does", step 5):
  listed functions placed 68,657 (68,655 by their own object's symbol, the 2 libcmt twins by the runtime member);
  folds 0, placed through another object's copy 0; the 33 breaks of the 17 names gone (`secnames.py --align` replayed
  on the stage's inputs: 48 breaks against `secnames_noref`'s 82, "other symbols in between" 17 -> 0, "out of order"
  16 -> 2, the libcmt twins; LIS 68,655 of 68,657); renamed duplicate copies 0; other object symbols outside
  `.text$x` 0 bytes (the 8,949 bytes in `.text$x` are 765 unwind funclets 3b1 verifies at their addresses); kept
  object data symbols without an original address 28, not 0: each lies outside every verified piece of its section
  (18 string-end markers of the decomp, Havok constants, two function pointers, zlib's copyright strings), named in
  the stage's hand-over, which 3c1's split separates (`tools/layout_diff.py` had counted 25 COMMON variables of the
  runtime with them, 53 in all; an object's address from its unit's map is now named as such there); runtime
  members with code 333 and 318, 23 only in the relink (19 pulled by members the original has, through code the
  original's own `/OPT:REF` discarded: Part 2's corrected verdicts; 4 by our own references, to items the original
  holds from game objects) and 8 only in the original (7 of the 17 above, and `wperror`), both left to 3b2 (manager,
  decision (a)); imports 280, none missing, 6 extra from those members;
  `.tls` 709 bytes, link.py's TLS check passing; `check_inittab.py` unchanged; link.exe 0 unresolved, 0 LNK2005, 8
  LNK4078; the static checks' stops as snapshot_v2's, item for item (W1 4, W5 6, W7 3, W8 0); globals.obj 737,624
  bytes of the image in 2,029 islands [737,610, 2,033]; the kit's checkpoint `38013e85...`. Seven binding rules on
  the way, each by original address, and a gate in every link against references to RVA 0 (the first link's
  finding: link.exe binds a name a removed section defines to the image base and says nothing; `docs/link.md`,
  Hazards). One deviation from the kept-set definition, decided by the manager: the sections with an original
  address that nothing kept reaches or holds are removed in 3a (229 data sections, 112,297 bytes: 144 at a verified
  place, 85 at an address only their unit's map gives; 7 code sections, 66 bytes; and their 343 dead-piece
  relocations, 339 in `.text$x`). They come back in 3b1 and 3c1, from the objects' verified sections by the kept-set
  rule, never from islands; the list is in the stage's hand-over note.
- **Done 2026-11-04.** The boot: the final link into the link folder reproduced the checkpoint `38013e85...`; launch
  107 reached the main menu with no debugger, launch 108 played Goodsprings, saved and exited with code 0, and the
  probe found your files as they were after both (`docs/link.md`, Launches).

### 3b1. Game code at its original addresses

- **What changes**: `tools/coff_edit.py` writes long section names (`/<offset>`). `tools/link.py` names every kept code
  section `.text$<original address>`: listed functions (statics and the generated initialisers included), funclets and
  handler stubs by their own address, and sets each section's alignment by the rule (the smallest power of two that
  divides the address and exceeds the gap before it, at most 16). `tools/gen_code.py` writes one island per unlisted
  code item of the inventory that no unit provides, referenced or not (Part 3's debt table: 154 EH pieces their units
  compile differently, 38 unlisted functions), each unpadded, named and aligned the same way; the 7,380 EH pieces the
  units compile byte for byte come from the units. `docs/link.md`'s debt table splits its rows between the items
  something references and the items kept only for identity (the dead unlisted ones), so that a reader sees the second
  kind as the price of byte identity and not of a missing provider.
- **Done when**: listed functions at their original address 68,657 [0]; islands at theirs, all [0]; EH parents at
  their original address 4,189 [0]; the 25 breaks of dead islands and the 10 of alignment gone, displacement breaks 0
  [44,642]; the code before the runtime (0x00401000..0x00ec3093) equal outside the relocated dwords; the kit's
  checkpoint updated.
- **Depends on**: 3a. **Risk**: the keys' prefix around the runtime (next stage); link time (66 s measured with
  110,000 names). **Boot**: yes.
- **Amended by the manager** (at the stage's start, measured on the maps of `secnames_noref` and of the 3a relink):
  this compiler names a function's COMDAT section `.text`, plain, and so are the runtime libraries' code sections,
  and link.exe places plain `.text` before every `.text$<key>`. Once the game's sections carry keys, everything
  still in plain `.text` (the runtime's code from your libraries, link.exe's import thunks) sits before the first
  key and shifts the keyed code by one constant, K. The runtime's extraction and keys stay 3b2's, with their own
  hard part, so 3b1's acceptance is relative: every kept piece at its original address plus K, K the plain `.text`
  rounded up to 16 (the first key aligned 16, so that the rule holds behind it); 3b2 makes K 0. The stage measured
  one more consequence: 3b2's code does not only follow the game's. NVAPI's 355 stubs no island holds lie inside game
  code (0x009feac4..0x009ff334), the runtime's span (146,675 bytes with the 11 WSOCK32 thunks and the 2 listed
  functions it owns) precedes 94 game functions, every funclet, initialiser and destructor, and the library's own
  `.text$x`, `.text$yc` and `.text$yd` pieces sit among the game's; behind each such span every key moves by the
  span's size, which is no multiple of 16 after the runtime. `tools/link.py` writes a placeholder there, an INT3
  section of each span's size keyed at its address (14, 154,144 bytes, none of your image's bytes, a symbol
  `?fnvph_<address>@@` each, never reached: a gate of `check_exe`), so that every key sits at its original address
  plus K: the stage's relink is the link with them [the manager's decision at G1, option A]; `--no-placeholders`
  leaves them out. The acceptance is the whole of `.text`: every kept piece at its original address plus K through
  0x00fde58b, breaks 0, the shifted comparison equal outside the relocated dwords and 3b2's own fields.
- **Measured** (the stage relink, with the placeholders: `link_m3b1/k13`, commit 9ef37c2, linked a second time as
  `k14` with the same file, `code_islands.json` and generated objects; `docs/link.md`, "What `link.py` does", step 6):
  K = 237,936 (plain `.text`: libcmt 216,822 bytes, libcpmt 19,392, link.exe's 286 import thunks 1,716; nothing of the
  objects'). 74,809 keys: listed functions 68,655 (the 2 libcmt twins with the runtime), funclet sections 3,883 whole
  and 843 pieces of 359 split ones (598 dead pieces removed), 43 other sections of verified code, 1,385 islands
  (1,989 items, 87,721 bytes [1,996, 87,921]: 3 kept for identity, the three 1-byte functions, the debt's only
  growth against Part 3's 192; the EH pieces are the units' own once split and owned, and no EH island lies over an
  item its unit compiles byte for byte), and the 14 placeholders (154,144 bytes, none reached: `check_exe` finds no
  base relocation and no rel32 target inside one). 1 run, 0 breaks [44,642 in the plan's baseline; 1,351 in the
  first keyed link]: the 74,809 keys, 68,655 listed functions, 1,989 islands and 4,189 EH parents (in the original's
  order, inversions 0) at their original address plus K; the whole of 0x00401000..0x00fde58b (12,440,971 bytes, the
  original's `.text`) equal outside the relocated dwords, 3b2's own fields (rel32 into the placeholders' spans 26,082,
  all bound to plain `.text`, the runtime at the front; through code.obj's thunks 128; to link.exe's import thunks
  12) and the
  placeholders' bytes; the 26,423 code pointers among the relocated dwords at their target plus K; of the owner
  rules' 5,285 rebound references, the 2,264 in kept code each verified at its site (3,004 left with the copies, 17
  in kept data, 3c1's). Without the placeholders (`link_m3b1/k11`, the same code; the measured reason for them):
  displacement breaks 15, all at 3b2's spans (NVAPI 4, the runtime 1, DirectInput 2, the library's `.text$x` 1,
  `.text$yc` 3, `.text$yd` 2) and 2 alignment shifts right behind them; 16 runs, each byte for byte the original's
  after its shift outside the relocated dwords, the rel32 fields aimed outside the run and 81 calls through the
  thunks (12,286,765 bytes compared, 0 differing); at the original address plus K only 0x00401000..0x009feac4 (25,339
  keys and 25,294 listed functions), then K - 2,128 to the runtime (21,388 keys), and after it the EH, initialisers
  and destructors at K - 153,792 and K - 154,080. The rules it took: one
  owner per folded code piece (the original folded identical EH: 598 keys had carried 2,689 sections), one section
  per funclet piece, a label starts no piece, a code piece verified only as a whole, the objects' verified code before
  islands (3a's 7 deferred code sections: 4 back, 3 copies), an EH piece no verified table reached placed at its
  section's base by the inventory (6), islands kept for identity. Stage 3a's leftovers: of the
  765 unverified funclets 6 keyed at their original addresses and 759 left (each a unit's copy that differs; the
  original's piece comes from an island already counted or the owner's copy: no original EH piece is without a key);
  of the 343 dead-piece relocations 334 left with their pieces, 5 restored, 4 in `.data` (3c1's); the only original
  code no key covers is 3b2's. link.exe 0
  unresolved, 0 LNK2005, 8 LNK4078; the RVA-0 gate, the TLS check and `check_inittab.py` (61,684 slots, 17,741
  entries) as in 3a. Static checks (snapshot `snapshot_3b1`, of the stage relink): W1 4 / 270 / 4,269 / 144,421, W5
  6 / 3 / 1,190 / 172,891, W7 2 / 1 / 350 / 48,977, W8 0 / 146 / 177 / 85,367 both variants (stop / debt / note /
  OK; 3a's 4 / 270 / 4,878, 6 / 3 / 2,979, 3 / 1 / 872, 0 / 146 / 181): no stop up, the debt as in 3a, W7's
  EH-handler stop at 0x00f1c688 gone, the notes down by the folded copies one owner each; no item names a
  placeholder, so no check needed a class for them, and the counts equal those on k11's snapshot
  (`snapshot_3b1_k11`). The boot (`docs/link.md`, launches 109 and 110, linked into the link folder after its
  checkpoint was reproduced): the main menu, and the play to Goodsprings with the walk and the save (1,548,638
  bytes), the game's own exit with code 0; 0 exceptions; your files as they were.

### 3b2. The runtime and the rest of `.text`

- **What changes**: `tools/link.py` extracts the original's 318 members from the user's SP1 `libcmt.lib` and
  `libcpmt.lib` into its out-dir at link time, keys their sections by the inventory's placements and links them as
  objects before the libraries (the 98 sections the trial could not key need their member's own section numbers); the
  11 WSOCK32 import thunks become generated code at 0x00ee6d44 (`jmp dword ptr [slot]`, so link.exe makes none and
  nothing sits in plain `.text`); DirectInput's data formats move from globals.obj into a code contribution at
  0x00ee6e60; NVAPI's 358 stubs are generated (`jmp dword ptr [slot]`) and keep their 2-byte alignment; the game's own
  definitions of runtime names (operator new and delete, the 15 `basic_string` members) are reconciled with the
  members now linked as objects (LNK2005 otherwise). code.obj's two pieces the original does not have go:
  `.text$fnvthunk` (14 "any" COMDAT thunks, 70 bytes, that make the game's definitions of runtime names win over the
  libraries: with the members as objects, aliases onto the game's functions do the same) and `.text$fnvtrap` (16 bytes
  of INT3 that 110 fields point at, all past the end of their original item: once every item ends where the original's
  does, nothing may point at it, and the trap has no referent left). Absolute addresses are this stage's: 3b1 put the
  game's code at its original address plus K, and with the runtime keyed in place plain `.text` empties and K is 0
  (the 3b1 placeholders give way to what they stand for).
- **Done when**: runtime sections at their original address 702 of 702 [0]; members pulled from the libraries 0; no
  placeholder left (no `?fnvph_` in the map) [14] and K 0 [237,936]; plain `.text` empty, no `.text$fnv*` left;
  `.text` 12,440,971 bytes at 0x00401000, every byte equal outside the relocated dwords that point into data
  [11,431,008 differ]; the kit's checkpoint updated. The rest waits for 3c and 3d.
- **Depends on**: 3b1. **Risk**: the members as objects (every section of a member is linked, not only what is
  pulled); same-bytes runtime functions (findings section 11) placed by evidence, as the inventory does. **Boot**: yes.
- **Amended by the manager** (gates G1 and G2):
  - D1: the import table is a generated object, with no import library on the line. 3c2's import mechanism moves
    here; the hints stay 3c2's.
  - D2: the edited members go into link.py's own archives, each pulled whole by `/INCLUDE` ahead of your libraries.
  - D3: step 1's runtime-owner rule as the original's linker applied it, so R8 closes early.
  - At G2: one storage for the wide-stderr filebuf before the boot (fix (a)).
- **Measured** (done 2026-11-04). The stage relink is `link_m3b2/k15` (commit 36c4c6f), linked a second time as `k16`
  and then into the link folder, all with checkpoint bd358f91... (`docs/link.md`, "What `link.py` does", step 7;
  `docs/rebuild.md`, step 7).
  - **`.text`**: K = 0 [237,936]. Plain `.text` is 0 bytes, no placeholder is left [14], and no `.text$fnv*` either:
    the 14 runtime-name thunks went with the members linked, and the trap moved to `.rdata`. `.text` is at 0x00401000,
    12,440,971 bytes, 75,881 keys in 1 run, 0 breaks. Every byte equals the original's outside the 201,766 dwords both
    images relocate (0 relocated on one side only), and the 26,644 code pointers among those dwords reach the
    original's target.
  - **The runtime**: 702 of 702 sections at their original address [0] (316 equal raw, 386 equal outside relocated
    dwords). 0 members pulled from your libraries, 0 from import libraries.
  - **The members, corrected**: 331 linked, not 318. They are 314 of the inventory's 318, plus 17 data-only members.
    Each data-only member defines a data or absolute name a kept section needs, and has no code in the original's
    `.text`. The planning finds them by following the kept sections' references to names only such a member defines:
    `tlssup` for the TLS index the objects reference, `atlssup` for an absolute name, the 15 others from the
    references of placed runtime code (`lconv`, `strftime`, `outputformat`, `crt0init`, `gs_cookie`, ...).
  - **Inventory follow-up** (the inventory tools still attribute by name; not this stage's work). These attributions
    by name were corrected here by placement by reach:
    - five inventory members are not the original's: `qsort_s`, `stati64`, `wstati64`, `inputs` and `wsetenv`. Their 9
      placements are the same bytes in `qsort`, `stati32`, `input` and `setenv`, the copies the kept code reaches;
      `stati64` stays for its data only;
    - the twin at 0x00ece2f0 is `frame.obj`'s `??1bad_exception`, not `??1bad_cast`;
    - the original's slot-3 initialiser and its destructor are `wcerr.cpp`'s, by the original's own pointers
      (`docs/link.md`, Hazards). The inventory places them in `wclog.obj`, whose two functions are byte for byte the
      same; `wclog.obj` is linked for them, with an unused `.bss`.
  - **Imports**: 280 of 280 at the same slot, the IAT at 0x00fdf000 (1,188 bytes), the DLL order the original's
    (3c2's first acceptance line, met here by D1). 11 WSOCK32 thunks and 358 NVAPI stubs are generated.
  - **Bindings**: 140 member relocations are bound by the original's pointer, among them the 6 of G2's writable
    storage.
  - **Hazards closed early**: R8 at one storage (D3), the wide-stderr filebuf at one storage (G2), and the
    initialiser order (the runtime's 3 initialisers in their original slots).
  - **Link and gates**: link.exe 0 unresolved, 0 LNK2005, 7 LNK4078 [8]. RVA-0 gate, TLS check, placeholder gate
    (0 of 0); `check_inittab.py` 61,685 slots, 17,728 entries [17,741].
  - **Static checks** (snapshot `snapshot_3b2`, of k15; the k12 relink of G2 is `snapshot_3b2_k12`), stop / debt /
    note / OK:
    - W1: 3 / 270 / 4,242 / 144,445
    - W5: 5 / 0 / 1,143 / 172,938
    - W7: 2 / 0 / 146 / 49,202
    - W8, both variants: 0 / 146 / 82 / 85,462

    No stop item is new against 3b1's. R8's stops are gone (W1, W5). W7's 2 are 3b1's SpeedTree catch clauses (class
    B to C: W7 now follows them into the runtime's throws). W5's 3 slot debts and W7's IAT debt are gone. One
    classification was added to `tools/image_diff/pe.py`: only a pointer into `.text` extends a function in its
    sweep, since the IAT now stands right after `.text` (snapshot_3b1 unchanged by it). traps(): the same 108 fields.
  - **Boot** (`docs/link.md`, launches 111 and 112): the main menu; the play to Goodsprings with the walk and the save
    (1,544,113 bytes); the game's own exit with code 0; 0 exceptions; your files as they were.

### 3c1. Read-only data at its original addresses

The largest stage, since the split is a new `coff_edit` operation. The implementing session may split it at that
operation, 3c1a and 3c1b below, each with its own "done when"; it is described as one here.

- **What changes**: `tools/link.py` keys every kept read-only data section by its original address with the prefix of
  the group the original has it in (`.rdata$G` between the debug directory and `.rdata$T`, `.rdata$r` after the
  CodeView record, `.xdata$x` for EH tables; the CRT tables keep their `.CRT$X*` names, their pieces keyed by slot), the
  inferred groups anchored like `.text`'s (the IAT, the CRT tables, the debug directory, the TLS directory, the record,
  the import directory); one owner per original item with the original's extent (an object's section where its bytes
  over that extent are the original's and it ends there, else globals.obj's copy: link.py counts 14,134 placement ends
  that are not the original's today); the data alignment by the rule of code (the original packs its literals; a
  literal's section ends at its terminator); globals.obj's islands keyed with the same prefixes
  (`tools/gen_globals.py`); the runtime's read-only data keyed (the extracted members; their data placements are in
  `tools/out/undefined.json`'s `data_placements`, which layout_diff does not read yet: its runtime data symbols count
  "without" today); `/DEBUG` with `/PDB` and `/PDBALTPATH` (decision b).
- **3c1a, the objects' sections**: the split of the 520 sections that hold items of several original places into one
  section per item (bytes, symbols and relocations moved, references through the section symbol rebased); every
  object's read-only data keyed. **Done when**: the object symbols of `.rdata` at their original address, all;
  `.rdata`'s breaks inside the objects' provider 0 [468 in `keyed`] and none out of order [510].
- **3c1b, globals.obj's islands, the literals, `/DEBUG`**: the islands keyed with the groups' prefixes, each literal
  keyed by the address link.py keeps it at (one copy per address: the 48,068 copies leave by the kept set), the debug
  directory and record by `/DEBUG`. **Done when**: every `.rdata` data symbol at its original address [0 of 28,387],
  breaks at a change of provider 0 [2,066 in `keyed`]; `.rdata` at 0x00fdf000, 1,716,300 bytes, every byte equal but
  the relocated dwords that point into `.data`, `.bss` and `.tls`, the record's GUID and age and the directory's time
  stamp; the debug directory at 0x01011410, the record at 0x01101494 holding the original's path, the TLS directory at
  0x0110147c, the import directory at 0x0118062c; the kit's checkpoint updated, its command now zeroing the record's
  GUID and age and the debug time stamp.
- **Depends on**: 3b2 (`.rdata` starts where `.text` ends). **Risk**: the split (the largest new edit); RTTI records
  and vftables that link.py copies from the image already sit in globals.obj's islands and must keep their owners
  (rules 2 and 3), while the objects' own 26,254 RTTI sections leave; the extents (an item the decomp declares longer
  than the original's is a source fix or data debt, counted). **Boot**: yes.
- **Measured, 3c1a** (two sessions; `docs/link.md`, "What `link.py` does", step 8). The first session built the groups
  and keys, the shapes (trims and the split of 222 sections into 2,336 pieces), one owner per original address with
  2,006 rebound references checked at their sites, `/DEBUG` with the original's PDB path, `CONST` and `.fnvrm`
  (`link_m3c1/7`, commit 7800b3a). That midpoint linked clean, but W1 found 27 stops on it [3]: the extent rule (6
  pieces), rule 2's slot -1 (60 sections, and globals.obj's storage at slot -1 only before a locator) and rule 6 for
  read-only pieces (3 sections) closed 24 (commit 1b6a679). Its boot, launch 113, failed: an aligned SSE load reached a
  constant off its alignment while the layout stood off its original addresses. The manager's G1 then held every
  hole (139 runs for identity, 3 referenced islands, the runtime's data no linked member holds as 3c1b's to retire),
  gave the runtime's own pieces their addresses (objects first for a COMDAT both define; option A's copies for the
  members' 6 RTTI records), and added the alignment gate (commit cfe613b). The relink `link_m3c1b/10`, linked twice
  and into the link folder with the five-field checkpoint `b4935dfb...`:
  - `.rdata` at 0x00fdf000, 1,716,300 bytes [the original's]; plain `.rdata` the debug directory alone (28 bytes)
    [269 at the midpoint];
  - the IAT, the CRT tables, the debug directory, G, the TLS directory (0x0110147c), the record (0x01101494), r,
    `.rtc` (0x0113ec30), x (0x0113ec40) and the import directory (0x0118062c) at their original addresses;
  - every keyed piece at its original address, 15,585 of 15,585 [0 of 11,103 at the midpoint]; G's bytes differ only in
    relocated dwords; the IAT equal raw (1,188 of 1,188); the import directory's 55 differing bytes are the hints
    (3c2);
  - `.rdata` data symbols at their original address 28,604 of 28,609 [8 of 28,413]; breaks inside the objects' provider
    1 and out of order 4 [34 and 4], all of them literal names read at several original addresses (3c1b);
  - globals.obj: 733,858 bytes of your image in 2,073 islands [737,950 in 2,029 after 3b2];
  - link.exe 0 unresolved, 0 LNK2005, 4 LNK4078 (`.fnvrm`); RVA-0, placeholder and alignment gates pass;
  - static checks on the relink (scratch snapshots; stop / debt / note / OK): W1 1 / 270 / 4,208 / 144,660 [3 / 270 /
    4,242 / 144,445]; W5 1 / 0 / 1,050 / 171,725 [5 / 0 / 1,143 / 172,938]; W7 0 / 0 / 146 / 49,204 [2 / 0 / 146 /
    49,202]. W1's stop is 3b2's CHD at 0x0113e89c; W5's is a loop bound 4 bytes past a table's end, explained; the
    SpeedTree stops and R8's RayMask stops are gone;
  - the boot (`docs/link.md`, launches 114 and 115): the main menu; Goodsprings, the walk and the save (1,544,220
    bytes); the game's own exit with code 0; 0 exceptions; your files as they were.
- **Measured, 3c1b** (done 2026-11-05; commit ae6d9c7). `undname.obj` is a data-only member found by its bytes: the
  original links it for its name table and strings only, and a member of your libraries that is pure data and stands
  exactly once in a hole of your image is taken (87 pieces, 1,668 bytes; its region's islands leave; globals.obj
  732,456 bytes). The stage's relink `link_m3c1b/19`, linked twice and into the link folder with the five-field
  checkpoint `8dc71410...`:
  - every keyed piece at its original address, 15,674 of 15,674; `.rdata` at 0x00fdf000, 1,716,300 bytes; the debug
    directory at 0x01011410, the record at 0x01101494 with the original's path, the TLS directory at 0x0110147c, the
    import directory at 0x0118062c; plain `.rdata` the debug directory alone;
  - every byte of `.rdata` equal but the relocated dwords that point into `.data`, `.bss` and `.tls`, the record's GUID,
    the debug directory's time stamp, and the import directory's 55 hint bytes (stage 3c2);
  - `.rdata` data symbols at their original address 28,528 of 28,533; breaks 9, all the 5 names below [2,066 at a
    change of provider in `keyed`];
  - static checks on `snapshot_3c1` (stop / debt / note / OK): W1 1 / 270 / 4,209 / 144,659; W5 1 / 0 / 1,127 /
    171,649; W7 0 / 0 / 146 / 49,204; W8 0 / 146 / 82 / 85,460 (coarse 0 / 146 / 83 / 85,291); no stop new against 3b2's;
  - the boot (`docs/link.md`, launches 116 and 117): the main menu; Goodsprings, the walk and the save (1,551,497
    bytes); the game's own exit with code 0; 0 exceptions; your files as they were.
- **The stage's open item, for stage 3d to close before the raw comparison of `.rdata` is called equal**: one literal
  copy per address. A site that reads a literal at an address where the original has its own unit's copy reaches
  the copy the link keeps for the name, at another address: the bytes at the site's address are in place (an object's
  piece or an island), but the attribution is by name. `bind_literal` does not record a site whose object's copy step
  1 let go (the reference was redirected to the kept name), and `plan_literal_addresses` keys `$SG` statics of
  different objects by their shared name, so its 258 "addresses with no unit copy read there alone" are mostly not one
  literal read at several addresses. The fix: record those sites, key `$SG` names by object, lend one unit's copy per
  address. The 5 names `tools/layout_diff.py` counts off their address: `__real@c5000000` at 0x0104dc8c,
  `__real@ff7fffff` at 0x0109a918, `??_C@_02KEGNLNML@?0?5?$AA@` (", ") at 0x010a43a0, `??_C@_01IHBHIGKO@?0?$AA@`
  (",") at 0x010a43a4 and `??_C@_02BKFDOEMK@wt?$AA@` ("wt") at 0x010a46e4; and FLT_MAX at 0x010f1ad0, a row of the
  debt meanwhile.
- **Done 2026-11-05**, with the open item above.

### 3c2. The import table and `CONST`

- **What changes**: the import libraries in the original's DLL order and a generated object naming the original's 280
  imports in slot order, linked first (`importorder`); the order inside each DLL by the first of the three candidates
  that works (the names reversed; one import library per DLL holding the original's imports in slot order; one object
  per import), else the post-link reordering of Part 3; `CONST` as a writable section of NVAPI's 31 bytes.
- **Done when**: imports at the same slot 280 of 280 [0]; the IAT at 0x00fdf000, 1,188 bytes, and the import
  directory, lookup table and names equal; `CONST` at 0x01273000, 31 bytes, writable (0xc0000040), equal; the kit's
  checkpoint updated.
- **Depends on**: 3c1. **Risk**: the order inside a DLL is open (an open item: its three candidates, then the post-link
  slot reordering). **Boot**: yes (imports bind at load).
- **Since 3b2** (the manager's D1), the import table is link.py's generated object and the imports already stand at
  their slots. What is left here is `CONST` and the 51 hints that differ from the original's. A hint is the name's
  index in the DLL's export name table, so 3c2 may read the hints as facts from the DLLs' own export name tables
  (the files in your game folder), measured there.
- **Amended by the manager at G1**:
  - The hints are taken in this order: your toolchain's import library; else the DLL's own export name table; else
    your image's own hint, a record like the names (binkw32's 8: the Bink import library the original was linked
    with was newer than the `binkw32.dll` the game ships, so no DLL gives them). A hint changes nothing at run time:
    the loader tries it first, then searches the names.
  - A DLL that is not found stops the link, unless `--hints-without-source`.
  - **`CONST`'s address 0x01273000 is stage 3d's acceptance.** It follows `.data`'s end: the relink's `.data` is
    987,872 bytes against the original's 977,564, so `.tls` stands at 0x01275000 and `CONST` at 0x01276000 until 3d
    brings `.data` to the original's size. Until then `tools/layout_diff.py` compares a section off its original
    address from its own start, with its characteristics.
- **Measured** (`docs/link.md`, "What `link.py` does", step 9). 50 hints differed, not 51 (55 bytes: steam_api 11,
  d3dx9_38 24 in 29 bytes, binkw32 9, libvorbisfile 6); `D3DXAssembleShader`'s and `DirectInput8Create`'s are 0 in the
  original too. The stage relink is `link_m3c2/s1` (commit f6ad291), linked a second time as `s1b` and into the link
  folder, all with the five-field checkpoint `b7b55a83...`:
  - imports at the same slot 280 of 280; the IAT at 0x00fdf000, 1,188 of 1,188 bytes equal raw;
  - the import directory, its lookup tables, its hint-name entries and its DLL names (6,688 bytes from 0x0118062c)
    equal raw [6,633: the 55 differing bytes are gone];
  - 256 of 256 hints are the original's: 204 from your import libraries, 44 from the DLLs' export name tables
    (steam_api 11, d3dx9_38 25, libvorbisfile 6, dinput8 1, binkw32 1), 8 from your image's record (binkw32);
  - `CONST` 31 bytes [512], characteristics 0xc0000040 [0x40000040], its 31 bytes equal from its own start, at
    0x01276000 (the address is 3d's);
  - everything 3c1 measured unchanged: `.rdata` at 0x00fdf000, 1,716,300 bytes; every keyed piece at its original
    address, 15,674 of 15,674; plain `.rdata` the debug directory alone. `.rdata` differs outside the relocated dwords
    only in the record's GUID and the debug directory's time stamp. Its data symbols are at their original address
    28,528 of 28,533, with 9 breaks, the 5 names of 3c1's open item;
  - globals.obj: 731,975 bytes of your image in 2,076 islands [732,456];
  - link.exe 0 unresolved, 0 LNK2005, 4 LNK4078 (`.fnvrm`); RVA-0, placeholder and alignment gates pass;
  - static checks on `snapshot_3c2` (stop / debt / note / OK): W1 1 / 270 / 4,209 / 144,659; W5 1 / 0 / 1,127 /
    171,649; W7 0 / 0 / 95 / 49,255 [0 / 0 / 146 / 49,204]; W8 0 / 146 / 82 / 85,460 (coarse 0 / 146 / 83 / 85,291).
    W7's 51 notes that turned OK are this stage's: the section `CONST` and the 50 hints. W1, W5 and both W8 variants
    equal 3c1's item by item, by address;
  - the boot (`docs/link.md`, launches 118 and 119): the main menu; Goodsprings, the walk and the save (1,554,760
    bytes); the game's own exit with code 0; 0 exceptions; your files as they were.
- **Done 2026-11-05**; `CONST`'s address 0x01273000 met with stage 3d (`link_m3d/s2`, launches 120 and 121).

### 3d. Writable data: `.data`, `.bss`, `.tls`

- **What changes**: the same keys for writable sections (`.data$G`, `.bss$G`), split where a section holds several
  items; the runtime's writable data keyed; globals.obj's `.bss$Gplaceholders` (7,616 bytes after all `.bss` today)
  given original addresses or removed; the TLS template's section at the original's place (its bytes are already the
  original's).
- **Done when**: `.data` at 0x01183000, 977,564 bytes virtual and 262,656 raw, equal; `.tls` 709 bytes at 0x01272000,
  equal; data symbols at their original address, all [0 of 27,979], breaks 0 [274 runs]; with 3c, the relocated dwords
  that differ are 0 in every section, so `.text` and `.rdata` are now equal raw; the base relocation sets equal (351,931
  both, none on one side only) [41,952 common]; the kit's checkpoint updated.
- **Depends on**: 3c2. **Boot**: yes.
- **Decided at the gates** (the manager's G1 answers):
  - D1: no placeholder is emitted (140 names, none referenced).
  - D2: the 108 dead `_bad_alloc_Message` pointers stay identity rows of the debt. Re-approved at G2: the decomp's 28
    objects hold each static alone in a 4-byte section, so no base places it. The rule that tried placed none and is
    removed.
  - D3: `tools/layout_diff.py` counts the two `.data` names the inventory gives `wcerr.obj` by the relink's binding.
  - D4: the 13 decomp constants at read-only addresses give way to the owner there. The source fix: their declarations
    made const.
  - D5: one literal copy per address, 3c1's open item.
- **Measured** (`docs/link.md`, "What `link.py` does", step 10; commits c9010cb, c099579, b4be016, 55fa33f, 4113e73,
  aed8e6c). The stage relink is `link_m3d/s2`. It was linked a second time as `s2b`, into the link folder, and again
  as `s3` after D2's rule was removed, all with the five-field checkpoint `268391f6...`:
  - `.data` at 0x01183000, 977,564 bytes virtual and 262,656 raw, with 262,656 of 262,656 raw bytes equal. `.tls` at
    0x01272000, 1,024 of 1,024 equal; `CONST` at 0x01273000, 512 of 512 (the address left open at 3c2);
  - data symbols at their original address, breaks 0:
    - `.data`: 28,220 of 28,220 (D 4,049, B 24,171) [0 of 28,073 after 3c2, 306 runs];
    - `.rdata`: 28,530 of 28,530 [28,528 of 28,533];
    - `.tls` 28, `CONST` 2;
    - D's 492 keys and B's 57 at their original address;
  - 0 relocated dwords differ in any section. `.text` has 12,441,088 of 12,441,088 bytes equal raw; `.rdata` has
    1,716,716 of 1,716,736 (the 20 that differ are the record's GUID and the debug directory's time stamp);
  - base relocations: 351,931 in both, none on one side only [341,935 in common after 3c2];
  - the literal item is closed. 9 names are read at several addresses; 9 copies are lent and 316 sites bound to their
    address's copy. FLT_MAX's three addresses get a lent copy each, and FLT_MAX's row of the debt is retired;
  - the runtime: 114 writable sections at their original addresses (0 refused), the 22 COMMON variables at theirs,
    and six member sections where globals.obj held dead copies;
  - holes held: 77 rows in D (1,032 bytes: 76 for identity, 1 referenced) and 2 in B (68 zero bytes);
  - globals.obj: 732,375 bytes of your image in 2,098 islands [731,975 in 2,076];
  - link.exe: 0 unresolved, 0 LNK2005, 4 LNK4078 (`.fnvrm`). The RVA-0, placeholder, alignment (16,230 keyed pieces
    at their address, the writable ones included) and TLS gates pass;
  - static checks on `snapshot_3d` (stop / debt / note / OK): W1 1 / 270 / 4,136 / 144,739; W5 1 / 0 / 1,110 /
    171,744; W7 0 / 0 / 93 / 49,257; W8 0 / 146 / 82 / 85,460 (coarse 0 / 146 / 85 / 85,291). The stops and debts are
    3c2's, item by item. W5 has one new classification (a zero-filled cut at a runtime member's own section), which
    changes nothing on `snapshot_3c2`;
  - the boot (`docs/link.md`, launches 120 and 121): the main menu; Goodsprings, the walk and the save (1,553,514
    bytes); the game's own exit with code 0; 0 exceptions; your files as they were.
- **Inventory follow-ups**, beside 3b2's (A1.3's attribution, not this stage's work):
  - By its pointers, the code at 0x00ec3a1b is the narrow `_Init_cerr`, and the region 0x0126fbc0..0x0126fc4c is
    `cerr.obj`'s layout. So `cerr.obj` replaces `wcerr.obj` there, and 3b2's `wclog.obj` too.
  - The inventory's names `_Ptr_wcout` and `_Ptr_wcerr` at 0x0126fc50 and 0x0126fc54 are iosptrs' `_Ptr_cout` and
    `_Ptr_cerr`.
- **Left for a later stage** (named to the manager): your libraries' members hold 13 dead `_bad_alloc_Message`
  statics, each alone in a 4-byte section. A rule could place them by their neighbours in the member's own section
  order: `frame.obj`'s copy goes at 0x011c1c88, before its type descriptor at 0x011c1c8c, and is the one hole a pointer
  reaches. The members' copies among the 108 identity pointers would then be the runtime's own.
- **Done 2026-11-05.**

### 3e. Headers, `.rsrc`, `.reloc`

- **What changes**: `tools/link.py` writes the resource section itself (one `.rsrc$01` with the directory in the
  original's layout: version 4.0 in every table, code page 1252 in every entry, data from the directory's end aligned
  to 4, DIR32NB relocations at the 17 entries) in place of `original.res`; `/STUB` with a stub whose length link.py
  computes from the Rich header's record count (152 bytes for 11 records), so e_lfanew is 0x120 (decision c).
- **Records and copies, as Part 3 draws the line**: records are what link.exe or our writers produce from facts (the
  resource layout, the stub's length, the PDB path, every directory link.exe writes); the bytes 0x40..0x120, the GUID,
  the security entry and `.bind` would be copies and stay known differences.
- **Done when**: e_lfanew 0x120 [0x108]; `.rsrc` at 0x01274000, 834,184 bytes, equal [17 of the same size, 0 at the
  same offset]; `.reloc` 821,732 bytes equal; every directory but the security directory equal; every header field
  equal but the wrapper's, the stamps and the checksum; the kit's checkpoint updated.
- **Depends on**: 3d. **Boot**: yes, short.
- **What the stage found** (gate G1; `docs/link.md`, "What `link.py` does", step 11):
  - **The stub's length is not 152 for 11 records by a formula of the record count.** link.exe writes 8, 16 or 24
    bytes of zeros after the Rich header, 8 × (1 + ((key >> 5) mod 3)), where the key is the Rich header's checksum
    over the stub and every record's count (69 links, 0 mismatches). The plan's 24 zeros were one value of the three.
    link.py computes the length at every link from the records link.exe will write. A modified build that adds an
    object can need another length.
  - **The original's `.rsrc` was written after its link by Windows' resource updater** (BeginUpdateResource /
    UpdateResource / EndUpdateResource). Every padding run is its pattern PADDINGXXPADDING, the file-alignment slack
    included. A probe through the updater gave exactly the original's version 4.0, code page (GetACP(), 1252),
    alignment 4 and fill. Part 1's "another tool after the link" is that updater.
  - **SizeOfInitializedData does not follow the sections.** link.exe writes the sum of the initialized sections'
    virtual sizes rounded to the file alignment, `.data`'s `.bss` tail included, under every input form. The
    original's value is the updater's rewrite, the sum of the raw sizes.
  - **`.reloc`'s size is link.exe's estimate**: 2c + 10 × min(c, P), with c the counted DIR32 fixups and P the pages
    before `.reloc`. It reproduces this stage's and every earlier stage's size from their inputs exactly. The
    original's 821,732 needs about 38,000 fixups that no input of the original's kind supplies, and the updater keeps
    `.reloc`'s size when it moves it.
- **Decided at G1** (the manager's answers):
  - D1: the stub as computed (the probe link, the `@comp.id` tally, the post-link `stub_check`).
  - D2: the updater's fill inside the section is written as a rule, a constant of a Microsoft tool like the version
    and the code page, not a byte of the game.
  - D3a: a post-link step fills the slack past `.rsrc`'s virtual size by the updater's rule and recomputes the CheckSum
    as `/RELEASE` does. Both are records of rules; Part 3's line allows a post-link step that writes no byte of the
    image. `.rsrc` is then equal raw.
  - D3b: SizeOfInitializedData stays a known difference of 4 bytes, with its cause: the updater's rewrite, with
    `.reloc`'s raw size in the sum.
  - D4: `.reloc`'s size is a known difference: its VirtualSize and SizeOfRawData, and the original's 76,288 zero bytes
    past the relink's end. No padding, no fitted object.
  - So the acceptance reads: `.rsrc` equal raw; every directory but the security directory equal; every header field
    equal but the wrapper's (NumberOfSections, AddressOfEntryPoint, SizeOfImage, the security entry, `.bind`'s
    section header), the link's own (TimeDateStamp, CheckSum), SizeOfInitializedData, and `.reloc`'s two sizes.
- **Measured** (`docs/link.md`, "What `link.py` does", step 11, and "Checks of the executable"; commits f59a0b7,
  8904607, 2965821). The stage relink is `link_m3e/s1` (G1's first link was `link_m3e/1`, before the post-link step).
  By `tools/layout_diff.py --label 3e`:
  - e_lfanew 0x120 [0xf0 after 3d; the plan's 0x108 was the baseline's]. The DOS header before it is equal. 0x40..0x120
    holds link.exe's 184-byte stub, its Rich header (7 records) and 24 zeros, 224 bytes [224].
  - `.rsrc` at 0x01274000, 834,184 bytes virtual, **834,560 of 834,560 raw bytes equal** [30,928 after 3d]: tables 24
    of 24, strings 2 of 2, data entries 17 of 17, data 17 of 17, gaps 4 of 4, slack 376 of 376.
  - `.reloc`: the base relocation directory equal, 734,888 bytes; the section 745,156 bytes [821,732], a known
    difference.
  - Every directory equal but the security directory's.
  - 20 of 151 header fields differ, each on the list of known differences: NumberOfSections, AddressOfEntryPoint,
    SizeOfImage, the security entry's 2 and `.bind`'s section header's 10 (the wrapper's); TimeDateStamp and CheckSum
    (the link's own); SizeOfInitializedData; `.reloc`'s VirtualSize and SizeOfRawData.
  - Everything stage 3d measured is unchanged:
    - `.text`, `.data`, `.tls` and `CONST` equal raw; `.rdata` but the GUID and the debug stamp (20 bytes);
    - every listed function, island, key and data symbol at its original address;
    - the base relocations 351,931 in both; the runtime's 702 sections equal raw;
    - the generated objects byte-identical to stage 3d's (`globals.obj`, `code.obj`, `aliases.obj`, `imports.obj`),
      `code_islands.json` 75e3d977.
  - The file: 16,002,821 of 16,549,704 bytes equal at the same offset [15,198,974]. 24 runs differ, 258 bytes, each a
    known difference, and the original has 546,632 bytes past the relink's end (`.reloc`'s tail, `.bind`, the
    signature).
  - link.exe: 0 unresolved, 0 LNK2005, 4 LNK4078 (`.fnvrm`). The RVA-0, placeholder, alignment (16,230 keyed pieces at
    their address) and TLS (708 bytes, 596 names) gates pass, and so does `stub_check`. check_inittab: 51,142 slots,
    17,728 entries, 0 that are not a function's start.
  - The kit's checkpoint (`docs/rebuild.md` step 7's five-field command, which reads e_lfanew from the file: the
    stamps now at 0x128 and 0x178, as Part 3 predicted): `23c1fa3b...` on two links, `s1` and `s1b`, with
    `code_islands.json` and the generated objects byte-identical.
  - Static checks on `snapshot_3e` (stop / debt / note / OK, 3d's in brackets): W1 1 / 270 / 4,136 / 144,739 [the
    same]; W5 1 / 0 / 1,110 / 171,744 [the same]; W7 0 / 0 / 74 / 49,276 [0 / 0 / 93 / 49,257]; W8 0 / 146 / 82 /
    85,460, coarse 0 / 146 / 85 / 85,291 [the same]. Stops and debts are 3d's item by item; W7's 19 notes that turned
    OK are the resource directory entry, the section `.rsrc` and the 17 resources' code pages.
  - The boot (`docs/link.md`, launches 122 and 123), on the link into the link folder with the same checkpoint: the
    main menu; Goodsprings, the walk and the save (1,553,362 bytes); the game's own exit with code 0; 0 exceptions;
    your files as they were.
- **Left for 3f** (the manager's, at the merge): Part 2's "The headers" and Part 3's table still state the 152-byte
  stub and the 24 zeros, which this section corrects. 3f's checkpoint command is the list of known differences by
  file offset and size in `docs/link.md`, "Checks of the executable".
- **Done 2026-11-05.**

### 3f. The whole image

- **What changes**: `tools/layout_diff.py` learns the known differences of Part 3 and prints one checkpoint: the
  SHA-256 of the relink and of your plain image with those bytes zeroed and `.bind` left out, which must be equal.
  `docs/rebuild.md` step 7 gets the final checkpoint and its command (which zeroes the record's GUID and age and the
  debug directory's time stamp besides the header's two stamps), `docs/plan.md` the milestone.
- **Done when**: every byte of the file equal at the same offset except: the time stamp (4 bytes at 0x128), the
  checksum (4 at 0x178), the debug directory's time stamp (4 at 0xc0fe14), the record's GUID (16 at 0xcffe98) and age
  (4 at 0xcffea8; equal when the PDB is new, zeroed all the same), the bytes 0x40..0x120 (224), the security entry (8
  bytes of the header's directories), the wrapper's header fields (entry point, number of sections, size of image), and
  `.bind` with its section header. The record's path is the original's (a record, `/PDBALTPATH`): not on the list.
- **Depends on**: 3e. **Boot**: the manager's full play test, and the static checks rerun on the new relink.
- **What the stage found** (gate G1; `docs/link.md`, "What `link.py` does", step 12):
  - **The cut.** "`.bind` left out" means a length, and the relink's end (0xf43000, `.reloc`'s raw end) cannot be
    read from the original's own headers: `.reloc`'s sizes are themselves known differences, and the original's
    `.reloc` ends at 0xf55a00. The one offset inside `.reloc` both files' headers give is the end of the base
    relocation directory, 0x00f406a8, so the checkpoint ends there. Past it the rest of `.reloc` must be zeros (the
    relink's 10,584 bytes, the original's 86,872) and the file must reach `.reloc`'s raw end, or the checkpoint
    refuses: every byte of the relink is hashed, zeroed as a listed item, or checked to be zero.
  - **The list, read from the headers.** 14 items, 326 bytes, at the same offsets in both files: the first 14 rows of
    `docs/link.md`'s list, the record's age among them (equal while the PDB is new); the last three lie past the
    cut. Every offset comes from the file's own headers (e_lfanew, the COFF and optional headers, data directories
    4, 5 and 6, the section table).
- **Decided at G1** (the manager's answers): the cut at the directory's end with its two refusals; a recorded check,
  not a gate, which `link.py` prints last with "equal" or the runs that differ (a modified build differs by design,
  and other copies of the DLLs the import hints are read from give another value against the same image); step 7's
  command on both files in one line.
- **Measured** (commits 5998baa and 8fe49c7; `docs/link.md` step 12, "Checks of the executable", launches 124 to 126):
  - The checkpoint, `python tools/layout_diff.py --checkpoint <relink> <image>`:
    `8dcc62789d44e1014036fbd1f08278e1e8977df0a395fd89c87c606512c29490` for the stage relink (`link_m3f/s1`), its
    second link (`s1b`), the link into the link folder, stage 3e's relink and your plain image. The 24 runs (258
    bytes) of the raw comparison all lie in the 14 items; after the zeroing none differs. One flipped bit in `.text`,
    the PDB path or the relocation directory changes the value; in the GUID or the stub area it does not.
  - The relink is stage 3e's: by `tools/layout_diff.py --label 3f` the file has 16,002,821 of 16,549,704 bytes equal
    at the same offset, 24 runs and 258 bytes differ [3e: the same], every symbol at its original address; the
    generated objects (`globals.obj`, `code.obj`, `aliases.obj`, `imports.obj`, `rsrc.obj`, `stub.bin`) and
    `code_islands.json` (75e3d977) byte-identical to 3e's; the five-field checkpoint `23c1fa3b...` on all three
    links. link.exe 0 unresolved, 0 LNK2005, 4 LNK4078; the gates pass.
  - Static checks on `snapshot_3f` (stop / debt / note / OK): W1 1 / 270 / 4,136 / 144,739, W5 1 / 0 / 1,110 /
    171,744, W7 0 / 0 / 74 / 49,276, W8 0 / 146 / 82 / 85,460, coarse 0 / 146 / 85 / 85,291: all 3e's, item by item
    (W8 by address, kind, class and severity).
  - The milestone's closing tests, without a debugger, on the link into the link folder: launch 124 the main menu;
    125 Goodsprings, the walk, the save (1,555,958 bytes) and the game's own exit with code 0; 126 that save
    loaded through the Load menu after a relaunch, 30 s of play and the game's own exit with code 0. Your files as
    they were after each.
- **Done 2026-11-05.** Milestone 3 is done: the relink is byte-identical to your plain image but for the list of
  known differences, each with its cause, and step 7's checkpoint states it as one value.

## The trial links and their records

Under `C:/fnv-toolchain/link_m3/` (outside the repository; 1.48 GB in all; each holds an executable or objects of your
bytes, never shared): `base` (the baseline, 148 MB with its edited and generated objects), `noicf`, `noref` (with its
one edited object), `order`, `order_statics`, `liborder`, `objorder`, `importorder`, `importorder_noref`, `stub`,
`const` (42 to 57 MB each: an executable, a map and a response file), `secnames` and `secnames_noref` (122 and 137 MB,
with a renamed copy of every object), `runtime_keyed` (65 MB, with the 318 extracted members), `places` (115 MB: a
link.py run with the places dump, no link), `keyed` (143 MB), `debug` and `pdbalt` (92 MB each, with a PDB),
`modbuild_mid` and `modbuild_end` (60 MB each). The scripts that made each (`rsp_link.py`, `secnames.py`,
`runtime_keyed.py`, `keyed.py`, `make_order.py`, `make_input_order.py`, `import_order.py`, `drop_bad_secrel.py`,
`rename_section.py`, `make_stub.py`, `patch_obj.py`) and the analyses (`kept_census.py`, `member_refs.py`,
`dead_islands.py`, `header_area.py`, `shift_check.py`, `runtime_comdat.py` and the others the README lists), and the
one change to `tools/link.py` (`places_dump.diff`: the places dump) are in the hand-over folder `m3-experiments/` with
a README of the commands, so an implementation session can replay any trial.
