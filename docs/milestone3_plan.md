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
  checksum (8 bytes) set aside.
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
