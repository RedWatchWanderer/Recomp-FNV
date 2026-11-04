# Out of scope: what the original `.text` holds beyond the recipe (plan A1.3)

The recipe (`fnv_decomp/build/units.json`) lists 68,657 functions and 1,954 EH tails. Together they cover 11,458,056 +
128,322 bytes of the 12,440,971-byte `.text` (0x00401000..0x00fde58b). This document accounts for every other byte,
854,593 bytes in 67,644 ranges, and says what would provide each one in a relink (plan A2).

Everything here is produced by `tools/out_of_scope.py` from the owner's plain image, the recipe, the VC++ 2008 SP1
libraries and Ghidra's function boundaries. The tables at the end are generated (between the GENERATED markers);
the per-item detail is in `tools/out/out_of_scope.json`, which is gitignored like everything derived from the image.
This file holds addresses, sizes, names and attributions only: no bytes and no disassembly of the game.

## The answer

Numbers from the 2026-11-04 run, the first with the Ghidra analysis redone with the Microsoft analyzers
(`docs/ghidra_reanalysis.md`); the generated Totals table below is the authoritative copy.

| what | bytes | of `.text` | provided in a relink by |
|---|---:|---:|---|
| INT3 fill between functions | 488,264 | 3.92% | the linker (16-byte section alignment) |
| C/C++ runtime: `libcmt.lib` (303 members) and `libcpmt.lib` (15) | 146,453 | 1.18% | the same members of the SP1 libraries |
| EH funclets and stubs of recipe functions that their unit already compiles, matching | 122,691 | 0.99% | already provided: the parent's unit emits them |
| EH of recipe functions that the unit compiles differently | 11,447 | 0.09% | the parent's unit, once it matches |
| dynamic initialisers, atexit destructors and their EH | 73,548 | 0.59% | nothing yet (8,480 bytes compile, but differently) |
| third-party static code: NVAPI stubs, DirectInput data formats | 7,278 | 0.06% | `nvapi.lib`, `dinput8.lib` (not in the VC++ toolchain) |
| game functions the recipe does not list, and their EH | 4,846 | 0.04% | nothing yet (130 functions) |
| import thunks | 66 | | the linker, from `wsock32.lib` |

What stands out:

- **The runtime is exactly SP1's.** The library span 0x00ec3093..0x00ee6d86 holds 689 library sections, 11 import
  thunks, INT3 fill and nothing else, apart from two recipe functions that are themselves libcmt code. All 702
  placed sections match byte for byte, relocations masked. No relocation contradicts another placement. The game
  was linked against the stock VC++ 2008 SP1 `libcmt.lib`/`libcpmt.lib`, so a relink can use the toolchain's
  libraries as they are.
- **Most "missing" EH code is not missing.** The upstream matcher compares a unit's `.text$x` sections only when
  the unit lists `eh_tails`, and 404 of the 470 units that own unlisted EH code list none. Compiling those units
  (`tools/eh_check.py`) shows they already emit 7,394 of the 8,138 unlisted pieces byte for byte. Nothing is absent
  from the objects; 744 pieces differ.
- **What has no matching provider yet is small**: 534 dynamic initialisers, 286 atexit destructors, 476 EH
  pieces of unlisted parents and 130 unlisted game functions, about 78 KB in all.
- **Some recipe names point at the wrong code.** For example, the recipe binds `_memmove` to libcmt's memcpy and
  `operator new`/`delete` to the game's own allocator. A relink resolves those names differently from the
  original (section "Recipe names a relink would resolve differently").

## How each byte was attributed

`tools/out_of_scope.py` subtracts every recipe function and listed EH tail from `.text`. It keeps the 412 gaps
holding anything other than INT3 (0xCC) and carves them into items, in this order. Each item records the evidence
that placed it.

1. **Library code, by byte comparison.** Every code section of the SP1 static libraries (8,022 sections, mostly
   `libcmt.lib` and `libcpmt.lib`, read by `tools/coff_lib.py`) is a candidate. A section sits at an address when
   its fixed bytes equal the image there; the bytes its relocations patch are masked. The relocations are what make
   this safe. Each one must agree with every other placement: the same target symbol at the same address. An
   import reference must name the right import-table slot. A reference to a static section of the same object must
   land on that section's own bytes, and a reference to the object's own data (a string literal, an EH table) must
   find that data in the image. Sections are found three ways:
   - by searching the unexplained bytes for their longest fixed run (accepted only when unique);
   - by following placed sections' relocations to the sections they reach (`__cinit` leads to the `__xc_a`
     table, `__SEH_prolog4` users lead to `__SEH_prolog4`);
   - for small ones, through their relocation targets: a 10-byte `call; jmp` stub goes where the image holds a
     call to the placed `__security_init_cookie` and a jump to the placed `__tmainCRTStartup`.

   382 placements have every relocation confirmed by another placement or by the import table. 240 have some
   confirmed. 63 have no relocations: 44 are unique runs of 16+ fixed bytes (43 of them 32+), 16 were reached by
   name from placed code, and 3 were placed through a recipe name (`_abs`, `__finite`, `__allshl`). The remaining
   17 were reached by name or are long unique matches, such as `_memcmp` at 5,760 bytes. Another 202 sections are
   identical copies of a placed one: a COMDAT that several members define (one copy is linked), or an `/OPT:ICF`
   fold.
2. **Import thunks**: `jmp dword ptr [slot]` with the slot in the import table. Only 11 are unlisted (WSOCK32,
   imported by ordinal). The recipe itself lists 47 more as 6-byte functions (`d3dx9_38` 25, `WSOCK32` 10,
   `libvorbisfile` 6, ...), plus 5 NVAPI slot stubs.
3. **Third-party code, by structure** (their libraries are not in the toolchain, so these are not byte-verified):
   - **NVAPI** (`nvapi.lib`, NVIDIA's NVAPI SDK). 358 six-byte stubs at 0x009feac4..0x009ff334, each a
     `jmp [slot]` through a `.data` slot. Every slot starts out pointing at a default stub, the recipe's
     `FUN_009fea24`. A loader at 0x009fea2a resolves them through `LoadLibraryA("nvapi.dll")` and
     `nvapi_QueryInterface`. Each slot has a 32-bit value next to it, presumably the function's NVAPI interface ID,
     since `nvapi_QueryInterface` looks functions up by such IDs. The two strings are the whole 31-byte custom
     `CONST` section that A1.2 could not place: `nvapi.lib` declares it.
   - **DirectInput's predefined data formats** (`dinput8.lib`, DirectX SDK). `c_dfDIMouse2` (11 objects),
     `c_dfDIKeyboard` (256) and `c_dfDIJoystick` (44) are `DIOBJECTDATAFORMAT` arrays that the library puts in a
     code section, at 0x00ee6e60..0x00ee81e0. They were found through the `DIDATAFORMAT` headers in `.rdata`
     (`dwSize` 24, `dwObjSize` 16) that point at them.
4. **EH code (`.text$x`).** Every FuncInfo the image's base relocations reach is walked. The parent's prologue
   pushes the address of its `__ehhandler$` stub; the stub loads the FuncInfo (`mov eax, offset`, magic
   0x1993052x); the unwind map and the try map list the funclets. Then `tools/eh_check.py` compiles every unit that
   owns such a parent exactly as `build_and_match.py` does. It runs the matcher's own `eh_sections()` on the object,
   imported from `fnv_decomp/tools` and not copied, which locates every `.text$x` piece the object emits and compares
   it with the image, relocations included. 470 units, about 30 seconds.
5. **Initialisers.** `__cinit`'s relocations bind the CRT's tables. The C++ table (`__xc_a`..`__xc_z`, the
   `.CRT$XC*` sections) spans 0x00fdf4a4..0x010113c0 and holds 17,728 initialiser pointers; the C table
   (`__xi_a`..`__xi_z`) holds 8. A table entry with no recipe function is an unlisted dynamic initialiser. A
   `push offset` inside an initialiser that reaches unexplained bytes is the atexit destructor it registers.
   `eh_check.py` also compares each `.text$yd` section a listed initialiser references. All 73 destructors that
   listed initialisers register are compiled by those units, but differently. For example, the 71 registered by
   `setting_eh_initializers.cpp` compile to 15 bytes where the original inlines a 117-byte destructor.
6. **What is left** is cut at Ghidra's function entries (`tools/ghidra/analyze_image.ps1`; since 2026-11-04 its
   analysis with the RTTI, exception-handling and TEB analyzers, whose vftable slots cut three runs of adjustor
   thunks the first analysis took for one function each, `docs/ghidra_reanalysis.md`). Each piece is
   described by what reaches its first byte: base relocations, rel32 calls and jumps (a scan of `.text`), and
   vftables, named through their RTTI complete-object locators. Ghidra's Function ID names are recorded as hints
   only. They are unreliable on this image: MFC and ConcRT names on game code, many `FID_conflict`s.
7. **INT3 fill**: every byte outside an item is checked to be 0xCC, and none is anything else.

## The entry point and the Steam stub

The real entry point is libcmt's `_WinMainCRTStartup` (`wincrt0.obj`) at **0x00ecc4db**. It calls
`__security_init_cookie` (0x00eddb9a) and jumps to `wincrt0.obj`'s `__tmainCRTStartup` (0x00ecc35d). That routine
calls the game's `WinMain` at 0x0086a850, which the recipe lists as `?FUN_0086a850@@YGHIIII@Z` in
`src/fallout/misc/main.cpp`.

The header's entry point, 0x014092ee, is the wrapper: SteamStub variant 2 for x86. Its first instructions copy an
868-byte header from 0x0140b214 to the stack and decode it with an XOR chain: each dword is XORed with the
previous ciphertext dword, the first with 0x8a6d543e, a constant in the stub's code. The decoded header holds:

- the import-table slots of `GetModuleHandleA`/`W`, `GetProcAddress` and `LoadLibraryA`;
- the `.bind` address;
- Steam app ID 22380;
- a 4,096-byte payload at 0x01479578.

The payload decodes the same way. Its first dword equals the header's payload-key field, and its dword at offset
0x254 is 0x00ecc4db: the same address the library matcher found independently. TLS has no callbacks, so nothing
else runs first. `out_of_scope.py` repeats this decode on every run (summary `steam_stub` in the JSON).

## What this means for the first link (A2)

- **Libraries**: link `libcmt.lib` and `libcpmt.lib` from the SP1 toolchain as they are. The member table below
  is the order the original pulled them, libcpmt's first. The linker picks that order while it resolves symbols,
  and `/ORDER` cannot move the non-COMDAT assembly members (`memcpy`, `chkstk`, `ftol2`, ...). Whether a relink
  reproduces it depends on the objects reaching the library symbols in the same order; compare the first link's
  map with this table.
- **Libraries outside the toolchain**: `nvapi.lib` (which NVAPI release is not established) and `dinput8.lib`,
  plus import libraries the Windows SDK 6.0A lacks: `d3dx9.lib` (DirectX SDK March 2008 for
  `d3dx9_38.dll`), `dsound.lib`, `dinput8.lib`, `steam_api.lib`, `binkw32.lib`, `libvorbisfile.lib`. `d3d9.lib` and
  `Xinput.lib` are in the SDK.
- **Entry point**: `/ENTRY` stays the default `WinMainCRTStartup`, and there is no `.bind`. `wincrt0.obj` needs a
  symbol `_WinMain@16`. The decomp's `WinMain` is the C++-mangled `?FUN_0086a850@@YGHIIII@Z`, so the first link
  fails with an unresolved external until it is renamed or given an `extern "C"` alias.
- **Allocator**: the recipe binds `operator new`, `delete`, `new[]` and `delete[]` to the game's own functions at
  0x00401000/0x00401030, listed as `FUN_00401000`/`FUN_00401030`. Units that call `new` would link to libcmt's
  `new.obj` and allocate from the CRT heap instead of the game's memory manager. Any object that one allocator
  creates and the other frees then corrupts a heap. These functions need their real names before a relink can
  boot, and the other names in that table need the same care.
- **EH**: 7,394 unlisted pieces come for free with their units' objects; 744 differ, listed per unit in
  `tools/out/eh_check.json`. They are matching work, not link work, and the recipe could list them as `eh_tails`.
- **No source yet**: the 534 initialisers, 213 of the destructors, the 476 EH pieces of unlisted parents and the
  130 unlisted functions need new code: generated units like `src/generated/global_object_initializers.cpp`, or
  ordinary decompilation. Until then, a relink could carry them only as bytes copied from the user's own image at
  build time (the approach plan A1.4 option b proposes for data), never committed.
- **For A1.4**: the C++ initialiser table has 17,728 entries in 51,143 slots. The rest are zero, in runs of about
  90. Why is open, and a relink must reproduce it.

## Caveats

- Five places where one member's range brackets another's involve tiny or byte-identical sections in sibling
  members (`output`/`outputs`, `setenv`/`wsetenv`, a 1-byte `ret`), consistent with `/OPT:ICF` folds. The bytes
  are library bytes either way; only which member gets the credit for those few functions is uncertain.
- NVAPI and DirectInput are attributed by structure. Byte-verifying them needs the NVAPI SDK and the DirectX SDK.
- Initialiser and unlisted-code items end at the next known boundary (an anchor or a Ghidra entry), so an item
  can span two functions where Ghidra saw one.

## Re-running

From the project root, in order (the first two steps are only needed once; the project lives in
`C:\fnv-toolchain\ghidra_v2`):

    powershell -File tools\ghidra\analyze_image.ps1 -MaxCpu 8 -HeapSize 8G   # 18 min: two headless runs + export
    copy tools\out\ghidra_functions_v2.json tools\out\ghidra_functions.json   # the export out_of_scope.py reads
    python tools\out_of_scope.py                              # 45 s: attribution -> tools/out/out_of_scope.json
    python tools\eh_check.py                                  # 30 s: compile the EH parents' units
    python tools\out_of_scope.py --doc docs\out_of_scope.md   # again, with the compile verdicts; rewrites the tables

`--image` defaults to `C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe` and the libraries to `FNV_MSVC9_ROOT`
(else `C:/fnv-toolchain/sp1`).

## Generated tables

<!-- BEGIN GENERATED by tools/out_of_scope.py; edit the script, not this part -->

### Totals

All counts are for `.text` 0x00401000..0x00fde58b minus every recipe function and every listed EH tail.

| class | items | bytes | provided in a relink by |
|---|---:|---:|---|
| library | 702 | 146,453 | the same members of the SP1 static libraries (table below) |
| import-thunk | 11 | 66 | the linker, from the import libraries |
| third-party | 362 | 7,278 | static libraries outside the VC++ toolchain: `nvapi.lib` (NVAPI SDK), `dinput8.lib` (DirectX SDK) |
| EH of recipe functions, compiled by the parent's unit and matching | 7,394 | 122,691 | already provided |
| EH of recipe functions, compiled by the parent's unit but different | 744 | 11,447 | the parent's unit, once it matches |
| EH of unlisted dynamic initializers | 307 | 4,147 | the compiler, once the parent has source |
| EH of unlisted atexit destructors | 163 | 3,010 | the compiler, once the parent has source |
| EH of unlisted code | 6 | 105 | the compiler, once the parent has source |
| dynamic initializers (`.text$yc`) | 534 | 51,682 | nothing yet: compiler-generated initialisers of globals no unit defines |
| atexit destructors registered by listed initializers, compiled by their unit but different | 73 | 8,480 | the registering unit, once it matches |
| atexit destructors registered by unlisted initializers | 213 | 6,229 | nothing yet (as their initializers) |
| unlisted code | 130 | 4,741 | nothing yet: game code the recipe does not list (table below) |
| INT3 fill between items | | 488,264 | the linker (section alignment) |
| **all unlisted bytes** | | **854,593** | |

### Library code

| library | members | sections | bytes |
|---|---:|---:|---:|
| `libcpmt.lib` | 15 | 61 | 3,178 |
| `libcmt.lib` | 303 | 641 | 143,275 |

Placements: 702; 199 more sections are identical copies (a COMDAT that several members define, or an `/OPT:ICF` fold) of a placed one. Relocation evidence per placed section: 384 all relocations confirmed, 238 some confirmed, 63 no relocations, 17 none confirmed.

### Every unlisted range of 16 bytes or more (406)

| start | end | bytes | contents |
|---|---|---:|---|
| 0x0040145c | 0x00401500 | 164 | unlisted code 140 B (1 called from recipe code, 1 virtual function (vftable)); INT3 fill 24 B |
| 0x00404d7a | 0x00404dc0 | 70 | unlisted code 56 B (2 called from recipe code); INT3 fill 14 B |
| 0x00406cba | 0x00406ce0 | 38 | unlisted code 20 B (1 called from recipe code); INT3 fill 18 B |
| 0x00406d49 | 0x00406d70 | 39 | unlisted code 25 B (1 called from recipe code); INT3 fill 14 B |
| 0x00408b35 | 0x00408b50 | 27 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 19 B |
| 0x0040a128 | 0x0040a140 | 24 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 16 B |
| 0x0042f53c | 0x0042f5d0 | 148 | unlisted code 112 B (2 called from recipe code, 1 virtual function (vftable)); INT3 fill 36 B |
| 0x0043b9cc | 0x0043b9f0 | 36 | unlisted code 21 B (1 called from recipe code); INT3 fill 15 B |
| 0x004472f2 | 0x00447330 | 62 | unlisted code 35 B (1 called from recipe code); INT3 fill 27 B |
| 0x004564eb | 0x00456510 | 37 | unlisted code 25 B (1 called from recipe code); INT3 fill 12 B |
| 0x0045cfdb | 0x0045d060 | 133 | unlisted code 124 B (1 called from recipe code); INT3 fill 9 B |
| 0x00462d39 | 0x00462d80 | 71 | unlisted code 49 B (1 called from recipe code); INT3 fill 22 B |
| 0x0046fd2f | 0x0046fd50 | 33 | unlisted code 21 B (1 called from recipe code); INT3 fill 12 B |
| 0x0048122f | 0x00481390 | 353 | unlisted code 301 B (4 called from recipe code, 1 referenced from other unlisted code); INT3 fill 52 B |
| 0x004b7573 | 0x004b75a0 | 45 | unlisted code 29 B (1 called from recipe code); INT3 fill 16 B |
| 0x004e442f | 0x004e4450 | 33 | unlisted code 20 B (1 called from recipe code); INT3 fill 13 B |
| 0x004e446f | 0x004e4490 | 33 | unlisted code 20 B (1 called from recipe code); INT3 fill 13 B |
| 0x004e44c4 | 0x004e44f0 | 44 | unlisted code 31 B (1 called from recipe code); INT3 fill 13 B |
| 0x004f6e3f | 0x004f6f70 | 305 | unlisted code 301 B (2 called from recipe code); INT3 fill 4 B |
| 0x004fc153 | 0x004fc170 | 29 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 21 B |
| 0x0050f99c | 0x0050f9c0 | 36 | unlisted code 22 B (1 called from recipe code); INT3 fill 14 B |
| 0x005153fd | 0x00515410 | 19 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 11 B |
| 0x0058d670 | 0x0058d680 | 16 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 8 B |
| 0x0058e7f5 | 0x0058e810 | 27 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 19 B |
| 0x005dc0e8 | 0x005dc330 | 584 | unlisted code 547 B (3 referenced from .data, 1 called from recipe code); INT3 fill 37 B |
| 0x005e58d5 | 0x005e58f0 | 27 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 19 B |
| 0x0060c47b | 0x0060c490 | 21 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 13 B |
| 0x0063183c | 0x00631850 | 20 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 12 B |
| 0x0065de24 | 0x0065de60 | 60 | unlisted code 43 B (2 called from recipe code); INT3 fill 17 B |
| 0x008d041c | 0x008d0450 | 52 | unlisted code 35 B (1 virtual function (vftable), 1 called from recipe code); INT3 fill 17 B |
| 0x009fdd3a | 0x009fdd50 | 22 | unlisted code 10 B (1 virtual function (vftable)); INT3 fill 12 B |
| 0x009fea2a | 0x009fead0 | 166 | nvapi.lib 166 B (3) |
| 0x009feae8 | 0x009ff340 | 2,136 | nvapi.lib 2,124 B (354); INT3 fill 12 B |
| 0x00a81792 | 0x00a817b0 | 30 | unlisted code 5 B (1 virtual function (vftable)); INT3 fill 25 B |
| 0x00aa1747 | 0x00aa18c0 | 377 | unlisted code 364 B (2 called from recipe code); INT3 fill 13 B |
| 0x00aa7733 | 0x00aa7870 | 317 | unlisted code 245 B (5 virtual function (vftable), 1 referenced from .text, 1 called from recipe code); INT3 fill 72 B |
| 0x00aa7881 | 0x00aa79a0 | 287 | unlisted code 253 B (2 called from recipe code, 1 virtual function (vftable)); INT3 fill 34 B |
| 0x00aa860e | 0x00aa86b0 | 162 | unlisted code 156 B (2 called from recipe code); INT3 fill 6 B |
| 0x00ad6ffa | 0x00ad7150 | 342 | unlisted code 329 B (2 called from recipe code); INT3 fill 13 B |
| 0x00af25a9 | 0x00af2640 | 151 | unlisted code 142 B (1 called from recipe code); INT3 fill 9 B |
| 0x00b8f150 | 0x00b8f160 | 16 | unlisted code 8 B (1 referenced from .rdata); INT3 fill 8 B |
| 0x00b8ffe0 | 0x00b8fff0 | 16 | unlisted code 8 B (1 referenced from .rdata); INT3 fill 8 B |
| 0x00b91670 | 0x00b91680 | 16 | unlisted code 8 B (1 referenced from .rdata); INT3 fill 8 B |
| 0x00b94270 | 0x00b94280 | 16 | unlisted code 8 B (1 referenced from .rdata); INT3 fill 8 B |
| 0x00cafe9e | 0x00cafec0 | 34 | unlisted code 16 B (2 virtual function (vftable)); INT3 fill 18 B |
| 0x00cb26dc | 0x00cb2700 | 36 | unlisted code 18 B (1 called from recipe code); INT3 fill 18 B |
| 0x00cd06cd | 0x00cd06e0 | 19 | unlisted code 10 B (1 virtual function (vftable)); INT3 fill 9 B |
| 0x00cf868a | 0x00cf86d0 | 70 | unlisted code 59 B (1 called from recipe code); INT3 fill 11 B |
| 0x00d63426 | 0x00d63450 | 42 | unlisted code 16 B (2 virtual function (vftable)); INT3 fill 26 B |
| 0x00d68218 | 0x00d68230 | 24 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 16 B |
| 0x00d9651c | 0x00d96530 | 20 | unlisted code 1 B (1 no references); INT3 fill 19 B |
| 0x00df8938 | 0x00df8950 | 24 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 16 B |
| 0x00dfddb0 | 0x00dfddc0 | 16 | unlisted code 1 B (1 referenced from .data); INT3 fill 15 B |
| 0x00e012a1 | 0x00e012f0 | 79 | unlisted code 32 B (4 virtual function (vftable)); INT3 fill 47 B |
| 0x00e2abd1 | 0x00e2abf0 | 31 | unlisted code 1 B (1 no references); INT3 fill 30 B |
| 0x00e2df0f | 0x00e2df20 | 17 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 9 B |
| 0x00e3dc3e | 0x00e3dc50 | 18 | unlisted code 8 B (1 virtual function (vftable)); INT3 fill 10 B |
| 0x00e5cee1 | 0x00e5cf00 | 31 | unlisted code 1 B (1 no references); INT3 fill 30 B |
| 0x00ec2fed | 0x00eccf00 | 40,723 | unlisted code 163 B (1 virtual function (vftable), 1 called from recipe code); libcpmt.lib 2,842 B: 49 sections of 14 members; libcmt.lib 37,405 B: 232 sections of 114 members; INT3 fill 313 B |
| 0x00eccf0f | 0x00ece2f0 | 5,089 | libcmt.lib 5,084 B: 43 sections of 25 members; INT3 fill 5 B |
| 0x00ece2fb | 0x00ee6d86 | 101,003 | libcmt.lib 100,759 B: 365 sections of 167 members; import thunks 66 B (11 WSOCK32.dll); INT3 fill 178 B |
| 0x00ee6e58 | 0x00ee7f10 | 4,280 | dinput8.lib c_dfDIMouse2 176 B (1); dinput8.lib c_dfDIKeyboard 4,096 B (1); INT3 fill 8 B |
| 0x00ee7f16 | 0x00ee81e0 | 714 | dinput8.lib c_dfDIJoystick 704 B (1); INT3 fill 10 B |
| 0x00efd593 | 0x00efe530 | 3,997 | EH (.text$x) 3,939 B (294 parent: unlisted initializer); INT3 fill 58 B |
| 0x00f078be | 0x00f078f0 | 50 | EH (.text$x) 47 B (3 parent: unlisted initializer); INT3 fill 3 B |
| 0x00f0bf49 | 0x00f0bfa0 | 87 | EH (.text$x) 67 B (5 parent: unlisted initializer); INT3 fill 20 B |
| 0x00f0ec27 | 0x00f11220 | 9,721 | EH (.text$x) 8,481 B (509 compiled-match, 31 compiled-differs); INT3 fill 1,240 B |
| 0x00f1123b | 0x00f14ed0 | 15,509 | EH (.text$x) 13,217 B (798 compiled-match, 19 compiled-differs); INT3 fill 2,292 B |
| 0x00f14ef8 | 0x00f15e60 | 3,944 | EH (.text$x) 3,293 B (181 compiled-match, 10 compiled-differs); INT3 fill 651 B |
| 0x00f15e7b | 0x00f165a0 | 1,829 | EH (.text$x) 1,683 B (100 compiled-match, 6 compiled-differs); INT3 fill 146 B |
| 0x00f165be | 0x00f190d0 | 11,026 | EH (.text$x) 9,736 B (588 compiled-match, 11 compiled-differs); INT3 fill 1,290 B |
| 0x00f190ee | 0x00f222b0 | 37,314 | EH (.text$x) 33,267 B (1857 compiled-match, 121 compiled-differs, 64 parent: unlisted atexit, 6 parent: unlisted unknown, 2 parent: unlisted initializer); INT3 fill 4,047 B |
| 0x00f222cb | 0x00f2b590 | 37,573 | EH (.text$x) 33,354 B (1736 compiled-match, 241 compiled-differs, 61 parent: unlisted atexit, 3 parent: unlisted initializer); INT3 fill 4,219 B |
| 0x00f2b5ab | 0x00f2cbb0 | 5,637 | EH (.text$x) 5,027 B (221 compiled-match, 56 compiled-differs); INT3 fill 610 B |
| 0x00f2cbcb | 0x00f2ccd0 | 261 | EH (.text$x) 235 B (12 compiled-match, 1 compiled-differs); INT3 fill 26 B |
| 0x00f2cceb | 0x00f30840 | 15,189 | EH (.text$x) 13,705 B (633 compiled-match, 115 compiled-differs, 32 parent: unlisted atexit); INT3 fill 1,484 B |
| 0x00f3085b | 0x00f34eb0 | 18,005 | EH (.text$x) 15,349 B (759 compiled-match, 133 compiled-differs, 6 parent: unlisted atexit); libcpmt.lib 251 B: 6 sections of 3 members; libcmt.lib 27 B: 1 sections of 1 members; INT3 fill 2,378 B |
| 0x00f37b67 | 0x00f37bd0 | 105 | dynamic initializers 88 B (2); INT3 fill 17 B |
| 0x00f382f3 | 0x00f38360 | 109 | dynamic initializers 91 B (1); INT3 fill 18 B |
| 0x00f3e9a3 | 0x00f3e9e0 | 61 | dynamic initializers 42 B (1); INT3 fill 19 B |
| 0x00f40b0b | 0x00f40b50 | 69 | dynamic initializers 49 B (1); INT3 fill 20 B |
| 0x00f40c0b | 0x00f40c50 | 69 | dynamic initializers 49 B (1); INT3 fill 20 B |
| 0x00f40d0b | 0x00f40d50 | 69 | dynamic initializers 49 B (1); INT3 fill 20 B |
| 0x00f41313 | 0x00f41350 | 61 | dynamic initializers 35 B (1); INT3 fill 26 B |
| 0x00f415ce | 0x00f41600 | 50 | dynamic initializers 39 B (1); INT3 fill 11 B |
| 0x00f416b9 | 0x00f416f0 | 55 | dynamic initializers 42 B (1); INT3 fill 13 B |
| 0x00f41819 | 0x00f41850 | 55 | dynamic initializers 42 B (1); INT3 fill 13 B |
| 0x00f488f7 | 0x00f48910 | 25 | dynamic initializers 15 B (1); INT3 fill 10 B |
| 0x00f4b246 | 0x00f4b270 | 42 | dynamic initializers 22 B (1); INT3 fill 20 B |
| 0x00f4bba7 | 0x00f4be00 | 601 | dynamic initializers 481 B (11); INT3 fill 120 B |
| 0x00f4c2db | 0x00f4c320 | 69 | dynamic initializers 49 B (1); INT3 fill 20 B |
| 0x00f4d03f | 0x00f4d0d0 | 145 | dynamic initializers 117 B (3); INT3 fill 28 B |
| 0x00f4fa5f | 0x00f505e0 | 2,945 | dynamic initializers 2,929 B (1); INT3 fill 16 B |
| 0x00f519e3 | 0x00f51a50 | 109 | dynamic initializers 84 B (2); INT3 fill 25 B |
| 0x00f54be3 | 0x00f54c20 | 61 | dynamic initializers 42 B (1); INT3 fill 19 B |
| 0x00f58793 | 0x00f587c0 | 45 | dynamic initializers 27 B (1); INT3 fill 18 B |
| 0x00f5cb3b | 0x00f5cbc0 | 133 | dynamic initializers 125 B (1); INT3 fill 8 B |
| 0x00f6392b | 0x00f63960 | 53 | dynamic initializers 35 B (1); INT3 fill 18 B |
| 0x00f657cb | 0x00f65800 | 53 | dynamic initializers 35 B (1); INT3 fill 18 B |
| 0x00f6651b | 0x00f66550 | 53 | dynamic initializers 35 B (1); INT3 fill 18 B |
| 0x00f67593 | 0x00f675d0 | 61 | dynamic initializers 35 B (1); INT3 fill 26 B |
| 0x00f79706 | 0x00f80740 | 28,730 | dynamic initializers 28,668 B (9); INT3 fill 62 B |
| 0x00f88ba7 | 0x00f88bd0 | 41 | dynamic initializers 23 B (1); INT3 fill 18 B |
| 0x00f8bcab | 0x00f8bcf0 | 69 | dynamic initializers 49 B (1); INT3 fill 20 B |
| 0x00f8bd7b | 0x00f8bdc0 | 69 | dynamic initializers 49 B (1); INT3 fill 20 B |
| 0x00f8c177 | 0x00f8c280 | 265 | dynamic initializers 241 B (1); INT3 fill 24 B |
| 0x00f8ebaf | 0x00f8ebe0 | 49 | dynamic initializers 39 B (1); INT3 fill 10 B |
| 0x00f8f67b | 0x00f8f6b0 | 53 | dynamic initializers 39 B (1); INT3 fill 14 B |
| 0x00f8fa7c | 0x00f8faa0 | 36 | dynamic initializers 29 B (1); INT3 fill 7 B |
| 0x00f9047f | 0x00f90540 | 193 | dynamic initializers 188 B (1); INT3 fill 5 B |
| 0x00f9098e | 0x00f909f0 | 98 | dynamic initializers 90 B (1); INT3 fill 8 B |
| 0x00f92d4c | 0x00f92dd0 | 132 | dynamic initializers 128 B (1); INT3 fill 4 B |
| 0x00f9668f | 0x00f966b0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f970ff | 0x00f97120 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9737f | 0x00f973a0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f975ff | 0x00f97620 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9787f | 0x00f978a0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f97d5f | 0x00f97d80 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f97fdf | 0x00f98000 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9825f | 0x00f982e0 | 129 | dynamic initializers 100 B (4); INT3 fill 29 B |
| 0x00f9853f | 0x00f98560 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f987bf | 0x00f987e0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f98a3f | 0x00f98a60 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f98cbf | 0x00f98ce0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f98f3f | 0x00f98f60 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f991bf | 0x00f991e0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9943f | 0x00f99460 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f996bf | 0x00f996e0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9993f | 0x00f99960 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f99bbf | 0x00f99be0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f99e3f | 0x00f99e60 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9b9ef | 0x00f9ba10 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9bf6f | 0x00f9bf90 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9c1ef | 0x00f9c210 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9c46f | 0x00f9c490 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9c52f | 0x00f9c550 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9c7af | 0x00f9c7d0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9ca2f | 0x00f9ca50 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9ccaf | 0x00f9ccd0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9cf2f | 0x00f9cf50 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9d1af | 0x00f9d1d0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9d42f | 0x00f9d450 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9d6af | 0x00f9d6d0 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9d92f | 0x00f9d950 | 33 | dynamic initializers 25 B (1); INT3 fill 8 B |
| 0x00f9e0dc | 0x00f9e100 | 36 | dynamic initializers 24 B (1); INT3 fill 12 B |
| 0x00f9ec1e | 0x00f9ec50 | 50 | dynamic initializers 42 B (1); INT3 fill 8 B |
| 0x00fa329f | 0x00fa32d0 | 49 | dynamic initializers 39 B (1); INT3 fill 10 B |
| 0x00fa485c | 0x00fa4880 | 36 | dynamic initializers 24 B (1); INT3 fill 12 B |
| 0x00fa915b | 0x00fa91c0 | 101 | dynamic initializers 78 B (2); INT3 fill 23 B |
| 0x00fa91e3 | 0x00fa9240 | 93 | dynamic initializers 65 B (2); INT3 fill 28 B |
| 0x00fb31a7 | 0x00fb33f0 | 585 | dynamic initializers 513 B (11); INT3 fill 72 B |
| 0x00fb34c7 | 0x00fb3640 | 377 | dynamic initializers 349 B (3); INT3 fill 28 B |
| 0x00fb36f9 | 0x00fb3720 | 39 | dynamic initializers 29 B (1); INT3 fill 10 B |
| 0x00fb3757 | 0x00fb37f0 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb3d27 | 0x00fb3e90 | 361 | dynamic initializers 321 B (5); INT3 fill 40 B |
| 0x00fb3ec7 | 0x00fb3f60 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb3f97 | 0x00fb4030 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb4067 | 0x00fb4100 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb4137 | 0x00fb41f0 | 185 | dynamic initializers 154 B (3); INT3 fill 31 B |
| 0x00fb4227 | 0x00fb42c0 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb42f7 | 0x00fb4390 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb49c3 | 0x00fb4a80 | 189 | dynamic initializers 142 B (4); INT3 fill 47 B |
| 0x00fb4b55 | 0x00fb4b90 | 59 | dynamic initializers 35 B (1); INT3 fill 24 B |
| 0x00fb4d45 | 0x00fb4da0 | 91 | dynamic initializers 57 B (3); INT3 fill 34 B |
| 0x00fb51b5 | 0x00fb5210 | 91 | dynamic initializers 76 B (2); INT3 fill 15 B |
| 0x00fb5265 | 0x00fb52c0 | 91 | dynamic initializers 76 B (2); INT3 fill 15 B |
| 0x00fb54d5 | 0x00fb5510 | 59 | dynamic initializers 35 B (2); INT3 fill 24 B |
| 0x00fb5525 | 0x00fb5560 | 59 | dynamic initializers 35 B (1); INT3 fill 24 B |
| 0x00fb5635 | 0x00fb5650 | 27 | dynamic initializers 13 B (1); INT3 fill 14 B |
| 0x00fb5665 | 0x00fb5690 | 43 | dynamic initializers 23 B (1); INT3 fill 20 B |
| 0x00fb56a5 | 0x00fb56d0 | 43 | dynamic initializers 22 B (2); INT3 fill 21 B |
| 0x00fb5745 | 0x00fb5760 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb5775 | 0x00fb5790 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb57c5 | 0x00fb57e0 | 27 | dynamic initializers 13 B (1); INT3 fill 14 B |
| 0x00fb57f5 | 0x00fb5870 | 123 | dynamic initializers 97 B (3); INT3 fill 26 B |
| 0x00fb5885 | 0x00fb58f0 | 107 | dynamic initializers 74 B (2); INT3 fill 33 B |
| 0x00fb5905 | 0x00fb5930 | 43 | dynamic initializers 23 B (1); INT3 fill 20 B |
| 0x00fb5985 | 0x00fb59f0 | 107 | dynamic initializers 79 B (2); INT3 fill 28 B |
| 0x00fb5a05 | 0x00fb5a30 | 43 | dynamic initializers 22 B (1); INT3 fill 21 B |
| 0x00fb5a45 | 0x00fb5aa0 | 91 | dynamic initializers 76 B (2); INT3 fill 15 B |
| 0x00fb5ad5 | 0x00fb5af0 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb5be5 | 0x00fb5c00 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb5c35 | 0x00fb5c50 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb5da5 | 0x00fb5dc0 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb5f35 | 0x00fb5fb0 | 123 | dynamic initializers 106 B (1); INT3 fill 17 B |
| 0x00fb6085 | 0x00fb60b0 | 43 | dynamic initializers 23 B (1); INT3 fill 20 B |
| 0x00fb6145 | 0x00fb6160 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb6172 | 0x00fb6190 | 30 | dynamic initializers 12 B (1); INT3 fill 18 B |
| 0x00fb6265 | 0x00fb62a0 | 59 | dynamic initializers 37 B (1); INT3 fill 22 B |
| 0x00fb6335 | 0x00fb6350 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb64c5 | 0x00fb64e0 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb6515 | 0x00fb6530 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb65c5 | 0x00fb6600 | 59 | dynamic initializers 35 B (2); INT3 fill 24 B |
| 0x00fb6695 | 0x00fb66f0 | 91 | dynamic initializers 60 B (3); INT3 fill 31 B |
| 0x00fb6727 | 0x00fb67c0 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb67f7 | 0x00fb6890 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb68c7 | 0x00fb6960 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb6997 | 0x00fb6a30 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb6a67 | 0x00fb6b00 | 153 | dynamic initializers 132 B (2); INT3 fill 21 B |
| 0x00fb6b37 | 0x00fb6c20 | 233 | dynamic initializers 199 B (4); INT3 fill 34 B |
| 0x00fb7078 | 0x00fb70b0 | 56 | dynamic initializers 45 B (1); INT3 fill 11 B |
| 0x00fb805f | 0x00fb8220 | 449 | dynamic initializers 437 B (4); INT3 fill 12 B |
| 0x00fb822f | 0x00fb83f0 | 449 | dynamic initializers 437 B (4); INT3 fill 12 B |
| 0x00fb83ff | 0x00fb86e0 | 737 | dynamic initializers 706 B (7); INT3 fill 31 B |
| 0x00fb8737 | 0x00fb87f0 | 185 | dynamic initializers 151 B (4); INT3 fill 34 B |
| 0x00fb8847 | 0x00fb8980 | 313 | dynamic initializers 235 B (7); INT3 fill 78 B |
| 0x00fb8a57 | 0x00fb8ae0 | 137 | dynamic initializers 117 B (1); INT3 fill 20 B |
| 0x00fb8cb7 | 0x00fb8f20 | 617 | dynamic initializers 594 B (2); INT3 fill 23 B |
| 0x00fb8f77 | 0x00fb8fb0 | 57 | dynamic initializers 41 B (1); INT3 fill 16 B |
| 0x00fb9247 | 0x00fb92d0 | 137 | dynamic initializers 108 B (3); INT3 fill 29 B |
| 0x00fb94a7 | 0x00fb94d0 | 41 | dynamic initializers 23 B (1); INT3 fill 18 B |
| 0x00fb9510 | 0x00fb9550 | 64 | dynamic initializers 49 B (2); INT3 fill 15 B |
| 0x00fb95e6 | 0x00fb9850 | 618 | dynamic initializers 469 B (29); INT3 fill 149 B |
| 0x00fb98e5 | 0x00fb9910 | 43 | dynamic initializers 26 B (2); INT3 fill 17 B |
| 0x00fb9945 | 0x00fb9960 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb9995 | 0x00fb99d0 | 59 | dynamic initializers 36 B (1); INT3 fill 23 B |
| 0x00fb99e5 | 0x00fb9a20 | 59 | dynamic initializers 35 B (1); INT3 fill 24 B |
| 0x00fb9a55 | 0x00fb9c50 | 507 | dynamic initializers 432 B (6); INT3 fill 75 B |
| 0x00fb9c65 | 0x00fb9c80 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fb9cd5 | 0x00fb9f40 | 619 | dynamic initializers 532 B (6); INT3 fill 87 B |
| 0x00fb9f55 | 0x00fba000 | 171 | dynamic initializers 150 B (2); INT3 fill 21 B |
| 0x00fba015 | 0x00fba0a0 | 139 | dynamic initializers 114 B (4); INT3 fill 25 B |
| 0x00fba0f6 | 0x00fba110 | 26 | dynamic initializers 12 B (1); INT3 fill 14 B |
| 0x00fba1e5 | 0x00fba440 | 603 | dynamic initializers 570 B (3); INT3 fill 33 B |
| 0x00fba475 | 0x00fba510 | 155 | dynamic initializers 108 B (3); INT3 fill 47 B |
| 0x00fba545 | 0x00fba5f0 | 171 | dynamic initializers 147 B (1); INT3 fill 24 B |
| 0x00fba6c5 | 0x00fba6e0 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fba6f5 | 0x00fba710 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fba745 | 0x00fba920 | 475 | dynamic initializers 346 B (13); INT3 fill 129 B |
| 0x00fba935 | 0x00fba980 | 75 | dynamic initializers 48 B (4); INT3 fill 27 B |
| 0x00fbaa15 | 0x00fbaa30 | 27 | dynamic initializers 11 B (1); INT3 fill 16 B |
| 0x00fbaa45 | 0x00fbaa60 | 27 | dynamic initializers 11 B (1); INT3 fill 16 B |
| 0x00fbaa75 | 0x00fbaa90 | 27 | dynamic initializers 11 B (1); INT3 fill 16 B |
| 0x00fbaae5 | 0x00fbab00 | 27 | dynamic initializers 12 B (1); INT3 fill 15 B |
| 0x00fbab15 | 0x00fbab40 | 43 | dynamic initializers 23 B (2); INT3 fill 20 B |
| 0x00fbab75 | 0x00fbac30 | 187 | dynamic initializers 137 B (3); INT3 fill 50 B |
| 0x00fbac45 | 0x00fbac70 | 43 | dynamic initializers 24 B (2); INT3 fill 19 B |
| 0x00fbac85 | 0x00fbacc0 | 59 | dynamic initializers 36 B (1); INT3 fill 23 B |
| 0x00fbacd5 | 0x00fbad10 | 59 | dynamic initializers 36 B (1); INT3 fill 23 B |
| 0x00fbad85 | 0x00fbadc0 | 59 | dynamic initializers 36 B (1); INT3 fill 23 B |
| 0x00fbadfd | 0x00fbae30 | 51 | dynamic initializers 37 B (1); INT3 fill 14 B |
| 0x00fbae45 | 0x00fbae70 | 43 | dynamic initializers 23 B (1); INT3 fill 20 B |
| 0x00fbb105 | 0x00fbb140 | 59 | dynamic initializers 35 B (2); INT3 fill 24 B |
| 0x00fbb7b9 | 0x00fbb7e0 | 39 | dynamic initializers 29 B (1); INT3 fill 10 B |
| 0x00fbbaf9 | 0x00fbbb60 | 103 | dynamic initializers 75 B (2); INT3 fill 28 B |
| 0x00fbbb79 | 0x00fbbbb0 | 55 | dynamic initializers 39 B (1); INT3 fill 16 B |
| 0x00fbbca9 | 0x00fbbd60 | 183 | dynamic initializers 173 B (1); INT3 fill 10 B |
| 0x00fbc5b9 | 0x00fbc7e0 | 551 | dynamic initializers 497 B (5); INT3 fill 54 B |
| 0x00fbc9b9 | 0x00fbca00 | 71 | dynamic initializers 42 B (2); INT3 fill 29 B |
| 0x00fbca15 | 0x00fbca40 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbcb36 | 0x00fbcbd0 | 154 | dynamic initializers 105 B (3); INT3 fill 49 B |
| 0x00fbcc0d | 0x00fbcc40 | 51 | dynamic initializers 37 B (1); INT3 fill 14 B |
| 0x00fbcc75 | 0x00fbcc90 | 27 | dynamic initializers 13 B (1); INT3 fill 14 B |
| 0x00fbccad | 0x00fbcd70 | 195 | dynamic initializers 119 B (6); INT3 fill 76 B |
| 0x00fbce2d | 0x00fbd280 | 1,107 | dynamic initializers 831 B (23); INT3 fill 276 B |
| 0x00fbd29d | 0x00fbd390 | 243 | dynamic initializers 185 B (5); INT3 fill 58 B |
| 0x00fbd3ad | 0x00fbd470 | 195 | dynamic initializers 148 B (4); INT3 fill 47 B |
| 0x00fbd490 | 0x00fbd4c0 | 48 | dynamic initializers 37 B (1); INT3 fill 11 B |
| 0x00fbd4dd | 0x00fbd5d0 | 243 | dynamic initializers 194 B (6); INT3 fill 49 B |
| 0x00fbd605 | 0x00fbd630 | 43 | dynamic initializers 23 B (1); INT3 fill 20 B |
| 0x00fbd665 | 0x00fbd690 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbd6c5 | 0x00fbd6f0 | 43 | dynamic initializers 23 B (1); INT3 fill 20 B |
| 0x00fbd725 | 0x00fbd750 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbd765 | 0x00fbd790 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbd7e5 | 0x00fbd810 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbd845 | 0x00fbd870 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbd8a5 | 0x00fbd940 | 155 | dynamic initializers 93 B (5); INT3 fill 62 B |
| 0x00fbd955 | 0x00fbd980 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbd9b5 | 0x00fbd9e0 | 43 | dynamic initializers 23 B (1); INT3 fill 20 B |
| 0x00fbda75 | 0x00fbdaa0 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbdad5 | 0x00fbdb00 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbdb15 | 0x00fbdbd0 | 187 | dynamic initializers 128 B (4); INT3 fill 59 B |
| 0x00fbdbe5 | 0x00fbdc10 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbdc65 | 0x00fbdca0 | 59 | dynamic initializers 29 B (2); INT3 fill 30 B |
| 0x00fbdcf5 | 0x00fbdd20 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbdd75 | 0x00fbde70 | 251 | dynamic initializers 180 B (6); INT3 fill 71 B |
| 0x00fbde85 | 0x00fbdeb0 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbdf25 | 0x00fbdf50 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbdf85 | 0x00fbdfd0 | 75 | dynamic initializers 38 B (2); INT3 fill 37 B |
| 0x00fbdfe5 | 0x00fbe030 | 75 | dynamic initializers 61 B (1); INT3 fill 14 B |
| 0x00fbe045 | 0x00fbe070 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbe085 | 0x00fbe250 | 459 | dynamic initializers 434 B (1); INT3 fill 25 B |
| 0x00fbe535 | 0x00fbe560 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbe575 | 0x00fbe5a0 | 43 | dynamic initializers 17 B (1); INT3 fill 26 B |
| 0x00fbe635 | 0x00fbe6c0 | 139 | dynamic initializers 77 B (4); INT3 fill 62 B |
| 0x00fbe6d5 | 0x00fbe710 | 59 | dynamic initializers 43 B (1); INT3 fill 16 B |
| 0x00fbe80e | 0x00fbe830 | 34 | dynamic initializers 23 B (1); INT3 fill 11 B |
| 0x00fbeb68 | 0x00fbebc0 | 88 | dynamic initializers 55 B (2); INT3 fill 33 B |
| 0x00fbed7d | 0x00fbed90 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fbef5d | 0x00fbef80 | 35 | dynamic initializers 23 B (1); INT3 fill 12 B |
| 0x00fbefab | 0x00fbefc0 | 21 | dynamic initializers 11 B (1); INT3 fill 10 B |
| 0x00fbf02e | 0x00fbf040 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fbf19d | 0x00fbf1c0 | 35 | dynamic initializers 23 B (1); INT3 fill 12 B |
| 0x00fbf1ee | 0x00fbf200 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fbf2d5 | 0x00fbf430 | 347 | dynamic initializers 255 B (9); INT3 fill 92 B |
| 0x00fbf49b | 0x00fbf4c0 | 37 | dynamic initializers 23 B (1); INT3 fill 14 B |
| 0x00fbf571 | 0x00fbf5b0 | 63 | dynamic initializers 45 B (1); INT3 fill 18 B |
| 0x00fbf67e | 0x00fbf690 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fbf6f8 | 0x00fbf730 | 56 | dynamic initializers 32 B (2); INT3 fill 24 B |
| 0x00fbfa8d | 0x00fbfaa0 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fbfb2b | 0x00fbfb40 | 21 | dynamic initializers 11 B (1); INT3 fill 10 B |
| 0x00fbfb6e | 0x00fbfb80 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fbfbae | 0x00fbfbc0 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fbfbee | 0x00fbfc00 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fbfc2e | 0x00fbfc40 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fbfc9b | 0x00fbfcb0 | 21 | dynamic initializers 11 B (1); INT3 fill 10 B |
| 0x00fbfe0b | 0x00fbff00 | 245 | dynamic initializers 177 B (7); INT3 fill 68 B |
| 0x00fbff7d | 0x00fbffe0 | 99 | dynamic initializers 70 B (4); INT3 fill 29 B |
| 0x00fc010d | 0x00fc0120 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc0154 | 0x00fc01f0 | 156 | dynamic initializers 95 B (5); INT3 fill 61 B |
| 0x00fc02ae | 0x00fc02e0 | 50 | dynamic initializers 35 B (1); INT3 fill 15 B |
| 0x00fc0581 | 0x00fc05a0 | 31 | dynamic initializers 11 B (1); INT3 fill 20 B |
| 0x00fc08ee | 0x00fc0900 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fc099b | 0x00fc09e0 | 69 | dynamic initializers 57 B (1); INT3 fill 12 B |
| 0x00fc0ac1 | 0x00fc0ae0 | 31 | dynamic initializers 11 B (1); INT3 fill 20 B |
| 0x00fc0b14 | 0x00fc0b30 | 28 | dynamic initializers 11 B (1); INT3 fill 17 B |
| 0x00fc0e8e | 0x00fc0ea0 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fc115b | 0x00fc1180 | 37 | dynamic initializers 23 B (1); INT3 fill 14 B |
| 0x00fc11ae | 0x00fc11d0 | 34 | dynamic initializers 23 B (1); INT3 fill 11 B |
| 0x00fc152d | 0x00fc1550 | 35 | dynamic initializers 31 B (1); INT3 fill 4 B |
| 0x00fc168b | 0x00fc16a0 | 21 | dynamic initializers 11 B (1); INT3 fill 10 B |
| 0x00fc1eae | 0x00fc1ec0 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fc217b | 0x00fc2190 | 21 | dynamic initializers 11 B (1); INT3 fill 10 B |
| 0x00fc2e2b | 0x00fc2e40 | 21 | dynamic initializers 11 B (1); INT3 fill 10 B |
| 0x00fc313b | 0x00fc3160 | 37 | dynamic initializers 23 B (1); INT3 fill 14 B |
| 0x00fc326e | 0x00fc3290 | 34 | dynamic initializers 23 B (1); INT3 fill 11 B |
| 0x00fc342d | 0x00fc3440 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc38eb | 0x00fc3900 | 21 | dynamic initializers 11 B (1); INT3 fill 10 B |
| 0x00fc392e | 0x00fc3940 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fc3b2b | 0x00fc3b50 | 37 | dynamic initializers 26 B (1); INT3 fill 11 B |
| 0x00fc3bab | 0x00fc3bc0 | 21 | dynamic initializers 11 B (1); INT3 fill 10 B |
| 0x00fc3bee | 0x00fc3c00 | 18 | dynamic initializers 11 B (1); INT3 fill 7 B |
| 0x00fc406d | 0x00fc4080 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc4b5d | 0x00fc4b70 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc521d | 0x00fc5230 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc562d | 0x00fc5640 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc582d | 0x00fc5840 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc64dd | 0x00fc64f0 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc6b2d | 0x00fc6b40 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc6bbd | 0x00fc6bd0 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc6c4d | 0x00fc6c60 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc6cdd | 0x00fc6cf0 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc6ebd | 0x00fc6ed0 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc6fad | 0x00fc6fc0 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc702d | 0x00fc7040 | 19 | dynamic initializers 11 B (1); INT3 fill 8 B |
| 0x00fc718d | 0x00fc71a0 | 19 | dynamic initializers 12 B (1); INT3 fill 7 B |
| 0x00fc71fb | 0x00fc7210 | 21 | dynamic initializers 16 B (1); INT3 fill 5 B |
| 0x00fc72b5 | 0x00fc7300 | 75 | dynamic initializers 52 B (3); INT3 fill 23 B |
| 0x00fc73d5 | 0x00fc7410 | 59 | dynamic initializers 35 B (2); INT3 fill 24 B |
| 0x00fc7485 | 0x00fc74c0 | 59 | dynamic initializers 45 B (1); INT3 fill 14 B |
| 0x00fc7575 | 0x00fc75a0 | 43 | dynamic initializers 26 B (1); INT3 fill 17 B |
| 0x00fc7675 | 0x00fc76b0 | 59 | dynamic initializers 33 B (1); INT3 fill 26 B |
| 0x00fc78de | 0x00fc78fd | 31 | libcpmt.lib 31 B: 1 sections of 1 members |
| 0x00fc793c | 0x00fc7950 | 20 | libcpmt.lib 12 B: 1 sections of 1 members; INT3 fill 8 B |
| 0x00fc808f | 0x00fc80a0 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fc847f | 0x00fc8490 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fc908f | 0x00fc90b0 | 33 | atexit destructors 24 B (1); INT3 fill 9 B |
| 0x00fc90bf | 0x00fc90d0 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fc967f | 0x00fc9690 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fc96cf | 0x00fc96e0 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fc971f | 0x00fc9730 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fc991f | 0x00fc9930 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fc9a0f | 0x00fc9a30 | 33 | atexit destructors 24 B (1); INT3 fill 9 B |
| 0x00fc9a5f | 0x00fc9a80 | 33 | atexit destructors 24 B (1); INT3 fill 9 B |
| 0x00fca02f | 0x00fca040 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fcaf4f | 0x00fcaf70 | 33 | unlisted code 30 B (2 called from recipe code); INT3 fill 3 B |
| 0x00fcb03f | 0x00fcb050 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fcb0bf | 0x00fcb0d0 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fcb1ef | 0x00fcb200 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fcb25f | 0x00fcb2a0 | 65 | atexit destructors 48 B (2); INT3 fill 17 B |
| 0x00fcb32f | 0x00fcb340 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fcb8bf | 0x00fcb8e0 | 33 | atexit destructors 24 B (1); INT3 fill 9 B |
| 0x00fcb90f | 0x00fcb920 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fcf5cf | 0x00fcf5e0 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fcffcf | 0x00fcffe0 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fd043f | 0x00fd0450 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fd09bf | 0x00fd09d0 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fd780f | 0x00fd7820 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fd7a2f | 0x00fd7a40 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fd7a6f | 0x00fd7a80 | 17 | atexit destructors 15 B (1); INT3 fill 2 B |
| 0x00fd7acf | 0x00fd7af0 | 33 | atexit destructors 24 B (1); INT3 fill 9 B |
| 0x00fd7ddf | 0x00fd7df0 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fd7f2f | 0x00fd7f50 | 33 | atexit destructors 24 B (1); INT3 fill 9 B |
| 0x00fd7fff | 0x00fd8010 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fd80cf | 0x00fd80e0 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fd8c1f | 0x00fd8c50 | 49 | atexit destructors 24 B (1); unlisted code 15 B (1 called from recipe code); INT3 fill 10 B |
| 0x00fd8def | 0x00fd8e00 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fd937f | 0x00fd9390 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fd9b8f | 0x00fd9ba0 | 17 | unlisted code 15 B (1 called from recipe code); INT3 fill 2 B |
| 0x00fd9fff | 0x00fdc650 | 9,809 | atexit destructors 8,623 B (107); unlisted code 258 B (17 called from recipe code); INT3 fill 928 B |
| 0x00fdc65f | 0x00fdc730 | 209 | atexit destructors 167 B (3); unlisted code 30 B (2 called from recipe code); INT3 fill 12 B |
| 0x00fdc73f | 0x00fdc780 | 65 | unlisted code 15 B (1 called from recipe code); atexit destructors 38 B (1); INT3 fill 12 B |
| 0x00fdc78a | 0x00fdcbf0 | 1,126 | atexit destructors 867 B (25); INT3 fill 259 B |
| 0x00fdcc2a | 0x00fdcc50 | 38 | unlisted code 26 B (1 called from recipe code); INT3 fill 12 B |
| 0x00fdcc7a | 0x00fdccf0 | 118 | unlisted code 26 B (1 called from recipe code); atexit destructors 58 B (2); INT3 fill 34 B |
| 0x00fdccfa | 0x00fdcec0 | 454 | atexit destructors 361 B (10); INT3 fill 93 B |
| 0x00fdceea | 0x00fdd380 | 1,174 | atexit destructors 853 B (30); INT3 fill 321 B |
| 0x00fdd3aa | 0x00fddd60 | 2,486 | unlisted code 196 B (3 called from recipe code); atexit destructors 2,041 B (23); INT3 fill 249 B |
| 0x00fdddca | 0x00fddde0 | 22 | atexit destructors 10 B (1); INT3 fill 12 B |
| 0x00fdddfa | 0x00fdde10 | 22 | atexit destructors 10 B (1); INT3 fill 12 B |
| 0x00fdde2a | 0x00fdde90 | 102 | atexit destructors 68 B (4); INT3 fill 34 B |
| 0x00fddeea | 0x00fde060 | 374 | atexit destructors 230 B (23); INT3 fill 144 B |
| 0x00fde06a | 0x00fde0c0 | 86 | atexit destructors 50 B (5); INT3 fill 36 B |
| 0x00fde0ca | 0x00fde110 | 70 | atexit destructors 40 B (4); INT3 fill 30 B |
| 0x00fde11a | 0x00fde130 | 22 | atexit destructors 10 B (1); INT3 fill 12 B |
| 0x00fde13a | 0x00fde545 | 1,035 | atexit destructors 887 B (25); INT3 fill 148 B |

The other 67,238 unlisted ranges are under 16 bytes (459,728 bytes in all). They are INT3 fill between 16-byte-aligned functions, apart from 7 small items they hold (4 library, 2 third-party, 1 initializer).

### Library members in image order (318)

One row per object the original link pulled from a library, in the order it sits in `.text` (link order). Ranges are first..last byte of that member's sections; `.text$x`/`.text$yc`/`.text$yd` contributions sit in their own regions after all `.text`.

| member | sections | bytes | ranges |
|---|---:|---:|---|
| `libcpmt.lib(string.obj)` | 4 | 176 | .text 0x00ec3093..0x00ec3120, .text$x 0x00f34d95..0x00f34db8 |
| `libcpmt.lib(ios.obj)` | 5 | 289 | .text 0x00ec3120..0x00ec3241 |
| `libcpmt.lib(uncaught.obj)` | 1 | 5 | .text 0x00ec3241..0x00ec3246 |
| `libcpmt.lib(xmutex.obj)` | 4 | 67 | .text 0x00ec3246..0x00ec3289 |
| `libcpmt.lib(xlock.obj)` | 4 | 153 | .text 0x00ec3289..0x00ec3322 |
| `libcpmt.lib(fiopen.obj)` | 2 | 277 | .text 0x00ec3322..0x00ec3437 |
| `libcpmt.lib(locale0.obj)` | 22 | 1,052 | .text 0x00ec3437..0x00ec379c, .text$x 0x00f34db8..0x00f34e59, .text$yc 0x00fc78bc..0x00fc78c8, .text$yd 0x00fde54f..0x00fde559 |
| `libcpmt.lib(_tolower.obj)` | 2 | 365 | .text 0x00ec379c..0x00ec3909 |
| `libcpmt.lib(_toupper.obj)` | 1 | 274 | .text 0x00ec3909..0x00ec3a1b |
| `libcpmt.lib(wcerr.obj)` | 1 | 52 | .text 0x00ec3a1b..0x00ec3a4f |
| `libcpmt.lib(wcout.obj)` | 3 | 183 | .text 0x00ec3a4f..0x00ec3acf, .text$x 0x00f34e59..0x00f34e90 |
| `libcpmt.lib(xmtx.obj)` | 4 | 64 | .text 0x00ec3acf..0x00ec3b0f |
| `libcpmt.lib(iosptrs.obj)` | 4 | 97 | .text 0x00ec3b0f..0x00ec3b5a, .text$yc 0x00fc793c..0x00fc7948, .text$yd 0x00fde581..0x00fde58b |
| `libcpmt.lib(xmbtowc.obj)` | 2 | 83 | .text 0x00ec3b5a..0x00ec3bad |
| `libcmt.lib(bswap.obj)` | 3 | 249 | .text 0x00ec3bad..0x00ec3ca6 |
| `libcmt.lib(_trnsctrl_.obj)` | 12 | 998 | .text 0x00ec3ca6..0x00ec408c |
| `libcmt.lib(secchk.obj)` | 1 | 15 | .text 0x00ec408c..0x00ec409b |
| `libcmt.lib(typinfo.obj)` | 3 | 81 | .text 0x00ec409b..0x00ec40ec |
| `libcmt.lib(rtti.obj)` | 6 | 996 | .text 0x00ec40ec..0x00ec44d0 |
| `libcmt.lib(memcpy.obj)` | 1 | 869 | .text 0x00ec44d0..0x00ec4835 |
| `libcmt.lib(memcmp.obj)` | 1 | 5,760 | .text 0x00ec4835..0x00ec5eb5 |
| `libcmt.lib(alloca16.obj)` | 1 | 44 | .text 0x00ec5ec0..0x00ec5eec |
| `libcmt.lib(_fpinit_.obj)` | 3 | 132 | .text 0x00ec5eec..0x00ec5f70 |
| `libcmt.lib(ehvecdtr.obj)` | 2 | 193 | .text 0x00ec5f70..0x00ec6031 |
| `libcmt.lib(_sqrt_.obj)` | 1 | 186 | .text 0x00ec6040..0x00ec60fa |
| `libcmt.lib(purevirt.obj)` | 1 | 42 | .text 0x00ec60fa..0x00ec6124 |
| `libcmt.lib(strlen.obj)` | 1 | 139 | .text 0x00ec6130..0x00ec61bb |
| `libcmt.lib(memset.obj)` | 1 | 122 | .text 0x00ec61c0..0x00ec623a |
| `libcmt.lib(sprintf.obj)` | 1 | 125 | .text 0x00ec623a..0x00ec62b7 |
| `libcmt.lib(ftol2.obj)` | 1 | 171 | .text 0x00ec62c0..0x00ec636b |
| `libcmt.lib(strcat.obj)` | 1 | 248 | .text 0x00ec6370..0x00ec6468 |
| `libcmt.lib(onexit.obj)` | 4 | 318 | .text 0x00ec6468..0x00ec65a6 |
| `libcmt.lib(strcpy_s.obj)` | 1 | 104 | .text 0x00ec65a6..0x00ec660e |
| `libcmt.lib(cvt.obj)` | 19 | 2,943 | .text 0x00ec660e..0x00ed248e |
| `libcmt.lib(tolower.obj)` | 2 | 321 | .text 0x00ec6695..0x00ec67d6 |
| `libcmt.lib(stricmp.obj)` | 3 | 352 | .text 0x00ec67d6..0x00ec6936 |
| `libcmt.lib(_floor_pentium4_.obj)` | 1 | 289 | .text 0x00ec6940..0x00ec6a61 |
| `libcmt.lib(vsnprnc.obj)` | 3 | 369 | .text 0x00ec6a61..0x00ec6bd2 |
| `libcmt.lib(strcat_s.obj)` | 1 | 116 | .text 0x00ec6bd2..0x00ec6c46 |
| `libcmt.lib(vsprintf.obj)` | 2 | 152 | .text 0x00ec6c46..0x00ec6cde |
| `libcmt.lib(_fabs_.obj)` | 1 | 186 | .text 0x00ec6cde..0x00ec6d98 |
| `libcmt.lib(strcmp.obj)` | 1 | 136 | .text 0x00ec6da0..0x00ec6e28 |
| `libcmt.lib(strrchr.obj)` | 1 | 45 | .text 0x00ec6e30..0x00ec6e5d |
| `libcmt.lib(qsort_s.obj)` | 1 | 34 | .text 0x00ec6e60..0x00ec6e82 |
| `libcmt.lib(qsort.obj)` | 2 | 720 | .text 0x00ec6e90..0x00ec716d |
| `libcmt.lib(bsearch.obj)` | 1 | 194 | .text 0x00ec716d..0x00ec722f |
| `libcmt.lib(memmove.obj)` | 1 | 869 | .text 0x00ec7230..0x00ec7595 |
| `libcmt.lib(_ieeemisc_.obj)` | 3 | 228 | .text 0x00ec7595..0x00ec7679 |
| `libcmt.lib(strchr.obj)` | 1 | 206 | .text 0x00ec7680..0x00ec774e |
| `libcmt.lib(strstr.obj)` | 1 | 134 | .text 0x00ec7750..0x00ec77d6 |
| `libcmt.lib(llshr.obj)` | 1 | 33 | .text 0x00ec77e0..0x00ec7801 |
| `libcmt.lib(llshl.obj)` | 1 | 31 | .text 0x00ec7810..0x00ec782f |
| `libcmt.lib(ehvecctr.obj)` | 1 | 101 | .text 0x00ec782f..0x00ec7894 |
| `libcmt.lib(throw.obj)` | 1 | 76 | .text 0x00ec7894..0x00ec78e0 |
| `libcmt.lib(stdexcpt.obj)` | 16 | 537 | .text 0x00ec78e0..0x00ec7af9 |
| `libcmt.lib(invarg.obj)` | 4 | 365 | .text 0x00ec7af9..0x00ec7c66 |
| `libcmt.lib(memcpy_s.obj)` | 1 | 125 | .text 0x00ec7c66..0x00ec7ce3 |
| `libcmt.lib(memmove_s.obj)` | 1 | 93 | .text 0x00ec7ce3..0x00ec7d40 |
| `libcmt.lib(abs.obj)` | 1 | 16 | .text 0x00ec7d40..0x00ec7d50 |
| `libcmt.lib(clock.obj)` | 2 | 126 | .text 0x00ec7d50..0x00ec7dce |
| `libcmt.lib(strnicmp.obj)` | 2 | 336 | .text 0x00ec7dce..0x00ec7f1e |
| `libcmt.lib(splitpath_s.obj)` | 1 | 511 | .text 0x00ec7f1e..0x00ec811d |
| `libcmt.lib(mbscmp.obj)` | 2 | 318 | .text 0x00ec811d..0x00ec825b |
| `libcmt.lib(makepath_s.obj)` | 1 | 265 | .text 0x00ec825b..0x00ec8364 |
| `libcmt.lib(mbsicmp.obj)` | 2 | 573 | .text 0x00ec8364..0x00ec85a1 |
| `libcmt.lib(dosmap.obj)` | 4 | 139 | .text 0x00ec85a1..0x00ec862c |
| `libcmt.lib(rename.obj)` | 1 | 51 | .text 0x00ec862c..0x00ec865f |
| `libcmt.lib(chkstk.obj)` | 1 | 43 | .text 0x00ec8660..0x00ec868b |
| `libcmt.lib(_ctype.obj)` | 14 | 910 | .text 0x00ec868b..0x00ec8a19 |
| `libcmt.lib(strncmp.obj)` | 1 | 192 | .text 0x00ec8a19..0x00ec8ad9 |
| `libcmt.lib(strtol.obj)` | 3 | 646 | .text 0x00ec8ad9..0x00ec8d5f |
| `libcmt.lib(strncpy_s.obj)` | 1 | 181 | .text 0x00ec8d5f..0x00ec8e14 |
| `libcmt.lib(wcsftime.obj)` | 1 | 32 | .text 0x00ec8e14..0x00ec8e34 |
| `libcmt.lib(strlwr.obj)` | 3 | 462 | .text 0x00ec8e34..0x00ec9002 |
| `libcmt.lib(_atan_.obj)` | 1 | 282 | .text 0x00ec9010..0x00ec912a |
| `libcmt.lib(_87fmod_.obj)` | 1 | 50 | .text 0x00ec9130..0x00ec9162 |
| `libcmt.lib(stati64.obj)` | 1 | 122 | .text 0x00ec9162..0x00ec91dc |
| `libcmt.lib(wstati64.obj)` | 1 | 96 | .text 0x00ec91dc..0x00ec923c |
| `libcmt.lib(stati32.obj)` | 1 | 980 | .text 0x00ec923c..0x00ec9610 |
| `libcmt.lib(_asin_.obj)` | 1 | 326 | .text 0x00ec9610..0x00ec9756 |
| `libcmt.lib(_87ctriga_.obj)` | 1 | 20 | .text 0x00ec9760..0x00ec9774 |
| `libcmt.lib(fprintf.obj)` | 1 | 284 | .text 0x00ec9774..0x00ec9890 |
| `libcmt.lib(fclose.obj)` | 2 | 243 | .text 0x00ec9890..0x00ec9983 |
| `libcmt.lib(fopen.obj)` | 3 | 302 | .text 0x00ec9983..0x00ec9ab1 |
| `libcmt.lib(_pow_.obj)` | 1 | 650 | .text 0x00ec9ac0..0x00ec9d4a |
| `libcmt.lib(printf.obj)` | 2 | 197 | .text 0x00ec9d4a..0x00ec9e0f |
| `libcmt.lib(_ceil_pentium4_.obj)` | 1 | 285 | .text 0x00ec9e10..0x00ec9f2d |
| `libcmt.lib(_cos_.obj)` | 1 | 297 | .text 0x00ec9f30..0x00eca059 |
| `libcmt.lib(_sin_.obj)` | 1 | 297 | .text 0x00eca060..0x00eca189 |
| `libcmt.lib(_acos_.obj)` | 1 | 326 | .text 0x00eca190..0x00eca2d6 |
| `libcmt.lib(memchr.obj)` | 1 | 173 | .text 0x00eca2e0..0x00eca38d |
| `libcmt.lib(snprintf.obj)` | 1 | 175 | .text 0x00eca38d..0x00eca43c |
| `libcmt.lib(sscanf.obj)` | 2 | 140 | .text 0x00eca43c..0x00eca4c8 |
| `libcmt.lib(atof.obj)` | 2 | 190 | .text 0x00eca4c8..0x00eca586 |
| `libcmt.lib(_tan_.obj)` | 1 | 301 | .text 0x00eca590..0x00eca6bd |
| `libcmt.lib(atox.obj)` | 2 | 33 | .text 0x00eca6bd..0x00eca6de |
| `libcmt.lib(toupper.obj)` | 2 | 322 | .text 0x00eca6de..0x00eca820 |
| `libcmt.lib(mbsnbcpy.obj)` | 2 | 253 | .text 0x00eca820..0x00eca91d |
| `libcmt.lib(_log_.obj)` | 1 | 336 | .text 0x00eca920..0x00ecaa70 |
| `libcmt.lib(wcstombs.obj)` | 4 | 822 | .text 0x00ecaa70..0x00ecada6 |
| `libcmt.lib(rand.obj)` | 2 | 52 | .text 0x00ecada6..0x00ecadda |
| `libcmt.lib(time64.obj)` | 1 | 81 | .text 0x00ecadda..0x00ecae2b |
| `libcmt.lib(_87ctran_.obj)` | 1 | 139 | .text 0x00ecae30..0x00ecaebb |
| `libcmt.lib(ehvccctr.obj)` | 1 | 105 | .text 0x00ecaebb..0x00ecaf24 |
| `libcmt.lib(fwrite.obj)` | 2 | 484 | .text 0x00ecaf24..0x00ecb108 |
| `libcmt.lib(fread.obj)` | 3 | 701 | .text 0x00ecb108..0x00ecb3c5 |
| `libcmt.lib(ftell.obj)` | 2 | 523 | .text 0x00ecb3c5..0x00ecb5d0 |
| `libcmt.lib(fseek.obj)` | 2 | 271 | .text 0x00ecb5d0..0x00ecb6df |
| `libcmt.lib(mbsnbcmp.obj)` | 2 | 388 | .text 0x00ecb6df..0x00ecb863 |
| `libcmt.lib(mbsnbicm.obj)` | 2 | 581 | .text 0x00ecb863..0x00ecbaa8 |
| `libcmt.lib(strupr.obj)` | 3 | 458 | .text 0x00ecbaa8..0x00ecbc72 |
| `libcmt.lib(_log10_.obj)` | 1 | 336 | .text 0x00ecbc80..0x00ecbdd0 |
| `libcmt.lib(vprintf.obj)` | 2 | 172 | .text 0x00ecbdd0..0x00ecbe7c |
| `libcmt.lib(access.obj)` | 2 | 161 | .text 0x00ecbe7c..0x00ecbf1d |
| `libcmt.lib(strpbrk.obj)` | 1 | 64 | .text 0x00ecbf20..0x00ecbf60 |
| `libcmt.lib(wcsicmp.obj)` | 2 | 420 | .text 0x00ecbf60..0x00ecc104 |
| `libcmt.lib(fgets.obj)` | 1 | 328 | .text 0x00ecc104..0x00ecc24c |
| `libcmt.lib(lldiv.obj)` | 1 | 170 | .text 0x00ecc250..0x00ecc2fa |
| `libcmt.lib(llmul.obj)` | 1 | 52 | .text 0x00ecc300..0x00ecc334 |
| `libcmt.lib(wincrt0.obj)` | 3 | 433 | .text 0x00ecc334..0x00ecc4e5 |
| `libcmt.lib(ulldvrm.obj)` | 1 | 149 | .text 0x00ecc4f0..0x00ecc585 |
| `libcmt.lib(ulldiv.obj)` | 1 | 104 | .text 0x00ecc590..0x00ecc5f8 |
| `libcmt.lib(strtok_s.obj)` | 1 | 238 | .text 0x00ecc5f8..0x00ecc6e6 |
| `libcmt.lib(strtok.obj)` | 1 | 193 | .text 0x00ecc6e6..0x00ecc7a7 |
| `libcmt.lib(strncpy.obj)` | 1 | 292 | .text 0x00ecc7b0..0x00ecc8d4 |
| `libcmt.lib(chandler4.obj)` | 1 | 396 | .text 0x00ecc8e0..0x00ecca6c |
| `libcmt.lib(getcwd.obj)` | 3 | 441 | .text 0x00ecca6c..0x00eccc25 |
| `libcmt.lib(crt0dat.obj)` | 14 | 809 | .text 0x00eccc25..0x00eccf5d |
| `libcmt.lib(realloc.obj)` | 1 | 539 | .text 0x00eccf5d..0x00ecd178 |
| `libcmt.lib(malloc.obj)` | 2 | 281 | .text 0x00ecd178..0x00ecd291 |
| `libcmt.lib(free.obj)` | 1 | 142 | .text 0x00ecd291..0x00ecd31f |
| `libcmt.lib(msize.obj)` | 1 | 163 | .text 0x00ecd31f..0x00ecd3c2 |
| `libcmt.lib(fputc.obj)` | 1 | 268 | .text 0x00ecd3c2..0x00ecd4ce |
| `libcmt.lib(ungetc.obj)` | 2 | 355 | .text 0x00ecd4ce..0x00ecd631 |
| `libcmt.lib(fgetc.obj)` | 1 | 260 | .text 0x00ecd631..0x00ecd735 |
| `libcmt.lib(fgetpos.obj)` | 1 | 110 | .text 0x00ecd735..0x00ecd7a3 |
| `libcmt.lib(fsetpos.obj)` | 1 | 69 | .text 0x00ecd7a3..0x00ecd7e8 |
| `libcmt.lib(setvbuf.obj)` | 1 | 254 | .text 0x00ecd7e8..0x00ecd8e6 |
| `libcmt.lib(fflush.obj)` | 5 | 486 | .text 0x00ecd8e6..0x00ecdacc |
| `libcmt.lib(feoferr.obj)` | 1 | 52 | .text 0x00ecdacc..0x00ecdb00 |
| `libcmt.lib(wcslen.obj)` | 1 | 26 | .text 0x00ecdb00..0x00ecdb1a |
| `libcmt.lib(wperror.obj)` | 1 | 40 | .text 0x00ecdb1a..0x00ecdb42 |
| `libcmt.lib(strerror.obj)` | 1 | 108 | .text 0x00ecdb42..0x00ecdbae |
| `libcmt.lib(strcspn.obj)` | 1 | 70 | .text 0x00ecdbb0..0x00ecdbf6 |
| `libcmt.lib(gcvt.obj)` | 2 | 328 | .text 0x00ecdbf6..0x00ecdd3e |
| `libcmt.lib(vsnprint.obj)` | 2 | 208 | .text 0x00ecdd3e..0x00ecde0e |
| `libcmt.lib(strtod.obj)` | 2 | 310 | .text 0x00ecde0e..0x00ecdf44 |
| `libcmt.lib(_file.obj)` | 7 | 437 | .text 0x00ecdf44..0x00ece0f9 |
| `libcmt.lib(exsup3.obj)` | 1 | 289 | .text 0x00ece0fc..0x00ece21d |
| `libcmt.lib(mbstok.obj)` | 2 | 56 | .text 0x00ece21d..0x00ece255 |
| `libcmt.lib(ehprolg3.obj)` | 3 | 125 | .text 0x00ece255..0x00ece2d2 |
| `libcmt.lib(frame.obj)` | 20 | 3,292 | .text 0x00ece2d2..0x00ecef9e, .text$x 0x00f34e90..0x00f34eab |
| `libcmt.lib(wfopen.obj)` | 1 | 198 | .text 0x00ecef9e..0x00ecf064 |
| `libcmt.lib(mbstowcs.obj)` | 3 | 721 | .text 0x00ecf064..0x00ecf335 |
| `libcmt.lib(abort.obj)` | 2 | 312 | .text 0x00ecf335..0x00ecf46d |
| `libcmt.lib(setlocal.obj)` | 16 | 4,209 | .text 0x00ecf46d..0x00ed04de |
| `libcmt.lib(a_map.obj)` | 2 | 1,002 | .text 0x00ed04de..0x00ed08c8 |
| `libcmt.lib(ctype.obj)` | 1 | 41 | .text 0x00ed08c8..0x00ed08f1 |
| `libcmt.lib(initctyp.obj)` | 3 | 1,006 | .text 0x00ed08f1..0x00ed0cdf |
| `libcmt.lib(crtheap.obj)` | 4 | 305 | .text 0x00ed0cdf..0x00ed0e10 |
| `libcmt.lib(xtoas.obj)` | 2 | 263 | .text 0x00ed0e10..0x00ed0f17 |
| `libcmt.lib(tidtable.obj)` | 11 | 1,437 | .text 0x00ed0f17..0x00ed14b4 |
| `libcmt.lib(hooks.obj)` | 4 | 149 | .text 0x00ed14b4..0x00ed1549 |
| `libcmt.lib(lowhelpr.obj)` | 1 | 76 | .text 0x00ed1550..0x00ed159c |
| `libcmt.lib(gs_report.obj)` | 1 | 262 | .text 0x00ed159c..0x00ed16a2 |
| `libcmt.lib(typname.obj)` | 1 | 112 | .text 0x00ed16a2..0x00ed1712 |
| `libcmt.lib(sehprolg4.obj)` | 1 | 89 | .text 0x00ed1714..0x00ed176d |
| `libcmt.lib(p4_memcpy.obj)` | 2 | 362 | .text 0x00ed176d..0x00ed18d7 |
| `libcmt.lib(cpu_disp.obj)` | 3 | 191 | .text 0x00ed18d7..0x00ed1996 |
| `libcmt.lib(cmiscdat.obj)` | 1 | 33 | .text 0x00ed248e..0x00ed24af |
| `libcmt.lib(fp8.obj)` | 1 | 43 | .text 0x00ed24af..0x00ed24da |
| `libcmt.lib(_testfdiv_.obj)` | 2 | 103 | .text 0x00ed24da..0x00ed2541 |
| `libcmt.lib(_87disp_.obj)` | 1 | 458 | .text 0x00ed2550..0x00ed271a |
| `libcmt.lib(_genexcep_.obj)` | 1 | 83 | .text 0x00ed2720..0x00ed2773 |
| `libcmt.lib(_common_.obj)` | 1 | 396 | .text 0x00ed2780..0x00ed290c |
| `libcmt.lib(crt0msg.obj)` | 2 | 484 | .text 0x00ed290c..0x00ed2af0 |
| `libcmt.lib(inithelp.obj)` | 2 | 398 | .text 0x00ed2af0..0x00ed2c7e |
| `libcmt.lib(p4_memset.obj)` | 2 | 230 | .text 0x00ed2c7e..0x00ed2d64 |
| `libcmt.lib(_flsbuf.obj)` | 1 | 356 | .text 0x00ed2d64..0x00ed2ec8 |
| `libcmt.lib(outputs.obj)` | 4 | 3,190 | .text 0x00ed2ec8..0x00ed5255 |
| `libcmt.lib(output.obj)` | 1 | 2,968 | .text 0x00ed2f21..0x00ed3ab9 |
| `libcmt.lib(mbctype.obj)` | 8 | 1,763 | .text 0x00ed3ab9..0x00ed419c |
| `libcmt.lib(_wctype.obj)` | 2 | 75 | .text 0x00ed419c..0x00ed41e7 |
| `libcmt.lib(isctype.obj)` | 1 | 184 | .text 0x00ed41e7..0x00ed429f |
| `libcmt.lib(_libm_error_.obj)` | 1 | 688 | .text 0x00ed429f..0x00ed454f |
| `libcmt.lib(_mathfcns_.obj)` | 1 | 20 | .text 0x00ed454f..0x00ed4563 |
| `libcmt.lib(_floor_.obj)` | 1 | 213 | .text 0x00ed4563..0x00ed4638 |
| `libcmt.lib(_fpexcept_.obj)` | 8 | 1,792 | .text 0x00ed5255..0x00ed5955 |
| `libcmt.lib(_util_.obj)` | 3 | 325 | .text 0x00ed5955..0x00ed5a9a |
| `libcmt.lib(_fpctrl_.obj)` | 5 | 276 | .text 0x00ed5a9a..0x00ed5bae |
| `libcmt.lib(dbghook.obj)` | 1 | 8 | .text 0x00ed5bae..0x00ed5bb6 |
| `libcmt.lib(_strnicm.obj)` | 1 | 97 | .text 0x00ed5bc0..0x00ed5c21 |
| `libcmt.lib(ismbbyte.obj)` | 3 | 132 | .text 0x00ed5c21..0x00ed5ca5 |
| `libcmt.lib(mbsdec.obj)` | 2 | 176 | .text 0x00ed5ca5..0x00ed5d55 |
| `libcmt.lib(strlen_s.obj)` | 1 | 29 | .text 0x00ed5d55..0x00ed5d72 |
| `libcmt.lib(_atan_pentium4_.obj)` | 1 | 748 | .text 0x00ed5d80..0x00ed606c |
| `libcmt.lib(_87cdisp_.obj)` | 1 | 640 | .text 0x00ed6070..0x00ed62f0 |
| `libcmt.lib(_adj_fdiv_.obj)` | 1 | 3,467 | .text 0x00ed62f0..0x00ed707b |
| `libcmt.lib(fullpath.obj)` | 1 | 266 | .text 0x00ed707b..0x00ed7185 |
| `libcmt.lib(stat.obj)` | 1 | 189 | .text 0x00ed7185..0x00ed7242 |
| `libcmt.lib(dtoxtm64.obj)` | 1 | 619 | .text 0x00ed7242..0x00ed74ad |
| `libcmt.lib(drive.obj)` | 1 | 201 | .text 0x00ed74ad..0x00ed7576 |
| `libcmt.lib(mbtolwr.obj)` | 2 | 185 | .text 0x00ed7576..0x00ed762f |
| `libcmt.lib(mbspbrk.obj)` | 2 | 228 | .text 0x00ed762f..0x00ed7713 |
| `libcmt.lib(_asin_pentium4_.obj)` | 1 | 1,408 | .text 0x00ed7720..0x00ed7ca0 |
| `libcmt.lib(_87triga_.obj)` | 1 | 168 | .text 0x00ed7ca0..0x00ed7d48 |
| `libcmt.lib(_sftbuf.obj)` | 2 | 208 | .text 0x00ed7d48..0x00ed7e18 |
| `libcmt.lib(ioinit.obj)` | 1 | 596 | .text 0x00ed7e18..0x00ed806c |
| `libcmt.lib(fileno.obj)` | 1 | 50 | .text 0x00ed806c..0x00ed809e |
| `libcmt.lib(close.obj)` | 2 | 361 | .text 0x00ed809e..0x00ed8207 |
| `libcmt.lib(_freebuf.obj)` | 1 | 49 | .text 0x00ed8207..0x00ed8238 |
| `libcmt.lib(_open.obj)` | 1 | 713 | .text 0x00ed8238..0x00ed8501 |
| `libcmt.lib(stream.obj)` | 1 | 312 | .text 0x00ed8501..0x00ed8639 |
| `libcmt.lib(exsup4.obj)` | 1 | 339 | .text 0x00ed863c..0x00ed878f |
| `libcmt.lib(_pow_pentium4_.obj)` | 1 | 2,912 | .text 0x00ed8790..0x00ed92f0 |
| `libcmt.lib(_87tran_.obj)` | 1 | 519 | .text 0x00ed92f0..0x00ed94f7 |
| `libcmt.lib(_powhlp_.obj)` | 2 | 422 | .text 0x00ed94f7..0x00ed969d |
| `libcmt.lib(_ceil_.obj)` | 1 | 213 | .text 0x00ed969d..0x00ed9772 |
| `libcmt.lib(_cos_pentium4_.obj)` | 1 | 428 | .text 0x00ed9780..0x00ed992c |
| `libcmt.lib(_sin_pentium4_.obj)` | 1 | 456 | .text 0x00ed9930..0x00ed9af8 |
| `libcmt.lib(_acos_pentium4_.obj)` | 1 | 1,364 | .text 0x00ed9b00..0x00eda054 |
| `libcmt.lib(inputs.obj)` | 5 | 202 | .text 0x00eda054..0x00eda11e |
| `libcmt.lib(input.obj)` | 1 | 4,029 | .text 0x00eda11e..0x00edb0db |
| `libcmt.lib(_cfin_.obj)` | 1 | 167 | .text 0x00edb0db..0x00edb182 |
| `libcmt.lib(_strgtold_.obj)` | 1 | 1,784 | .text 0x00edb182..0x00edb87a |
| `libcmt.lib(_tan_pentium4_.obj)` | 1 | 608 | .text 0x00edb880..0x00edbae0 |
| `libcmt.lib(_log_pentium4_.obj)` | 1 | 624 | .text 0x00edbae0..0x00edbd50 |
| `libcmt.lib(_exp_pentium4_.obj)` | 1 | 704 | .text 0x00edbd50..0x00edc010 |
| `libcmt.lib(write.obj)` | 2 | 2,063 | .text 0x00edc010..0x00edc81f |
| `libcmt.lib(_filbuf.obj)` | 1 | 299 | .text 0x00edc81f..0x00edc94a |
| `libcmt.lib(read.obj)` | 2 | 1,727 | .text 0x00edc94a..0x00edd009 |
| `libcmt.lib(lseek.obj)` | 2 | 337 | .text 0x00edd009..0x00edd15a |
| `libcmt.lib(_log10_pentium4_.obj)` | 1 | 656 | .text 0x00edd160..0x00edd3f0 |
| `libcmt.lib(towlower.obj)` | 1 | 181 | .text 0x00edd3f0..0x00edd4a5 |
| `libcmt.lib(unhandld.obj)` | 2 | 80 | .text 0x00edd4a5..0x00edd4f5 |
| `libcmt.lib(winxfltr.obj)` | 1 | 352 | .text 0x00edd4f5..0x00edd655 |
| `libcmt.lib(wincmdln.obj)` | 1 | 95 | .text 0x00edd655..0x00edd6b4 |
| `libcmt.lib(stdenvp.obj)` | 1 | 222 | .text 0x00edd6b4..0x00edd792 |
| `libcmt.lib(stdargv.obj)` | 2 | 597 | .text 0x00edd792..0x00edd9e7 |
| `libcmt.lib(a_env.obj)` | 1 | 311 | .text 0x00edd9e7..0x00eddb1e |
| `libcmt.lib(_initsect_.obj)` | 2 | 76 | .text 0x00eddb1e..0x00eddb6a |
| `libcmt.lib(heapinit.obj)` | 1 | 48 | .text 0x00eddb6a..0x00eddb9a |
| `libcmt.lib(gs_support.obj)` | 1 | 150 | .text 0x00eddb9a..0x00eddc30 |
| `libcmt.lib(pesect.obj)` | 3 | 310 | .text 0x00eddc30..0x00eddd7d |
| `libcmt.lib(calloc.obj)` | 1 | 64 | .text 0x00eddd7d..0x00edddbd |
| `libcmt.lib(mlock.obj)` | 5 | 431 | .text 0x00edddbd..0x00eddf6c |
| `libcmt.lib(winsig.obj)` | 4 | 530 | .text 0x00eddf6c..0x00ede17e |
| `libcmt.lib(rand_s.obj)` | 1 | 15 | .text 0x00ede17e..0x00ede18d |
| `libcmt.lib(initcrit.obj)` | 2 | 111 | .text 0x00ede18d..0x00ede1fc |
| `libcmt.lib(handler.obj)` | 2 | 55 | .text 0x00ede1fc..0x00ede233 |
| `libcmt.lib(sbheap.obj)` | 6 | 2,756 | .text 0x00ede233..0x00edecf7 |
| `libcmt.lib(_getbuf.obj)` | 1 | 73 | .text 0x00edecf7..0x00eded40 |
| `libcmt.lib(ftelli64.obj)` | 2 | 918 | .text 0x00eded40..0x00edf0d6 |
| `libcmt.lib(fseeki64.obj)` | 2 | 235 | .text 0x00edf0d6..0x00edf1c1 |
| `libcmt.lib(commit.obj)` | 1 | 225 | .text 0x00edf1c1..0x00edf2a2 |
| `libcmt.lib(syserr.obj)` | 2 | 12 | .text 0x00edf2a2..0x00edf2ae |
| `libcmt.lib(_cfout_.obj)` | 2 | 333 | .text 0x00edf2ae..0x00edf3fb |
| `libcmt.lib(closeall.obj)` | 1 | 159 | .text 0x00edf400..0x00edf49f |
| `libcmt.lib(calldtor.obj)` | 1 | 56 | .text 0x00edf49f..0x00edf4d7 |
| `libcmt.lib(exsup.obj)` | 1 | 311 | .text 0x00edf4d8..0x00edf60f |
| `libcmt.lib(eh3valid.obj)` | 2 | 1,019 | .text 0x00edf610..0x00edfa19 |
| `libcmt.lib(mbstok_s.obj)` | 1 | 463 | .text 0x00edfa19..0x00edfbe8 |
| `libcmt.lib(validate.obj)` | 1 | 18 | .text 0x00edfbe8..0x00edfbfa |
| `libcmt.lib(_wopen.obj)` | 1 | 692 | .text 0x00edfbfa..0x00edfeae |
| `libcmt.lib(inittime.obj)` | 3 | 1,577 | .text 0x00edfeae..0x00ee04d7 |
| `libcmt.lib(initnum.obj)` | 2 | 527 | .text 0x00ee04d7..0x00ee06e6 |
| `libcmt.lib(initmon.obj)` | 2 | 852 | .text 0x00ee06e6..0x00ee0a3a |
| `libcmt.lib(_matherr_.obj)` | 1 | 3 | .text 0x00ee0a3a..0x00ee0a3d |
| `libcmt.lib(getqloc.obj)` | 12 | 1,964 | .text 0x00ee0a3d..0x00ee11e9 |
| `libcmt.lib(a_str.obj)` | 2 | 508 | .text 0x00ee11e9..0x00ee13e5 |
| `libcmt.lib(convrtcp.obj)` | 2 | 509 | .text 0x00ee13e5..0x00ee15e2 |
| `libcmt.lib(calloc_impl.obj)` | 1 | 286 | .text 0x00ee15e2..0x00ee1700 |
| `libcmt.lib(recalloc.obj)` | 1 | 123 | .text 0x00ee1700..0x00ee177b |
| `libcmt.lib(atodbl.obj)` | 2 | 336 | .text 0x00ee177b..0x00ee18cb |
| `libcmt.lib(_fptostr.obj)` | 1 | 191 | .text 0x00ee18cb..0x00ee198a |
| `libcmt.lib(lldvrm.obj)` | 1 | 223 | .text 0x00ee1990..0x00ee1a6f |
| `libcmt.lib(ullshr.obj)` | 1 | 31 | .text 0x00ee1a70..0x00ee1a8f |
| `libcmt.lib(crt0fp.obj)` | 1 | 9 | .text 0x00ee1a8f..0x00ee1a98 |
| `libcmt.lib(_contrlfp_.obj)` | 1 | 108 | .text 0x00ee1a98..0x00ee1b04 |
| `libcmt.lib(_87except_.obj)` | 1 | 319 | .text 0x00ee1b04..0x00ee1c43 |
| `libcmt.lib(crtmbox.obj)` | 1 | 361 | .text 0x00ee1c43..0x00ee1dac |
| `libcmt.lib(errmode.obj)` | 1 | 75 | .text 0x00ee1dac..0x00ee1df7 |
| `libcmt.lib(w_loc.obj)` | 1 | 52 | .text 0x00ee1df7..0x00ee1e2b |
| `libcmt.lib(a_loc.obj)` | 2 | 380 | .text 0x00ee1e2b..0x00ee1fa7 |
| `libcmt.lib(lseeki64.obj)` | 2 | 414 | .text 0x00ee1fa7..0x00ee2145 |
| `libcmt.lib(isatty.obj)` | 1 | 100 | .text 0x00ee2145..0x00ee21a9 |
| `libcmt.lib(wctomb.obj)` | 2 | 393 | .text 0x00ee21a9..0x00ee2332 |
| `libcmt.lib(iswctype.obj)` | 1 | 138 | .text 0x00ee2332..0x00ee23bc |
| `libcmt.lib(_frnd_.obj)` | 1 | 20 | .text 0x00ee23bc..0x00ee23d0 |
| `libcmt.lib(mbsrchr.obj)` | 2 | 211 | .text 0x00ee23d0..0x00ee24a3 |
| `libcmt.lib(tzset.obj)` | 8 | 2,008 | .text 0x00ee24a3..0x00ee2c7b |
| `libcmt.lib(timeset.obj)` | 7 | 195 | .text 0x00ee2c7b..0x00ee2d3e |
| `libcmt.lib(osfinfo.obj)` | 6 | 991 | .text 0x00ee2d3e..0x00ee311d |
| `libcmt.lib(open.obj)` | 3 | 2,059 | .text 0x00ee311d..0x00ee3928 |
| `libcmt.lib(mbtowc.obj)` | 2 | 305 | .text 0x00ee3928..0x00ee3a59 |
| `libcmt.lib(_intrncvt_.obj)` | 2 | 2,696 | .text 0x00ee3a59..0x00ee44e1 |
| `libcmt.lib(_mantold_.obj)` | 1 | 462 | .text 0x00ee44e1..0x00ee46af |
| `libcmt.lib(putwch.obj)` | 1 | 197 | .text 0x00ee46af..0x00ee4774 |
| `libcmt.lib(w_map.obj)` | 1 | 87 | .text 0x00ee4774..0x00ee47cb |
| `libcmt.lib(_x10fout_.obj)` | 1 | 2,340 | .text 0x00ee47cb..0x00ee50ef |
| `libcmt.lib(wopen.obj)` | 3 | 2,060 | .text 0x00ee50ef..0x00ee58fb |
| `libcmt.lib(wcsnicmp.obj)` | 2 | 400 | .text 0x00ee58fb..0x00ee5a8b |
| `libcmt.lib(wcsncmp.obj)` | 1 | 55 | .text 0x00ee5a8b..0x00ee5ac2 |
| `libcmt.lib(_ieee87_.obj)` | 3 | 1,085 | .text 0x00ee5ac2..0x00ee5eff |
| `libcmt.lib(w_str.obj)` | 1 | 62 | .text 0x00ee5eff..0x00ee5f3d |
| `libcmt.lib(getenv.obj)` | 1 | 135 | .text 0x00ee5f3d..0x00ee5fc4 |
| `libcmt.lib(chsize.obj)` | 1 | 438 | .text 0x00ee5fc4..0x00ee617a |
| `libcmt.lib(setmode.obj)` | 2 | 245 | .text 0x00ee617a..0x00ee626f |
| `libcmt.lib(initcon.obj)` | 2 | 76 | .text 0x00ee626f..0x00ee62bb |
| `libcmt.lib(mbsnbico.obj)` | 2 | 264 | .text 0x00ee62bb..0x00ee63c3 |
| `libcmt.lib(wtombenv.obj)` | 1 | 151 | .text 0x00ee63c3..0x00ee645a |
| `libcmt.lib(a_cmp.obj)` | 3 | 976 | .text 0x00ee645a..0x00ee682a |
| `libcmt.lib(strnicol.obj)` | 1 | 250 | .text 0x00ee682a..0x00ee6924 |
| `libcmt.lib(setenv.obj)` | 2 | 669 | .text 0x00ee6924..0x00ee6c1b |
| `libcmt.lib(wsetenv.obj)` | 1 | 90 | .text 0x00ee6976..0x00ee69d0 |
| `libcmt.lib(strdup.obj)` | 1 | 85 | .text 0x00ee6c1b..0x00ee6c70 |
| `libcmt.lib(mbschr.obj)` | 2 | 211 | .text 0x00ee6c70..0x00ee6d43 |
| `libcpmt.lib(wclog.obj)` | 2 | 41 | .text$yc 0x00fc78de..0x00fc78fd, .text$yd 0x00fde56d..0x00fde577 |

### Unlisted code (130 items, 4,741 bytes)

Code that no recipe unit compiles and no library provides: game functions the decomp has not listed. "References" counts base relocations and rel32 branches that reach the item's first byte, by where they come from.

| start | bytes | kind | references | Ghidra |
|---|---:|---|---|---|
| 0x00401460 | 25 | called from recipe code | src/fallout_shared/tesimagespacemodifier.cpp 29, src/fallout_shared/tesland_od_variant.cpp 16, src/fallout_shared/pathfinding/navmeshinfo.cpp 15 | - |
| 0x00401480 | 115 | virtual function (vftable) | .rdata vftable .?AVBGSDehydrationStage@@ 1 | - |
| 0x00404d80 | 28 | called from recipe code | src/gamebryo2.2/corelibs/nimain/nistream.cpp 3, src/gamebryo2.2/corelibs/niconsolerenderer/nid3dshaderprogramcreatorhlsl.cpp 2, src/gamebryo2.2/corelibs/niconsolerenderer/console/nid3dshaderprogramcreatorasm_console.cpp 2 | FID: _Unchecked_idl0<> |
| 0x00404da0 | 28 | called from recipe code | src/staging/blk_00400000_od.cpp 3 | - |
| 0x00406cc0 | 20 | called from recipe code | src/fallout_shared/magic/effectitemlist.cpp 2, src/fallout_shared/teswater.cpp 2, src/staging/blk_006a0000_od.cpp 2 | - |
| 0x00406d50 | 25 | called from recipe code | src/fallout_shared/tessaveloadgame.cpp 281, src/fallout/ai/movement/detailedactorpathhandler.cpp 17, src/fallout/interface/menus/vatsmenu.cpp 14 | - |
| 0x00408b40 | 8 | virtual function (vftable) | .rdata vftable .?AVEffectSetting@@ 1 | - |
| 0x0040a130 | 8 | virtual function (vftable) | .rdata vftable .?AVIngredientItem@@ 1 | - |
| 0x0042f540 | 44 | virtual function (vftable) | .rdata vftable .?AV?$NiTMap@PAVTESObjectREFR@@_N@@ 1 | - |
| 0x0042f570 | 35 | called from recipe code | src/fallout_shared/extradatalist.cpp 1, src/fallout/ai/actor.cpp 1 | - |
| 0x0042f5a0 | 33 | called from recipe code | src/fallout/interface/menus/hackingmenu.cpp 5, src/fallout_shared/inventorychanges.cpp 2, src/fallout_shared/pathfinding/navmesh.cpp 2 | - |
| 0x0043b9d0 | 21 | called from recipe code | src/fallout_shared/tesanimgroup.cpp 7, src/fallout_shared/animation.cpp 4, src/fallout_shared/bsanimgroupsequence.cpp 3 | FID: strchr |
| 0x00447300 | 35 | called from recipe code | src/fallout_shared/modelloader.cpp 8, src/fallout_shared/tesobjectrefr.cpp 8, src/fallout/ai/playercharacter.cpp 1 | - |
| 0x004564f0 | 25 | called from recipe code | src/fallout_shared/tesdatahandler.cpp 4, src/fallout/misc/saveload/bgssaveloadmanager.cpp 4, src/fallout/interface/menus/racesexmenu.cpp 3 | - |
| 0x0045cfe0 | 124 | called from recipe code | src/generated/global_object_initializers.cpp 153, src/generated/global_object_initializers2.cpp 68, src/generated/global_object_initializers_o2.cpp 13 | - |
| 0x00462d40 | 49 | called from recipe code | src/havok/unplaced/havokstream.cpp 3, src/staging/blk_00460000_od.cpp 1, src/fallout_shared/tesdatahandler.cpp 1 | - |
| 0x0046fd30 | 21 | called from recipe code | src/fallout/interface/menuconsole.cpp 3, src/fallout_shared/tesdatahandler.cpp 2, src/fallout/magic/magictarget.cpp 1 | FID: previous_character |
| 0x00481230 | 72 | called from recipe code | src/fallout_shared/tesdatahandler.cpp 1, src/fallout_shared/testexture.cpp 1, src/fallout_shared/inventorychanges.cpp 1 | - |
| 0x00481280 | 72 | called from recipe code | src/staging/blk_00480000_od.cpp 1, src/fallout/interface/menus/recipemenu.cpp 1 | - |
| 0x004812d0 | 22 | referenced from other unlisted code | unknown item 1 | FID: ~input_processor<> |
| 0x004812f0 | 21 | called from recipe code | src/fallout_shared/tesscriptfunctions.cpp 29, src/fallout_shared/tessaveloadgame.cpp 7, src/fallout/interface/menus/blackjackmenu.cpp 2 | - |
| 0x00481310 | 114 | called from recipe code | src/fallout_shared/tescontainer.cpp 1 | - |
| 0x004b7580 | 29 | called from recipe code | src/fallout_shared/tesimagespace.cpp 3, src/fallout_shared/globalfunc.cpp 2, src/staging/blk_00680000_od.cpp 2 | - |
| 0x004e4430 | 20 | called from recipe code | src/fallout/interface/listbox.cpp 9, src/fallout/interface/menus/mapmenu.cpp 6, src/staging/blk_004e0000_od.cpp 3 | - |
| 0x004e4470 | 20 | called from recipe code | src/fallout/ai/combat/projectile.cpp 4, src/staging/blk_004e0000_od.cpp 3, src/fallout/ai/movement/playermover.cpp 3 | - |
| 0x004e44d0 | 31 | called from recipe code | src/fallout/ai/sandboxpackage.cpp 3, src/staging/blk_004e0000_od.cpp 1, src/fallout/interface/forenderedmenu.cpp 1 | - |
| 0x004f6e40 | 31 | called from recipe code | src/fallout/ai/movement/detailedactorpathhandler.cpp 2, src/staging/blk_004e0000_od.cpp 1, .text 1 | FID: logf |
| 0x004f6e60 | 270 | called from recipe code | src/fallout_shared/tesobjectcell.cpp 1 | - |
| 0x004fc160 | 8 | virtual function (vftable) | .rdata vftable .?AVBGSMovableStatic@@ 1 | - |
| 0x0050f9a0 | 22 | called from recipe code | src/fallout/interface/menus/racesexmenu.cpp 5, src/fallout_shared/sky/sky.cpp 4, src/fallout_shared/bgshunger.cpp 3 | - |
| 0x00515400 | 8 | virtual function (vftable) | .rdata vftable .?AVTESObjectBOOK@@ 1 | - |
| 0x0058d670 | 8 | virtual function (vftable) | .rdata vftable .?AVBGSCameraShot@@ 1 | - |
| 0x0058e800 | 8 | virtual function (vftable) | .rdata vftable .?AVBGSImpactData@@ 1 | - |
| 0x005dc0f0 | 191 | referenced from .data | .data 1 | - |
| 0x005dc1b0 | 191 | referenced from .data | .data 1 | - |
| 0x005dc270 | 20 | called from recipe code | unknown item 1, src/fallout/ai/playercharacter.cpp 1 | - |
| 0x005dc290 | 145 | referenced from .data | .data 1 | - |
| 0x005e58e0 | 8 | virtual function (vftable) | .rdata vftable .?AVBGSBodyPartData@@ 1 | - |
| 0x0060c480 | 8 | virtual function (vftable) | .rdata vftable .?AVTESNPC@@ 1 | - |
| 0x00631840 | 8 | virtual function (vftable) | .rdata vftable .?AVTESWaterListener@@ 1 | - |
| 0x0065de30 | 16 | called from recipe code | src/staging/blk_00640000_od.cpp 4, src/staging/blk_00440000_od.cpp 1, src/unmapped/raiseexception.cpp 1 | FID: allocator<char> |
| 0x0065de40 | 27 | called from recipe code | src/staging/blk_00640000_od.cpp 1 | - |
| 0x008d0420 | 13 | virtual function (vftable) | .rdata vftable .?AVBaseProcess@@ 1, .rdata vftable .?AVHighProcess@@ 1, .rdata vftable .?AVLowProcess@@ 1 | - |
| 0x008d0430 | 22 | called from recipe code | src/fallout/ai/lowprocess.cpp 8, src/fallout/ai/middlehighprocess.cpp 6, .rdata vftable .?AVBaseProcess@@ 1 | - |
| 0x009fdd40 | 10 | virtual function (vftable) | .rdata vftable .?AVCAsyncOutputPin@@ 1 | - |
| 0x00a817a0 | 5 | virtual function (vftable) | .rdata vftable .?AVNiTriShapeDynamicData@@ 1, .rdata vftable .?AVNiScreenElementsData@@ 1, .rdata vftable .?AVNiTriStripsDynamicData@@ 1 | - |
| 0x00aa1750 | 189 | called from recipe code | src/staging/blk_00aa0000_o2.cpp 1, src/gamebryo2.2/corelibs/nimain/nishaderfactory.cpp 1, src/bssystem/bsfile.cpp 1 | - |
| 0x00aa1810 | 175 | called from recipe code | src/staging/blk_00aa0000_o2.cpp 2, src/bssystem/console/bsfile_console.cpp 1 | - |
| 0x00aa7740 | 51 | virtual function (vftable) | .rdata vftable .?AVZeroOverheadHeap@@ 1 | - |
| 0x00aa7780 | 35 | virtual function (vftable) | .rdata vftable .?AVZeroOverheadHeap@@ 1 | - |
| 0x00aa77b0 | 35 | virtual function (vftable) | .rdata vftable .?AVZeroOverheadHeap@@ 1 | - |
| 0x00aa77e0 | 46 | virtual function (vftable) | .rdata vftable .?AVZeroOverheadHeap@@ 1 | - |
| 0x00aa7810 | 20 | referenced from .text | .text 2 | - |
| 0x00aa7830 | 11 | called from recipe code | .text 50, src/speedtree/leafgeometry_ob1_variant.cpp 16, src/speedtree/libspline_source/idvspline_ob1_variant.cpp 14 | - |
| 0x00aa7840 | 47 | virtual function (vftable) | .rdata vftable .?AVIMemoryHeap@@ 1 | - |
| 0x00aa7890 | 15 | virtual function (vftable) | .rdata vftable .?AVBSCoreMessage@@ 2, .rdata vftable .?AVZeroOverheadHeap@@ 2, .rdata vftable .?AVBSFileCache@@ 1 | - |
| 0x00aa78a0 | 136 | called from recipe code | src/fallout/misc/appmemory_console.cpp 2 | - |
| 0x00aa7930 | 102 | called from recipe code | src/bscore/memoryheap.cpp 1 | - |
| 0x00aa8610 | 78 | called from recipe code | unknown item 2, src/gamebryo2.2/corelibs/nimain/niloddata.cpp 1 | - |
| 0x00aa8660 | 78 | called from recipe code | src/gamebryo2.2/corelibs/nisystem/console/nifile_console.cpp 1, unknown item 1 | - |
| 0x00ad7000 | 31 | called from recipe code | src/bsaudio/bsaudio.cpp 1, src/staging/blk_00ae0000_od.cpp 1 | - |
| 0x00ad7020 | 298 | called from recipe code | .rdata vftable .?AVBSAudio@@ 1, src/bsaudio/bsgamesound.cpp 1 | - |
| 0x00af25b0 | 142 | called from recipe code | src/bsmenu/font.cpp 5, src/bsaudio/bsaudiomanager_ob1_variant.cpp 3, src/bsmenu/tile_ob1_variant.cpp 1 | - |
| 0x00b8f150 | 8 | referenced from .rdata | .rdata 1 | - |
| 0x00b8ffe0 | 8 | referenced from .rdata | .rdata 1 | - |
| 0x00b91670 | 8 | referenced from .rdata | .rdata 1 | - |
| 0x00b94270 | 8 | referenced from .rdata | .rdata 1 | - |
| 0x00cafea0 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpCharacterProxy@@ 1 | - |
| 0x00cafeb0 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpCharacterProxy@@ 1 | - |
| 0x00cb26e0 | 18 | called from recipe code | src/havok/common/base/math/util/hkmathutil.cpp 2, src/havok/animation/ragdoll/instance/hkaragdollinstance_gs_ehsc_nogs_noehsc_variant.cpp 2, src/havok/physics/dynamics/constraint/chain/powered/hkppoweredchaindata_gs_ehsc_nogs_noehsc_variant.cpp 2 | - |
| 0x00cd06d0 | 10 | virtual function (vftable) | .rdata vftable .?AVhkFreeListMemorySystem@@ 1 | - |
| 0x00cf8690 | 59 | called from recipe code | src/havok/physics/collide/agent3/collectioncollection3/hkpcollectioncollectionagent3.cpp 2, src/havok/physics/collide/util/kdtree/mediator/hkpcollidablemediator_gs_ehsc_nogs_noehsc_variant.cpp 1 | - |
| 0x00d63430 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpWorldMemoryViewer@@ 1 | - |
| 0x00d63440 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpWorldMemoryViewer@@ 1 | - |
| 0x00d68220 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpToiCountViewer@@ 1 | - |
| 0x00d96520 | 1 | no references | - | - |
| 0x00df8940 | 8 | virtual function (vftable) | .rdata vftable .?AVhkCpuWorldRayCastCollector@@ 1 | - |
| 0x00dfddb0 | 1 | referenced from .data | .data 1 | - |
| 0x00e012b0 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpCollisionFilterList@@ 1 | - |
| 0x00e012c0 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpCollisionFilterList@@ 1 | - |
| 0x00e012d0 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpCollisionFilterList@@ 1 | - |
| 0x00e012e0 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpCollisionFilterList@@ 1 | - |
| 0x00e2abe0 | 1 | no references | - | - |
| 0x00e2df10 | 8 | virtual function (vftable) | .rdata vftable .?AVhkMemoryResourceHandle@@ 1 | - |
| 0x00e3dc40 | 8 | virtual function (vftable) | .rdata vftable .?AVhkpCompressedMeshShape@@ 1 | - |
| 0x00e5cef0 | 1 | no references | - | - |
| 0x00ec2ff0 | 48 | virtual function (vftable) | .rdata vftable .?AV?$NiTStringTemplateMap@V?$NiTMap@PBDPAD@@PAD@@ 1, .rdata vftable .?AV?$NiTStringMap@PAD@@ 1 | - |
| 0x00ec3020 | 115 | called from recipe code | src/staging/blk_00ec0000_od_ob1_variant.cpp 1 | - |
| 0x00fc8480 | 15 | called from recipe code | src/fallout/ai/movement/actormover.cpp 1 | - |
| 0x00fc90c0 | 15 | called from recipe code | src/gamebryo2.2/corelibs/nimain/nirefobject_h_unit.cpp 1 | - |
| 0x00fca030 | 15 | called from recipe code | src/fallout_shared/teswater_ob0_noob1_variant.cpp 1 | - |
| 0x00fcaf50 | 15 | called from recipe code | src/fallout_shared/tesobjectcell.cpp 1 | - |
| 0x00fcaf60 | 15 | called from recipe code | src/fallout_shared/tesobjectcell.cpp 1 | - |
| 0x00fcb0c0 | 15 | called from recipe code | src/fallout_shared/tesworldspace.cpp 1 | - |
| 0x00fcb1f0 | 15 | called from recipe code | src/fallout_shared/tesscriptrunmanager.cpp 1 | - |
| 0x00fcb330 | 15 | called from recipe code | src/gamebryo2.2/corelibs/nianimation/niflipcontroller_od_variant.cpp 1 | - |
| 0x00fcb910 | 15 | called from recipe code | src/staging/blk_00620000_od.cpp 1 | - |
| 0x00fd7810 | 15 | called from recipe code | src/fallout_shared/pathfinding/navmeshobstaclemanager.cpp 1 | - |
| 0x00fd7de0 | 15 | called from recipe code | src/fallout/interface/menus/blackjackmenu_ctx_variant.cpp 1 | - |
| 0x00fd8000 | 15 | called from recipe code | src/fallout/interface/menus/lockpickmenu.cpp 1 | - |
| 0x00fd80d0 | 15 | called from recipe code | src/fallout/interface/menus/roulettemenu.cpp 1 | - |
| 0x00fd8c40 | 15 | called from recipe code | src/fallout/audio/impactmixer.cpp 1 | - |
| 0x00fd8df0 | 15 | called from recipe code | src/staging/blk_00860000_od.cpp 1 | - |
| 0x00fd9380 | 15 | called from recipe code | src/fallout/misc/main.cpp 1 | - |
| 0x00fd9b90 | 15 | called from recipe code | src/fallout/ai/playercharacter.cpp 1 | - |
| 0x00fda290 | 15 | called from recipe code | src/bsmenu/tile.cpp 1 | - |
| 0x00fda2a0 | 15 | called from recipe code | src/bsmenu/tile.cpp 1 | - |
| 0x00fdb2a0 | 16 | called from recipe code | src/staging/blk_00aa0000_od.cpp 1 | - |
| 0x00fdb2b0 | 16 | called from recipe code | src/staging/blk_00aa0000_od.cpp 1 | - |
| 0x00fdbfd0 | 15 | called from recipe code | src/bsaudio/bsaudiomanager.cpp 1 | - |
| 0x00fdbfe0 | 15 | called from recipe code | src/staging/blk_00ae0000_od.cpp 1 | - |
| 0x00fdc2f0 | 15 | called from recipe code | src/bssystemutilities/console/bsawardssystemutility_console.cpp 1 | - |
| 0x00fdc300 | 15 | called from recipe code | src/bssystemutilities/bssystemutility.cpp 1 | - |
| 0x00fdc310 | 15 | called from recipe code | src/staging/blk_00ae0000_od.cpp 1 | - |
| 0x00fdc320 | 15 | called from recipe code | src/bssystemutilities/bssystemutility.cpp 1 | - |
| 0x00fdc330 | 15 | called from recipe code | src/bssystemutilities/bssystemutility.cpp 1 | - |
| 0x00fdc340 | 15 | called from recipe code | src/bssystemutilities/bssystemutility.cpp 1 | - |
| 0x00fdc350 | 15 | called from recipe code | src/bssystemutilities/bssystemutility.cpp 1 | - |
| 0x00fdc360 | 15 | called from recipe code | src/bssystemutilities/bssystemutility.cpp 1 | - |
| 0x00fdc3e0 | 15 | called from recipe code | src/bssystem/console/bsfilecache_console.cpp 1 | - |
| 0x00fdc3f0 | 16 | called from recipe code | src/staging/blk_00b00000_od.cpp 1 | - |
| 0x00fdc400 | 15 | called from recipe code | src/fallout_shared/pathfinding/astarsearch_h_unit.cpp 1 | - |
| 0x00fdc700 | 15 | called from recipe code | src/speedtree/libspline_source/idvspline_ob1_variant.cpp 1 | - |
| 0x00fdc710 | 15 | called from recipe code | src/speedtree/libspline_source/idvspline.cpp 1 | - |
| 0x00fdc740 | 15 | called from recipe code | src/staging/blk_00b40000_od_ob1_variant.cpp 1 | - |
| 0x00fdcc30 | 26 | called from recipe code | src/staging/blk_00b40000_o2.cpp 1 | - |
| 0x00fdcc80 | 26 | called from recipe code | src/bsshader/tallgrassshaderproperty.cpp 1 | - |
| 0x00fdd3b0 | 86 | called from recipe code | src/staging/blk_00c00000_o2.cpp 1 | - |
| 0x00fdd690 | 55 | called from recipe code | src/staging/blk_00c40000_od.cpp 1 | - |
| 0x00fddce0 | 55 | called from recipe code | src/staging/blk_00c60000_od_ob1_variant.cpp 1 | - |

### Recipe names a relink would resolve differently

The recipe binds these library names to the addresses below, but the library code of that name sits elsewhere. A relink resolves the name to the library copy. The byte match cannot notice: it compares relocations through these very names.

| name | recipe address | library copy | what the recipe address holds |
|---|---|---|---|
| `__alloca_probe` | 0x00ec5ec0 | 0x00ec8660 | libcmt.lib(alloca16.obj) __alloca_probe_16 |
| `__fclose_nolock` | 0x00ec9907 | 0x00ec9890 | libcmt.lib(fclose.obj) _fclose |
| `__mbsicmp` | 0x0046fd30 | 0x00ec858a | unlisted game code (called from recipe code) |
| `__snprintf` | 0x00406d00 | 0x00eca38d | recipe ?FUN_00406d00@@YAHPADHPBDZZ in src/fallout_shared/magic/effectitemlist.cpp |
| `_floor` | 0x00406cc0 | 0x00ec6940 | unlisted game code (called from recipe code) |
| `_memcpy_s` | 0x004b7580 | 0x00ec7c66 | unlisted game code (called from recipe code) |
| `_memmove` | 0x00ec44d0 | 0x00ec7230 | libcmt.lib(memcpy.obj) _memcpy |

These library names are bound to game functions that the recipe lists under other names. In a relink such a name resolves to whichever object defines it first (a header instantiation in some unit, else a library), not to the game function.

| library name | game function | unit listing it | the unit defines this name | a library defining it |
|---|---|---|---|---|
| `??0?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@ABV01@@Z` | 0x0044a500 | `src/unmapped/throw.cpp` | no (referenced only) | `libcpmt.lib(xlocale.obj)` |
| `??0?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAE@PBD@Z` | 0x0044a4c0 | `src/staging/blk_00440000_od.cpp` | no (referenced only) | `libcpmt.lib(xlocale.obj)` |
| `??0bad_alloc@std@@QAE@PBD@Z` | 0x0044d6c0 | `src/staging/blk_00440000_od.cpp` | no (referenced only) | `libcpmt.lib(xlocale.obj)` |
| `??0logic_error@std@@QAE@ABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@1@@Z` | 0x0044a310 | `src/unmapped/throw.cpp` | no (referenced only) | `libcpmt.lib(string.obj)` |
| `??0runtime_error@std@@QAE@ABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@1@@Z` | 0x00b096a0 | `src/speedtree/speedtreert.cpp` | no (referenced only) | `libcpmt.lib(wiostrea.obj)` |
| `??1?$basic_ios@DU?$char_traits@D@std@@@std@@UAE@XZ` | 0x00aca4b0 | `src/fallout_shared/tesobject.cpp` | no (referenced only) | `libcpmt.lib(cout.obj)` |
| `??2@YAPAXI@Z` | 0x00401000 | `src/fallout/ai/middlehighprocess.cpp` | no (referenced only) | `libcmt.lib(new.obj)` |
| `??2@YAPAXIPAX@Z` | 0x006e6da0 | `src/bscore/bssimplearray_h_unit.cpp` | no (referenced only) | `libcpmt.lib(locale0.obj)` |
| `??3@YAXPAX@Z` | 0x00401030 | `src/fallout/misc/saveload/bgssaveloaddefines.cpp` | no (referenced only) | `libcmt.lib(delete.obj)` |
| `??_U@YAPAXI@Z` | 0x00401000 | `src/fallout/ai/middlehighprocess.cpp` | no (referenced only) | `libcmt.lib(new2.obj)` |
| `??_V@YAXPAX@Z` | 0x00401030 | `src/fallout/misc/saveload/bgssaveloaddefines.cpp` | no (referenced only) | `libcmt.lib(delete2.obj)` |
| `?_Getcat@?$codecvt@DDH@std@@SAIPAPBVfacet@locale@2@PBV42@@Z` | 0x00ad5500 | `src/fallout_shared/tesobject_ob1_variant.cpp` | no (referenced only) | `libcpmt.lib(locale.obj)` |
| `?_Getfacet@locale@std@@QBEPBVfacet@12@I@Z` | 0x00ad3a10 | `src/staging/blk_00ac0000_od.cpp` | no (referenced only) | `libcpmt.lib(xlocale.obj)` |
| `?_Incref@facet@locale@std@@QAEXXZ` | 0x00ace790 | `src/staging/blk_00ac0000_od.cpp` | no (referenced only) | `libcpmt.lib(xlocale.obj)` |
| `?_Tidy@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@IAEX_NI@Z` | 0x0044a730 | `src/fallout_shared/tesobject.cpp` | no (referenced only) | `libcpmt.lib(xlocale.obj)` |
| `?append@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEAAV12@PBDI@Z` | 0x00a0c430 | `src/staging/blk_00a00000_od.cpp` | no (referenced only) | `libcpmt.lib(wlocale.obj)` |
| `?assign@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEAAV12@ABV12@II@Z` | 0x0044a580 | `src/fallout_shared/tesobject.cpp` | no (referenced only) | `libcpmt.lib(xlocale.obj)` |
| `?assign@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEAAV12@PBDI@Z` | 0x0044a7f0 | `src/fallout_shared/modelloader_h_unit.cpp` | yes | `libcpmt.lib(xlocale.obj)` |
| `_logf` | 0x004b1460 | `src/fallout_shared/globalfunc.cpp` | no (referenced only) | `libcpmt.lib(xlgamma.obj)` |
| `_sprintf_s` | 0x00406d00 | `src/fallout_shared/magic/effectitemlist.cpp` | no (referenced only) | `libcmt.lib(sprintf.obj)` |

<!-- END GENERATED -->
