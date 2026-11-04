# Static check W7 "pe": the executable's structure, the exception tables, the start-up order

(Worker W7 of the eight checks in `docs/image_diff/spec.md`, 2026-11-03. Snapshot: `tools/link.py` at cbecb92, relink
SHA-256 `b25039b4...c16f339`, image `826949ea...b486e672`, both checked against `SNAPSHOT.txt` on every run.)

```
python tools/image_diff/pe.py --stage 1     # the gate: both files' directories parsed, counts side by side
python tools/image_diff/pe.py               # the comparison -> tools/out/image_diff_pe.json (gitignored), about 30 s
```

## What this method looks at, and why

The other checks compare the program's own items: code, variables, vftables, RTTI. This one compares what the
Windows loader and the C runtime read before and around the program's code, and the tables the compiler emits for
exceptions. Nothing exercises those tables until something throws, so no launch has tested them.

- **The PE headers and directories.** The loader maps the sections, resolves the imports in descriptor order (which
  also fixes the order the DLLs load and initialise in), writes the TLS index and builds each thread's TLS block
  from the template. A load config directory, if present, would give it the SafeSEH handler table and the `/GS`
  cookie's address.
- **The runtime's start-up.** `_WinMainCRTStartup` sets up the cookie, heap, threads, I/O and command line, then
  `__cinit` runs the C initialisers (`__xi_a..__xi_z`) and the C++ initialisers (`__xc_a..__xc_z`) in table order.
  Each C++ initialiser constructs a global object and registers its destructor with `atexit`. `doexit` later runs
  those destructors in reverse, then the pre-terminators (`__xp`) and terminators (`__xt`). A different order is a
  different program at start and at exit.
- **x86 C++ exception handling (VC9).** A function with destructors to run or `try` blocks pushes an
  `__ehhandler$` stub in its prologue. The stub does `mov eax, offset FuncInfo; jmp ___CxxFrameHandler3`. The
  FuncInfo (magic 0x19930522) points at an unwind map (one state per constructed object: the state to fall back to
  and the funclet that destroys it) and a try-block map. Each try block has catch clauses: a type descriptor, the
  catch object's frame offset and the handler's code. A throw pushes a ThrowInfo whose catchable types list every
  type the object can be caught as. `catch` matches a clause's descriptor against them, first by address, then by
  name. C code uses SEH4 instead: `__try` frames with a scope table of filters and handlers.

Every comparison goes through T, the translation between the two address spaces. Its base is
`tools/launch_probe.py`'s `Symbols`: the snapshot map, `tools_out/link_globals_map.json` and the recipe. Listed
functions and globals.obj's islands keep the original's layout, so an offset inside one is the same offset. Only the
class is imported; the probe is never run. This method extends T four ways, each recorded as proof, never as an
assumption:

1. **code.obj's islands** (`tools_out/code_islands.json`): each item is laid out as the original's, placed through
   its `_fnv_code_` export.
2. **IAT slots by (DLL, function)**: the relink's slot of `KERNEL32!CreateFileA` stands for the original's.
3. **Runtime code walked in lockstep.** From both entry points (the relink's header entry and the original's real
   one, 0x00ecc4db; the plain image's header points at the Steam stub in `.bind`), each function is compared
   instruction by instruction. Lengths and bytes must match outside relocated fields and branch displacements.
   Every call out of it is followed into the next pair while the relink's target is libcmt/libcpmt code. An equal
   function pairs over its whole extent. Data the runtime names and T does not know pairs only when it is
   one-to-one in all the code that names it.
4. **Runtime functions proven on demand** (`prove_runtime`): the same walk from any pair met later (an SEH handler
   calling `__unlock_file`, say). It is committed only if every function it reaches compares equal and every data
   pair stays one-to-one. Otherwise nothing it learned is kept. Equal bytes alone prove little for a thunk:
   `mov ecx, offset obj; jmp dtor` has the same bytes for every object. A first version learned
   `classic_locale`'s object as iosptrs' from a rejected candidate. Candidate comparisons now roll T back.

**Comparing code** (`compare_code`, `judge_code`): instruction by instruction (`tools/x86_len.py`), every relocated
dword and branch target judged through T. Where T cannot say, the tool looks at what both values point at
(`refine_pair`):
- the same code (an `/OPT:ICF` fold, the library's copy of a function the game's object also had);
- two functions that do nothing (`ret` against `push ebp; mov ebp, esp; pop ebp; ret`);
- ThrowInfos of the same types;
- the same string;
- the runtime's own variable. Here a **liveness test** applies: if T places a storage of its own at the original
  address (globals.obj does, where the decomp declared a libcpmt static as a game global) and any relocation in the
  relink points at that storage, the original's one variable is two live storages (C). If nothing points at it,
  that copy is dead and the runtime's own is the variable.

## Stage 1: the gate

| what | relink (snapshot) | original (plain image) |
|---|---|---|
| sections | 6: .text .rdata .data .tls .rsrc .reloc | 8: + CONST (31 bytes) + .bind (Steam's) |
| .text / .rdata / .data (virtual bytes) | 11,762,553 / 1,874,466 / 1,052,368 | 12,440,971 / 1,716,300 / 977,564 |
| .tls / .rsrc / .reloc | 106,561 / 834,208 / 977,692 | 709 / 834,184 / 821,732 |
| entry point | 0x00e541f8 `_WinMainCRTStartup` | 0x00ecc4db (header: 0x014092ee, the Steam stub) |
| data directories | IMPORT RESOURCE BASERELOC TLS IAT | + SECURITY (stale, past the end of the file) + DEBUG |
| load config (SafeSEH table, registered cookie) | none | none |
| base relocations (HIGHLOW) | 346,581 | 351,931 |
| imports: DLLs / functions | 17 / 271 | 17 / 280 |
| kernel32 / user32 / wsock32 (the other 14 DLLs equal) | 136 / 31 / 20 | 138 / 37 / 21 |
| exports / resource leaves | 0 / 17 | 0 / 17 |
| TLS template bytes / callbacks / zero fill | 106,560 / 0 / 0 | 708 / 0 / 0 |
| EH FuncInfos (distinct) / `__ehhandler$` stubs | 4,560 / 4,579 | 4,346 / 4,346 |
| EH unwind states / try blocks / catch clauses | 13,109 / 164 / 193 | 12,738 / 190 / 219 |
| SEH4 sites (`__except_handler4`, `__SEH_prolog4`) | 75 | 73 |
| throw sites (`call __CxxThrowException`) | 231 | 254 |
| start-up functions walked in lockstep / equal through T | 131 / 131 | |
| `__xi` slots / entries | 10 / 8 | 10 / 8 (0x010113c4..0x010113e8) |
| `__xc` slots / entries | 61,686 / 17,741 | 51,144 / 17,728 (0x00fdf4a4..0x010113c0) |
| `__xp` / `__xt` entries | 3 / 0 | 2 / 0 |

The original has no symbols, so its four table bounds come from its own code: the walk pairs the relink's
`___xc_a`... in `__cinit` and `doexit` with the operands at the same offsets in the original. The `__xc` bounds equal
findings section 11's.

## Calibration

The method reads both images right where they must agree:
- the start-up walk: 131 of 131 runtime functions equal through T;
- the `__xc` bounds: as findings section 11;
- the EH tables of the 4,218 placed functions with a FuncInfo: every stub, FuncInfo and unwind map. 11,916 of
  11,935 unwind funclets, 193 of 193 catch blocks and 103 of 103 SEH4 filters and handlers are the same code
  through T; the 19 others are below;
- 4,980 of 4,981 destructors the C++ initialisers register with `atexit`;
- 17,735 of 17,738 initialiser entries in the original's order;
- the TLS index variable, the empty TLS callback list, the security cookie's initial value, the subsystem, image
  base, DLL characteristics, alignments, stack and heap: equal.

## Results

48,698 items (one per original address), 48,140 OK.

| | A | B | C | D | F | OK |
|---|---:|---:|---:|---:|---:|---:|
| items | 234 | 81 | 99 | 10 | 134 | 48,140 |
| of them severity stop | 0 | 0 | **56** | 0 | 0 | |
| debt (known, docs/link.md) | 5 | 0 | 0 | 9 | 0 | |

| group | items | not OK |
|---|---:|---|
| PE headers, Rich header | 38 | A/note 5 (layout fields), B/note 3 (time stamp, checksum, Rich header) |
| section table | 7 | A/debt 1 (.tls), A/note 6 |
| data directories | 15 | A/debt 1 (IAT), A/note 2, D/note 1 (DEBUG) |
| IAT slots | 280 | D/debt 9 (missing), A/note 198 (slot order), B/note 51 (hints) |
| import descriptors | 17 | A/note 16 (DLL load order) |
| resources | 17 | B/note 17 (codepage field only; every resource's bytes equal) |
| TLS | 34 | **C/stop 21** (per-thread variables split), A/debt 1 (template size) |
| start-up code | 131 | none |
| initialiser entries / tables | 17,738 / 4 | **C/stop 1** (wflog), A/debt 2 (libcpmt order), A/note 2 (extra entries) |
| atexit destructors | 4,981 | C/note 1 |
| EH FuncInfos, stubs, unwind maps, try maps | 4,346 / 4,218 / 4,218 / 131 | F/note 128 (parent not placed) |
| EH unwind funclets / catch blocks | 11,935 / 193 | **C/stop 1**, C/note 18 |
| EH catch clauses | 164 | **C/stop 29** (SpeedTree) |
| SEH4 scope tables / funclets | 73 / 103 | F/note 3 |
| throw infos, catchable types, their functions | 19 / 9 / 17 | **C/stop 3**, C/note 18, B/note 10, F/note 3 |
| type descriptors (catch and throw) | 9 | **C/stop 1**, C/note 6 |

### C: identity (99; 56 stops)

**Per-thread variables split across storages (21 TLS items, stop).** This contradicts docs/link.md, which says
"the binding sends every access to one of them. Harmless". A TLS access in VC9 code is
`mov eax, [__tls_index]; mov ecx, fs:[2Ch]; mov edx, [ecx + eax*4]; ... [edx + offset]`. The offset is a SECREL
fixup: a plain number in the linked code, never a base relocation. In a placed listed function it is therefore
exactly where the two images' bytes differ. The tool compares all 844 functions (and code.obj islands) that load
`fs:[2Ch]`: 1,993 accesses, 30 original offsets. 21 of the 30 original per-thread variables are 2 to 104 storages in
the relink's template, so code in different units reads and writes different variables.

*Worked example*: offset 0x2b4, by its decomp names (`allocationContext`, `gShaderAllocationContext`,
`DAT_tls_memctx`) a per-thread allocation context, nonzero initially in the original. It has 1,470 accesses, 52
storages and 44 copies that start at zero:
- `GetTlsField` (effectitem.cpp) reads `[edx + 0x2b4]` in the original and `+0x2cd8` in the relink;
- `RenderTile` (tile_ob1_variant.cpp) writes 13 to `+0x2b4`, in the relink to `+0x1538c`;
- `S3e40_Shader` reads `+0xdc84`;
- one code.obj island (0x00ad7020) keeps 0x2b4 itself, which in the relink's template lies inside bsaudio.obj's
  `g_tls_00ad7740`.

Offset 0x268, a debug flag of 1 byte, is 104 storages.

link.json's own counters agree: "TLS bound by name" 1,980 and "rebound (image, TLS)" 22. Bound by name means each
object's SECREL field reaches that object's own copy of the decomp's TLS block, and that is the mechanism of the
split. Only 22 fields were bound by the original's offset.

*Link rule*: bind every SECREL field of verified code by the original's offset to one storage. That means the
original's 708-byte template as a globals.obj `.tls` island, with the decomp's per-object TLS blocks made references
to it. It is the rule writable variables already follow (`plan_layout`), applied to `.tls`. This is also the first
candidate for the walk crash of launch 62 (one thread state the code expects to share), unproven.

**SpeedTree catches another class (29 catch clauses, 1 descriptor, 3 throw items; stop).** In 29 functions of
`src/speedtree/speedtreert_ob1_variant.cpp` (0x00b02ef0..0x00b0d040) the original's catch clause names
`.?AVexception@std@@`. The relink's names a class the decomp invented: `.?AVexception@std@fnv_00b05420@@` (a `std`
namespace nested in a decomp namespace; 18 of them), `.?AUCIdvException@fnv_...@@`, `.?AVExceptionB07@fnv_...@@`,
`.?AUExcQ@@`, `.?AUIdvException@@`, `.?AUExc59@fnv_...@@`. `catch` matches by address, then by name, so a
`std::exception` thrown inside these try blocks (a `bad_alloc` while a tree loads, say) is not caught there.
Conversely the throw in `SpdLoadQ` (0x00b05420) throws its decomp class as the original's `std::exception`, and no
`catch (std::exception&)` elsewhere matches it. Two clauses also add `const` (adjectives 0x9 against 0x8).

*Worked example*: catch clauses of try 0 in `??0FUN_00b02ef0@@QAE@XZ` (0x0116f668): clause 0 catches `.?AUExcQ@@`
(the unit's own descriptor at 0x01105880) where the original catches the descriptor at 0x01185d14.

*Link rule*: extend `redirect_descriptors` to the `pType` field of every catch clause and catchable type in verified
EH tables, bound by the original's pointer at that spot (the original's FuncInfo holds the address) rather than by
the name the unit gives. The source fix is the class declarations in that unit (the work-list kind of
`tools/out/rtti_worklist.json`).

**The original's wide-stderr filebuf is never constructed (1 initialiser entry, stop).** The original's C++
initialiser at slot 3 (0x00fc78de, libcpmt code the recipe does not list) constructs a `wfilebuf` over stderr at
0x0126fbc0. docs/link.md calls it wclog's (`wflog`). The code alone cannot tell, since wcerr.cpp's `wferr` is the
same construction over stderr; the finding holds either way. The listed game initialiser `??__Eg_0126fc10@@YAXXZ`
then constructs a wide stream at 0x0126fc10 with a pointer to it (`g_0126fc10_arg0`). In the relink the nearest
match, wcerr.obj's `??__Ewferr`, runs the same instructions over libcpmt's own object (0x01154258). globals.obj's
storage for 0x0126fbc0 is referenced (by that game initialiser) and constructed by nothing. So the relink's stream at
0x0126fc10 sits on a zero filebuf: harmless unless something writes to it.

*Link rule*: a runtime initialiser the original's table holds must run over the storage the game's code points at.
Link the member the original linked, or bind the game's reference to the runtime's object.

**A funclet calls a decomp-only function (1 funclet, stop).** The unwind funclet of `??1FUN_009fabb0` calls
`??1SixIntegerRecord@fnv_009fabb0@@QAE@XZ` (blk_009e0000_o2.obj, no original address). The original's calls the
listed `?FUN_0044fb00@FUN_0044fb00_Shim@@QAEXXZ`. By inspection both do `DeleteCriticalSection(this)` (the same
import), compiled /O2 against the original's /Od, so the tool cannot prove it and keeps it a stop. This is the "code
reached only by name" hazard of docs/link.md. The funclet's unit lists no `eh_tails`, so `--step bindings` bound the
call by name. *Link rule*: bind funclet relocations by the original's target when the parent's FuncInfo is paired,
as for listed EH tails.

**The runtime library's own implementation of a `std::` function (43 items, note).** In 16 unwind funclets the
relink calls libcpmt's `std::basic_string<char>::~basic_string` where the original calls the game's instantiation
(0x0044a540). Other cases:
- 2 funclets call libcpmt's `facet` destructor;
- 1 atexit destructor jumps to libcpmt's `locale::~locale` (`classic_locale`);
- 18 throw-info items and 6 descriptors: the throws of `length_error`, `logic_error`, `bad_alloc`, `runtime_error`,
  `out_of_range`, `bad_cast` and `bad_exception` use libcpmt's/libcmt's ThrowInfo. Their descriptors have the same
  class names at another storage, so `catch` still matches by name. Their copy constructors and destructors are
  libcpmt's (the 10 B/note items).

These are equivalent by name and source, not proven by bytes. *Link rule*: add the missing names to code.obj's
thunks (today 14: `basic_string`'s `_Tidy`, `append`, `assign`, constructors, but not its destructor), so every
caller reaches the game's instantiation.

### A: order or size (234; 5 debt)

- **The libcpmt initialisers** (2 entries, debt).
  - iosptrs' `init_atexit` is entry 7 of 17,728 in the original and 15 of 17,741 in the relink.
  - locale0's `classic_locale` is entry 17,719 in the original and 18 in the relink, so it registers its destructor
    early: destroyed late at exit, where the original destroys it early.
  - The relink also runs 13 libcpmt initialisers the original lacks (A/note on the table item): cout x4, cin x4,
    xlock's `initlocks`, wcerr x3, iosptrs' `initlocks`. libcpmt puts them in `.CRT$XCC`, ahead of every game
    initialiser. Something in the relink pulls cout.obj and cin.obj; the original linked neither.
  - docs/link.md's hazard line ("wclog, iosptrs, locale0 run together after the first two game initialisers") does
    not describe this snapshot.
  - *Link rule*: drop the libraries' `.CRT$XCC` registrations and place the original's three at their slots in
    code.obj's table, as the objects' registrations already are. Find what references `std::cout`/`std::cin`.
- **One pre-terminator more**: `__rmtmp` (rmtmp.obj) in `__xp`, which the original does not have.
- **TLS template** 106,560 bytes against 708 (debt), and the `.tls` section; the split above is what that size hides.
- **DLL load order** (16 of 17 import descriptors). The relink's descriptors start ADVAPI32, KERNEL32, ole32, USER32;
  the original's start COMCTL32, d3d9, XINPUT1_3, KERNEL32. The loader loads and initialises imported DLLs in
  descriptor order (dependencies first), so steam_api, binkw32, d3dx9_38 and libvorbisfile start in another order.
  *Link rule*: give link.exe the import libraries in the original's order.
- **IAT slot order inside a DLL** (198) and layout-derived header fields (5): no code depends on them.

### B: content (81, all note)

The 17 resources carry the same bytes, but their data entries' codepage is 0 against 1252 (the resource compiler's
default; Windows ignores the field). 51 import hints differ (the generated import libraries' guesses; a loader
speed-up). Time stamp and checksum are a new link's. The original has no Rich header (the tools record between the
DOS stub and the PE header); the relink's lists 12 rows, VC9 SP1 and RTM compilers among them.

### D: missing (10)

**9 imports** (debt): kernel32 `CreateFileW` and `GlobalMemoryStatus`; user32 `SetWindowsHookExA`,
`UnhookWindowsHookEx`, `CallNextHookEx`, `EnumChildWindows`, `GetWindowTextA`, `GetClassNameA`; wsock32 `#12`.
Every caller in the original is a function the relink does not place: `AbstractHeapDump::LogFreeBlockStats`,
`CbtHookProc`, `FindFirstNonCancelButton` and their hook installers, `SocketDA2F::SetNonBlocking`, and two libcmt
routines that open files by wide name. The spec and docs/link.md say 8 (272 imported, `GetFullPathNameW` added).
This snapshot imports 271, 9 missing and none added. *Worked example*: `USER32.dll!SetWindowsHookExA` (slot
0x00fdf2d8), called only by `?FUN_00c3c250@@YAXXZ`, not placed. *Rule*: none while the callers stay unreached; a
placed caller would make it a stop. **The DEBUG directory** (note): the original's CodeView record names its PDB;
nothing reads it at run time.

### F: the parent is not placed (134, note)

128 FuncInfos, 3 SEH4 tables and 3 throw infos belong to functions the relink does not place (for runtime code:
libcmt/libcpmt members the relink does not link). This is W8's reach question. *Worked example*: the FuncInfo at
0x0114f918 of `?FUN_00658500@FgMatrixVT@@QBE?AU1@ABU1@@Z`.

## Acceptance (spec)

1. *The four fixed stops*: `s_TaskletManager`'s extent, hkpBvTreeStreamAgent's vftable, the vftable slots and the
   descriptor 0x01183fd0 are data layout, vftables and RTTI references from code. None is in this method's universe;
   no catch clause or catchable type names `.?AVTESWorldSpace@@`.
2. *Known debts flagged*:
   - the missing imports, D/debt: 9 measured, not 8;
   - `_fnv_unreachable`: every unwind, catch, filter and handler slot, initialiser entry and atexit destructor is
     checked for it, and none points there;
   - the 146 vftables without RTTI: not in this universe;
   - also flagged: the TLS template size and the libcpmt order (docs/link.md Hazards).
3. *Calibration*: the stage 1 gate and the comparisons above.
4. *Everything new, classed and counted*: the results above, with a link rule and a worked example per class.

## Outside the universe, and relink-only

- **Steam's leftovers**: the `.bind` section, the plain image's header entry point and the SECURITY directory, which
  points past the end of the file (a stripped signature).
- **379 relink FuncInfos with no original counterpart**: 362 in code with no original address (decomp-only or
  unlisted compiles), 17 in runtime members. Their EH is unverified, like the code.
- **18 relink FuncInfos serve two or more original functions** (55 FuncInfos in all; for example
  `SettingRegistry`'s 0x00405120 and `FileObject`'s 0x00aff490): the functions are placed apart, but `/OPT:ICF`
  folded their identical stubs and funclets. That is harmless, since each table compares OK against each original's.
- **Not checked here**: the TLS variables no listed code touches. The code islands' TLS accesses are followed by
  register (the island's bytes are the image's).
- **Follow-up, not this worker's file**: `tools/check_inittab.py` imports `MapSymbols` from `launch_probe`, which is
  `Symbols` now, so the checker cannot run as written.
