# Static check W7 "pe": the executable's structure, the exception tables, the start-up order

(Worker W7 of the eight checks in `docs/image_diff/spec.md`, 2026-11-03. Snapshot: `tools/link.py` at cbecb92, relink
SHA-256 `b25039b4...c16f339`, image `826949ea...b486e672`, both checked against `SNAPSHOT.txt` on every run.)

```
python tools/image_diff/pe.py --stage 1     # the gate: both files' directories parsed, counts side by side
python tools/image_diff/pe.py               # the comparison -> tools/out/image_diff_pe.json (gitignored), about 30 s
<venv>/Scripts/python tools/image_diff/pe_crosscheck.py   # optional: pefile and capstone re-read the same things
```

`pe.py` needs only Python 3.8 and the repo's `tools/pe_info.py`, `tools/x86_len.py` and `tools/launch_probe.py`
(its `Symbols` class; the probe is never run). The cross-check needs **pefile 2024.8.26** and **capstone 5.0.7**, in
a virtual environment of the same Python 3.8.2, outside the repository:

```
python -m venv <dir>
<dir>/Scripts/python -m pip install pefile==2024.8.26 capstone==5.0.7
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

Every comparison goes through T, the translation between the two address spaces. Its base is `launch_probe.Symbols`:
the snapshot map, `tools_out/link_globals_map.json` and the recipe. Listed functions and globals.obj's islands keep
the original's layout, so an offset inside one is the same offset. This method extends T four ways, each recorded as
proof, never as an assumption:

1. **code.obj's islands** (`tools_out/code_islands.json`), each laid out as the original's.
2. **IAT slots by (DLL, function).**
3. **Runtime code walked in lockstep.** From both entry points (the relink's header entry and the original's real
   one, 0x00ecc4db; the plain image's header points at the Steam stub in `.bind`), each function is compared
   instruction by instruction. Lengths and bytes must match outside relocated fields and branch displacements.
   Every call out of it is followed into the next pair while the relink's target is libcmt/libcpmt code. Data the
   runtime names and T does not know pairs only when it is one-to-one. Since milestone 3's stage 3b2 a relocated
   dword inside the code extends a function's reach only when it points into `.text`: the IAT then stands right after
   `.text` at its original address in both images, and a call through a slot there had read as a branch past the
   function's `ret` (`compare_code`, one classification; the stage 3b1 snapshot's counts are unchanged by it).
4. **Runtime functions proven on demand** (`prove_runtime`): the same walk from any pair met later. It is committed
   only if every function it reaches compares equal and every data pair stays one-to-one. Equal bytes alone prove
   little for a thunk: `mov ecx, offset obj; jmp dtor` has the same bytes for every object. Candidate comparisons
   roll T back.

**Comparing code** (`compare_code`, `judge_code`): instruction by instruction (`tools/x86_len.py`), every relocated
dword and branch target judged through T. Where T cannot say, the tool looks at what both values point at
(`refine_pair`):
- the same code (an `/OPT:ICF` fold, the library's copy of a function);
- two functions that do nothing;
- ThrowInfos of the same types;
- the same string;
- the runtime's own variable, with a **liveness test**: if T places a storage of its own at the original address
  and anything in the relink points at it, the one variable is two live storages (C). If nothing points at it, that
  copy is dead and the runtime's own is the variable.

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

**Within the method:**
- the start-up walk: 131 of 131 runtime functions equal through T;
- the `__xc` bounds: as findings section 11;
- the EH tables of the 4,218 placed functions with a FuncInfo: every stub, FuncInfo and unwind map compare equal;
- 11,916 of 11,935 unwind funclets, 193 of 193 catch blocks and 103 of 103 SEH4 filters and handlers are the same
  code through T;
- 4,980 of 4,981 atexit destructors and 17,735 of 17,738 initialiser entries in the original's order;
- the TLS index, the empty TLS callback list, the security cookie's initial value, the subsystem, image base, DLL
  characteristics, alignments, stack and heap: equal.

**Against two independent readers** (`pe_crosscheck.py`):
- pefile and pe.py agree on everything stage 1 rests on, in both files: entry point, sections, the 16 directories,
  every import with its hint and IAT slot (280 and 271), the TLS directory, the 17 resource leaves, every base
  relocation site (351,931 and 346,581), the absent load config, the debug entries;
- capstone re-decodes all 1,998 TLS accesses (below): in both images the operand's displacement or immediate is the
  TLS offset pe.py read;
- capstone and `tools/x86_len.py` agree on the length of all 7,589 instructions of the 131 start-up functions.

## Results

48,698 items (one per original address), 47,886 OK.

| | A | B | C | D | F | OK |
|---|---:|---:|---:|---:|---:|---:|
| items | 234 | 335 | 98 | 11 | 134 | 47,886 |
| of them severity stop | 0 | 0 | **54** | **1** | 0 | |
| debt (known: docs/link.md The debt; the spec's 8 imports) | 1 | 0 | 0 | 9 | 0 | |

| group | items | not OK |
|---|---:|---|
| PE headers, Rich header | 38 | A/note 5 (layout fields), B/note 3 (time stamp, checksum, Rich header) |
| section table | 7 | A/note 7 |
| data directories | 15 | A/debt 1 (IAT), A/note 2, D/note 1 (DEBUG) |
| IAT slots | 280 | D/debt 9 (missing), A/note 198 (slot order), B/note 51 (hints) |
| import descriptors | 17 | A/note 16 (DLL load order) |
| resources | 17 | B/note 17 (codepage field only; every resource's bytes equal) |
| TLS | 34 | **C/stop 20** (split), **D/stop 1** (past the template's end), A/note 1 (template size) |
| start-up code | 131 | none |
| initialiser entries / tables | 17,738 / 4 | C/note 1 (wflog), A/note 2 (libcpmt order), A/note 2 (extra entries) |
| atexit destructors | 4,981 | C/note 1 |
| EH FuncInfos | 4,346 | B/note 254 (a second compile carries its own record), F/note 128 (pruned) |
| EH stubs, unwind maps, try maps | 4,218 / 4,218 / 131 | none |
| EH unwind funclets / catch blocks | 11,935 / 193 | **C/stop 1**, C/note 18 |
| EH catch clauses | 164 | **C/stop 29** (SpeedTree) |
| SEH4 scope tables / funclets | 73 / 103 | F/note 3 (pruned) |
| throw infos, catchable types, their functions | 19 / 9 / 17 | **C/stop 3**, C/note 18, B/note 10, F/note 3 |
| type descriptors (catch and throw) | 9 | **C/stop 1**, C/note 6 |

### C and D: per-thread variables split (20 C, 1 D; stop)

A TLS access in VC9 code is `mov eax, [__tls_index]; mov ecx, fs:[2Ch]; mov edx, [ecx + eax*4]; ...
[edx + offset]`. The offset is a SECREL fixup: a plain number in the linked code, never a base relocation. In a
placed listed function it is therefore exactly where the two images' bytes differ. The tool decodes the ModRM
(`disp32_field`), or takes the immediate (`add eax, offset var`), to read it.

Coverage: all 844 functions that load `fs:[2Ch]`, code.obj islands included (whose untouched offsets it follows by
register). That gives 1,998 accesses to 30 original offsets.
- 21 of the 30 per-thread variables are 2 to 104 storages in the relink's template, so code in different units
  reads and writes different variables where the original's read one.
- **One has no storage at all**: `?FUN_005aa350@ClsX@fnv_005aa350@@QAEXXZ` (tesscript.cpp) reaches the original's
  0x288 at relink offset 0x1b488. That is past the template's end (0x1a040), so it reads and writes the heap after
  every thread's TLS block (D).
- link.json's own counters agree: "TLS bound by name" 1,980 (each object's field reaches that object's own copy of
  the decomp's TLS block, the mechanism of the split) and "rebound (image, TLS)" 22.

**W1 against W7.** W1 (reloc) counts 1,994 fields and 32 offsets. Its two extra, "0x0 → 0x1e" and "0x2 → 0x1b4", are
the fields at 0x8 → 0x1e08 (`ResetTlsBufferIfListMatches`, extradatalist.cpp) and 0x288 → 0x1b488 (`FUN_005aa350`),
read one byte late. Both are `mov dword [eax + disp32], 0` whose displacement's low byte is the same in both images
(0x08, 0x88), so the first differing byte is the field's second byte. Decoding the ModRM puts the field exactly, and
capstone confirms all 1,998. There are 30 offsets; the 0x288 case past the end is in both methods.

*Worked example*: offset 0x2b4, by its names (`allocationContext`, `gShaderAllocationContext`, `DAT_tls_memctx`) a
per-thread allocation context, nonzero initially. It has 1,470 accesses in 52 storages, and 45 of them start with
other initial bytes than the original's.
- `GetTlsField` (effectitem.cpp) reads `[edx + 0x2b4]` in the original and `+0x2cd8` in the relink;
- `RenderTile` (tile_ob1_variant.cpp) writes 13 to `+0x2b4`, in the relink to `+0x1538c`;
- `S3e40_Shader` reads `+0xdc84`.

The 52 storages ("units" are those whose code reaches that copy; "initial" compares its first bytes with the
original's):

| relink offset | name | uses | units | among them | initial |
|---|---|---:|---:|---|---|
| +0x2cd8 | `_tls_state` | 832 | 61 | bsaudio, bsaudiomanager_ob1_variant, memorymanager ... | the original's |
| +0x1538c | `_tlsCD+0x2b4` | 291 | 41 | bsaudio, bsaudiomanager_ob1_variant, memorymanager ... | other |
| +0xdc84 | `FUN_tlsData@fnv_005d4480+0x44` | 116 | 11 | missileprojectile_o2_variant, globalfunc_o2_variant, bstreenode_o2_variant ... | other |
| +0x14b60 | `g_tlsBlock@fnv_00c9bef0+0x2b0` | 25 | 3 | blk_00c80000_o2, blk_00ca0000_o2, blk_00cc0000_o2 | other |
| +0x3464 | `g_tlsData+0x2b4` | 17 | 2 | imagespacemanager, shadowscenenode | other |
| +0x18a24 | `DAT_tls (S_00cc4b90_Tls)+0x2b4` | 16 | 2 | blk_00cc0000_o2, blk_00cc0000_o2_rtm_variant | other |
| +0x18f94 | `g_taskTls+0x2b4` | 14 | 1 | blk_00cc0000_o2 | other |
| +0x12aa8 | `g_tls_2b4` | 8 | 1 | blk_00b80000_o2 | the original's |
| +0x10564 | `threadData (AudioTlsState)+0x2b4` | 8 | 2 | hkpworld, hkpworldcallbackutil | other |
| +0x844 | `g_audioThreadMode` | 7 | 2 | bsaudio, blk_00c60000_o2 | the original's |
| +0x106c | `g_tlsBlock+0x2b4` | 6 | 2 | bhkcollisionobject_h_unit_o2_variant, bsshaderaccumulator | other |
| +0x14324 | `hkThreadModeSlots+0x2b4` | 6 | 1 | blk_00c60000_o2 | other |
| +0x132d4 | `mapTls+0x2b4` | 4 | 1 | blk_00c40000_od_ob1_variant | other |
| +0x1081c | `g_tls676+0x2b4` | 4 | 1 | hkpworld | other |
| +0x14328 | `g_tlsMemContext_00c67850` | 4 | 1 | blk_00c60000_o2 | the original's |
| +0x11b24 | `DAT_tls (S_00c6aca0_Tls)+0x2b4` | 4 | 1 | hkpworldoperationutil | other |
| +0x16154 | `fnvThreadMemoryBase@fnv_00cbf2f0+0x2b4` | 4 | 1 | blk_00ca0000_o2 | other |
| +0xf7cc | `DAT_tls (S_00cf10f0_Tls)+0x2b4` | 4 | 1 | hkswepttransformutil | other |
| +0x2b4 | `g_tls_00ad7740+0x2ac` | 4 | 1 | code.obj island 0x00ad7020 (the original's offset, untouched) | other |
| +0xdb4 | `threadDataD9+0x2b4` | 3 | 1 | debugtext_ob1_variant | other |
| +0x2bc | `g_tls_00ad7740+0x2b4` | 3 | 1 | bsaudio | other |
| +0x574 | `g_tls_00ad7740@fnv_00ad7fa0+0x2b4` | 3 | 1 | bsaudio | other |
| +0x82c | `g_tlsData@fnv_00ad8100+0x2b4` | 3 | 1 | bsaudio | other |
| +0x1358c | `g_allocationTLS+0x2b4` | 3 | 1 | blk_00c40000_od_ob1_variant | other |
| +0xf4fc | `g_tlsData@fnv_00c68050+0x2b4` | 3 | 1 | nistream | other |
| +0xfd3c | `tls_9bf0+0x2b4` | 3 | 1 | hkreferencedobject | other |
| +0x150d4 | `g_tlsBlock@fnv_00c8be30+0x2b4` | 3 | 1 | blk_00c80000_o2 | other |
| +0x4c6c | `g_tlsBlock@fnv_00c8c4d0+0x2b4` | 3 | 1 | bstreenode_o2_variant | other |
| +0x14e1c | `g_tlsBlock@fnv_00c9b1a0+0x2b4` | 3 | 1 | blk_00c80000_o2 | other |
| +0xc5a0 | `tlsMode` | 3 | 1 | tesobjectrefr_o2_variant | the original's |
| +0xc59c | `g_tls (TLSBlock)+0x2b4` | 3 | 1 | tesobjectrefr_o2_variant | other |
| +0x16984 | `g_tlsBlock@fnv_00ca9da0+0x2b4` | 3 | 1 | blk_00ca0000_o2 | other |
| +0x16414 | `g_tlsBlock@fnv_00ca9f40+0x2b4` | 3 | 1 | blk_00ca0000_o2 | other |
| +0x102ac | `g_tlsBlock (TlsBlk_caa4a0)+0x2b4` | 3 | 1 | hkpworld | other |
| +0x46fc | `DAT_tls (S_00caaf40_Tls)+0x2b4` | 3 | 1 | bstreenode_o2_variant | other |
| +0x418c | `g_tlsBlock@fnv_00cab000+0x2b4` | 3 | 1 | bstreenode_o2_variant | other |
| +0x49b4 | `DAT_tls@fnv_00cab8c0+0x2b4` | 3 | 1 | bstreenode_o2_variant | other |
| +0x166cc | `g_CAC410_TLSState+0x2b4` | 3 | 1 | blk_00ca0000_o2 | other |
| +0x4444 | `g_tlsBlock@fnv_00cb76a0+0x2b4` | 3 | 1 | bstreenode_o2_variant | other |
| +0x3c1c | `g_tlsBlock@fnv_00cb7b80+0x2b4` | 3 | 1 | bstreenode_o2_variant | other |
| +0x3ed4 | `g_tlsBlock@fnv_00cb8330+0x2b4` | 3 | 1 | bstreenode_o2_variant | other |
| +0x18a4 | `g_tls_cbde40+0x2b4` | 3 | 1 | missileprojectile_o2_variant | other |
| +0x181fc | `g_tlsBlock@fnv_00cc3630+0x2b4` | 3 | 1 | blk_00cc0000_o2 | other |
| +0x17c8c | `g_tlsBlock@fnv_00cc3e50+0x2b4` | 3 | 1 | blk_00cc0000_o2 | other |
| +0x184b4 | `g_tlsBlock@fnv_00cc5c70+0x2b4` | 3 | 1 | blk_00cc0000_o2 | other |
| +0x18cdc | `g_tls_cc6310@fnv_00cc6310+0x2b4` | 3 | 1 | blk_00cc0000_o2 | other |
| +0x179d4 | `DAT_tls@fnv_00ccacf0+0x2b4` | 3 | 1 | blk_00cc0000_o2 | other |
| +0x1876c | `g_tlsBlock@fnv_00ccb4e0+0x2b4` | 3 | 1 | blk_00cc0000_o2 | other |
| +0x17f44 | `DAT_tls@fnv_00ccd610+0x2b4` | 3 | 1 | blk_00cc0000_o2 | other |
| +0x18f9c | `currentAllocationContext` | 3 | 1 | blk_00cc0000_o2 | the original's |
| +0x12aac | `g_tls_2b4+0x4` | 2 | 1 | blk_00b80000_o2 | the original's |
| +0x2cd4 | `tlsVar@fnv_00404f30+0x2b4` | 1 | 1 | effectitem | other |

Offset 0x268, a debug flag of 1 byte, is 104 storages. `tools/out/image_diff_pe.json` (`extra.tls`) lists every
offset's storages the same way.

**Launch 62, a hypothesis (unproven).** The one crash seen without a debugger came while walking in Goodsprings. It
fits a split per-thread state:
- the allocation context is set and read on the rendering and audio paths a walk drives (`RenderTile`, the shader
  and audio units above), by units that reach different copies;
- most copies start at zero, not at the original's value;
- whether a thread sees the value another unit set depends on which units ran on it.

Nothing here shows the crash's address, so it stays a hypothesis.

*Link rule* (the first one W1 and W7 agree on): one storage per original TLS offset. The template is the original's
708 bytes with its initial values (a globals.obj `.tls` island), and every SECREL field of verified code is bound by
its original offset, as `--step bindings` binds every other field.

### C: SpeedTree catches another class (29 catch clauses, 1 descriptor, 3 throw items; stop)

In 29 functions of `src/speedtree/speedtreert_ob1_variant.cpp` the original's catch clause names
`.?AVexception@std@@` (descriptor 0x01185d14). The relink's names a class the decomp invented. `catch` matches by
address, then by name, so it matches none of the original's types. The last column is what each function can see
thrown: throw sites its direct calls reach, 4 deep (calls through pointers and vftables are not followed). Every one
reaches standard exceptions: `length_error` and `out_of_range` from libcpmt's `_Xlength_error`/`_Xout_of_range`
(0x00ec30b0, 0x00ec30e8) at least. The original catches all of them as `std::exception`; the relink catches none.

| function | the relink catches | can see thrown (all `std::` but IdvFileError, SpeedTree's own) |
|---|---|---|
| `??0FUN_00b02ef0@@QAE@XZ` | `.?AUExcQ@@` | bad_alloc, length_error, logic_error, out_of_range |
| `??0FUN_00b036d0@@QAE@PAU0@@Z` | `.?AUIdvException@@` | bad_alloc, length_error, out_of_range |
| `?FUN_00b044a0@SpdCompQ@...` | `.?AVexception@std@fnv_00b044a0@@` | IdvFileError, bad_alloc, length_error, logic_error, out_of_range, runtime_error |
| `?FUN_00b05210@SpeedTreeRTB05210@...` | `.?AVexception@std@fnv_00b05210@@` | length_error, out_of_range |
| `?FUN_00b05420@SpdLoadQ@...` | `.?AVexception@std@fnv_00b05420@@` | IdvFileError, bad_alloc, exception, length_error, out_of_range |
| `?FUN_00b059e0@Tree59@...` | `.?AUExc59@fnv_00b059e0@@` | IdvFileError, bad_alloc, length_error, out_of_range |
| `?FUN_00b06280@SpeedTreeRTB06280@...` | `.?AVexception@std@fnv_00b06280@@` | length_error, out_of_range |
| `?FUN_00b06440@SpeedTreeRTB06440@...` | `.?AVexception@std@fnv_00b06440@@` | length_error, out_of_range |
| `?FUN_00b06660@SpeedTreeRTB06660@...` | `.?AVexception@std@fnv_00b06660@@` | length_error, out_of_range |
| `?FUN_00b06810@SpeedTreeRTB06810@...` | `.?AVexception@std@fnv_00b06810@@` | length_error, out_of_range |
| `?FUN_00b069c0@SpeedTreeRTB069C0@...` | `.?AVexception@std@fnv_00b069c0@@` | length_error, out_of_range |
| `?FUN_00b06c10@SpdTreeQ@...` | `.?AUCIdvException@fnv_00b06c10@@` | length_error, out_of_range |
| `?FUN_00b07060@fnv_00b07060@@YAXM@Z` | `.?AVExceptionB07@fnv_00b07060@@` | length_error, out_of_range |
| `?FUN_00b071f0@SpeedTreeRTB071F0@...` | `.?AVexception@std@fnv_00b071f0@@` | length_error, out_of_range |
| `?FUN_00b07510@SpeedTreeRTB07510@...` | `.?AVexception@std@fnv_00b07510@@` | length_error, out_of_range |
| `?FUN_00b076e0@SpeedTreeRTB076E0@...` | `.?AVexception@std@fnv_00b076e0@@` | length_error, out_of_range |
| `?FUN_00b07900@SpeedTreeRTB07900@...` | `.?AVexception@std@fnv_00b07900@@` | length_error, out_of_range |
| `?FUN_00b07b00@SpdTreeQ@...` | `.?AUCIdvException@fnv_00b07b00@@` | length_error, out_of_range |
| `?FUN_00b07db0@fnv_00b07db0@@YAXG@Z` | `.?AVExceptionB07@fnv_00b07db0@@` | length_error, out_of_range |
| `?FUN_00b08050@SpeedTreeRTB08050@...` | `.?AVexception@std@fnv_00b08050@@` | length_error, out_of_range |
| `?FUN_00b08200@SpdTreeQ@...` | `.?AUCIdvException@fnv_00b08200@@` | length_error, out_of_range |
| `?FUN_00b088d0@CSpeedTreeRTB08@...` | `.?AVExceptionB07@fnv_00b088d0@@` | length_error, out_of_range |
| `?FUN_00b08af0@SpeedTreeRTB08AF0@...` | `.?AVexception@std@fnv_00b08af0@@` | length_error, out_of_range |
| `?FUN_00b08cc0@CSpeedTreeRT@st@...` | `.?AVexception@std@fnv_00b08cc0@@` | length_error, out_of_range |
| `?FUN_00b08ec0@fnv_00b08ec0@@YAXH@Z` | `.?AVexception@std@fnv_00b08ec0@@` (and `const`) | length_error, out_of_range |
| `?FUN_00b0a7a0@SpeedTreeRTB0A7A0@...` | `.?AVexception@std@fnv_00b0a7a0@@` | length_error, out_of_range |
| `?FUN_00b0ab20@SpeedTreeImpl@...` | `.?AVexception@std@fnv_00b0ab20@@` (and `const`) | length_error, out_of_range |
| `?FUN_00b0cb10@SpdTreeQ@...` | `.?AUCIdvException@fnv_00b0cb10@@` | length_error, out_of_range |
| `?FUN_00b0d040@CSpeedTreeRTD04@...` | `.?AVExceptionB07@fnv_00b0d040@@` | length_error, out_of_range |

The throw in `SpdLoadQ` (ThrowInfo 0x0116f904, its CatchableTypeArray 0x0116f9a4 and CatchableType 0x01140d08) throws
`.?AVexception@std@fnv_00b05420@@` as the original's `std::exception`. Its own catch matches it (the same decomp
name), but no `catch (std::exception&)` elsewhere does.

These are error paths: a string or vector past its maximum size, an allocation failing, a bad tree file. In the
original they end in SpeedTree's handler; in the relink they pass it, probably to `terminate`.

*Rule candidates* (neither applied): (1) a descriptor whose class name is a decomp copy of a standard class (a
`std` namespace nested in an `fnv_` one) binds to the original's standard descriptor, as `redirect_descriptors` does
by address, extended to the `pType` of verified EH tables and throw infos; (2) a source patch in that unit naming
`std::exception` (byte-preserving: a catch type changes no matched byte).

### C: the original's wide-stderr filebuf (1 initialiser entry; note)

The original's C++ initialiser at slot 3 (0x00fc78de, libcpmt code the recipe does not list) constructs a `wfilebuf`
over stderr at 0x0126fbc0. docs/link.md calls it wclog's (`wflog`); the code alone cannot tell, since wcerr.cpp's
`wferr` is the same construction. The listed game initialiser `??__Eg_0126fc10@@YAXXZ` builds a wide stream at
0x0126fc10 on it (`g_0126fc10_arg0`).

- **Owner in the relink**: 0x0126fbc0 is globals.obj's `?g_0126fc10_arg0@@3QBDB`, 80 bytes in a zero-filled `.bss`
  island (0x01201b40..0x0126fc50). libcpmt's wclog object is not in the map at all, only iosptrs.obj's `_Ptr_wclog`.
- **Why**: the game's initialiser calls `basic_ostream<wchar_t>`'s constructor. That is an inline COMDAT that
  wclog.obj, wcerr.obj and the other wide-stream members all define, and the relink takes it from wcerr.obj. So
  wcerr.obj is linked and wclog.obj, with its initialiser, is not. wcerr's `??__Ewferr` (relink entry 11) runs the
  same instructions over libcpmt's own object (0x01154258). Nothing constructs globals.obj's stub, yet the game's
  stream points at it.
- **Users in the original**: the storage and the stream on it are used only by their own initialisers
  (0x00fc78de, `??__Eg_0126fc10`), their atexit destructors and libcpmt's own code. No game code writes to the
  stream, so severity note.

*Rule candidate*: a library data symbol with a dynamic initialiser is never replaced by an image stub. The library
member the original linked is linked, its storage placed at the original address.

### C: a funclet calls a decomp-only function (1 funclet; stop)

The unwind funclet of `??1FUN_009fabb0` calls `??1SixIntegerRecord@fnv_009fabb0@@QAE@XZ` (blk_009e0000_o2.obj, no
original address). The original's calls the listed `?FUN_0044fb00@FUN_0044fb00_Shim@@QAEXXZ`. By inspection both do
`DeleteCriticalSection(this)` (the same import), compiled /O2 against the original's /Od, so the tool cannot prove it
and keeps it a stop. This is docs/link.md's "code reached only by name": the funclet's unit lists no `eh_tails`, so
the call was bound by name. *Rule*: bind funclet relocations by the original's target once the parent's FuncInfo is
paired, as for listed EH tails.

### C: the runtime library's own implementation of a `std::` function (43 items; note)

- In 16 unwind funclets the relink calls libcpmt's `std::basic_string<char>::~basic_string` where the original calls
  the game's instantiation (0x0044a540).
- 2 funclets call libcpmt's `facet` destructor.
- 1 atexit destructor jumps to libcpmt's `locale::~locale` (`classic_locale`).
- 18 throw-info items and 6 descriptors: the throws of `length_error`, `logic_error`, `bad_alloc`, `runtime_error`,
  `out_of_range`, `bad_cast` and `bad_exception` use libcpmt's/libcmt's ThrowInfo. Their descriptors have the same
  class names at another storage, so `catch` still matches by name. Their copy constructors and destructors are
  libcpmt's (the 10 B/note items).

These are equivalent by name and source, not proven by bytes. *Rule*: add the missing names to code.obj's thunks
(today 14, `basic_string`'s `_Tidy`, `append`, `assign` and constructors among them, but not its destructor), so
every caller reaches the game's instantiation.

### A: order or size (234; 1 debt)

**The C++ initialisers.** The 17,725 game initialisers run in the original's order. The rest are libcpmt's: 3 in the
original, 16 in the relink (17,741 − 17,728 = 13).

| | original (entry of 17,728, slot) | relink (entry of 17,741) |
|---|---|---|
| the wide-stderr filebuf (`wflog`) | 3 (slot 3) | none over its storage (above); wcerr's `wferr` at 11 |
| iosptrs `init_atexit` | 7 (slot 7) | 15 |
| locale0 `classic_locale` | 17,719 (slot 51,133) | 18 |
| cout x4, cin x4, xlock `initlocks`, wcerr `initlocks`/`wcerr`/`init_wcerr`, iosptrs `initlocks` | none | 1-10, 12-14 (13 entries) |

libcpmt puts its members' initialisers in `.CRT$XCC`, ahead of every game initialiser. `classic_locale` runs 18th in
the relink, after the first two game entries (`.CRT$XCT`), in `.CRT$XCU`.

What pulls each member in (references from outside the runtime):
- **cout.obj**: `FUN_00ad4fd0` (blk_00ac0000_od_ob1_variant) uses `codecvt<char>::id` and its `_Facetptr`, which
  libcpmt defines there; `BGSTerminal::InitItem` calls `_Init_cout`'s constructor.
- **xlock.obj**: `_Lockit` calls from blk_00ac0000 code, and the game initialisers `??__Eg_0126fb90`,
  `??__Eg_0126fc49` and `??__Eg_0126fc94` construct `_Init_locks` objects (the decomp's `GlobalObjectO2_00ec3289`).
- **wcerr.obj**: `basic_ostream<wchar_t>`'s constructor (above).
- **locale0.obj**: `locale::id::_Id_cnt`, `_Getgloballocale`, `_Locinfo`, `facet_Register`, placement delete.
- **cin.obj, iosptrs.obj**: no reference from outside the runtime; libcpmt's own members pull them in.

The order is class A (the spec's class for order), severity note. No libcpmt initialiser now runs before game
state it reads: the relink's run first and touch only their own objects. `classic_locale` registers its destructor
earlier, so it is destroyed later at exit. A pre-terminator more, `__rmtmp` (rmtmp.obj), is in `__xp`.

**TLS template**: 106,560 bytes against 708 (note). It comes from 37 objects: tesconditionfunctions.obj 26,264 bytes,
blk_00cc0000_o2 10,492, tesscriptfunctions 8,080, bstreenode_o2_variant 7,656, blk_00ca0000_o2 6,272, hkpworld 6,264,
and 31 more (`extra.tls`). The index variable is libcmt's `__tls_index` (0x0115346c), which stands for the original's
0x0126fd98. Windows allocates each thread a block of the template's size and copies the template into it, so every
thread pays 104 KB where the original's pays 708 bytes. That is small next to a thread's stack; the split above is
what matters.

**DLL load order** (16 of 17 import descriptors). The relink's start ADVAPI32, KERNEL32, ole32, USER32; the
original's start COMCTL32, d3d9, XINPUT1_3, KERNEL32. The loader loads and initialises imported DLLs in descriptor
order (dependencies first), so steam_api, binkw32, d3dx9_38 and libvorbisfile start in another order. *Rule*: give
link.exe the import libraries in the original's order. The IAT slot order inside a DLL (198) and the layout-derived
header fields and section sizes need nothing.

### B: content (335, all note)

**254 FuncInfos have a duplicate.** The relink places 4,560 FuncInfos for the original's 4,346:
- 4,181 are the counterpart of an original one. 18 of these serve two or more originals (55 in all): their
  functions are placed apart, and `/OPT:ICF` folded identical stubs and funclets. That is harmless, since each
  compares OK against each original.
- 17 belong to runtime members.
- 289 belong to a second compile of a function the original has (285 with the same EH shape). These are duplicate
  records for 254 original functions: a decomp-only twin reached by name next to the copy T places, for example
  `?InitializeCameraPaths@CameraPathManager@@QAEXXZ` in bgscamerapathmanager.obj for 0x0058b850. Layout debt for
  milestone 3.
- 73 belong to decomp-only code.

Also:
- The 17 resources carry the same bytes, but their data entries' codepage is 0 against 1252 (the resource
  compiler's default; Windows ignores the field).
- 51 import hints differ (the generated import libraries' guesses).
- Time stamp and checksum are a new link's.
- The original has no Rich header; the relink's lists 12 tool rows, VC9 SP1 and RTM compilers among them.
- 10 functions thrown objects name are libcpmt's (above).

**Try blocks and catch clauses, accounted.** Of the 26 try blocks and 26 catch clauses the relink has fewer (190
against 164, 219 against 193), all 26 and 26 belong to the 128 functions the relink does not place (pruned), and
none to anything else. No try block or catch clause the original has is missing from a function both have.

The rest balances. The original's other 164 and 193 are in the 4,218 placed functions. The relink's 164 and 193 are
162 and 191 in their counterparts (two originals share one folded record) plus 2 and 2 in records with no
counterpart.

### D: missing (11)

**9 imports** (debt; every caller pruned):

| import | the original's callers |
|---|---|
| kernel32 `GlobalMemoryStatus` | `AbstractHeapDump::LogFreeBlockStats` (0x00aa9760) |
| kernel32 `CreateFileW` | two libcmt routines at 0x00ee5300 and 0x00ee57b4 (wide-name file open), members the relink does not link |
| user32 `SetWindowsHookExA` | `FUN_00c3c250` |
| user32 `UnhookWindowsHookEx` | `FUN_00c3c280` |
| user32 `CallNextHookEx`, `EnumChildWindows` | `CbtHookProc` (0x00c3c3a0) |
| user32 `GetWindowTextA`, `GetClassNameA` | `FindFirstNonCancelButton` (0x00c3c2b0) |
| wsock32 `#12` | `SocketDA2F::SetNonBlocking` (0x00da2fc0) |

The relink links with no unresolved name, so nothing in it calls those slots: the callers are the finding, the
slots the symptom. *Worked example*: `USER32.dll!SetWindowsHookExA` (slot 0x00fdf2d8), called only by
`?FUN_00c3c250@@YAXXZ`, pruned. *Rule*: none while the callers stay unreached; a placed caller would make it a stop.

Also: **the TLS variable at 0x288** with no storage (above, stop), and **the DEBUG directory** (note): the original's
CodeView record names its PDB; nothing reads it at run time.

### F: pruned (134, note)

128 FuncInfos, 3 SEH4 tables and 3 throw infos belong to functions the relink does not place (for runtime code:
members it does not link). This is W8's reach question. *Worked example*: the FuncInfo at 0x0114f918 of
`?FUN_00658500@FgMatrixVT@@QBE?AU1@ABU1@@Z`.

## Acceptance (spec)

1. *The four fixed stops*: `s_TaskletManager`'s extent, hkpBvTreeStreamAgent's vftable, the vftable slots and the
   descriptor 0x01183fd0 are data layout, vftables and RTTI references from code. None is in this method's universe;
   no catch clause or catchable type names `.?AVTESWorldSpace@@`.
2. *Known debts flagged*:
   - the missing imports, D/debt: 9 measured, not 8;
   - `_fnv_unreachable`: every unwind, catch, filter and handler slot, initialiser entry and atexit destructor is
     checked for it, and none points there;
   - the 146 vftables without RTTI: not in this universe.
3. *Calibration*: the gate, the comparisons and the cross-check above.
4. *Everything new, classed and counted*: above, with a rule and a worked example per class.

## Outside the universe

- **Steam's leftovers**: the `.bind` section, the plain image's header entry point and the SECURITY directory, which
  points past the end of the file (a stripped signature).
- **Relink-only EH records**: 362 FuncInfos with no original address (289 second compiles, 73 decomp-only), 17 in
  runtime members. Their EH is unverified, like the code.
- **Not checked here**: TLS variables no listed code touches.

## Corrections to docs/link.md and the spec (measured on this snapshot)

One row per place where a measured number differs.

| where | it says | measured |
|---|---|---|
| link.md, Checks of the executable, Imports | "272 functions from the original's 17 DLLs, against 280" | 271 against 280 |
| link.md, Checks of the executable, Imports | "Fifteen DLLs import exactly the original's functions" | 14: all but kernel32, user32 and wsock32 |
| link.md, Checks of the executable, Imports | "kernel32 lacks `CreateFileW` and `GlobalMemoryStatus` and adds `GetFullPathNameW`" | kernel32 lacks those two and adds nothing |
| link.md, Hazards, Imports | "272 against the original's 280 ... Imported in addition: `GetFullPathNameW`" | 271; none in addition |
| spec, Acceptance 2 | "the 8 missing imports (D)" | 9: kernel32 2, user32 6, wsock32 1, every caller pruned |
| link.md, Hazards, Initialiser order | "the three libcpmt initialisers (`wclog`, `iosptrs`, `locale0`) run together after the first two game initialisers instead of at slots 3, ~8,000 and ~17,700" | see below |
| link.md, Hazards, TLS | "the TLS template is 106,560 bytes (the original's: 709)" | 106,560 against 708; 709 is the `.tls` section's size |
| link.md, Hazards, TLS | "the binding sends every access to one of them. Harmless, but each thread copies it." | 21 of the 30 per-thread variables placed code uses are 2 to 104 storages ("TLS bound by name" 1,980 is each object's own copy); the original's 0x288 has no storage, since an access lands past the template's end |

The initialiser order, as measured:
- the original's three are at slots 3, 7 and 51,133 (entries 3, 7 and 17,719 of 17,728);
- the relink runs 16 libcpmt initialisers: 15 in `.CRT$XCC` before every game initialiser (cout x4, cin x4, xlock,
  wcerr x4, iosptrs x2) and locale0's after the first two game ones;
- wclog.obj is not linked (wcerr.obj instead), so the original's slot-3 initialiser has no counterpart.
