# W1 "reloc": the relink against the original through the two relocation tables

(Worker W1 of the eight static checks of `docs/image_diff/spec.md`. Snapshot of 2026-11-03: relink SHA-256
`b25039b4…`, linked by the code of commit `cbecb92`; original `826949ea…`.)

```
python tools/image_diff/reloc.py
  -> tools/out/image_diff_reloc.json        the spec's items (148,580; with `rule` and `offsets`), gitignored
  -> tools/out/image_diff_reloc_stats.json  every count below, the acceptance tests, the rule tables
```

It reads only the snapshot (`C:/fnv-toolchain/image_diff/snapshot/`, whose `tools_out/out_of_scope.json` is the A1.3
inventory, sha256 `1e33ebb9…`), the original image and `fnv_decomp/build/units.json`, takes 40 seconds, writes the same
bytes on every run, and writes addresses, sizes, counts and names only. Requirements: Python 3.8
(run with 3.8.2) and its standard library, no third-party package; it imports this repository's `tools/pe_info.py` (the
PE parser) and `tools/x86_len.py` (instruction lengths and rel32 fields). Nothing was installed for it. The
mechanisms below were read from the units' own objects (`C:/fnv-toolchain/obj`, unedited) with `tools/coff_lib.py`.

## The method, and why

**The source of truth.** Both executables were linked `/FIXED:NO`, so each carries a `.reloc` table: the list of every
32-bit field that holds an absolute address, which the loader would patch if the image could not load at its preferred
base. Neither image ever moves (no ASLR), so the tables are never used at run time, but they are an exact, independent
statement, made by the linker from the objects' relocations, of which dwords are addresses. This method trusts nothing
the decomp declares about what a field is: it reads that from the tables.

| | HIGHLOW entries | `.text` | `.rdata` | `.data` | padding |
|---|---:|---:|---:|---:|---:|
| original | 351,931 | 201,766 | 135,996 | 14,169 | 1,717 |
| relink | 346,581 | 196,036 | 136,727 | 13,818 | 1,585 |

Two kinds of address fields are in no `.reloc` table, and the method finds them otherwise:
- **rel32 branches** (`call`/`jmp`/`jcc` with a 32-bit displacement) are relative, so they need no base relocation.
  Every compared function is decoded with `tools/x86_len.py`; a base-relocated dword at an instruction boundary is data
  (a switch's jump table, which MSVC puts after the code), and decoding stops there.
- **TLS offsets** (`mov eax,[edx+offset]` after `mov edx,[ecx+eax*4]`, eax the TLS index): the offset is relative to
  the `.tls` section. In code that loads `__tls_index`, a 4-byte window that differs and holds an offset into both TLS
  templates is read as such a field, and the instruction says whether it reads or writes.

**The translation T** (original address → relink address) comes from the names that carry an original address,
because the map is the only statement of where the linker put things: the recipe's listed functions (`$fnv<address>`
for the 19 names two units list twice; 4,743 listed functions are in the map only under another unit's name for their
address), `globals.obj`'s islands (one anchor name translates a whole island, whose layout is the original's), the
islands no name places (355, placed by the majority of the references from placed pieces: 11 references disagree and
stay visible), `code.obj`'s items, the names every unit binds to one address, statics per object, names that carry
their address (`_fnv_data_<a>`, `FUN_<a>`, `DAT_<a>`), type descriptors by the class name they carry (RTTI identity is
the descriptor's address, then its name), and the IAT by DLL and function. T is many-to-many: `/OPT:ICF` folds several
original functions into one relink function, and one original variable can have several relink storages. **A field
matches when the original's target is among the original addresses the relink's target stands for** (T's inverse),
which says which storage a relink field reached even where two stand for one original address.

**Not an address match, but the same thing.** The link deliberately keeps 17,804 literals whose bytes are what the
original points at, and the decomp's objects keep their own copies of compiler tables. So a field that does not
translate is compared by content before it counts:
- a *literal*: both targets read-only, the same bytes over the literal's extent, no relocated byte in it. The extent is
  the operand size of the instruction that reads it (`fld dword [x]`: 4; an indexed operand `[esi+table]` reads a
  table, so no element size), else the literal's name (`__real@`, a string through its terminator, a decorated
  scalar's type), else the gap to the next name, relocation target or relocated field. Two writable storages are never
  a literal: they are two variables, whatever they hold now (a string the decomp keeps writable, with the original's
  bytes, is noted as a copy). An absolute read of other bytes is *another value*.
- a *copy*: read-only data at another storage, compared through T over the original item's extent;
- *code at another place*: code no name places (an adjustor thunk `sub ecx,0x3c; jmp f`, an unwind funclet) or another
  function with the same code (`/OPT:ICF` folds equal functions, and the two images fold differently), equal through T
  over the original piece; two empty functions (`ret`, or an empty frame and `ret`) count as equal;
- a `cmp reg, offset x`: the code compares the address itself, so only the same storage matches, or one past the end
  of the same item (a loop's bound: `cmp esi, offset s_masks+0x10`). A `mov edi, offset x` before `rep movsd` writes
  through it, so there x is an item's start and the end-of-item reading does not apply.

**What the original's data holds**, read from the relocations alone: vftables (the dwords code installs with `mov
dword ptr [mem], offset x`, plus the `??_7` names, ended by the next such store, so that two Havok classes compiled
without RTTI, adjacent in `.rdata`, stay two items; a slot the code calls directly does not end one), the RTTI records
reachable from each vftable's slot -1 (complete-object locators, hierarchies, base class arrays, base class
descriptors: 12,158), the type descriptors (3,000), the C++ exception tables found from their function-info magic
number 0x1993052x (function infos, unwind maps, try-block maps, handler arrays), strings, the IAT, the initialiser
tables. These are items with known sizes, and their bounds stop T from stretching a name over a neighbour the map does
not name (a 20-byte locator copy followed by padding must not stand for the next locator).

**Placement by references.** An item no name places is placed where the relink's own references to it point (the
fields already compared vote for a start, data staying data and code code), in passes, since an unwind map is reached
only from its function info and the function info only from the EH handler stub: 4,662 items, mostly EH tables.

## Stage 1, the gate: every listed function, field by field

| | count |
|---|---:|
| listed addresses | 68,657 |
| placed in the relink (by their own symbol 61,062, under another name for the address 4,743) | 65,805 |
| not placed (link.md: 2,881 not reached; see the corrections) | 2,852 |
| **identical through T** | **64,968** |
| with a difference | 837 |
| with a jump table after the code / undecodable from an offset on | 769 / 1 |

| fields | count |
|---|---:|
| rel32 translated / inside the function | 288,362 / 49,913 |
| address translated | 179,355 |
| literal equal (both read-only / relink copy writable / original writable) | 4,311 / 18 / 7 |
| one past the end of the item before (`cmp` against a loop's bound) | 3 |
| TLS offsets | 1,994 |
| **bytes that differ outside address fields** | **0** |
| **an address in one image, a number in the other** | **0** (the link's 88 added relocations and 10 restored numbers all check) |
| not matching: another type descriptor 8, another writable storage 5, another value 3, copies 8 | 24 |

The calibration the spec asks for: **0 differences outside address fields** over all placed listed functions, and
every address field that does not match is a finding, each checked from the bytes. The same comparison over
`code.obj`'s 1,993 islands and the 2,205 EH pieces a name places (handler stubs, funclets): **all identical through T**.
The runtime library sections are not compared: T has no names for the runtime's own data, so they would measure T,
not the relink.

## Stage 2: the original's address fields in data

150,165 original data fields in 30,222 items. Placed: 19,377 by a `globals.obj` island, 685 by a name, 4,662 by
references; not placed 5,498 (EH tables of code no name places, RTTI records of classes the relink does not place).
Fields: 113,424 translated, 2,494 literal equal, 4,791 code at another place equal through T. Every other address the
original's relocations point at in data (statics, strings, constants): 44,962 targets, each reached at one storage.
**Identity**: of 100,148 original targets the translated fields reach, 406 are reached at two or more relink storages
(358 code: a function placed twice; 41 read-only data; 7 writable).

**The initialiser tables**, as ordered sequences: 17,725 of the original's 17,728 C++ initialisers translate in the
original order; `iosptrs` and `locale0` (libcpmt) run at slots 13 and 17 where the original has 6 and 17,718; `wclog`
is not matched (the relink runs 14 entries T cannot name, the runtime's among them). C initialisers 8/8 (`xmbtowc` by
library member), pre-terminators 2 of 3. **TLS callbacks**: none in either image. **IAT**: 271 of 280 slots.

## Acceptance (the spec's tests, as this method measures them)

1. *The four fixed stops* (3 of 4 OK as the spec states them):
   - `s_TaskletManager` 0x011f8270: **OK at 2,168 = 0x878 bytes**; its 2 code references reach one storage (0x0118a690)
     in an island that covers all of it. (`.bss` has no address fields: the size is the globals map's, not the
     relocations'.)
   - hkpBvTreeStreamAgent's vftable 0x010ce838: **run 14 in both** (the `globals.obj` copy at 0x0105d468), but the item
     is **D**: its slot -1 is 0 in the relink where the original has a locator (rule 5), and the destructor
     `FUN_00d2eae0` (+0x5) still stores the unit's static 4-slot copy (rule 4; that function item is C).
   - the type descriptor 0x01183fd0: **one storage** (0x011099c0) for all 29 fields that reach it, all translated.
   - the vftable slots the original's code points at: the original's relocations name **14** such addresses (33
     `call [slot]` instructions), all inside their vftables in the relink (see the corrections for the 244).
2. *The known debts*:
   - **146** vftables of the classes the link places have no locator at slot -1 (the work list's `no-rtti`: 146), D
     with severity debt; 268 vftables in all (the others are classes the link does not count as placed).
   - `_fnv_unreachable`: **110** relink fields hold it, all past the end of the original's item (a decomp vftable longer
     than the original's), **none where the original has code**.
   - imports: **9** the relink lacks, not 8: kernel32 `CreateFileW`, `GlobalMemoryStatus`; user32 `CallNextHookEx`,
     `EnumChildWindows`, `GetClassNameA`, `GetWindowTextA`, `SetWindowsHookExA`, `UnhookWindowsHookEx`; wsock32 #12.
     None added.
3. *Calibration*: stage 1 above, 0 differences outside address fields.
4. *Everything new*: below, by the link rule that would fix it.

## Findings, by the link rule that would fix them

Classes over the 148,580 items: OK 138,439; **A 1, B 1, C 1,304, D 485**, F 8,350 (not placed: 2,852 listed
functions, 5,498 data items). Severity: stop 1,088, debt 279, the rest notes. Each JSON item with a finding carries
`rule` (the rule of its most serious problem) and `offsets` (where in the item). Items per rule:

| rule | stop | debt | note | whole-image count of what the rule changes |
|---|---:|---:|---:|---|
| 1 TLS layout | 818 | | | 1,994 TLS fields: 32 original offsets reached through 221 relink offsets |
| 2 descriptor identity | 42 | | | 5 unit bindings of a descriptor name at another class's descriptor; 33 relink fields reach another class's |
| 3 island binding | 5 | | | 3 fields bound as island + offset past the island's end |
| 4 vftable identity | 3 | | | 18 references reach a storage shorter than the original's vftable (9 vftables) |
| 5 vftable copies start at slot -1 | 208 | | | 208 vftables whose relink slot -1 is not the original's locator |
| 6 statics keep the original's read-only bytes | 1 | | | 1 (PathBounds) |
| debts (no RTTI, imports, initialisers) | | 279 | | |
| identity of copies | 6 | | 400 | 406 targets reached at two or more storages |
| other | 5 | | 24 | |

None of these functions is known to run in the 73 launches; W1 cannot tell which are live (W8's reach data crosses
them), so every severity below is by evidence of what the code would read or call, not by observed use.

### Rule 1: one storage per original TLS offset (818 functions, stop)

*The rule*: give `.tls` the original's layout and initial bytes (one island holding the original's 708-byte template),
and bind every TLS field (SECREL) of verified code by the original's offset at that spot to island + offset, as the
layout rule does for `.bss` and the external-COMDAT rule for statics. link.py does this today for 22 fields ("rebound
(image, TLS)"); the other 1,980 are "TLS bound by name".

*Whole image*: 1,994 TLS fields in 831 functions reach 32 original offsets through 221 relink offsets; 21 offsets have
2 to 104 copies (818 functions read or write a split offset, or the offset past the template). The full mapping
(original offset → relink offsets, with fields, reads, writes and functions per copy) is in the stats file under
`rules`.

| original offset | copies | written through one copy, read through another (writers) | readers that never see it |
|---|---:|---|---:|
| +0x008 | 4 | `ResetTlsBufferIfListMatches`, `FUN_0040fa40`, `ResetTlsBufferIfStale` | 2 functions |
| +0x010 | 4 | `FUN_0040f7d0`, `ResetTlsBufferIfListMatches`, `FUN_0040fa40` | 2 |
| +0x25c | 2 | `SetTlsFlag` (FUN_00441290) | 1 |
| +0x25d | 2 | `FUN_005516a0` | 1 |
| +0x260 | 3 | `FUN_00441780`, `FUN_004417c0` | 1 |
| +0x264 | 3 | `FUN_00441780`, `FUN_0047b200`, `FUN_004417c0` | 1 |
| +0x268 | 104 | `FUN_0059c010`, `FUN_0059c170`, `FUN_0059c230` …, `ScriptCompileAndRun` (FUN_005ac400) | 237 functions, 102 copies |
| +0x26c | 2 | `SetTlsInt` | 1 |
| +0x288 | 4 | `GetNthRefByIndex` (FUN_005ac4f0), `FUN_005ae270`, `FUN_005ae2e0` | 1 |
| +0x294 | 6 | `FUN_004623f0`, `SetFlag4` (FUN_00843c10), `FUN_00849c00` | 3 |
| +0x29c | 2 | `FUN_0043c3f0` | 1 |
| +0x2bc | 4 | `FUN_00873200`, `DispatchBatchRenderer`, `AccumulateRenderPasses`, `FUN_00b660d0` | 2 |
| +0x2c0 | 3 | `FUN_004f0020`, `FUN_00c81890`, `SetTlsValueAndReset` | 3 |

*Initial values* (the template the loader copies for every thread): 7 offsets have copies that start with another
value than the original's: **+0x2b4** (0x3b in the original; 44 of its 51 copies start at 0; 444 functions use it with
the save/set/restore pattern), +0x29c (3; both copies 0), +0x274 and +0x280 (0xffffffff; 1 and 2 copies 0), +0x25d,
+0x298, and +0x288, whose copy for `FUN_005aa350` (tesscript.cpp) is at offset 0x1b488, **past the end of the
relink's 0x1a040-byte template**: that function reads and writes memory after every thread's TLS block.

*Worked example*: `FUN_00404f30` stores its argument at TLS +0x2b4 and `GetTlsField` (both effectitem.cpp) reads TLS
+0x2b4; in the relink the setter writes +0x2cd4 and the getter reads +0x2cd8.

### Rule 2: a descriptor name stands only for a descriptor carrying it (42 items, stop)

*The rule*: bind a reference whose original target is a type descriptor to the descriptor at that address (the
image's pointer at the spot), whatever name the unit uses; refuse a unit binding that places a descriptor name where
the original's descriptor carries another class.

*Whole image* (every unit's binding of a `??_R0…@8` name, compared with the `.?A…` string of the original's descriptor
at the bound address): 381 bindings; 265 carry the original's name, 111 differ only by `struct` for `class` (harmless
since `redirect_descriptors`), **5 name another class**:

| name | bound at (the original's descriptor there) | by | the same name elsewhere |
|---|---|---|---|
| `??_R0?AVTESObjectANIO@@@8` | 0x01186a18 (`.?AVTESIdleForm@@`) | highprocess.cpp, bgsidlecollection.cpp, packageeventaction.cpp | 1 unit at 0x01186244 |
| `??_R0?AVTESFaction@@@8` | 0x01183a1c (`.?AVTESNPC@@`) | lowprocess.cpp, bipedanim.cpp | 4 units at 0x01184704 |
| `??_R0?AVActorValueInfo@@@8` | 0x011861dc (`.?AVBGSPerk@@`) | testopicinfo.cpp | 1 unit at 0x0119a554 |
| `??_R0?AVBGSPerk@@@8` | 0x0119a554 (`.?AVActorValueInfo@@`) | testopicinfo.cpp (the two names swapped) | 4 units at 0x011861dc |
| `??_R0?AVTESFaction@TESDataHandlerTypes@@@8` | 0x01184704 (`.?AVTESFaction@@`) | tesdatahandler.cpp (a namespace the decomp invented) | none |

*Mechanism*: the matcher checks the address only, so `dynamic_cast<TESObjectANIO*>` compiled where the original casts
to TESIdleForm matches byte for byte. Each of the first four names is bound to two addresses by different units;
`redirect_descriptors` leaves a name bound at several addresses alone (link.md: "there are none"), so link.exe
resolves it to the one definition, the right class for the other units and the wrong one here. 33 relink fields reach
another class's descriptor: **8 casts** (`InitItem@BGSIdleCollection`, `InitItem@TESObjectANIO`,
`TESIdleForm::BuildIdleParentPath`, `InitItem@PackageEventActionData`, `HighProcess::LoadGame` cast to TESObjectANIO
for TESIdleForm; `BipedAnim::QueueBipedObjectLoads`, `LowProcess::ResolvePackageTarget` to TESFaction for TESNPC;
`TESTopicInfo::InitItem` to ActorValueInfo for BGSPerk), **29 EH catch clauses** (handler arrays 0x0116f668..
0x01170760, functions 0x00b044a0..0x00b0cb10) that catch the decomp's private types (`.?AVexception@std@fnv_00b05210@@`,
`.?AUIdvException@@`, `.?AUExcQ@@`, `ExceptionB07` …) where the original catches `std::exception`, so an exception
thrown elsewhere passes them by (with the 2 try-block maps that point at two of those handler arrays), and **3 RTTI
records of 2 classes** (`hkpSimpleClosestContactCollector` for `hkpConvexListAgent`, a `NiTMapBase` for
`NiTStringPointerMap`; 3 more records of those hierarchies differ as a consequence, listed under other).

### Rule 3: a reference binds to the island that holds its address (5 items, stop)

*The rule*: a reference binds to the `globals.obj` island that contains its original address (at a boundary, the
island that starts there), never to an island below it plus an offset past that island's end.

*Whole image*: 3 distinct fields are bound as island + an offset at or past the island's size, in 5 functions
(`??1FUN_00b824b0`, `FUN_00b861d0`, `??1FUN_00bbc9c0`, `FUN_00bbce70`, `FUN_00cd7850`):

| function | the unit's relocation (object) | the original's target | bound as | the relink reads |
|---|---|---|---|---|
| `??1FUN_00b824b0` (watershader.cpp) +0x169, `mov edi` before `rep movsd` of 480 bytes | `g_akPixelConstantsB824B0 + 0x10` (map 0x011ff578) | 0x011ff588, the start of island 0x011ff588+7028 | island 0x011ff548+60, offset 64 | 16 bytes below `DAT_011ff588` |
| `??1FUN_00bbc9c0` (lighting30shader.cpp) +0x17f | `shaderConstants + 0x10` (map 0x012010f0) | 0x01201100, in no island | island 0x011ff588+7028, offset 7032 | the storage of 0x01201170 |
| `FUN_00cd7850` (hkpcollidetriangleutil) +0x1b6, `movsx ecx, byte [esi+table]` | `DAT_010cb440 + 8` (map 0x010cb440) | 0x010cb448, a byte table in no island | island 0x010cb438+16, offset 16 | zeros |

*Mechanism*: COFF resolves symbol + addend linearly. The name is placed in an island whose extent ends before name +
addend, so the field lands past the island's end, in whatever the relink placed after it. The other two cases the
manager named are not this rule: PathBounds's -FLT_MAX read as 0.0 is rule 6, and the three `cmp` against an address
(`FUN_00c9e400` `cmp esi, offset s_masks+0x10`, `FUN_00d54610`, `FUN_00dd3210`) are loop bounds one past the end of the
same item in both images: consistent, not findings.

### Rule 4: every reference to a vftable address reaches the copy with the original's extent (3 items, stop)

*The rule*: when a copy with the original's extent exists for a vftable address, every reference to any storage
standing for that address binds to that copy (identity by address, as `redirect_descriptors` does for descriptors).

*Whole image*: 18 references reach a storage shorter than the original's vftable, at 9 vftables:

| vftable | original slots | reached storage (slots) | references | mechanism |
|---|---:|---|---:|---|
| 0x010ce838 (hkpBvTreeStreamAgent) | 14 | 0x00fba400 (4, then another function, 0, traps) | 1 | the static `_g_vtblAgent` in hkpbvtreestreamagent.obj, stored by the destructor `FUN_00d2eae0` (its `_g_vtblBase` at +0x49, a static too, equals the original's 1-slot base vftable) |
| 0x01030bf4, 0x01030b0c, 0x01066c5c (bstreenode) | 56 each | 0x00f9fd70/74/78 (3, 2, 1) | 3 | three adjacent statics `_g_vtblShape`, `_g_vtblSphereRep`, `_g_vtblMultiSphere` of bstreenode_o2_variant.obj, one slot each, stored by `FUN_00cb7920` |
| 0x010d7bb8 (SpawnedBase) | 10 | 0x00fb3c10 (3) | 1 | `??_7SpawnedBase@@6B@` is defined by two units for two classes; one owner per name gave niintersector.obj's to hkpmoppshapemediator's `InitFromSource` |
| 0x0102f13c | 6 | two 1-slot storages | 10 | a unit names the address `$SG5957`: the decomp writes this vftable as a literal |
| 0x0102e46c, 0x0104e3e8, 0x010701c4 | 1, 2, 18 | 0, 1, 0 slots | 3 | shorter storages, mechanism not examined |

The launch-57 rule (vftables the decomp declares as plain data) works on names; a static is resolved inside its own
object ("bound here"), so the statics' references kept the units' short arrays.

### Rule 5: a vftable copy starts at its locator slot (208 vftables, stop)

The vftables the decomp declares as plain data (`?DAT_01011d68@@3HA`, `kVtbl_ExtraDataList`, `_g_vtblAgent` …) are
copied into `globals.obj` from slot 0, so the 4 bytes before belong to whatever precedes: 0 in 205, another item's
pointer in 3, where the original has a complete-object locator. None of the 208 is among the work list's 2,328 placed
vftables, whose locators option A copies: they are vftables the link treats as data. `typeid` or `dynamic_cast` on such an object reads a
null or foreign locator. *Rule*: a vftable copied for the link starts at slot -1 when the original has a locator
there, and the locator (with its hierarchy) comes with it, as option A gives every placed class. *Example*: 0x01011d68
(alchemyitem.cpp): slot -1 points at the locator 0x01101f38 in the original; the relink's copy at 0x00fd8488 has 0
there, and the locator is in no relink item.

### Rule 6: a static keeps the original's read-only bytes (1 item, stop)

`FUN_0069be00` (PathBounds) reads `_NEG_INFINITY_69B`, a static of blk_00680000_od.obj (map 0x01015f5c) in its own
`.data`, 0.0, where the original reads the constant -FLT_MAX (`fld dword`, 3 fields). The rule "at an address of the
original's read-only data a definition is kept only when its bytes are the original's" (link.md, 21) covers external
definitions; a static with other bytes stays. *Rule*: apply it to statics too.

### Debts (279 items)

The 268 classes compiled without RTTI (146 of them placed classes), the 9 imports, and 2 initialiser-table entries
(`wclog` not run; `iosptrs` and `locale0` at another position): known, recorded, no rule needed.

### Identity of copies and other findings

- **Notes** (400): 358 functions placed twice with both copies reached (the same code), 41 read-only constants
  defined by several units, a writable string table pointing at the units' own strings with the original's bytes.
- **Stop** (6): writable addresses reached at two storages: `std::codecvt<char,char,int>::id` (libcpmt's and a
  `globals.obj` copy: two locale facet ids), `__tls_index` (libcmt's and an object's never-written copy, read as 0,
  the right index by luck), `magicQuad`, two strings in `.data`, a `const` static.
- **Other stops** (5): `FUN_00853de0` (bgssaveloadstructs.cpp) uses `DAT_011a11fc - 0xfa0` with the unit's map binding
  the name to 0x011a219c; the relink lands 0xe0 below the descriptor at 0x011a11fc (bind by the image's pointer, rule 3's
  general form); 3 RTTI records of the hierarchies rule 2 lists; one data item with 0 where the original has an
  address (0x011ac04a).

## What this method cannot see

- **Sizes of things without address fields.** `.bss` and plain numbers hold no relocations, so a variable's extent
  comes from the globals map or a typed structure, not from the tables (`s_TaskletManager` is OK by its globals size).
- **Where a reference into an item lands past a short relink item but before the next name** (padding): T's inverse
  goes as far as the next name of the map, so such a reference reads as translated.
- **Unnamed relink storage**: 26 data fields stay untranslatable (no name and no reference places the target: unwind
  funclets, throw infos); they are listed as notes.
- **Runtime library code** is not compared (T has no names for the runtime's data); code `code.obj` copies from the
  image is (1,993 items, all identical through T).
- **Liveness**: whether a function runs. W8's reach data says which of the stops above are on a path.
- **The 146 no-RTTI classes** are flagged from the original's relocations (no locator pointer at slot -1), not as a
  difference: both images lack it.

## Corrections to the other docs

One row per number where this snapshot's measurement differs from `docs/link.md` or the spec.

| where | says | measured here |
|---|---|---|
| link.md, Checks: "Reached" | 65,774 of 68,655 listed functions in the image (2,881 not) | 65,805 of 68,657 listed addresses placed (by their own symbol or another unit's name for the address), 2,852 not; link.md counts reached functions, this counts placements in the map |
| link.md, Checks: "Imports" and Hazards: "Imports" | 272 against 280; kernel32 adds `GetFullPathNameW` | 271 against 280: 9 missing (`CreateFileW`, `GlobalMemoryStatus`, 6 user32, wsock32 #12), none added |
| spec, acceptance 2 | 8 missing imports | 9 |
| spec, acceptance 1 | hkpBvTreeStreamAgent's vftable, fixed: 14 slots | run 14 in both, but the relink's copy has 0 at slot -1 where the original has a locator (rule 5) and the destructor `FUN_00d2eae0` stores the unit's 4-slot static (rule 4): the item is D |
| spec, acceptance 1; link.md, launch 63 | 244 vftable slots the original's code points at | 14 by this definition: an address strictly inside a vftable run (relocated code pointers from a vftable start, ended by the next vftable code installs or a unit names `??_7`) that a relocated field of the original's code points at; 33 `call [slot]` instructions reach them. 9 addresses inside the runs carry a unit's name. (W4 counts 10 and W2 82, each by its own definition) |
| link.md, Hazards: "Traps" | 146 vftable slots and 2 table entries point at `_fnv_unreachable` | 110 relink fields hold it in the image, all past the end of the original's item (the rest are in pieces the link prunes) |
| link.md, Hazards: "TLS" | every object's TLS block is a copy, "the binding sends every access to one of them. Harmless" | 1,994 TLS fields reach 32 original offsets through 221 copies; 13 offsets written through one copy and read through another; 7 offsets with other initial values; one field past the template (rule 1) |
| link.md, RTTI hierarchies, the descriptor rule | "A name placed at several addresses, or where the original has no descriptor, would be left alone: there are none" | 4 descriptor names are bound at two addresses, one of them another class's descriptor (`TESObjectANIO`, `TESFaction`, `ActorValueInfo`, `BGSPerk`), and their references reach the wrong class (rule 2) |
| link.md, RTTI hierarchies, outcome | every placed class gets the original's locator at slot -1 | true for the work list's 2,328 placed vftables; 208 other vftables (declared as data, copied from slot 0) have 0 or another item's pointer at slot -1 where the original has a locator (rule 5) |
| link.md, Hazards: "Initialiser order" | the three libcpmt initialisers run together after the first two game initialisers instead of at slots 3, ~8,000 and ~17,700 | in the original `wclog` is entry 2 (slot 3), `iosptrs` entry 6 (slot 7), `locale0` entry 17,718 (slot 51,133) of 17,728 entries in 51,144 slots; the relink's table starts with 18 runtime entries (libcpmt's `cout`, `cin`, `xlock`, `wcerr` and `iosptrs` initialisers, `locale0`'s at entry 17); 14 relink entries in all match nothing in the original's table, and no entry lies in `wclog.obj` |
