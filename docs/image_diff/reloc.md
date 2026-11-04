# W1 "reloc": the relink against the original through the two relocation tables

(Worker W1 of the eight static checks of `docs/image_diff/spec.md`. Snapshot of 2026-11-03: relink SHA-256
`b25039b4…`, linked by the code of commit `cbecb92`; original `826949ea…`.)

```
python tools/image_diff/reloc.py --out-of-scope <main checkout>/tools/out/out_of_scope.json
  -> tools/out/image_diff_reloc.json        the spec's items (148,580), gitignored
  -> tools/out/image_diff_reloc_stats.json  every count below, the acceptance tests, the initialiser tables
```

It reads only the snapshot (`C:/fnv-toolchain/image_diff/snapshot/`), the original image, `fnv_decomp/build/units.json`
and the A1.3 inventory, takes 40 seconds, and writes addresses, sizes, counts and names only.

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
  templates is read as such a field.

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
  a literal: they are two variables, whatever they hold now.
- a *copy*: read-only data at another storage, compared through T over the original item's extent;
- *code at another place*: code no name places (an adjustor thunk `sub ecx,0x3c; jmp f`, an unwind funclet), equal
  through T over the original piece, where two empty functions (`ret`, or an empty frame and `ret`) count as equal
  (`/OPT:ICF` folds empty functions differently in the two images);
- a `cmp reg, offset x`: the code compares the address itself, so only the same storage matches.

**What the original's data holds**, read from the relocations alone: vftables (the dwords code installs with `mov
dword ptr [mem], offset x`, plus the `??_7` names, ended by the next such store, so that two Havok classes compiled
without RTTI, adjacent in `.rdata`, stay two items; a slot the code calls directly does not end one), the RTTI records
reachable from each vftable's slot -1 (complete-object locators, hierarchies, base class arrays, base class
descriptors: 12,158), the type descriptors (3,000), the C++ exception tables found from their function-info magic
number 0x1993052x (function infos, unwind maps, try-block maps, handler arrays), strings, the IAT, the initialiser
tables. These are items with known sizes, and their bounds stop T from stretching a name over a neighbour the map does
not name (a 20-byte locator copy followed by padding must not stand for the next locator).

**Placement by references.** An item no name places is placed where the relink's own references to it point (the
fields already compared vote for a start), in passes, since an unwind map is reached only from its function info and
the function info only from the EH handler stub: 4,662 items, mostly EH tables, were placed this way.

## Stage 1, the gate: every listed function, field by field

| | count |
|---|---:|
| listed addresses | 68,657 |
| placed in the relink (by their own symbol 61,062, under another name for the address 4,743) | 65,805 |
| not placed (link.md: 2,881 not reached) | 2,852 |
| **identical through T** | **64,965** |
| with a difference | 840 |
| with a jump table after the code / undecodable from an offset on | 769 / 1 |

| fields | count |
|---|---:|
| rel32 translated / inside the function | 288,362 / 49,913 |
| address translated | 179,355 |
| literal equal (both read-only / relink copy writable / original writable) | 4,311 / 18 / 7 |
| TLS offsets | 1,994 |
| **bytes that differ outside address fields** | **0** |
| **an address in one image, a number in the other** | **0** (the link's 88 added relocations and 10 restored numbers all check) |
| not matching: another type descriptor 8, another writable storage 5, another value 3, compared by address 3, copies 8 | 27 |

The calibration the spec asks for: **0 differences outside address fields** over all placed listed functions, and
every address field that does not match is a finding, each checked from the bytes (below). The same comparison over
`code.obj`'s 1,993 islands and the 2,205 EH pieces a name places (handler stubs, funclets): **all identical through T**.
The runtime library sections are not compared: T has no names for the runtime's own data, so they would measure T,
not the relink.

## Stage 2: the original's address fields in data

150,165 original data fields in 30,222 items. Placed: 19,377 by a `globals.obj` island, 685 by a name, 4,662 by
references; not placed 5,498 (EH tables of code no name places, RTTI records of classes the relink does not place).
Fields: 113,424 translated, 2,496 literal equal, 4,791 code at another place equal through T. Every other address the
original's relocations point at in data (statics, strings, constants): 44,962 targets, each reached at one storage.
**Identity**: of 100,148 original targets the translated fields reach, 406 are reached at two or more relink storages
(358 code: a function placed twice; 41 read-only data; 7 writable).

**The initialiser tables**, as ordered sequences: 17,725 of the original's 17,728 C++ initialisers translate in the
original order; `iosptrs` and `locale0` (libcpmt) run at slots 13 and 17 where the original has 6 and 17,718; `wclog`
is not matched (the relink runs 14 entries T cannot name, the runtime's among them). C initialisers 8/8 (`xmbtowc` by
library member), pre-terminators 2 of 3. **TLS callbacks**: none in either image. **IAT**: 271 of 280 slots.

## Acceptance (the spec's tests, as this method measures them)

1. *The four fixed stops*:
   - `s_TaskletManager` 0x011f8270: **OK at 2,168 = 0x878 bytes**; its 2 code references reach one storage (0x0118a690)
     in an island that covers all of it. (`.bss` has no address fields: the size is the globals map's, not the
     relocations'.)
   - hkpBvTreeStreamAgent's vftable 0x010ce838: **14 slots in both** (the `globals.obj` copy at 0x0105d468). Two new
     things about it: its slot -1 is 0 in the relink where the original has a locator (one of the 205 below), and the
     destructor `FUN_00d2eae0` (+0x5) still stores the unit's own static 4-slot copy (slot 4 another function, slot 5
     zero, then `_fnv_unreachable`): the reference the launch-57 fix did not reach.
   - the type descriptor 0x01183fd0: **one storage** (0x011099c0) for all 29 fields that reach it, all translated.
   - the vftable slots the original's code points at: the original's relocations name **14** such addresses (33
     `call [slot]` instructions), all inside their vftables in the relink. link.md's 244 counts something else (not
     addresses the original's relocations point at; 9 interior slots carry a unit's name).
2. *The known debts*:
   - **146** vftables of the classes the link places have no locator at slot -1 (the work list's `no-rtti`: 146), D
     with severity debt; 268 vftables in all (the others are classes the link does not count as placed).
   - `_fnv_unreachable`: **110** relink fields hold it, all past the end of the original's item (a decomp vftable longer
     than the original's), **none where the original has code** (link.md: 146 slots and 2 entries, some in pieces the
     link prunes).
   - imports: **9** the relink lacks, not 8: kernel32 `CreateFileW`, `GlobalMemoryStatus`; user32 `CallNextHookEx`,
     `EnumChildWindows`, `GetClassNameA`, `GetWindowTextA`, `SetWindowsHookExA`, `UnhookWindowsHookEx`; wsock32 #12.
     None added.
3. *Calibration*: stage 1 above, 0 differences outside address fields.
4. *Everything new*: below.

## Findings, by class

Counts over the 148,580 items: OK 138,435; **A 1, B 1, C 1,308, D 485**, F 8,350 (not placed: 2,852 listed functions,
5,498 data items). By severity: stop 1,095, debt 279, the rest notes. A suggested link rule per class, with one worked
example each.

### C, identity: 1,308 items (887 stop, 421 notes)

- **TLS: one thread-local variable, many storages** (818 functions, stop). The 1,994 TLS fields reach 32 original
  offsets through 221 relink offsets: each unit's code reads and writes its own copy of the decomp's TLS structure
  (link.json: "TLS bound by name" 1,980). 21 offsets have 2 to 104 copies; 13 are written through one copy and read
  through another (+0x268: 2 copies written, 102 only read, 331 functions); +0x2b4 starts at 0x3b in the original and
  at 0 in 44 of its 51 copies; +0x29c starts at 3, +0x274 and +0x280 at 0xffffffff, 0 in the copies. And
  `FUN_005aa350` (tesscript.cpp) reads and writes TLS offset 0x1b488, past the end of the relink's 0x1a040-byte
  template: memory after each thread's TLS block.
  *Worked example*: `FUN_00404f30` stores its argument at TLS +0x2b4 and `GetTlsField` (both effectitem.cpp) reads TLS
  +0x2b4; in the relink the setter writes +0x2cd4 and the getter reads +0x2cd8.
  *Rule*: give `.tls` the original's layout as `.bss` has it: one island with the original's 708-byte template (its
  initial values), and every TLS field of verified code bound by the original's offset (the image's offset at that
  spot) to island + offset. link.py already does this for 22 fields ("rebound (image, TLS)").
- **Another class's type descriptor** (stop). In code: `InitItem@BGSIdleCollection`, `InitItem@TESObjectANIO`,
  `TESIdleForm::BuildIdleParentPath`, `InitItem@PackageEventActionData` and `HighProcess::LoadGame` cast to
  TESObjectANIO where the original casts to TESIdleForm; `BipedAnim::QueueBipedObjectLoads` and
  `LowProcess::ResolvePackageTarget` to TESFaction for TESNPC; `TESTopicInfo::InitItem` to ActorValueInfo for BGSPerk.
  In EH handler arrays (0x0116f668..0x01170760): **29 catch clauses** catch a decomp-private type
  (`.?AVexception@std@fnv_00b05210@@`, `.?AUIdvException@@`, `.?AUExcQ@@` …) where the original catches
  `std::exception`, so an exception thrown elsewhere passes them by. In RTTI records: 5 locators or base class
  descriptors name another class's descriptor (`hkpSimpleClosestContactCollector` for `hkpConvexListAgent`, a
  `NiTMapBase` for `NiTStringPointerMap`).
  *Rule*: a reference whose original target is a type descriptor binds by that address (the image's pointer at the
  spot) to the descriptor there, whatever name the unit uses (`redirect_descriptors` works from the unit's descriptor
  names; these references name the descriptor of another class, or a variable such as `typeinfo_BGSPerk`); an EH table
  whose catch types differ from the original's is replaced by the original's, as EH tables that compile differently
  already are.
- **Another variable** (stop). `??1FUN_00b824b0` (watershader.cpp) copies 480 bytes with `rep movsd` into
  `DAT_011ff588`: the relink binds the destination as `_fnv_data_011ff580` + 8, which lands 16 bytes below the island
  that holds 0x011ff588 (two islands contiguous in the original are not in the relink). `??1FUN_00bbc9c0`
  (lighting30shader.cpp) uses the storage of 0x01201170 for 0x01201100; `FUN_00853de0` (bgssaveloadstructs.cpp) an
  island offset 0xe0 bytes from the descriptor at 0x011a11fc; `FUN_00b861d0` (+0x1b0) and `FUN_00bbce70` (+0x149)
  reach another writable storage too, and 3 EH or data tables point at one.
  Writable addresses reached at two storages: `std::codecvt<char,char,int>::id` (libcpmt's and a `globals.obj` copy:
  two facet ids), `__tls_index` (libcmt's and an object's never-written copy, read as 0, the right index by luck),
  `magicQuad`, two strings in `.data`, a `const` static.
  *Rule*: a pointer into an address that `globals.obj`'s islands cover binds to the island holding that address, never
  to a name plus an offset across islands.
- **Wrong constant** (stop): `FUN_0069be00` (PathBounds) loads 0.0 from an object's `.data` where the original loads
  -FLT_MAX (`fld dword`, 3 fields); `FUN_00cd7850` indexes a byte table at `DAT_010cb442`+6 (zeros, past a 6-byte item)
  where the original's table has bytes; `FUN_00c9e400`, `FUN_00d54610` and `FUN_00dd3210` compare a pointer with the
  address of another storage (`cmp esi, offset x`). *Rule*: the literal rule for indexed operands and comparisons: a
  reference kept as a literal must be read by a plain absolute operand; a table base or a compared address binds to
  the original's.
- **Notes** (421): code placed twice and both copies reached (358 targets), read-only constants defined by several
  units (41), the zlib configuration table kept as the object's own copy (equal through T), and fields T cannot judge
  (an unwind funclet or throw info whose relink target no name or reference places: 26 data fields).

### D, empty or trapped: 485 items (207 stop, 278 debt)

- **205 vftables whose relink copy has 0 at slot -1** where the original has a complete-object locator (stop:
  `typeid` or `dynamic_cast` on such an object reads a null locator). They are the vftables the decomp declares as
  plain data (`?DAT_01011d68@@3HA`, `kVtbl_ExtraDataList`, `_g_vtblAgent`): `globals.obj` copies them from slot 0, and
  the 4 bytes before belong to whatever precedes. 4 more hold another item's code pointer at slot -1 (C).
  *Worked example*: 0x01011d68, the vftable of an alchemyitem.cpp class: in the original slot -1 points at the locator
  0x01101f38; the relink's copy at 0x00fd8488 has 0 there, and the locator itself is in no relink item.
  *Rule*: a vftable copied for the link starts at its slot -1 when the original has a locator there, and the locator
  (with its hierarchy) comes with it, as option A gives every placed class.
- **146 + 122 classes compiled without RTTI** (debt): no locator in either image. Flagged because the spec lists them;
  the relink matches the original there.
- **9 imports** and **1 initialiser** (`wclog`) the relink does not have (debt; the imports' callers are not reached).
- 1 RTTI base class array with zeros where the original has 3 descriptor pointers (`NiTMapBase`, at 0x0113d500), 1
  data item with 0 for an address (stop).

### A, extent: 1 item

`FUN_00cb7920` (bstreenode_o2_variant.cpp) +0x47, +0x66, +0x72 stores three Havok vftables (0x01030bf4 a 56-slot run,
0x01030b0c, 0x01066c5c) as three consecutive dwords of one static array: each agrees with the original for slot 0
only. (`FUN_00d2eae0`'s 4-of-14 copy is the same kind; that item is C, its worse class.) *Rule*: the launch-57 rule
for vftables the decomp declares as plain data, extended to statics and to every reference whose original target is
a vftable start: it binds to the original's copy.

### B, content: 1 item

The C++ initialiser table: `iosptrs` and `locale0` run at slots 13 and 17 of 17,741 where the original has 6 and
17,718 (link.md, Hazards: known). No rule needed unless an initialiser's order matters.

### F, reach: 8,350 items (notes)

2,852 listed functions the relink does not place, and 5,498 data items no name or reference places: EH tables of code
no name places, RTTI records and descriptors of classes the relink does not place. W8's domain.

## What this method cannot see

- **Sizes of things without address fields.** `.bss` and plain numbers hold no relocations, so a variable's extent
  comes from the globals map or a typed structure, not from the tables (`s_TaskletManager` is OK by its globals size).
- **Where a reference into an item lands past a short relink item but before the next name** (padding): T's inverse
  goes as far as the next name of the map, so such a reference reads as translated.
- **Unnamed relink storage**: 26 data fields stay untranslatable (no name and no reference places the target: unwind
  funclets, throw infos); they are listed as notes.
- **Runtime library code** is not compared (T has no names for the runtime's data); code `code.obj` copies from the
  image is (1,993 items, all identical through T).
- **The 146 no-RTTI classes** are flagged from the original's relocations (no locator pointer at slot -1), not as a
  difference: both images lack it.
