# Static check W2 "symbols": what the decomp declares against what the original has

Worker W2 of the eight static checks in `docs/image_diff/spec.md`. Snapshot: `tools/link.py` at cbecb92, relink
SHA-256 b25039b4…f339, original 826949ea…e672. One command, about 45 s, reads only the snapshot, the recipe through
the junction, the 2,988 built objects in `C:\fnv-toolchain\obj` (the objects the snapshot was linked from: 15 rebuilt
after patch 0001, none since), your plain image, and, for a second column, W3's Ghidra export of the original:

```
python tools/image_diff/symbols.py            # stage 1 table + stage 2 classes -> tools/out/image_diff_symbols.json
python tools/image_diff/symbols.py --stage 1  # the gate's table only
python tools/image_diff/symbols.py --ghidra ""   # without the Ghidra column
```

Requirements: Python 3.8 (3.8.2 here) and its standard library only, with the repository's own `tools/coff_lib.py`,
`tools/x86_len.py`, `tools/out_of_scope.py` and `tools/pe_info.py`; no library was installed for this check. The
Ghidra column reads W3's export, `C:/fnv-toolchain/ghidra_relink/export/original/` (`data.tsv`, `refs.tsv`,
`vftables.tsv`, written by W3's `tools/image_diff/ghidra_export.java`); without it that column is empty.

Outputs (gitignored, addresses, sizes and names only): `tools/out/image_diff_symbols.json` (the spec's format: one item
per original address an object declares, 18,152, and one per interior slot, 82), `tools/out/image_diff_symbols_table.json`
(stage 1: one row per object and data symbol, 107,299 rows); `--records FILE` adds stage 2's per-address evidence.
Each item has the spec's keys and three more: `declared_size` (what the leading declaration declares),
`relink_storage` for A and OK (`relaid`: the link moved the declaration to the original's layout in globals.obj;
`copy`: globals.obj's copy of the original's bytes under another name; `declared`: the object's own storage, or an
import library's IAT slot) and `orig_size_ghidra` (the item measured with the Ghidra export's boundaries).

## The method, and why it is built this way

**The question.** Every stop since launch 54 was a decomp declaration shorter than, or other than, the original's
item: a 0x44-byte static for an object of 0x878, a 4-slot array for a 14-slot vftable, a descriptor under a second
name. The matcher cannot see any of them, because it compares code with relocated fields masked: a relocation may name
any symbol of any size. So this check starts from the declarations, the one thing the matcher never verifies.

**Declared extent.** For every data symbol (external or static, in `.data`, `.rdata`, `.bss` or `.tls`, COMDAT or not)
of every object: the bytes up to the next symbol of its section, or the section's end. A string literal ends at its
terminator (the compiler pads to 4, the original packs strings); a variable of a fundamental type is cut to its size
by its mangled name (`?DAT_x@@3HA` is an `int`, 4). Nothing else is guessed: an array mangles as a pointer and keeps
its section extent.

**Original address.** The unit's own `symbols` map (statics can only come from there: a static is private to its
object), else the one address every unit binds the name to, else the address a `DAT_xxxxxxxx` name spells. Names the
units bind to several addresses get none. Compiler records no map names get none either: 59,896 rows (RTTI records,
EH tables, type descriptors and vftables of classes whose constructor no unit lists). A1.4 places them by following
the original's pointers from known vftables; that is `link.py`'s own mechanism, so W2 leaves it out and only counts
them (the manager's decision): W1 covers them through the address fields of the two `.reloc` tables, W3 through
Ghidra's RTTI analysis, W4 through the link's records, W5 through the bytes.

**The original's item.** The gap to the next *boundary*: any address a unit's map names in a data region, any target
of the original's base relocations in a data region, the locator slot before each vftable, section, IAT and
directory edges. Three item kinds are measured by their structure instead, because what follows them without a
boundary is another item nothing points at, not part of them:

- a **vftable** runs as far as its relocated pointers into `.text` (3,523 vftables: a run with a locator pointer
  before it, 3,377, or a `??_7` name, 146 more: exactly the 146 classes the original compiled without RTTI);
- a **string** the decomp declares is the original's string at that address, to its terminator, when the original
  has printable text there (a unit may declare a literal where the original has a table);
- a **type descriptor** is its 8 bytes and its class name.

Two subtleties decide whether the gap is right. The locator slot (`vftable - 4`) is a boundary of its own: without it
`g_vtblAgent`'s gap reads 60, not 56, because the next vftable's locator pointer follows its 14 slots. And a slot
inside a run that the original's code reads directly (`call [0x010c4660]`, slot 37 of a vftable of 49), or that a
unit names without any object defining it (`extern DAT_010c4cec`), starts no item: those 82 *interior slots* are not
boundaries. A slot an object defines, or that has a `??_7` name, still is (adjacent vftables of classes without RTTI).

**Which analysis of the original.** The boundaries above come from the recipe and the image alone; W2's primary
measure uses no Ghidra analysis. The project's earlier export (`tools/out/ghidra_functions.json`, A1.3) was never
used: it covers executable memory only, and W3 found it was analysed with the compiler unknown, so without Ghidra's
Microsoft analyzers. W3's re-analysis with the compiler set to Visual Studio gives a second column: its data items
start boundaries too (except a bare pointer, which Ghidra types as an item of its own even as a structure's field or
a vftable's slot; the class name after a type descriptor; a slot inside a run Ghidra does not label a vftable), and so
do its references into data. That adds 1,669 data-item starts and 461 reference targets to W2's 86,815 boundaries.
The effect is small, so W2's boundaries stay primary and Ghidra's are kept beside them (`orig_size_ghidra`):

| measure | W2's boundaries | with the Ghidra export's |
|---|---:|---:|
| extents that change (of 22,218 names and addresses) | | 372 |
| declared shorter / equal / padding / longer (stage 1) | 8,819 / 6,343 / 6,462 / 594 | 8,792 / 6,109 / 6,417 / 900 |
| shorter by the coarse bound only (fine against coarse) | 291 | 318 |
| `s_TaskletManager`, `g_vtblAgent`, TESWorldSpace descriptor, vftable 0x010c45cc | 2,168, 56, 28, 196 | the same |
| stage 2: addresses measured otherwise / verdicts that change | | 273 / 1 (an A note becomes OK) |

Over the 18,152 declared addresses, W2's boundaries give A 40 (9 stops), B 2, C 828 (4 stops), D 117 (2 stops),
F 326, OK 16,839; the Ghidra export's give the same with A 39 and OK 16,840, and the same 17 stops. The one change is
zlib's `order` table at 0x010a6318: Ghidra types it as 19 shorts, 40 bytes with its padding, where W2's gap runs to
96, so the declaration's 38 bytes cover it. (The earlier report's 15 stops became 17 through the manager's severity
rule for writable items, not through Ghidra.)

The 279 that turn from equal to longer are declarations Ghidra cuts inside (it types a field of a structure or a
string inside a table as an item of its own); its 37-slot count for the vftable at 0x010c45cc (its RTTI model ends a
table at a slot the code references directly, the cut of launch 63) does not enter, because a vftable is measured by
its run.

**What the relink gives the address.** The map names every public symbol and globals.obj's islands keep the original's
layout, but two things make the map alone unreliable: it lists no static data (its "Static symbols" are 26,001 static
functions), and a name can stand for several addresses (a unit binds `??_R0?AVTESFaction@@@8` to TESNPC's descriptor).
So stage 2 reads where the relink's references actually point. For each of the original's relocations that holds the
address, the same field in the relink: in the relink's copy of the listed function that holds the site (a listed
function has the original's bytes, so the offset is the same), or in globals.obj's copy of the original's data (4,467
pointers). The offset is only as good as the function's placement, so every such function is compared whole with the
relink's copy first: 28,352 functions, and outside the fields that either image or the function's own object
relocates (base relocations, the link's added ones, SECREL offsets into the TLS block, which the relink lays out
otherwise) and the relative branches, none differs. A function that differed would have its sites left out.
The map then says what each target is: an island (it stands for an original address, its size is the rest of the
island), an object's public symbol (its size is what that object declares, since the linker never resizes a
section), a static (not in the map and not inside a declared public: its size is what its object declares), a
slot of the relink's IAT.

**How the original's code uses it.** `tools/x86_len.py` decodes each listed function from its start, so the
instruction holding each site is known: whether the address is a memory operand (and its width, whether a register
indexes it, whether it is a store) or the address itself is the value (pushed, stored, `lea`). That turns "declared
shorter" into evidence: a short storage the code reads 8 bytes of, indexes as an array, or stores as a vptr.

## Stage 1: the gate

| rows (object x defined data symbol) | 107,299 | unique (name, address) | 22,218 |
|---|---:|---|---:|
| with an original address | 35,464 | from the unit's map | 28,123 |
| | | from the address all units agree on | 7,317 |
| | | from a `DAT_` spelling | 24 |
| in `.rdata` / `.bss` / `.data` / `.tls` | 22,033 / 11,205 / 1,984 / 242 | | |
| without an address | 71,835 | RTTI records / EH records | 33,101 / 16,672 |
| | | `.CRT$XCU` initializer entries | 10,526 |
| | | type descriptors / vftables | 7,750 / 2,376 |
| | | variables, statics, strings, constants | 1,403 |
| | | bound to several addresses | 7 |
| names referenced and defined nowhere (size unknown) | 52,592 | with an address | 52,359 |
| | | of those, size from the mangled type | 26,821 |
| COMMON symbols | 0 | | |

The original: 351,931 relocation sites, 150,927 targets, 17,902 runs of code pointers, 3,523 vftables (3,377 with a
locator), 86,815 boundaries (52,060 from names and structure alone), 82 interior slots.

The four cases, straight from the raw table:

| case | declared | original | how it reads |
|---|---:|---:|---|
| `s_TaskletManager` (astarsearch_h_unit.cpp, external COMDAT `.bss`) | 0x44 | 0x878 | at 0x011f8270, next boundary its guard flag 0x011f8ae8, no relocation target inside |
| `_g_vtblAgent` (hkpbvtreestreamagent.cpp, static `.rdata`) | 16 | 56 | at 0x010ce838, a run of 14 slots; the next vftable's locator slot 0x010ce870 ends it |
| TESWorldSpace descriptor | 28 and 28 | 28 | 0x01183fd0 declared as `??_R0?AVTESWorldSpace@@@8` (14 units) and `??_R0?AUTESWorldSpace@@@8` (1) |
| vftable slots the original's code points at | | | 82 interior slots in 54 runs (14 reached only from code, 68 also named by a reference nothing defines), 24 of them inside vftables; 0x010c4660 is one, and the vftable at 0x010c45cc measures 196 bytes (49 slots) |

**The 244 and the 82, side by side.** `link.py`'s 244 counts every fine bound of its own generator that falls inside
its runs: relocation targets from code and from data, A1.4 names, and placement ends it did not judge bogus, over runs
that start at RTTI-propagated vftables and stop at the next placement. W2's 82 count the addresses inside a run of
code pointers (W2's runs: consecutive relocated pointers into `.text`) that the original's code points at or that a
unit names without any object defining them, leaving out run starts, slots an object defines and `??_7` names; 24 of
them lie in runs a locator or a `??_7` name starts. Two attempts did not reproduce 244, and the manager accepted 82/24
as W2's calibration: a different count from an independent definition is what the compile step compares. Each of the
82 is an item in the JSON (kind `vftable`, detail "interior slot k of a run of N"), with where the relink's references
to it land: 73 reach the same slot (the original's bytes of that slot in globals.obj, or the same offset of an object's
copy of the vftable): OK; for 9 no reference of the relink exists: F, note. None reaches anything else, so the rule
"a vftable run is one item" holds wherever W2 can check it.

Declared against original at stage 1 (gap only, once per name and address): equal 6,343, alignment padding 6,462,
shorter 8,819, longer 594. With the coarse boundaries (names only) 9,110 are shorter: the two bounds disagree on 291,
listed in the appendix.

## Stage 2: the classes

18,152 original addresses an object declares (in a data region), each classed once, by the storages the relink's
references reach (84,964 references translated: 80,497 from listed functions the relink has, 4,467 from globals.obj's
copies of the original's data; 1,267 sites in code no unit lists and 2,840 in listed functions the relink does not
have are not followed), and the 82 interior slots. 354 addresses nothing in the relink reaches: 326 the original
reaches, only from code the relink does not have or no unit lists (F, note: whether that code should be there is
W8's question), 28 nothing in either image reaches (OK).

| class | stop | debt | note | what |
|---|---:|---:|---:|---|
| A extent | 9 | | 31 | a reference reaches a storage shorter than the original's item |
| B content | 2 | | | a reference reaches a storage whose bytes, as far as the code reads them, are not the original's |
| C identity | 4 | | 824 | a reference reaches another item (4), or one item has several storages (824, all read-only copies or never both used) |
| D trapped | 2 | 115 | | a vftable with no RTTI locator at slot -1 (115: the original has none either) |
| F reach | | | 335 | the original reaches it, nothing in the relink does (326 addresses, 9 interior slots) |
| OK | | 8,763 | 8,149 | debt: globals.obj gives the original's layout (4,871 of them declared shorter); note: the object's own storage covers the item (8,046), interior slots (73), unreferenced in both (28), the IAT (2) |

By kind: strings 7,302 (590 C, 1 B, 257 F), data 7,036 (25 A, 50 C, 1 B, 17 F), vftables 2,447 with the 82 slots
(7 A, 6 C, 117 D, 32 F), statics 1,114 (8 A, 175 C, 26 F), type descriptors 295 (5 C), TLS 27 (1 F), tables 11
(2 C, 2 F), IAT slots 2. Storage of the A and OK items: declared 8,085, relaid 6,810, copy 2,029 (the 28 OK items
nothing reaches have none).

**Severity of a still-short item (A).** The manager's rule: stop when the item is writable, or when the original
refers into the part the relink lacks (its relocation targets there, which can only be interior slots, since every
other target ends an item; or Ghidra's references there); else note. W2 adds the evidence of the code, because a short
vftable is read through the vptr with no reference into its missing slots (launch 57 crashed exactly so): a stop also
when reached code stores the short storage as a vptr, reads more bytes than it has, or indexes a scalar as an array.
Of the 9 stops, 7 are vftables stored as vptrs and 2 are writable statics.

**Declared short: relaid or still short.** The manager's number is stage 1's 8,819 (once per name and address, by the
fine bound). Stage 2 decides each by its address:

| declared shorter (stage 1) | rows | relaid by the link | a copy of the original | not short by its structure | still short | other |
|---|---:|---:|---:|---:|---:|---|
| variables | 4,322 | 4,305 | 1 | 1 | 2 note | 8 C, 2 F, 3 unreferenced |
| vftables | 3,303 | 1 | 2,718 | 335 | 32 stop | 202 D, 14 F, 1 C |
| string literals | 917 | 1 | 54 | 495 | 3 stop | 331 C, 3 C another item, 28 F, 1 B, 1 D |
| type descriptors | 83 | | 52 | 28 | | 3 C another item |
| constants | 71 | | | 38 | 25 note | 5 C, 1 C another item, 2 F |
| static variables | 59 | 1 | | 21 | 7 stop, 8 note | 21 C, 1 F |
| function-local statics | 50 | 46 | | 1 | 1 note | 2 F |
| statics of inline functions, guard flags, template statics | 14 | 13 | | 1 | | |
| all | 8,819 | 4,367 | 2,825 | 920 | 42 stop, 36 note | 373 C, 203 D, 49 F, 1 B, 3 unreferenced |

"Not short by its structure": a string or type descriptor whose gap runs past its terminator into an item nothing
points at, or a declaration the object keeps whole. The 42 stop rows are the 9 stop addresses (several names each),
the 36 note rows the 31 note addresses; per address, 5,047 are declared shorter by their structural extent: 4,871
relayed, 39 still short, 117 D, 15 F, 1 C, 1 B, 3 unreferenced (the 40th A item is declared at the original's size,
but some references reach a shorter storage of another name). The still-short items by severity: the 9 stops (rows
1-7 and 16-17 of the table below), then the 31 notes, led by constants whose original item runs on to the next
boundary: `__real@3ff0ccccc0000000` (0x010d5288, 8 of 72 bytes), `__real@3fc45f3060000000` (0x010ebf28, 8 of 72),
zlib's `order` table (0x010a6318, its declared 38 of a gap of 96, indexed within its declaration),
`__real@3ee66666` (0x0104e2b8, 4 of 44), `__real@3f81df46a0000000` (0x010cb310, 8 of 48), `__real@bf8ccccd`
(0x010ec9e8, 4 of 40), `_PoseVelocity_halfBias` (0x010c71e0, 16 of 32, 142 references). In none does a reference
read past the declaration, index it as a scalar or store it as a vptr.

## The stops

Each was traced site by site: the function, the relink's instruction (compared with the original's) and what its
field points at.

| # | address | class | what the relink does |
|---|---|---|---|
| 1 | 0x0102f13c | A | a 6-slot Havok entity-listener vftable: 10 of 24 references (constructors and destructors in `hkpCharacterProxy`, `hkpPhysicsContext`, `hkpKdTreeWorldManager`, the Havok viewers) store 1-slot copies: `??_7Iface3@@6B@` (9), `??_7T68D28@@6B@` (1) |
| 2 | 0x01030b0c | A | a 56-slot vftable: `FUN_00cb7920` (bstreenode_o2_variant) stores the 4-byte static `_g_vtblSphereRep` |
| 3 | 0x01030bf4 | A | a 56-slot vftable: the same function stores `_g_vtblShape` (4 bytes) |
| 4 | 0x01066c5c | A | a 56-slot vftable: the same function stores `_g_vtblMultiSphere` (4 bytes) |
| 5 | 0x010701c4 | A | an 18-slot vftable: menumanager's constructor `??0FUN_00720a10@@QAE@XZ` stores `?DAT_010701c4@@3HA`, an `int` holding the original's first slot as a number; another function stores the original's copy |
| 6 | 0x010ce838 | A | `hkpBvTreeStreamAgent` (14 slots): the constructor stores the original's copy, the deleting destructor `FUN_00d2eae0` still stores the 4-slot static `_g_vtblAgent`; and the original's copy has no locator at slot -1 |
| 7 | 0x010d7bb8 | A | `SpawnedBase` (10 slots): `FUN_00dd52a0_cls::InitFromSource` stores `??_7SpawnedBase@@6B@`, 1 slot |
| 8 | 0x010231d8 | B | the original has 256.0; 11 of 24 references (`BSFaceGenModel::ApplyTextureCoordinate` twice, `EngageProc::UpdateEngagement` twice, `ApplyNoise`, `B9D150::UpdateOutputLight`, `FUN_005c0300` of the script functions and others) read `?DAT_010231d8@@3NB` of combatprocedureengagetarget.obj: 200.0 |
| 9 | 0x011872b4 | B | the original's 88-byte `.data` buffer holds 0 in its first dword in the file (then `:`); 8 of 9 references (`TESFileArray::FUN_00461cf0`, the worldspace lookup of launch 47, `CellStandIn::BuildParentGroupForm`, `HasFormInGroup`, `WorldReader::SeekToCellInWorld`, `RebuildRoot::RebuildForms`) read the decomp's literal "CELL:" instead |
| 10 | 0x01183a1c | C | TESNPC's type descriptor: `BipedAnim::QueueBipedObjectLoads` and `LowProcess::ResolvePackageTarget` pass TESFaction's to `dynamic_cast` |
| 11 | 0x011861dc | C | BGSPerk's: `TESTopicInfo::InitItem` passes ActorValueInfo's |
| 12 | 0x01186a18 | C | TESIdleForm's: `BGSIdleCollection::InitItem`, `TESObjectANIO::InitItem`, `TESIdleForm::BuildIdleParentPath`, `PackageEventActionData::InitItem`, `HighProcess::LoadGame` pass TESObjectANIO's |
| 13 | 0x010cb448 | C | a byte table read as `[reg + 0x010cb448]`, which a unit writes as `?DAT_010cb442@@3QBCB + 6`: the reference lands at the first byte past the end of globals.obj's 16-byte island 0x010cb438, in section padding (zeros); the other reference, a double, reaches the object's literal correctly |
| 14 | 0x010664c4 | D | a 7-slot vftable (a unit's `$SG6086`) relayed from the vftable's own address: no locator at slot -1, where the original has one |
| 15 | 0x010c771c | D | `SpawnedObject`'s 58-slot vftable, relayed the same way: no locator |
| 16 | 0x011b2e90 | A | a writable 48-byte item of `.data` (hkpextendedmeshshape.cpp's `static _DAT_011b2e90`, 4 bytes): 2 of 7 references reach the object's 4-byte static, the other 5 globals.obj's copy |
| 17 | 0x011b3770 | A | a writable 32-byte item (hkp3axissweep.cpp's `static _sweepBias`, 16 bytes): 6 of 9 references reach a globals.obj island that ends at the declaration's 16 bytes |

Whether the game ever runs these paths is W6 and W8's question. Stops 2-4 sit in one function, stops 1 and 7 mostly in
Havok's visual-debugger viewers and spawn code. Stops 10-12 change what `dynamic_cast` answers: an idle collection
built through stop 12 would find no `TESIdleForm`. Stop 8 changes a constant that face-texture and combat code read.

**A second storage only an initializer touches** is classed as not used (a dynamic initializer, `??__E`, constructs a
storage; the code reads the other). That is harmless only while the initializer's copy is never read, so the 11
addresses are named here rather than left among the notes: ten read-only strings (0x0101b7dc, 0x0105ac24,
0x0105afd0, 0x0105c2c8, 0x0105c30c, 0x0105c3b0, 0x0105e724, 0x01060314, 0x01064cdc, 0x0108b5bc), where an
initializer passes globals.obj's copy of the text to a setting's constructor and the code reads an object's copy of
the same bytes; and `std::codecvt<char,char,int>::id` (0x011c33e0), where the game's initializer constructs
globals.obj's copy and every read and the one write (`use_facet`'s id assignment, `FUN_00ad4fd0`) reach libcpmt's
own `id`. One storage per item would remove the question.

## One worked example per class

- **A, `g_vtblAgent` (0x010ce838).** Declared `static void* g_vtblAgent[4]`, 16 bytes; the original's item is a run of
  14 code pointers, 56 bytes, ended by the next vftable's locator slot. The original has two code relocations holding
  0x010ce838. Site 0x00d2df13 is in `FUN_00d2def0` (the constructor); the relink has that function, and its
  instruction's field holds 0x0105d468, globals.obj's copy of the 14 slots (444 bytes of island). Site 0x00d2eae5 is in
  `FUN_00d2eae0`, whose signature (`void* (unsigned)`) is a deleting destructor's; its field holds 0x00fba400, which no
  public symbol covers. It is the object's static, 16 bytes. Launch 57's rule fixed the first reference; the second,
  inside the object, was bound to the static by name.
- **B, 0x010231d8.** The original holds the double 256.0. Three storages are reached: `__real@4070000000000000` (9
  references, 256.0), globals.obj's copy (4), and `?DAT_010231d8@@3NB`, a named `const double` (11 references) whose
  8 bytes read 200.0. Every reference reads in place, 8 bytes, so those 8 bytes are compared. The literal rule keeps a
  literal only with the original's bytes, but this is a named constant, not a literal, so no rule looked at it.
- **C, 0x01186a18.** The original's descriptor there is `.?AVTESIdleForm@@`, 26 bytes. highprocess.cpp binds
  `??_R0?AVTESObjectANIO@@@8` to it; tesobjectanio_iso_variant.cpp binds the same name to 0x01186244, where the
  original has TESObjectANIO's. So the name stands for two addresses, the descriptor rule leaves it alone, and it
  resolves by name to one COMDAT. Five listed functions push it where the original pushes TESIdleForm's. The class
  names differ, so `dynamic_cast` fails both by address and by name.
- **D, 0x010c771c.** A unit declares `??_7SpawnedObject@@6B@` at 4 slots; the link relays the original's 58 slots from
  globals.obj, in an island that starts at 0x010c771c itself. The original's locator pointer at 0x010c7718 is in no
  island, and the relink's dword before the copy is 0, not relocated.
- **F, 0x011c1cd8.** Slot 1 of a run of 10 that one site of the original's code points at; that code is not in the
  relink, and nothing else of the relink points there.
- **OK (relayed), `s_TaskletManager`.** Declared 0x44 bytes; three code sites, two of them in listed functions the
  relink has, and both hold 0x0118a690, the address of `?s_TaskletManager...$fnv011f8270` in globals.obj's `.bss`
  island 0x011c3208-0x011f9131, so 0x878 bytes of the original's layout. `relink_storage` relaid; the rule, as the
  detail says, "external COMDAT variables get the original's layout (launch 54)". Debt, as `docs/link.md` records it.

## A suggested link rule per class

- **A.** A definition the decomp gives at an address where the original has a longer vftable run is a short vftable
  for every reference, its own object's included, whatever its name or storage class (`static void* g_vtbl...[n]`, an
  `int`, an `$SG` name): those references go to the original's copy. Today the rule reaches references that name the
  address through another unit, not a unit's references to its own static. And a static at a writable address keeps
  the original's layout whatever section the decomp puts it in (stops 16-17 are statics the decomp made const or that
  the island cuts at their declared end). The constants among the notes need no rule: every reference reads only the
  bytes the declaration has.
- **B.** Keep a read-only definition reached from a verified site only when its bytes are the original's over what the
  code reads there: the literal rule, extended from `$SG`/`??_C@`/`__real@` names to every named constant and string
  array; otherwise bind the reference to the original's data at that address.
- **C.** A verified site that names a type descriptor gets the descriptor at the address the original's pointer holds,
  even when other units bind the name elsewhere: bind by the site's original address, not by the name. And a binding
  `name + offset` must stay inside the storage that name has (its island, its object's declaration); where it would
  leave it, bind by the original address instead. (The 824 notes are read-only copies of equal bytes, or a second
  storage only a dynamic initializer constructs: no rule needed.)
- **D.** An island that begins at a vftable whose original has a locator pointer at slot -1 begins at that slot, so the
  copy carries the locator. (The 115 debts are the classes the original compiled without RTTI.)
- **F.** None from this method: whether the code that reaches these addresses belongs in the relink is W8's question.

## Acceptance, for W2

1. *Fixed stops at the right extents:* `s_TaskletManager` OK, 0x878 bytes, relaid. The TESWorldSpace descriptor OK:
   one storage, globals.obj's copy at 0x011099c0, reached by all 29 references. The vftable at 0x010c45cc OK, 196
   bytes; no interior slot cuts a vftable (73 interior slots reach their own slot, 9 nothing). `hkpBvTreeStreamAgent`'s
   vftable: the constructor's reference reaches 14 slots, but the destructor's still reaches 4, and the copy has no
   locator: A, stop (worked example above).
2. *Known debts flagged:* the 146 vftables without a locator are exactly stage 1's count (3,523 vftables, 3,377
   locators); 115 of them are D, debt, here, and the rest are reached through an object's own copy (which carries the
   decomp's locator) or classed by an earlier rule. `_fnv_unreachable` traps where the original has slots: 0, since no
   vftable slot within the original's extent traps. The 8 missing imports are not visible to a method that starts
   from declarations (2 IAT slots are declared; both reach the right import): W7's.
3. *Calibration (stage 1 gate):* the three measured cases exact; 82/24 interior slots accepted for the 244 (above).
4. *Everything new:* the 17 stops, the 31 A notes, 824 C notes and 335 F notes in the JSON, with the rules above.

## What this method cannot see

- Only addresses some object declares: 18,152, plus the 52,592 names objects reference without a definition (globals.obj
  provides those from your image, original layout by construction).
- No RTTI pointer propagation: 59,896 compiler records (RTTI, EH, descriptors, vftables) have no address from the
  recipe; W1, W3, W4 and W5 cover them.
- References from code no unit lists, or from listed functions the relink lacks, are not followed; data references
  only from globals.obj's copies.
- Interior pointers into a named object (`&g_obj.field`) end its gap early: false negatives, never false positives.
  Gap-measured items can include bytes the original packs after them that nothing points at (the A notes: in each,
  the code reads only what the declaration has).
- `.tls` items have names for bounds only: TLS fields are reached through SECREL offsets, not base relocations.

## Appendix: the 291 the fine and the coarse bound disagree on

Once per name and address (stage 1). "Fine" ends the original's item at the next name or relocation target, "coarse" at the next name only, so the coarse item is the longer one; every row here is shorter than the original's item by the coarse bound and not by the fine one: a relocation target (a pointer into the item, a field the code addresses directly) ends it first. By kind: string literal 151, type descriptor 55, EH record 33, variable 21, static variable 17, constant 7, function-local static 6, static of an inline function 1.

| address | name | kind | declared | fine | coarse |
|---|---|---|---:|---:|---:|
| 0x01011e2c | `??_C@_05IABAHLDD@Turbo?$AA@` | string literal | 6 | 8 | 156 |
| 0x01011ec8 | `??_C@_09JMKHMNON@Paralysis?$AA@` | string literal | 10 | 12 | 104 |
| 0x01011f6c | `??_C@_0N@LCCEENAK@Invisibility?$AA@` | string literal | 13 | 16 | 92 |
| 0x01015a40 | `__real@401c000000000000` | constant | 8 | 8 | 92 |
| 0x01017c50 | `$SG77813` | string literal | 64 | 64 | 88 |
| 0x0101a9a8 | `??_C@_0N@FICGNCHH@MeleeWeapons?$AA@` | string literal | 13 | 16 | 28 |
| 0x0101c250 | `??_C@_0ED@LNKIFPEI@MASTERFILE?3?5Unable?5to?5find?5encha@` | string literal | 67 | 68 | 76 |
| 0x0101c29c | `$SG6379` | string literal | 7 | 8 | 400 |
| 0x0101c29c | `??_C@_06EFAGIKOH@Normal?$AA@` | string literal | 7 | 8 | 400 |
| 0x0101c42c | `$SG4101` | string literal | 5 | 8 | 48 |
| 0x0101c42c | `$SG4970` | string literal | 5 | 8 | 48 |
| 0x0101c45c | `??_C@_04GJGHKIDJ@LAND?$AA@` | string literal | 5 | 8 | 200 |
| 0x0101c544 | `??_C@_04GOBFFCKL@TREE?$AA@` | string literal | 5 | 8 | 216 |
| 0x0101c61c | `??_C@_04IFDAKNKL@HAIR?$AA@` | string literal | 5 | 8 | 72 |
| 0x0101ebc4 | `??_C@_09LCKIAIBL@Triangles?$AA@` | string literal | 10 | 12 | 88 |
| 0x0101ec1c | `??_C@_06DCPPBEOJ@Actors?$AA@` | string literal | 7 | 8 | 24 |
| 0x0101f534 | `$SG3247` | string literal | 23 | 24 | 152 |
| 0x0101f5cc | `$SG225066` | string literal | 9 | 12 | 44 |
| 0x0101f5cc | `$SG225071` | string literal | 9 | 12 | 44 |
| 0x0101f5cc | `$SG261938` | string literal | 9 | 12 | 44 |
| 0x0101f5cc | `??_C@_08JLGOHOKI@Backpack?$AA@` | string literal | 9 | 12 | 44 |
| 0x0101f604 | `$SG6664` | string literal | 5 | 8 | 20 |
| 0x0101f604 | `??_C@_04BFCCBDOP@Head?$AA@` | string literal | 5 | 8 | 20 |
| 0x0101f618 | `$SG3639` | string literal | 13 | 16 | 36 |
| 0x0101f618 | `$SG4679` | string literal | 13 | 16 | 36 |
| 0x0101f618 | `$SG4768` | string literal | 13 | 16 | 36 |
| 0x0101f618 | `$SG5703` | string literal | 13 | 16 | 36 |
| 0x0101f618 | `$SG6137` | string literal | 13 | 16 | 36 |
| 0x0101f618 | `$SG6141` | string literal | 13 | 16 | 36 |
| 0x0101fb04 | `??_C@_0CE@EGLJOENN@MODELS?3?5Bad?5skin?5name?5?8?$CFs?8?5...` | string literal | 36 | 36 | 44 |
| 0x0101fd08 | `??_C@_06IIKFGJJO@GERMAN?$AA@` | string literal | 7 | 8 | 20 |
| 0x0101fe88 | `??_C@_0M@HOFLLIEO@World?5Space?$AA@` | string literal | 12 | 12 | 100 |
| 0x01020aac | `_kStr_Dismembered_Limbs` | static variable | 20 | 20 | 672 |
| 0x010293a8 | `$SG10705` | string literal | 9 | 12 | 88 |
| 0x010294a4 | `??_C@_09DAKOKMEO@Furniture?$AA@` | string literal | 10 | 12 | 20 |
| 0x01029520 | `??_C@_06KJMEDNIB@Static?$AA@` | string literal | 7 | 8 | 80 |
| 0x0103128c | `__real@42fa0000` | constant | 4 | 4 | 168 |
| 0x0103275c | `$SG3230` | string literal | 4 | 4 | 40 |
| 0x0103275c | `$SG6398` | string literal | 4 | 4 | 40 |
| 0x010330f0 | `_s_textureSetWarning` | static variable | 72 | 72 | 184 |
| 0x010331a8 | `??_C@_05EMKMBNJK@Water?$AA@` | string literal | 6 | 8 | 72 |
| 0x010391dc | `$SG5961` | string literal | 17 | 20 | 308 |
| 0x0103934c | `$SG20393` | string literal | 3 | 4 | 12 |
| 0x0103d8d0 | `??_C@_0EB@BGLFAMAN@Invalid?5script?5block?5for?5BEGIN?5o@` | string literal | 65 | 68 | 8484 |
| 0x010408ec | `??_C@_04IIAJELJL@this?$AA@` | string literal | 5 | 8 | 2296 |
| 0x0104153c | `??_C@_06CKGENIKG@Enable?$AA@` | string literal | 7 | 8 | 8396 |
| 0x01043608 | `??_C@_08LKJOMEMN@HairTint?$AA@` | string literal | 9 | 12 | 2188 |
| 0x010447cc | `$SG2917` | string literal | 9 | 12 | 512 |
| 0x010449cc | `??_C@_08GFJPCMMD@Rotation?$AA@` | string literal | 9 | 12 | 164 |
| 0x01044a7c | `??_C@_05JNKNAC@State?$AA@` | string literal | 6 | 8 | 64 |
| 0x01044adc | `$SG18488` | string literal | 6 | 8 | 16 |
| 0x01044aec | `$SG64069` | string literal | 6 | 8 | 44 |
| 0x01044aec | `_kStr_Flags` | static variable | 8 | 8 | 44 |
| 0x01044b20 | `??_C@_04LBNBCLPC@Axis?$AA@` | string literal | 5 | 8 | 36 |
| 0x01044b44 | `??_C@_09DAPGLLEF@Direction?$AA@` | string literal | 10 | 12 | 200 |
| 0x01044c28 | `??_C@_01LFCBOECM@?4?$AA@` | string literal | 2 | 4 | 104 |
| 0x01045814 | `_s_defaultBodyPartData` | static variable | 20 | 20 | 96 |
| 0x010477f4 | `??_C@_05FHMJPCKA@Start?$AA@` | string literal | 6 | 8 | 2952 |
| 0x01048384 | `$SG17817` | string literal | 8 | 8 | 184 |
| 0x01048458 | `$SG3185` | string literal | 8 | 8 | 92 |
| 0x01048458 | `$SG3204` | string literal | 8 | 8 | 92 |
| 0x01048458 | `$SG3405` | string literal | 8 | 8 | 92 |
| 0x01048458 | `$SG4148` | string literal | 8 | 8 | 92 |
| 0x01048458 | `$SG4160` | string literal | 8 | 8 | 92 |
| 0x01048458 | `$SG4181` | string literal | 8 | 8 | 92 |
| 0x01048458 | `$SG5660` | string literal | 8 | 8 | 92 |
| 0x01048458 | `$SG6114` | string literal | 8 | 8 | 92 |
| 0x01048458 | `$SG6743` | string literal | 8 | 8 | 92 |
| 0x01048458 | `??_C@_07NALHMFBO@Forward?$AA@` | string literal | 8 | 8 | 92 |
| 0x0104aff0 | `??_C@_0EJ@GCHHJLDM@MASTERFILE?3?5Could?5not?5find?5targe@` | string literal | 73 | 76 | 964 |
| 0x0104b3b4 | `$SG12472` | string literal | 12 | 12 | 112 |
| 0x0104b3b4 | `$SG12536` | string literal | 12 | 12 | 112 |
| 0x0104b3b4 | `$SG9947` | string literal | 12 | 12 | 112 |
| 0x0104b3b4 | `$SG9948` | string literal | 12 | 12 | 112 |
| 0x0104c920 | `??_C@_03EPIHIPBL@Sad?$AA@` | string literal | 4 | 4 | 36 |
| 0x0104ce58 | `??_C@_06KOKHNNIE@Repair?$AA@` | string literal | 7 | 8 | 276 |
| 0x01063538 | `??_C@_04FHAFIFCK@VATS?$AA@` | string literal | 5 | 8 | 648 |
| 0x010637c0 | `$SG2663` | string literal | 5 | 8 | 20 |
| 0x010637d4 | `$SG6679` | string literal | 6 | 8 | 388 |
| 0x010637d4 | `?kStr10@?1??DrawDebugInfo@FUN_00710ad0_shell@@QAEXXZ@4QBDB` | function-local static | 6 | 8 | 388 |
| 0x010639ec | `??_C@_04MOIHHPNJ@Stop?$AA@` | string literal | 5 | 8 | 24 |
| 0x01063a04 | `??_C@_01IDAFKMJL@_?$AA@` | string literal | 2 | 4 | 16 |
| 0x01063a14 | `??_C@_01JLIPDDHJ@?3?$AA@` | string literal | 2 | 4 | 160 |
| 0x01063cbc | `$SG2875` | string literal | 2 | 4 | 28 |
| 0x01063cbc | `??_C@_01KMDKNFGN@?1?$AA@` | string literal | 2 | 4 | 28 |
| 0x01063d68 | `??_C@_01GEODFPGF@?8?$AA@` | string literal | 2 | 4 | 20 |
| 0x01063dd4 | `$SG5485` | string literal | 2 | 4 | 68 |
| 0x01063e18 | `$SG3947` | string literal | 2 | 4 | 16 |
| 0x01063e18 | `$SG7500` | string literal | 2 | 4 | 16 |
| 0x01063e18 | `??_C@_01LBDDMOBJ@?$FN?$AA@` | string literal | 2 | 4 | 16 |
| 0x01063e18 | `_s_lit2` | static variable | 4 | 4 | 16 |
| 0x01063e28 | `$SG7491` | string literal | 2 | 4 | 12 |
| 0x01063e28 | `_s_lit1` | static variable | 4 | 4 | 12 |
| 0x01063e34 | `??_C@_01EJNLAFE@P?$AA@` | string literal | 2 | 4 | 80 |
| 0x01063ee8 | `??_C@_01LAKCGALK@9?$AA@` | string literal | 2 | 4 | 12 |
| 0x01063ef4 | `??_C@_01KJLJFBPL@8?$AA@` | string literal | 2 | 4 | 12 |
| 0x01063f00 | `??_C@_01COCBENDE@7?$AA@` | string literal | 2 | 4 | 12 |
| 0x01063f18 | `??_C@_01BMBHCPLG@5?$AA@` | string literal | 2 | 4 | 12 |
| 0x01063f24 | `??_C@_01FAMBOPH@4?$AA@` | string literal | 2 | 4 | 12 |
| 0x01063f30 | `??_C@_01EKENIIDA@3?$AA@` | string literal | 2 | 4 | 12 |
| 0x01063f3c | `??_C@_01FDFGLJHB@2?$AA@` | string literal | 2 | 4 | 12 |
| 0x01063f48 | `??_C@_01HIHLOKLC@1?$AA@` | string literal | 2 | 4 | 2948 |
| 0x01064acc | `?kStr9@?1??DrawDebugInfo@FUN_00710ad0_shell@@QAEXXZ@4QBDB` | function-local static | 4 | 4 | 44 |
| 0x01068ee0 | `??_C@_0EO@KDIKEJLH@MASTERFILE?3?5Unable?5to?5find?5Packa@` | string literal | 78 | 80 | 228 |
| 0x010692d0 | `$SG7508` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8144` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8147` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8154` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8158` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8160` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8174` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8176` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8178` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8180` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8182` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8198` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8200` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8203` | string literal | 2 | 4 | 20 |
| 0x010692d0 | `$SG8208` | string literal | 2 | 4 | 20 |
| 0x0106ea1c | `__real@3f7ff972` | constant | 4 | 4 | 40 |
| 0x01073868 | `??_C@_0BO@COMEOKHN@Interface?2Stats?2face_?$CF02d?4dds?$AA@` | string literal | 30 | 32 | 96 |
| 0x0107506c | `??_C@_0BC@EPELGCFA@MapMarkerTemplate?$AA@` | string literal | 18 | 20 | 712 |
| 0x0107681c | `$SG4967` | string literal | 15 | 16 | 40 |
| 0x0107681c | `$SG4969` | string literal | 15 | 16 | 40 |
| 0x0107681c | `$SG4971` | string literal | 15 | 16 | 40 |
| 0x0107681c | `$SG4973` | string literal | 15 | 16 | 40 |
| 0x0107681c | `$SG4975` | string literal | 15 | 16 | 40 |
| 0x0107681c | `$SG4977` | string literal | 15 | 16 | 40 |
| 0x0107681c | `$SG4979` | string literal | 15 | 16 | 40 |
| 0x0107681c | `$SG4981` | string literal | 15 | 16 | 40 |
| 0x0107681c | `_kCylinderFormat` | static variable | 20 | 16 | 40 |
| 0x01077564 | `??_C@_06NGFIDCEO@_user0?$AA@` | string literal | 7 | 8 | 192 |
| 0x0107ca80 | `??_C@_09JKPGEJCH@Interface?$AA@` | string literal | 10 | 12 | 40 |
| 0x0107f540 | `??_C@_0BB@MCOOEGGJ@Global?5Variables?$AA@` | string literal | 17 | 20 | 52 |
| 0x0108cde8 | `$SG3799` | string literal | 7 | 8 | 76 |
| 0x01090b68 | `$SG2706` | string literal | 13 | 16 | 88 |
| 0x01090b68 | `$SG4943` | string literal | 13 | 16 | 88 |
| 0x01090b68 | `_text_0` | static variable | 16 | 16 | 88 |
| 0x0109652c | `??_C@_0P@JHBBEBCP@m_usNumInterps?$AA@` | string literal | 15 | 16 | 28 |
| 0x010a2f3c | `$SG27253` | string literal | 11 | 12 | 20 |
| 0x010a5630 | `$SG2999` | string literal | 31 | 32 | 48 |
| 0x010a5798 | `__real@c01c000000000000` | constant | 8 | 8 | 24 |
| 0x010a57b8 | `__real@c018000000000000` | constant | 8 | 8 | 32 |
| 0x010a63f8 | `_z_errmsg` | variable | 40 | 16 | 88 |
| 0x010b7d5c | `??_C@_0BF@FJMPDLOM@DISPLAY_WATER_HEIGHT?$AA@` | string literal | 21 | 24 | 100 |
| 0x010bd564 | `??_C@_07CEBKCBCF@NumMods?$AA@` | string literal | 8 | 8 | 44 |
| 0x010c1488 | `_kIniName` | static variable | 12 | 12 | 28 |
| 0x010c2c00 | `$SG15104` | string literal | 4 | 4 | 52 |
| 0x010c3a18 | `$SG10678` | string literal | 4 | 4 | 24 |
| 0x010c3a50 | `??_C@_0EL@CAMHEMMF@0x72a843c2?90x3bbeff2a?32011?910?929@` | string literal | 75 | 2 | 80 |
| 0x010c54e0 | `??_C@_09LADIOLDL@fHeirGain?$AA@` | string literal | 10 | 12 | 776 |
| 0x010c5854 | `??_C@_09DONNHGPJ@COLFILTER?$AA@` | string literal | 10 | 12 | 376 |
| 0x010c7384 | `??_C@_0CD@DHMNJPLM@Rigid?5Body?5name?5could?5not?5be?5fou@` | string literal | 35 | 36 | 132 |
| 0x010c8700 | `??_C@_0DH@LJJPPHIK@?5?$CK?5Do?5you?5have?5more?5than?5327...` | string literal | 55 | 56 | 88 |
| 0x010cc460 | `??_C@_05HIFJDKLD@array?$AA@` | string literal | 6 | 8 | 40 |
| 0x010cfdf8 | `??_C@_09OFCENBBL@indices16?$AA@` | string literal | 10 | 12 | 64 |
| 0x010d23c0 | `??_C@_0BG@MKCIHKAA@TthkpBroadphaseViewer?$AA@` | string literal | 22 | 24 | 64 |
| 0x010d40ec | `??_C@_0P@LKILCBJD@TtEndOfStepCbs?$AA@` | string literal | 15 | 16 | 308 |
| 0x010d4790 | `??_C@_08IPCLAMCO@typeName?$AA@` | string literal | 9 | 12 | 256 |
| 0x010d4e08 | `??_C@_09GPGAJHPD@?$CIunknown?$CJ?$AA@` | string literal | 10 | 4 | 16 |
| 0x010d4e18 | `??_C@_0BLE@JGKDEAJO@?$CK?$CK?$CK?$CK?$CK?$CK?$CK?$CK?$CK?...` | string literal | 436 | 436 | 452 |
| 0x010d6234 | `??_C@_0O@CIOICHDJ@?$CJ?5annotation?4?$AA@` | string literal | 14 | 16 | 40 |
| 0x010d6280 | `??_C@_0FG@FODNIKKE@Call?5hkSerializeDeprecated?3?3init@` | string literal | 86 | 88 | 112 |
| 0x010d656c | `??_C@_0DJ@IEDJGCCN@?8?5is?5not?5registered?5in?5the?5hkDat@` | string literal | 57 | 60 | 76 |
| 0x010d6c70 | `??_C@_0CM@MJFLCHPF@?4?5Please?5make?5sure?5the?5class?5is?5@` | string literal | 44 | 44 | 116 |
| 0x010da2bc | `__real@2d2febff` | constant | 4 | 4 | 2368 |
| 0x010dbb58 | `__real@322bcc76` | constant | 4 | 4 | 240 |
| 0x010dc4a0 | `??_C@_0N@LJJHEBIN@vertexBuffer?$AA@` | string literal | 13 | 16 | 336 |
| 0x010e29d4 | `??_C@_06JGDBBKLF@chunks?$AA@` | string literal | 7 | 8 | 76 |
| 0x01140cb0 | `__TI1?AVLengthError@fnv_0065f640@@` | EH record | 16 | 16 | 584 |
| 0x01140cb0 | `__TI3?AUBxLengthError@xlenb0f@@` | EH record | 16 | 16 | 584 |
| 0x01140cb0 | `__TI3?AVlength_error@std@@` | EH record | 16 | 16 | 584 |
| 0x01140ef8 | `__TI1?AULengthErrB9739@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI1?AULengthErrorB9431@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI1?AUS_0065e550_Err@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI1?AVC658CA0BadAlloc@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI1?AVbad_alloc@std@fnv_0065e430@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI1?AVbad_alloc@std@fnv_0065f9e0@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI1?AVbad_alloc@std@fnv_0065fa30@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI2?AULengthErrorB9718@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI2?AUS_00ad53d0_bad@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI2?AUbad_alloc@std@@` | EH record | 16 | 16 | 167512 |
| 0x01140ef8 | `__TI2?AVbad_alloc@std@@` | EH record | 16 | 16 | 167512 |
| 0x01169d88 | `__sehtable$?SetDebuggerThreadName@@YAXKPBD@Z` | static variable | 28 | 28 | 9756 |
| 0x0116c3a4 | `__TI3?AVfailure@ios_base@std@fnv_00ac9ff0@@` | EH record | 16 | 16 | 2580 |
| 0x0116cdb8 | `__TI1?AUGvBadCast@widenad3@@` | EH record | 16 | 16 | 11084 |
| 0x0116cdb8 | `__TI2?AVbad_cast@std@@` | EH record | 16 | 16 | 11084 |
| 0x0116f904 | `__TI1?AVexception@std@fnv_00b05420@@` | EH record | 16 | 16 | 2688 |
| 0x01170384 | `__TI1?AUS00b092a0_Exc@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI2?AUFUN_00b09480@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI2?AUFUN_00b09480@LodErrorDetail@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI2?AUFUN_00b09480@fnv_00b09960@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI2?AUFUN_00b09480@fnv_00b0a490@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI2?AUFUN_00b09480@fnv_00b0d810@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI2?AUFUN_00b09480@fnv_00b2cbc0@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI2?AUS00b3d1b0_Err@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI3?AUIdvFileError@fnv_00b2d090@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI3?AUSpdParseError@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI3?AUSptError@@` | EH record | 16 | 16 | 3288 |
| 0x01170384 | `__TI3?AVIdvFileError@@` | EH record | 16 | 16 | 3288 |
| 0x0117105c | `__TI2?AVruntime_error@std@@` | EH record | 16 | 16 | 8736 |
| 0x0117327c | `__TI3?AVout_of_range@std@@` | EH record | 16 | 16 | 1904 |
| 0x011739ec | `__TI2?AVlogic_error@std@@` | EH record | 16 | 16 | 48620 |
| 0x0117f7d8 | `__sehtable$?FUN_00d87940@Thr_00d87940@@QAEHKKPBDK@Z` | static variable | 12 | 12 | 3668 |
| 0x01183158 | `??_R0?AUTESFullName@@@8` | type descriptor | 26 | 28 | 60 |
| 0x01183158 | `??_R0?AVTESFullName@@@8` | type descriptor | 26 | 28 | 60 |
| 0x01183594 | `??_R0?AVEnchantmentItem@@@8` | type descriptor | 30 | 32 | 560 |
| 0x011837c4 | `??_R0?AVEffectSetting@@@8` | type descriptor | 28 | 28 | 308 |
| 0x01183b2c | `??_R0?AUBSExtraData@@@8` | type descriptor | 26 | 28 | 88 |
| 0x01183b2c | `??_R0?AVBSExtraData@@@8` | type descriptor | 26 | 28 | 88 |
| 0x01184078 | `??_R0?AUExtraSpecialRenderFlags@@@8` | type descriptor | 38 | 40 | 76 |
| 0x01184208 | `??_R0?AVExtraHealthPerc@@@8` | type descriptor | 30 | 32 | 168 |
| 0x011842b0 | `??_R0?AUExtraPrimitive@@@8` | type descriptor | 29 | 32 | 248 |
| 0x01184864 | `??_R0?AVExtraHotKey@@@8` | type descriptor | 26 | 28 | 92 |
| 0x011848d8 | `??_R0?AUExtraWeaponModFlags@@@8` | type descriptor | 34 | 36 | 72 |
| 0x0118495c | `??_R0?AUExtraCombatStyle@@@8` | type descriptor | 31 | 32 | 288 |
| 0x01184b10 | `??_R0?AVExtraStartingPosition@@@8` | type descriptor | 36 | 36 | 176 |
| 0x01184bc0 | `??_R0?AVExtraAction@@@8` | type descriptor | 26 | 28 | 64 |
| 0x01184c00 | `??_R0?AUExtraOriginalReference@@@8` | type descriptor | 37 | 40 | 152 |
| 0x01184c98 | `??_R0?AVExtraSeed@@@8` | type descriptor | 24 | 24 | 60 |
| 0x01184cf4 | `??_R0?AUExtraEncounterZone@@@8` | type descriptor | 33 | 36 | 136 |
| 0x01184d7c | `??_R0?AVExtraEnableStateParent@@@8` | type descriptor | 37 | 40 | 80 |
| 0x01184dcc | `??_R0?AUExtraRandomTeleportMarker@@@8` | type descriptor | 40 | 40 | 80 |
| 0x01184dcc | `??_R0?AVExtraRandomTeleportMarker@@@8` | type descriptor | 40 | 40 | 80 |
| 0x01184e1c | `??_R0?AUExtraLinkedRef@@@8` | type descriptor | 29 | 32 | 104 |
| 0x01184e1c | `??_R0?AVExtraLinkedRef@@@8` | type descriptor | 29 | 32 | 104 |
| 0x01184f74 | `??_R0?AVExtraMultiBoundData@@@8` | type descriptor | 34 | 36 | 1452 |
| 0x0118584c | `??_R0?AUTESAnimation@@@8` | type descriptor | 27 | 28 | 2040 |
| 0x0118584c | `??_R0?AVTESAnimation@@@8` | type descriptor | 27 | 28 | 2040 |
| 0x01186584 | `??_R0?AVTESObjectACTI@@@8` | type descriptor | 28 | 28 | 444 |
| 0x01187788 | `??_R0?AVBGSTextureSet@@@8` | type descriptor | 28 | 28 | 144 |
| 0x011878ec | `??_R0?AVNiControllerSequence@@@8` | type descriptor | 35 | 36 | 476 |
| 0x0118861c | `??_R0?AVBSMultiBoundOBB@@@8` | type descriptor | 30 | 32 | 112 |
| 0x011890e0 | `_s_uiLastFrame` | static variable | 4 | 4 | 164 |
| 0x011899e8 | `??_R0?AVTESRegionDataWeather@@@8` | type descriptor | 35 | 36 | 552 |
| 0x01189e04 | `??_R0?AVBGSTalkingActivator@@@8` | type descriptor | 34 | 36 | 72 |
| 0x01189e4c | `??_R0?AVTESMagicTargetForm@@@8` | type descriptor | 33 | 36 | 72 |
| 0x0118a6d4 | `??_R0?AVHighProcess@@@8` | type descriptor | 26 | 28 | 128 |
| 0x0118ac2c | `??_R0?AVTESChildCell@@@8` | type descriptor | 27 | 28 | 116 |
| 0x0118b6b4 | `??_R0?AUNavMesh@@@8` | type descriptor | 22 | 24 | 64 |
| 0x0118b6b4 | `??_R0?AVNavMesh@@@8` | type descriptor | 22 | 24 | 64 |
| 0x0118b7ac | `??_R0?AUIntSeenData@@@8` | type descriptor | 26 | 28 | 2132 |
| 0x0118c268 | `??_R0?AUBGSCameraPath@@@8` | type descriptor | 28 | 28 | 248 |
| 0x0118c268 | `??_R0?AVBGSCameraPath@@@8` | type descriptor | 28 | 28 | 248 |
| 0x0118c6f4 | `??_R0?AVFleePackage@@@8` | type descriptor | 26 | 28 | 904 |
| 0x0119f34c | `??_R0?AUMenu@@@8` | type descriptor | 19 | 20 | 48 |
| 0x0119f34c | `??_R0?AVMenu@@@8` | type descriptor | 19 | 20 | 48 |
| 0x0119f394 | `??_R0?AVDialogMenu@@@8` | type descriptor | 25 | 28 | 56 |
| 0x0119f49c | `??_R0?AUTileMenu@@@8` | type descriptor | 23 | 24 | 48 |
| 0x0119f49c | `??_R0?AVTileMenu@@@8` | type descriptor | 23 | 24 | 48 |
| 0x0119f4cc | `??_R0?AUTile@@@8` | type descriptor | 19 | 20 | 100 |
| 0x0119f4cc | `??_R0?AVTile@@@8` | type descriptor | 19 | 20 | 100 |
| 0x0119f704 | `??_R0?AVTextEditMenu@@@8` | type descriptor | 27 | 28 | 84 |
| 0x0119f758 | `??_R0?AVContainerMenu@@@8` | type descriptor | 28 | 28 | 1176 |
| 0x011a0980 | `??_R0?AVUserOption@StartMenu@@@8` | type descriptor | 35 | 36 | 256 |
| 0x011a28e0 | `??_R0?AUArrowProjectile@@@8` | type descriptor | 30 | 32 | 1792 |
| 0x011a28e0 | `??_R0?AVArrowProjectile@@@8` | type descriptor | 30 | 32 | 1792 |
| 0x011a3328 | `??_R0?AVTrespassPackage@@@8` | type descriptor | 30 | 32 | 84 |
| 0x011a39c8 | `??_R0?AUAlarmPackage@@@8` | type descriptor | 27 | 28 | 268 |
| 0x011a39c8 | `??_R0?AVAlarmPackage@@@8` | type descriptor | 27 | 28 | 268 |
| 0x011aea98 | `_g_fRadiansPerRevolution` | static variable | 4 | 4 | 80 |
| 0x011afed4 | `_FNV_k_011afed4` | static variable | 4 | 4 | 416 |
| 0x011b1864 | `_DAT_011b1864` | static variable | 4 | 4 | 60 |
| 0x011b1bd0 | `?magicQuad@?1??convertToUint16@hkVector4Util_S@@YAXABVhkV...` | static of an inline function | 16 | 16 | 44 |
| 0x011b1bd0 | `_V4C` | static variable | 16 | 16 | 44 |
| 0x011b845c | `??_C@_05FMPMMKKA@?$CB?$CC?$CD$?$CF?$AA@` | string literal | 6 | 8 | 196 |
| 0x011c1340 | `?fOneThird@?CAD@??FUN_00ea3d60@@YA_NMABUReworkBox@@ABVRew...` | function-local static | 4 | 4 | 892 |
| 0x011c3cb4 | `?g_011c3cb4@@3VGlobalObject2_0045cfe0@@A` | variable | 4 | 4 | 12 |
| 0x011ca3b8 | `?g_011ca3b8@@3VGlobalObject_006815c0@@A` | variable | 4 | 4 | 12 |
| 0x011ca3d4 | `?g_011ca3d4@@3VGlobalObject_006815c0@@A` | variable | 4 | 4 | 12 |
| 0x011d0b78 | `?originalRuntimeFloatSetting798@@3V?$SettingT@VGameSettin...` | variable | 12 | 12 | 24 |
| 0x011d1488 | `?originalRuntimeFloatSetting886@@3V?$SettingT@VGameSettin...` | variable | 12 | 12 | 24 |
| 0x011d33f0 | `?g_011d33f0@@3VGlobalObject_0040c150@@A` | variable | 4 | 4 | 12 |
| 0x011dd958 | `?g_011dd958@@3VGlobalObject_006815c0@@A` | variable | 4 | 4 | 12 |
| 0x011debac | `?g_011debac@@3VGlobalObject_0045cfe0@@A` | variable | 4 | 4 | 12 |
| 0x011deec0 | `?g_011deec0@@3VGlobalObject_0045cfe0@@A` | variable | 4 | 4 | 12 |
| 0x011e05d0 | `?g_011e05d0@@3VGlobalObject_006815c0@@A` | variable | 4 | 4 | 12 |
| 0x011e05e0 | `?g_011e05e0@@3VGlobalObject_006815c0@@A` | variable | 4 | 4 | 12 |
| 0x011f3468 | `?g_011f3468@@3VSetting_01017720_011f96a0@@A` | variable | 12 | 4 | 100 |
| 0x011f6ee0 | `?g_011f6ee0@@3VSetting_01017720_011f96a0@@A` | variable | 12 | 4 | 16 |
| 0x011f8f08 | `?$S1@?1??FUN_00b40c80@P133Owner@@QAE?AUP133List@@XZ@4IA` | function-local static | 4 | 4 | 8 |
| 0x011f9148 | `?g_011f9148@@3UGlobalObjectO2_0045cfe0@@A` | variable | 1 | 4 | 12 |
| 0x011f9148 | `?g_011f9148@@3VGlobalObjectO2_0045cfe0@@A` | variable | 4 | 4 | 12 |
| 0x01267bcc | `_DAT_01267bcc` | static variable | 4 | 4 | 8 |
| 0x01268294 | `?$S1@?4??FUN_00ca09e0@S_00ca09e0_Obj@@QAEXPAUS_00ca09e0_T...` | function-local static | 4 | 4 | 8 |
| 0x01268fb0 | `?$S1@?1??FUN_00d58ee0@MatchShape@@QBEXABUMatchVector@@AAU...` | function-local static | 4 | 4 | 8 |
| 0x0126fb90 | `?g_0126fb90@@3VGlobalObjectO2_00ec3289@@A` | variable | 4 | 4 | 16 |
| 0x0126fc49 | `?g_0126fc49@@3VGlobalObjectO2_00ec3289@@A` | variable | 4 | 7 | 75 |
| 0x0126fc94 | `?g_0126fc94@@3VGlobalObjectO2_00ec3289@@A` | variable | 4 | 1 | 260 |
| 0x0126fd98 | `?DAT_0126fd98@@3IA` | variable | 4 | 4 | 2892 |
| 0x012722c0 | `?DAT_tls_0x2c0@@3HA` | variable | 4 | 4 | 320 |
