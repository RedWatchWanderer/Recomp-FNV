# Static check W2 "symbols": what the decomp declares against what the original has

Worker W2 of the eight static checks in `docs/image_diff/spec.md`. Snapshot: `tools/link.py` at cbecb92, relink
SHA-256 b25039b4…f339, original 826949ea…e672. One command, about 30 s, reads only the snapshot, the recipe through
the junction, the 2,988 built objects in `C:\fnv-toolchain\obj` (the objects the snapshot was linked from: 15 rebuilt
after patch 0001, none since) and your plain image:

```
python tools/image_diff/symbols.py            # stage 1 table + stage 2 classes -> tools/out/image_diff_symbols.json
python tools/image_diff/symbols.py --stage 1  # the gate's table only
```

Outputs (gitignored, addresses, sizes and names only): `tools/out/image_diff_symbols.json` (the spec's format, one item
per original address an object declares, 18,152 items), `tools/out/image_diff_symbols_table.json` (stage 1: one row
per object and data symbol, 107,299 rows); `--records FILE` adds stage 2's per-address evidence.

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
units bind to several addresses get none. Compiler records no map names (RTTI records, EH tables, vftables of classes
whose constructor no unit lists) get none either: A1.4 places them by following the original's pointers from known
vftables, but that is `link.py`'s own mechanism, and W4 checks it; using it here would make W2 a second W4.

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

**What the relink gives the address.** The map names every public symbol and globals.obj's islands keep the original's
layout, but two things make the map alone unreliable: it lists no static data (its "Static symbols" are 26,001 static
functions), and a name can stand for several addresses (a unit binds `??_R0?AVTESFaction@@@8` to TESNPC's descriptor).
So stage 2 reads where the relink's references actually point. For each of the original's relocations that holds the
address, the same field in the relink: in the relink's copy of the listed function that holds the site (a listed
function has the original's bytes, so the offset is the same), or in globals.obj's copy of the original's data (4,467
pointers). The offset is only as good as the function's placement, so every such function is compared whole with the
relink's copy first: 28,254 functions, and outside the fields that either image or the function's own object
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

**The 244.** Two attempts did not reproduce `link.py`'s 244, and they should not: `link.py` counts every fine bound
of its own generator that falls inside its runs (relocation targets from code and from data, A1.4 names, placement
ends it did not judge bogus), over runs that start at RTTI-propagated vftables and stop at the next placement. W2 counts
what its own boundary set would have cut: 82 in all code-pointer runs, 24 in vftables (runs starting at a locator or a
`??_7` name). What matters for the acceptance is the property, and it holds: no interior slot cuts a vftable here.

Declared against original at stage 1 (gap only, once per name and address): equal 6,343, alignment padding 6,462,
shorter 8,819, longer 594. With the coarse boundaries (names only) 9,110 are shorter: the two bounds disagree on 291.

## Stage 2: the classes

18,152 original addresses an object declares (in a data region), each classed once, by the storages the relink's
references reach (84,964 references translated: 80,497 from listed functions the relink has, 4,467 from globals.obj's
copies of the original's data; 1,267 sites in code no unit lists and 2,840 in listed functions the relink does not
have are not followed). 354 addresses nothing in the relink reaches: 326 the original reaches, only from code the
relink does not have or no unit lists (F, note: whether that code should be there is W8's question), 28 nothing in
either image reaches (OK).

| class | stop | debt | note | what |
|---|---:|---:|---:|---|
| A extent | 7 | | 33 | a reference reaches a storage shorter than the original's item |
| B content | 2 | | | a reference reaches a storage whose bytes, as far as the code reads them, are not the original's |
| C identity | 4 | | 824 | a reference reaches another item (4), or one item has several storages (824, all read-only copies or never both used) |
| D trapped | 2 | 115 | | a vftable with no RTTI locator at slot -1 (115: the original has none either) |
| F reach | | | 326 | the original reaches it, nothing in the relink does |
| OK | | 8,763 | 8,076 | debt: globals.obj gives the original's layout (4,871 of them declared shorter); note: the object's own storage covers the item (8,046), unreferenced in both (28), the IAT (2) |

By kind: strings 7,302 (590 C, 1 B, 257 F), data 7,036 (25 A, 50 C, 1 B, 17 F), vftables 2,365 (7 A, 6 C, 117 D,
23 F), statics 1,114 (8 A, 175 C, 26 F), type descriptors 295 (5 C), TLS 27 (1 F), tables 11 (2 C, 2 F), IAT slots 2.

**Declared short: relayed or still short.** 5,047 addresses are declared shorter than the original's item. The link
already relays 4,871 of them (globals.obj, the original's layout); 39 are still short (A), 117 are relayed vftables
without their locator (D), 15 are not reached in the relink (F), 3 in neither image, one reaches another item, one
reads other bytes.

| declared shorter | addresses | relayed (OK) | still short (A) | other |
|---|---:|---:|---:|---|
| variables (global object stubs) | 3,106 | 3,102 | | 1 F, 3 unreferenced |
| vftables | 1,837 | 1,704 | 3 | 116 D no locator, 14 F |
| vftables declared as plain data | 36 | 32 | 3 | 1 D no locator |
| constants | 26 | | 25 | 1 C |
| function-local statics | 24 | 23 | 1 | |
| static variables | 8 | 1 | 7 | |
| strings | 7 | 6 | | 1 B |
| statics of inline functions, guard flags | 3 | 3 | | |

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

**A second storage only an initializer touches** is classed as not used (a dynamic initializer, `??__E`, constructs a
storage; the code reads the other). That is harmless only while the initializer's copy is never read, so the 11
addresses are named here rather than left among the notes: ten read-only strings (0x0101b7dc, 0x0105ac24,
0x0105afd0, 0x0105c2c8, 0x0105c30c, 0x0105c3b0, 0x0105e724, 0x01060314, 0x01064cdc, 0x0108b5bc), where an
initializer passes globals.obj's copy of the text to a setting's constructor and the code reads an object's copy of
the same bytes; and `std::codecvt<char,char,int>::id` (0x011c33e0), where the game's initializer constructs
globals.obj's copy and every read and the one write (`use_facet`'s id assignment, `FUN_00ad4fd0`) reach libcpmt's
own `id`. One storage per item would remove the question.

Whether the game ever runs these paths is W6 and W8's question. Stops 2-4 sit in one function, stops 1 and 7 mostly in
Havok's visual-debugger viewers and spawn code. Stops 10-12 change what `dynamic_cast` answers: an idle collection
built through stop 12 would find no `TESIdleForm`. Stop 8 changes a constant that face-texture and combat code read.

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
- **OK (relayed), `s_TaskletManager`.** Declared 0x44 bytes; three code sites, two of them in listed functions the
  relink has, and both hold 0x0118a690,
  the address of `?s_TaskletManager...$fnv011f8270` in globals.obj's `.bss` island 0x011c3208-0x011f9131, so 0x878
  bytes of the original's layout. Debt, as `docs/link.md` records it.

## A suggested link rule per class

- **A.** A definition the decomp gives at an address where the original has a longer vftable run is a short vftable
  for every reference, its own object's included, whatever its name or storage class (`static void* g_vtbl...[n]`, an
  `int`, an `$SG` name): those references go to the original's copy. Today the rule reaches references that name the
  address through another unit, not a unit's references to its own static. The constants (33 notes) need no rule:
  every reference reads only the bytes the declaration has.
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

## Acceptance, for W2

1. *Fixed stops at the right extents:* `s_TaskletManager` OK, 0x878 bytes, relayed. The TESWorldSpace descriptor OK:
   one storage, globals.obj's copy at 0x011099c0, reached by all 29 references. The vftable at 0x010c45cc OK, 196
   bytes; no interior slot cuts a vftable. `hkpBvTreeStreamAgent`'s vftable: the constructor's reference reaches 14
   slots, but the destructor's still reaches 4, and the copy has no locator: A, stop (worked example above).
2. *Known debts flagged:* the 146 vftables without a locator are exactly stage 1's count (3,523 vftables, 3,377
   locators); 115 of them are D, debt, here, and the rest are reached through an object's own copy (which carries the
   decomp's locator) or classed by an earlier rule. `_fnv_unreachable` traps where the original has slots: 0, since no
   vftable slot within the original's extent traps. The 8 missing imports are not visible to a method that starts
   from declarations (2 IAT slots are declared; both reach the right import): W7's.
3. *Calibration (stage 1 gate):* the three measured cases exact; the 244 not reproduced, by definition (above).
4. *Everything new:* the 15 stops, the 33 A notes, 824 C notes and 326 F notes in the JSON, with the rules above.

## What this method cannot see

- Only addresses some object declares: 18,152, plus the 52,592 names objects reference without a definition (globals.obj
  provides those from your image, original layout by construction).
- No RTTI pointer propagation: 59,896 compiler records (RTTI, EH, descriptors, vftables) have no address from the
  recipe. They could be placed the A1.4 way; that is W4's ground.
- References from code no unit lists, or from listed functions the relink lacks, are not followed; data references
  only from globals.obj's copies.
- Interior pointers into a named object (`&g_obj.field`) end its gap early: false negatives, never false positives.
  Gap-measured items can include bytes the original packs after them that nothing points at (the 33 A notes: in each,
  the code reads only what the declaration has).
- `.tls` items have names for bounds only: TLS fields are reached through SECREL offsets, not base relocations.
- The Ghidra export (`tools/out/ghidra_functions.json`) covers executable memory only; it gives no data bounds and is
  not used here (data types are W3's method).
