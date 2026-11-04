# Static check W8 "reach": what the original can reach that the relink cannot

(Worker W8 of the eight checks in `docs/image_diff/spec.md`, 2026-11-03, on the snapshot of commit cbecb92: relink
SHA-256 b25039b4..., your plain image 826949ea....) Tool: `tools/image_diff/reach.py`; output
`tools/out/image_diff_reach.json` (gitignored, addresses and names only).

```
python tools/image_diff/reach.py --stage 1      # the original's graph and the gate numbers (about 20 s)
python tools/image_diff/reach.py                # + the comparison and the JSON (about 40 s)
```

It reads the snapshot (`C:/fnv-toolchain/image_diff/snapshot/`), your plain image, `fnv_decomp/build/units.json` and,
from the main checkout's `tools/out/`, the A1.3 inventory (`out_of_scope.json`) and the Ghidra export
(`ghidra_functions.json`). The decoded branches are cached (`--cache`, default `tools/out/`).

## Method

**Every other check compares the relink's items with the original's. This one asks a different question: which
items the original's own references can reach, and whether the relink reaches the same items through the same
references.** A linker keeps only what is reachable, so what the relink lacks is the shadow of a reference the relink
does not reproduce; the finding is that reference (the *frontier*), not the missing function behind it.

1. **Items of the original.** The recipe's 68,657 listed functions (68,667 rows, 10 addresses listed twice) and
   1,954 EH tails; the A1.3 inventory's 10,634 other pieces of `.text` (8,614 EH pieces, 702 runtime sections, 534
   initialisers, 362 NVAPI pieces, 286 atexit destructors, 125 unlisted functions, 11 import thunks); Ghidra's
   functions for anything left (none: the inventory covers every unlisted range). Data is cut at every address
   something names (units' maps, globals.obj's names and islands, RTTI records, IAT slots) and at every relocation
   target: 65,203 data items, 3,415 vftables, 14,791 RTTI records, 297 IAT slots, 4 initialiser tables.
   - *A vftable is one item* from its locator slot to the end of its run of relocated code pointers, and an
     initialiser table is one item, whatever names lie inside (link.py's rule since launch 63). Vftables come from
     the RTTI work list (2,328), the recipe's `??_7` names (5) and every run behind a valid complete-object locator
     (1,082 more: classes the link does not place, runtime classes).
   - *Why cut data at relocation targets* (the spec's extent) rather than only at names: a first run with names only
     merged libcmt's SEH scope tables into one 10 KB item, so reaching one runtime function reached them all. `--coarse`
     keeps that variant for comparison.
2. **References.** Every relative branch that leaves its item, decoded from your image: Ghidra's code runs linearly
   (11.6 MB), then recursive descent from every known code address Ghidra left (item entries, branch targets, code
   pointers in data, jump-table entries found through the relocations): 15,717 paths, 77,993 instructions, 11.87 MB
   decoded in all, 3 decode errors. Ghidra had left 1,427 listed functions undisassembled (script command handlers,
   virtual functions only data reaches), so its export alone would have missed their calls. Plus every base
   relocation: 323,245 branches and 351,931 relocations, 474,671 distinct item-to-item edges.
3. **Roots** (the brief's): the real entry point 0x00ecc4db, the TLS callbacks (none), the initialiser tables
   (17,738 entries) and every vftable slot (62,719) and table slot (8,368) holding a code pointer. *Not roots:*
   12,513 slots of the compiler's C++ EH metadata (4,347 FuncInfos: unwind actions, catch handlers) and 108 slots of
   90 SEH scope tables (`push -2; push offset table; push offset __except_handler4`, or libcmt's
   `push n; push offset table; call __SEH_prolog4`). They point back into their own function, so as roots they make
   every function with exception handling reachable; reached through their function, they are walked like any data.
4. **Two walks.** By the brief's roots, and a strict one (entry, initialiser tables, TLS) whose reach is a chain
   from the entry point. The strict walk sets severity: a place it reaches is *stop*, a place only a slot root reaches
   (a vftable nothing reachable stores) is *note*.
5. **Alignment with the relink.** An original item is *mapped* when the relink holds a copy with its bytes and
   layout: a listed function by its name (publics and statics, `$fnv<address>` twins), a code island, a globals.obj
   island, a runtime section by its name, or a *twin*: from every mapped item, each original reference is read at the
   same offset in the relink, and a target the map does not name is accepted when the relink's bytes there equal the
   original target's (relocated fields and branch displacements masked). That finds EH funclets and stubs the
   objects compile the same (2,352 items), runtime initialisers, import thunks. A copy with other bytes that stands
   for an original address by its name is an *object copy* (objects' own vftables): its slots are compared one by
   one. Islands are placed through their names: a section contribution can start up to 15 bytes before an island's
   first byte (`.rdata$G01011834` is 1,316 bytes for an island of 1,312); all 55,161 globals.obj names agree.
6. **Reading the relink.** For each reference of a mapped item: the same item and offset (OK, ICF folds included);
   0 or `_fnv_unreachable` (D); a shorter copy of a vftable (A); something else (C), with three kinds of C told
   apart: *another compile of the same declared function* (a name a unit gives the original target), *the runtime's
   own copy* of a template the original took from game code, and *code of other bytes or another original item*
   (a different function: stop when strictly reached).

## Stage 1: the original's graph and the 2,881 (2,860 on the snapshot)

- Reached by the brief's roots: 65,858 listed functions; strictly: 65,057 (801 only through a slot root).
- **2,799 listed functions (653,162 bytes) the original cannot reach itself**: 1,774 have no reference at all, 1,025
  are referenced only by other unreached items (closed dead clusters); 1,474 in `staging/`, 1,135 in `havok/`, 190
  elsewhere. Only 21 of a first 2,727 had their address anywhere in the file as a dword. Your image carries code its
  own linker kept although nothing reaches it (objects or libraries without `/Gy`, whose `.text` is kept whole); the
  decomp compiles everything `/Gy`, so `/OPT:REF` drops it. Also dead in the original: 9 imports, 355 of 362 NVAPI
  pieces, 441 EH pieces.
- **The 2,860, reproduced**: 68,657 listed addresses, minus the 2 link.py gives to libcmt (0x00eccf00, `__c_exit`'s
  copy; 0x00ece2f0) = 68,655; the map has 65,795 of them (link.json agrees). docs/link.md's 2,881 predates the rules
  of launches 57-66. Of the 2,860, **2,799 are dead in the original**, and the relink keeps none of the original's
  dead functions: the two programs' reach agrees on 68,594 of 68,655 listed functions. **61 (6,241 bytes) are
  reached in the original.** Stage 2 finds a twin for 25 of them (the same bytes under another name: the 8 import
  thunks the recipe lists as `FUN_`, each jumping through a slot of the same import on both sides, and 17 virtual
  functions and helpers an object compiles the same); 36 are F: 19 reached only through vftable slots nothing
  reachable stores, 16 iostream templates behind libcpmt's own copies, and 1 stop (`TrapEntry`'s slot 1). F's other
  86 rows are EH and runtime pieces (82) and 4 vftables.
- **Imports**: the snapshot imports 271 of 280 (not 272: `GetFullPathNameW` is no longer added). All 9 it lacks
  (`CreateFileW`, `GlobalMemoryStatus`, user32's 6 hook and window-text functions, wsock32 #12) are used only by code
  the original cannot reach (`CreateFileW` only by libcmt's `wopen.obj`, which nothing reachable pulls in): OK, dead
  in both. This differs from the spec's "8 missing imports (D)" by design of the method.

## Stage 2: the comparison

Of 405,501 references of mapped items read in the relink, 405,223 reach the same original item at the same offset.
Of 71,191 vftable and table slots compared, 70,951 are the same. 85,684 rows:

| class | rows | stop | what |
|---|---:|---:|---|
| A | 8 | 8 | verified code stores a vftable copy shorter than the original's |
| B | 0 | | |
| C | 245 | 4 | a reference reaches a different storage than the original's target |
| D | 147 | 1 | a slot the original fills is 0 or `_fnv_unreachable` (1); 146 vftables without an RTTI locator (debt) |
| F | 122 | 1 | reached in the original, absent in the relink |
| OK | 85,162 | | 70,472 functions with the same references, 6,783 EH pieces of present functions, 3,606 items dead in both, 3,599 vftables and tables with every slot the same, 271 imports, the 4 initialiser tables |

### The stops (14 places, all new)

**A/D: vftable copies shorter than the original's, stored by verified code** (launch 57's kind, in places its rule
does not reach):

| original vftable | class | slots: original / relink copy | stored by (original) | relink copy |
|---|---|---|---|---|
| 0x010ce838 `hkpBvTreeStreamAgent` | D | 14 / 5, then 0 and `_fnv_unreachable` at slots 5-7, no locator | the destructor 0x00d2eae0 at 0x00d2eae5 | 0x00fba400 (hkpbvtreeagent.obj) |
| 0x01030bf4 `bhkShape` | A | 56 / 3 | 0x00cb7920 at 0x00cb7967 | 0x00f9fd70, a 3-dword array (bstreenode_o2_nood_variant.obj) |
| 0x01030b0c `bhkSphereRepShape` | A | 56 / 2 | 0x00cb7920 at 0x00cb7986 | 0x00f9fd74, inside the same array |
| 0x01066c5c `bhkMultiSphereShape` | A | 56 / 1 | 0x00cb7920 at 0x00cb7992 | 0x00f9fd78, inside the same array |
| 0x010d7bb8 `hkpMoppShapeMediator` | A | 10 / 3 (another class's: `??_7SpawnedBase@@6B@`) | `InitFromSource` 0x00dd52a0 at 0x00dd52b2 | 0x00fb3c10 (niintersector.obj) |
| 0x0104e3e8 `TrapEntry` | A | 2 / 1 | 0x0062d840 at 0x0062d85c | 0x00fff308, globals.obj's 4-byte `?DAT_0104e3e8@@3PAXA` |

The constructor of `hkpBvTreeStreamAgent` (0x00d2def0) stores the 14-slot copy launch 57 made; its destructor
stores the object's own 5-slot copy, so a virtual call on an agent being destroyed reaches 0 or a trap.
`FUN_00cb7920` is a constructor of `bhkMultiSphereShape` (it stores the three vftables of its bases in order): every
such object gets a "vftable" of 1 valid slot where the original has 56, and its first virtual call past slot 0 reads
text as a code pointer. Launches have not hit it, presumably because no loaded model had that shape yet.
`FUN_0062c5a0` (slot 1 of `TrapEntry`, 92 bytes) is the one F stop behind these: absent because the copy ends first.
The three functions that store the copies are the 3 A function rows.

**C: verified code reaching another storage than the original's target**:

| function | site | the original | the relink |
|---|---|---|---|
| `TESTopicInfo::InitItem` 0x0061d290 | 0x0061d604 `push` | BGSPerk's type descriptor 0x011861dc (`.?AVBGSPerk@@`) | `?typeinfo_BGSPerk@@3HB` (actorvalue.obj), whose bytes are ActorValueInfo's descriptor (the original's 0x0119a554) |
| `??1FUN_00bbc9c0` | 0x00bbcb3f `mov edi, imm; rep movsd` | 0x01201100 | 0x011934e0, the storage of the original's 0x01201170 (`?DAT_01201170@ConstantMaps@@3PADA`): 0x70 bytes further |
| `Lighting30Shader_s::FUN_00bbce70` | 0x00bbcfb9 | 0x01201100 | the same 0x01201170 storage |
| `FUN_00853de0` | 0x00853df3 `mov ecx, [eax*4+imm]` | base 0x011a11fc | base 0x01125a4c = the original's 0x011a111c: 0xe0 lower |

The first is a type check against the wrong class, through names the units bind to two addresses: testopicinfo.cpp
binds `??_R0?AVActorValueInfo@@@8` to 0x011861dc and `??_R0?AVBGSPerk@@@8` to 0x0119a554 (the reverse of the
original's class names there), other units bind each of the two names to both addresses, and actorvalue.obj defines
the descriptor under both `?typeinfo_BGSPerk@@3HB` and `??_R0?AVActorValueInfo@@@8` at relink 0x01104158.
`redirect_descriptors` (launch 47) leaves a name bound to several addresses alone by design, so the reference
resolves by name. The next two are a lost addend: every unit binds `?DAT_01201170@ConstantMaps@@3PADA` to 0x01201170
only, the original's field is 0x01201100 (that address - 0x70), so the matched object carries the addend -0x70 in
the field, and the relink's value has none. `FUN_00853de0` (bgssaveloadstructs.cpp, whose map names neither
address) reads from a base 0xe0 below the original's; it wants a look in the object (its index may be biased).

### The notes, by kind

- **Another compile of the same declared function (203 functions, C)**: verified code calls a definition an object
  compiled under a name a unit gives the original target, instead of the listed copy: placement `operator new`
  (`??2@YAPAXIPAX@Z` for 0x006e6da0), `std::basic_string` members, `logic_error` constructors, and runtime names bound
  to game functions: `ValidateFormIcons` calls libcmt's `_sprintf_s` where the original calls its own 0x00406d00
  (`_sprintf_s` invokes the invalid-parameter handler where a truncating `_snprintf` does not: worth a look). The
  relink runs bytes the matcher never verified.
- **The runtime's own copy (20 rows, C; 27 F functions directly behind them, and the 4 F vftables of the game's
  `basic_istream`/`istringstream`/`ifstream` copies)**: the original's linker saw the game's
  objects before libcpmt, so libcpmt's own code called the game's COMDAT copies of iostream and locale templates
  (the cluster 0x00ac9ff0..0x00ad6e20 and 0x00b3c3b0..0x00b3c910: `basic_ios::init`, facet and locale helpers,
  exception classes). In the relink libcpmt calls its own copies: `??__Eg_0126fc10` (the listed initialiser of
  `std::wcout`'s storage) calls wcerr.obj's `basic_ostream<wchar_t>` constructor, not wcout.obj's, which the relink
  does not link. Same source; one risk to keep in mind is a template static (`locale::id`) with two storages.
- **Virtual functions only a vftable slot reaches (28 F)**: classes no reachable code constructs.
- **Adjustor thunks (2 C)**: `hkpCollisionFilterList`'s slots hold the decomp's own thunk with the same `this`
  adjustment.
- **Runtime internals (13 C, 17 F)**: references between runtime sections: the stock library on both sides, its
  layout not compared (libcmt's FP-emulation tables, `_atan`'s dispatch).
- **Behind data an object provides (45 F)**: the original reaches them through data whose relink copy is an
  object's, which this method does not read (mostly EH chains of the runtime twins above).
- **Debt (146 D)**: the vftables whose original has no RTTI locator at slot -1 (classes compiled without RTTI);
  the relink's slots read the same.

### Acceptance, as this method sees it

1. `s_TaskletManager` (0x011f8270): every reference of verified code reaches one storage, and its 0x878 bytes lie
   in one globals.obj island with the original's layout: OK. The descriptor 0x01183fd0: all 25 references reach one
   storage, 0x011099c0: OK. **hkpBvTreeStreamAgent's vftable: acceptance 1 is not met**: the copy its constructor
   stores has all 14 slots (OK), and its destructor stores a 5-slot copy (D, above), a new place of launch 57's kind
   (a finding, not a failure of the method). **The 244 slots: unresolved**: this method finds 33 relocated pointers
   of the original's code to a vftable slot past the first, all reaching the same slot inside a copy of that
   vftable; link.py's 244 counts something this method does not reproduce.
2. The 146 vftables without a locator: D (debt), 146. `_fnv_unreachable`: the relink holds 110 pointers to it; 105
   lie past the original's item, 1 is where the original has code (the destructor's copy above), 4 cannot be placed.
   The imports: 9 missing, all dead in the original (OK, see stage 1).
3. Calibration: the stage 1 gate (the 2,860 reproduced and explained).
4. Above, with a rule per class below.

## Suggested link rules, one per class, with the worked example

- **A/D, "a vftable reference of verified code reaches the original's copy"**: for every relocation of verified code
  (and verified data) whose original target lies in a vftable run, bind to the complete copy of the original's
  vftable at that offset, whatever symbol the object names there: an object's own vftable COMDAT, a decomp array, a
  globals.obj name declared as one pointer. Today the short-vftable rules key on the names units give a vftable and
  on objects' placements; these six reach it under other names. Worked example: `hkpBvTreeStreamAgent`'s destructor
  0x00d2eae0, `mov dword [esi], 0x010ce838` in the original, `mov dword [esi], 0x00fba400` in the relink, where
  0x00fba400 holds 5 slots and no locator.
- **C, "a type descriptor of verified code by the original's pointer"**: for a relocation of verified code whose
  original target is a type descriptor, the original's pointer at that site decides, also when the name it carries
  is bound to several addresses (the case `redirect_descriptors` leaves alone). Worked example:
  `TESTopicInfo::InitItem` at 0x0061d604 (`push 0x011861dc`, BGSPerk; the relink pushes ActorValueInfo's).
- **C, "keep the original's addend"**: a relocation whose relink value is a named address where the original's
  field is that address plus a constant (-0x70, -0xe0): check `bindings` against the field's full original value.
  Worked example: `??1FUN_00bbc9c0` at 0x00bbcb3f (`mov edi, 0x01201100`; the relink's is the storage of
  0x01201170).
- **C (notes), "a listed function's callers call the listed copy"**: bind by address to the listed function even
  when the reference names another compile of it or a runtime function a unit bound to that address. Worked
  example: 0x0042fa60's call of placement `operator new` at 0x0042faae.
- **F**: nothing on its own; each F follows its frontier (the rules above, the runtime twins as debt).

## Defaults taken at the stage 1 gate (the three questions to the manager had no answer yet)

- C++ EH metadata and SEH scope tables are not "table slot" roots (12,621 slots); they are walked through their
  function.
- The JSON has one row per item this method classes, OK included: 85,684 rows, about 23 MB (gitignored).
- The 9 imports the relink lacks are OK (dead in both), not D.

## What this method does not see

Data identity beyond pointers (a variable's bytes and size: the other checks); references from code the relink has
without an original place (57,000 by name, docs/link.md "Hazards"); data an object provides with other bytes, which
is read only where it is a vftable or a table of code pointers; indirect calls through registers beyond what the
stored pointers say; and the runtime's own layout, compared only where it meets game code.
