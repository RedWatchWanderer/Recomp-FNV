# Static check W8 "reach": what the original can reach that the relink cannot

(Worker W8 of the eight checks in `docs/image_diff/spec.md`, 2026-11-03, on the snapshot of commit cbecb92: relink
SHA-256 b25039b4..., your plain image 826949ea....) Tool: `tools/image_diff/reach.py`; output
`tools/out/image_diff_reach.json` (gitignored, addresses and names only).

```
python tools/image_diff/reach.py --stage 1      # the original's graph and the gate numbers (about 20 s)
python tools/image_diff/reach.py                # + the comparison and the JSON (about 50 s)
python tools/image_diff/reach_records.py        # the records of two mechanisms over the whole image (about 15 s)
```

Python 3.8, standard library only; nothing installed. It reads the snapshot (`C:/fnv-toolchain/image_diff/snapshot/`),
your plain image, `fnv_decomp/build/units.json`, the A1.3 inventory (`out_of_scope.json`, main checkout's
`tools/out/`), the built objects (`C:/fnv-toolchain/obj`, and the link's edited copies for the records) and a Ghidra
analysis of the original: W3's export (`C:/fnv-toolchain/ghidra_relink/export/original`, default when present; `--ghidra-
export none` takes `tools/out/ghidra_functions.json`, the v2 export since 2026-11-04, with A1.3's kept as `ghidra_functions_a13.json`). The decoded branches are cached (`--cache`, default `tools/out/`).

## The data source (the gate's question)

Stage 1 used A1.3's analysis (`tools/out/ghidra_functions.json`, project `fnv`), which W3 found ran with the compiler
unknown: no RTTI, 2 exception funclets where a Visual Studio analysis finds 12,491. This method takes from Ghidra
only its code coverage (where to decode linearly) and its function list (for code no other source knows: none); its
vftables come from the locators in your image, its EH pieces from the A1.3 inventory's own FuncInfo walk, its edges
from the relocations and its own decode, whose recursive descent covered what Ghidra had left. Rebuilt on W3's export
(the same image, the compiler set to Visual Studio), and once more with Ghidra's own 966,703 references added as
edges where the relocations and branches do not already give them:

| | A1.3's analysis | W3's analysis | W3's + Ghidra's references as edges |
|---|---:|---:|---:|
| Ghidra's code decoded linearly | 11,615,023 bytes | 11,781,492 bytes | the same |
| recursive descent: paths / instructions | 15,717 / 77,993 | 2,566 / 29,689 | the same |
| bytes decoded in all; listed bytes left undecoded | 11,871,382; 76,536 | 11,869,383; 78,534 | the same |
| items; item-to-item edges | 164,956; 474,671 | 164,956; 474,671 | 164,956; 475,644 |
| roots (entry, initialiser tables, vftable slots, table slots) | 1, 17,738, 62,719, 8,368 | the same | the same |
| listed functions reached / strictly | 65,858 / 65,057 | the same | the same |
| the 2,860: dead in the original / reached | 2,799 / 61 | the same | the same |
| F; stops | 122; 32 | the same | 123; 33 (+1 table, through a computed reference) |

Ghidra's references the graph did not have: 1,333 (499 addresses taken, 206 computed calls, 9 computed jumps, 619
reads and writes); as edges they reach nothing new among the listed functions. The change is small, so both
columns stay; W3's export is the default from now on, and the references stay a cross-check (`--ghidra-refs`): their
"site" is an instruction rather than a field, so the comparison cannot read them in the relink (as edges they make 457
artefacts of class B).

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
Of 71,191 vftable and table slots compared, 70,951 are the same. The built objects' relocations then settle the data
references with an addend (`tools/image_diff/reach_records.py`, below). 85,684 rows:

| class | rows | stop | what |
|---|---:|---:|---|
| A | 29 | 29 | verified code stores a vftable copy shorter than the original's (3 functions, 5 vftables); verified code reaches past the end of a globals.obj storage (21 functions) |
| B | 0 | | |
| C | 242 | 1 | a reference reaches a different storage than the original's target |
| D | 147 | 1 | a slot the original fills is 0 or `_fnv_unreachable` (1); 146 vftables without an RTTI locator (debt) |
| F | 122 | 1 | reached in the original, absent in the relink |
| OK | 85,144 | | functions with the same references, EH pieces of present functions, items dead in both, vftables and tables with every slot the same, 271 imports, the 4 initialiser tables |

### The stops (32 places, all new)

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

**A: verified code reaches past the end of a globals.obj storage** (21 functions, 41 places). The built object
holds `symbol + addend`; the addend is kept, but the bytes the original has at that address belong to no item a unit
names, so globals.obj's island ends before them, and in the relink `symbol + addend` lands in the alignment padding
after the island and the island that follows:

| the original's address past the island | the symbol + addend in the objects | places / functions |
|---|---|---:|
| 0x011fa0cc | the storage at 0x011fa0c0 (`_DAT_011FA0C0`, `?g_waterTintRecords@@3PAUWaterTintRecord@@A`, `?DAT_011fa0c0@@3URgbaColor@@A` and 6 more names) + 12 | 20 / 11 (`UpdateWaterTint`, `UpdateLightPass`, `UpdateShaderLights`, `BSParticleShader::SetShaderParams`, `RefractionImageSpaceEffect::Setup`, ...) |
| 0x01201b3c | `?DAT_01201b30@@3ULighting30Packet4@@A`, `?extraConstants@@3PAULighting30Packet4@@A` + 12 | 9 / 7 (`ApplyLighting30Packet`, `Lighting30Shader::InvalidateShaderConstants`, `ApplyLightSource`, ...) |
| 0x011ff4d4, 0x011ff4d8, 0x011ff584 | `?g_akVertexConstantsB824B0@@3PAUShaderConstantB824B0@@A` / `?g_aQuadA@@3PAUVector4f@@A` + 12 and + 16, `?g_akPixelConstantsB824B0@...` / `?g_aQuadB@...` + 12 | 6 / 2 (`??1FUN_00b824b0`, `Owner::FUN_00b861d0`) |
| 0x012010fc, 0x01201100 | `?shaderConstants@@3PAULighting30Packet4@@A` / `?DAT_012010f0@fnv_00bbce70@@3PAULighting30Packet4@@A` (0x012010f0) + 12 and + 16 | 4 / 2 (`??1FUN_00bbc9c0`, `Lighting30Shader_s::FUN_00bbce70`: `mov edi, 0x01201100; rep movsd`) |
| 0x011ac04a | `_DAT_011ac040` + 10 | 2 / 1 (`FUN_00a9bb60`) |

All five are shader and lighting constant blocks the decomp declares smaller than the code uses (a 12-byte
`RgbaColor` read at + 12, an 8-byte `Lighting30Packet4*` written at + 16): reads give a neighbour's values, writes
change a neighbour.

The record a fix needs, for `??1FUN_00bbc9c0`: lighting30shader.obj, its COMDAT `.text` section of that function,
offset 0x17f, a DIR32 relocation to `?shaderConstants@@3PAULighting30Packet4@@A` with the addend +16 in the field
(the original's field 0x01201100 = 0x012010f0 + 16); the link's edited copy holds the same symbol and addend. In the
relink the symbol is globals.obj's island `.bss$G011ff588` (original 0x011ff588..0x012010fc, at relink 0x01191968),
the next island starts with the original's 0x01201170 at relink 0x011934e0, so the copy writes the storage of
`?DAT_01201170@ConstantMaps@@3PADA`. (My first reading, "a lost addend", was wrong: over the whole image, every one
of the 5,358 nonzero addends of listed functions' DIR32 relocations is kept.)

**C: verified code reaching another storage than the original's target** (1):

| function | site | the original | the relink |
|---|---|---|---|
| `TESTopicInfo::InitItem` 0x0061d290 | 0x0061d604 `push` | BGSPerk's type descriptor 0x011861dc (`.?AVBGSPerk@@`) | `?typeinfo_BGSPerk@@3HB` (actorvalue.obj), whose bytes are ActorValueInfo's descriptor (the original's 0x0119a554) |

A type check against the wrong class, through names the units bind the other way round. testopicinfo.cpp's symbols
map holds `??_R0?AVActorValueInfo@@@8: 0x011861dc` and `??_R0?AVBGSPerk@@@8: 0x0119a554`; the original's descriptor
of BGSPerk is 0x011861dc and of ActorValueInfo 0x0119a554, so the two entries want swapping. Other units bind each
of the two names to both addresses, and actorvalue.obj defines the descriptor under both `?typeinfo_BGSPerk@@3HB`
and `??_R0?AVActorValueInfo@@@8` at relink 0x01104158; `redirect_descriptors` (launch 47) leaves a name bound to
several addresses alone by design, so the reference resolves by name. Over the whole image, of the units' 1,460
bindings of a `??_R0` name: 1,197 name the class the original's descriptor at that address has, 253 differ by
`struct` against `class` only (111 name and address pairs, 103 units), and 10 name another class (5 names, 9 units),
4 of those 5 names being bound to several addresses: testopicinfo.cpp's two; `??_R0?AVTESObjectANIO@@@8` bound to
TESIdleForm's descriptor 0x01186a18 by 5 units (highprocess, bgsidlecollection, packageeventaction, tesidleform,
tesobjectanio); `??_R0?AVTESFaction@@@8` bound to TESNPC's 0x01183a1c by 2 (lowprocess, bipedanim); and
`??_R0?AVTESFaction@TESDataHandlerTypes@@@8` at TESFaction's 0x01184704 (tesdatahandler: the same class in a namespace
of the decomp's). Only InitItem's reaches the wrong class in the relink's reached code; the list with every binding is
`tools/out/image_diff_reach_records.json`.

`FUN_00853de0` (`mov ecx, [eax*4+0x011a11fc]`, first reported here as a stop) is not one: the object holds
`?DAT_011a11fc@@3PAHA - 4000` with the symbol at 0x011a219c, a base biased by the index, kept in the relink; only the
base lies outside the symbol's storage, in both programs (7 such places in the whole image).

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
  on objects' placements; these six reach it under other names. `TrapEntry`'s is the vftable-under-another-name
  check applied to globals.obj's own stubs, not only to object placements: its 4-byte `?DAT_0104e3e8@@3PAXA` is
  stored by reachable code (0x0062d840), hence a stop. Worked example: `hkpBvTreeStreamAgent`'s destructor
  0x00d2eae0, `mov dword [esi], 0x010ce838` in the original, `mov dword [esi], 0x00fba400` in the relink, where
  0x00fba400 holds 5 slots and no locator.
- **C, "a type descriptor of verified code by the original's pointer"**: for a relocation of verified code whose
  original target is a type descriptor, the original's pointer at that site decides, also when the name it carries
  is bound to several addresses (the case `redirect_descriptors` leaves alone). Worked example:
  `TESTopicInfo::InitItem` at 0x0061d604 (`push 0x011861dc`, BGSPerk; the relink pushes ActorValueInfo's).
- **A, "storage for every address verified code reaches"**: globals.obj's island builder (A1.4 `gen_globals.py` and
  link.py's layout rules) cuts islands at named items; it should also cover every original address a relocation of
  verified code reaches through `symbol + addend` (41 places, 5 gaps: extend the island over the gap, up to the next
  island when the gap is the original's own bytes). Worked example: `??1FUN_00bbc9c0` at 0x00bbcb3f,
  `mov edi, 0x01201100` (`shaderConstants + 16`); the relink's island ends at the original's 0x012010fc.
- **C (notes), "a listed function's callers call the listed copy"**: bind by address to the listed function even
  when the reference names another compile of it or a runtime function a unit bound to that address. Worked
  example: 0x0042fa60's call of placement `operator new` at 0x0042faae.
- **F**: nothing on its own; each F follows its frontier (the rules above, the runtime twins as debt).

## Decisions at the stage 1 gate (the manager's answers, which matched the defaults taken while they were queued)

- C++ EH metadata and SEH scope tables are not "table slot" roots (12,621 slots). They are edges of their own
  function's: the function pushes its `__ehhandler` stub, the stub loads the FuncInfo (4,347 of them), whose unwind
  map and catch handlers point at the funclets; a scope table is pushed by its function (90 tables). So a catch body
  or unwind funclet is reached exactly when its function is.
- The JSON has one row per item this method classes, OK included: 85,684 rows, about 23 MB (gitignored).
- The 9 imports the relink lacks are OK (dead in both), with the original's callers named.

## What this method does not see

Data identity beyond pointers (a variable's bytes and size: the other checks); references from code the relink has
without an original place (57,000 by name, docs/link.md "Hazards"); data an object provides with other bytes, which
is read only where it is a vftable or a table of code pointers; indirect calls through registers beyond what the
stored pointers say; and the runtime's own layout, compared only where it meets game code.

## Keys on the F items

Every F row carries two keys besides the spec's (the gate's request): `live` is true when the strict walk (the entry
point, the initialiser tables) reaches the item, false when only a vftable or table root does; `root` is the kind of
reference by which the original's walk reaches it: `entry` or `inittab` (the item is that root's own target),
`vftable` or `table` (a slot of one), `direct` (a call, a jump or an address in code). Of the 122: direct and live
69, table and live 18, vftable and live 3; direct and not live 13, vftable and not live 13, table and not live 6.

## Corrections: where the snapshot differs from docs/link.md and the spec

| place | says | the snapshot | source |
|---|---|---|---|
| link.md, Checks ("Reached") | 65,774 of the 68,655 listed functions are in the image | 65,795 of 68,655 | link.json `final`, `listed_functions_in_image`; this check's own count of the map |
| link.md, Hazards ("Code reached only by name") | 2,881 listed functions are not reached | 2,860: 2,799 the original cannot reach either, 61 reached in the original | as above; stage 1 here |
| link.md, Checks ("Imports"), Hazards ("Imports") | 272 functions; `GetFullPathNameW` imported in addition | 271; nothing in addition; 9 missing (`CreateFileW`, `GlobalMemoryStatus`, user32's 6 hook and window-text functions, wsock32 #12), all used only by code the original cannot reach | the two images' import tables |
| spec, acceptance 2 | the 8 missing imports (D) | 9, class OK (dead in both) | as above |
| link.md, Hazards ("Traps") | 146 vftable slots and 2 table entries point at `_fnv_unreachable` | 110 relocated pointers to `_fnv_unreachable` (105 past the original's item, 1 where the original has code: hkpBvTreeStreamAgent's destructor copy, 4 unplaced) | the relink's relocations |
| link.md, the rules ("a vftable run is one item"), Where it stands | 244 vftable slots no longer cut a copy | unresolved: this check finds 33 relocated pointers of the original's code to a vftable slot past the first (a slot whose address is inside a vftable run, not the run's start), all reaching the same slot of a copy; link.json `final` counts 7 "addresses inside an original vftable" | stage 2 here |
| link.md, the rules and The debt | 1,081 A1.4 aliases at a short vftable given the original's bytes | 1,444 | link.json `final` |
| link.md, The debt and RTTI hierarchies (Outcome) | 2,182 locators, 2,015 hierarchies, 2,015 base class arrays, 2,389 base descriptors; 71 type descriptors with no owner | 2,187, 2,018, 2,018, 2,392; 74 | link.json `final`, `placed classes given the original's RTTI hierarchy` |
| link.md, What link.py does (4) and Measured | the prune emptied 104,192 COMDATs (200,653 relocations), gave back 97,532 sections; 6,660 stay emptied | 121,838 COMDATs (228,538 relocations), 114,585 restored, 7,253 left emptied | link.json `final`, `prune` and `restored` |
| spec, acceptance 1 | hkpBvTreeStreamAgent's vftable reports OK at 14 slots | not met: the constructor's copy has 14 slots, the destructor's has 5 | stage 2 here |
| this check's first report (commits 048253a, 08ce76a, 46a2273) | 14 stops; `??1FUN_00bbc9c0`, `FUN_00bbce70` and `FUN_00853de0` "a lost addend" | 32 stops; every addend is kept (5,358 of 5,358); the two lighting functions are A, missing storage (with 19 more functions over 5 gaps), `FUN_00853de0` is a biased base and OK | the built objects' relocations (`reach_records.py`) |
