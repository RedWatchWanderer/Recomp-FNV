# W4 "linkrecords": the link's own bookkeeping audited against the original

(Worker W4 of the eight static checks of `docs/image_diff/spec.md`, 2026-11-03. Tool: `tools/image_diff/linkrecords.py`;
output `tools/out/image_diff_linkrecords.json` in the spec's format and `tools/out/image_diff_linkrecords_details.json`
with the stage 1 table and every check's counters, both gitignored. Run on the snapshot of
`C:/fnv-toolchain/image_diff/snapshot/` (link.py at cbecb92, relink SHA-256 `b25039b4...`), 30 s.)

```
python tools/image_diff/linkrecords.py              # stages 1 and 2, writes the JSON
python tools/image_diff/linkrecords.py --stage 1    # the gate only: the records parsed, their counts
```

Requirements: Python 3.8 (the 3.8.2 on PATH), standard library only, plus the repository's `tools/coff_lib.py` and
`tools/x86_len.py`. Nothing was installed for this check.

## The method

`tools/link.py` writes down what it believes: where every `globals.obj` island and `code.obj` island came from
(`link_globals_map.json`, `code_islands.json`), which name stands for which original address (those files, the units'
symbol maps, `aliases.obj`'s 113,173 weak externals, `globals.obj`'s 14,090 `/ALTERNATENAME` directives), how each
pointer of a copy is bound (`globals.obj`'s 104,942 and `code.obj`'s 25,150 relocations), the C++ initialiser table it
reproduced (`code.obj`'s `.CRT$XCT`/`.CRT$XCV`), the counts of every rule (`link.json`), and, through link.exe, where
everything landed (the map). This check takes those records as **claims** and tests each one against your original
image, read with a parser of its own.

Two design decisions carry the method:

- **The translation between the images is rebuilt from the records alone.** The tool never runs `link.py` and never
  imports it or `undefined_symbols.Survey`: those are the link's own model, and checking the link with its own model
  would be circular (any wrong belief would check itself). Instead an original address maps to a relink address through
  the record that says so, each with its provenance: an island section in the map (`.rdata$G<addr>`, `.text$fnv<addr>`:
  relink base = section address, original base = `addr & ~15`), a listed function (units.json's address and size, the
  map's address of its owner's name, or of the static the link never promoted: 4,733 of them), a globals map name, a
  `$fnv<addr>` or `_fnv_*_<addr>` name, a name every unit binds to one address, an import (both import directories, paired
  by DLL and function), a runtime-name thunk, and (weakest, because the binding under test is then its own witness) the
  name a copy's own relocation binds.
- **The original's items come from the original and the units' names, not from the link's boundaries.** An item starts
  at every address a unit names, every listed function's start and end, every address an original pointer holds (its
  base relocations), every vftable (a locator before slot 0, or a `??_7` name) and its locator slot, every type
  descriptor, the sections and directories. A vftable run (consecutive slots of code pointers) is **one item**: a
  pointer into the middle of one (`call [0x010c4660]`) ends nothing; the next vftable start or the end of the code
  pointers does. Where the original's content gives an item a size of its own, that size counts (a descriptor's header
  and name, a vftable's slots, a scalar by its decorated name `@@3MA` = float, a C string with its terminator): a float
  followed by unrelated bytes is a 4-byte item, whatever lies before the next boundary.

A relink pointer is then judged against the original's pointer at the same place: **identity** when a record says the
relink target stands for the original target; else **the same content** (the relink holds the original item's bytes,
pointer fields reaching the same things, recursively); else a finding. Three things are not findings, and learning them
cost most of stage 2's iterations, which is worth knowing for the other methods:

- **`/OPT:ICF` folds identical functions** in the relink: 1,031 times the records give one relink function two original
  addresses whose code is the same, such as `TESForm::ClearData` and `FUN_00b01d00`. The folding also works in rounds:
  two `NiPointer<T>` destructors fold once their callees were folded. A pointer to either reaches the shared body. The
  tool compares the two original functions with branch targets written as absolute addresses, then once more through
  the relink's own folding.
- **The recipe's names for runtime code are hints** (findings section 11): units bind `_stricmp`, `_floor`, `__mbsicmp`,
  `_memcpy_s` and `_sprintf_s` to the game's own copies and `_memmove` to memcpy's address. A library function gets a
  translation only when its code has the original's shape there (relocated and rel32 fields masked); 21 such names are
  kept out and reported as notes.
- **An IAT slot holds what the loader writes**, not its bytes on disk; IAT slots pair by import name only.

The universe is every record item (globals.obj names, code.obj items, listed functions, kept object items, IAT slots,
initialiser slots, TLS variables, vftables, RTTI records, descriptors) plus every address a pointer of a translated
storage reaches: 171,890 items, one per original address, OK items included. A finding about a pointer belongs to the
item that owns the original target, keyed by that item's start: a slot the original's code points at inside a vftable
(0x010c4660) is reported under its vftable (0x010c45cc), so merging on `orig` finds no W4 row at the slot itself.

## Stage 1: the records parsed (the gate)

The counts come from the raw records, compared with the snapshot's own `link.json` and with `docs/link.md`. `docs/link.md` is
older than the snapshot in places: launch 57 added the 5 vftables the decomp declares as plain data (each with a
locator), and the imports and reach numbers moved with later links. The snapshot's numbers are the truth here.

| count | records | link.json | docs/link.md |
|---|---:|---:|---:|
| RTTI records walked from the locators: locator / hierarchy / base class array / base descriptor | 2,187 / 2,018 / 2,018 / 2,392 | same | 2,182 / 2,015 / 2,015 / 2,389 |
| RTTI records in all; in a globals.obj island | 8,615; 8,614 (1: see 0x010ce838) | 8,615 | 8,601 |
| vftables placed (work list 2,328 + the 5 plain-data ones), with a locator, without RTTI | 2,324 = 2,178 + 146 (9 not in the relink) | 2,187 with | 2,182 with, 146 without |
| type descriptors with a relink storage: original's copy / an object's | 2,892: 2,701 / 191 | 1,779 / 191 | 1,779 / 191 |
| data islands (globals map = map sections = globals.obj sections); names; relocations | 3,454; 55,161; 104,942 | same | |
| code.obj items / islands / bytes | 1,993 / 1,384 / 87,977 | same | 1,993 / - / 87,977 |
| initialiser entries / slots (`.CRT$XCT` 2 + `.CRT$XCV` 51,140) | 17,725 / 51,142 | 17,725 | 17,725 / 51,144 |
| thunks, weak externals, `/ALTERNATENAME`s | 14, 113,173, 14,090 | 14, 113,173 | 14 |
| imports of the relink / original / missing / extra | 271 / 280 / 9 / 0 | 271 / 280 | 272 / 280 / - / 1 |
| listed functions with a relink address | 65,794 of 68,657 addresses | 65,795 of 68,655 | 65,774 |
| statics and COMDAT variables relaid (approximation: `$fnv<addr>` names in the globals map) | 498 (476 function-local, 17 guards, 2 template, 3 other) | 486 + 37 | 486 + 37 |
| A1.4 aliases given the original's bytes (link.json only) | | 1,444 (final step) | 1,081 (baseline step) |

Not reproducible from the records: the "244 vftable slots that no longer cut a copy" is a log line of `link.py`
(its internal boundaries, object placements with declared sizes among them), not in `link.json`. What the records show:
10 slots the original's code points at lie inside the runs of the placed vftables (0x010c4660 among them), every one with
a storage, none at an island start. The spec's "8 missing imports" is 9 (`CreateFileW`, `GlobalMemoryStatus`, six user32
functions, wsock32 #12) in both the docs and the snapshot; the docs' net 8 counted `GetFullPathNameW`, which the snapshot
no longer imports. `rtti_worklist.json` was made on another link (`pre_rtti_a`): only its original addresses are used.

## Acceptance (spec)

1. **The four fixed stops**:
   - `s_TaskletManager` (0x011f8270): OK, 2,168 = 0x878 bytes in the original and in the relink (its guard follows).
   - 0x01183fd0 (`TESWorldSpace`'s descriptor): OK, one storage (five globals.obj names on it, no `??_R0` of it in the map).
   - 0x010c4660: inside `bhkCharacterProxy`'s vftable (0x010c45cc, 196 bytes = 49 slots), OK. All 10 slots the original's
     code points at inside vftable runs are covered, none cut.
   - **hkpBvTreeStreamAgent's vftable (0x010ce838) is not OK.** Its copy is right (island 0x010ce838..0x010ce9f4, 56 bytes =
     the original's 14 slots), but the item is flagged twice:
     - *B stop*: two listed functions store this vftable into `this`. `FUN_00d2def0` (original 0x00d2df13, relink
       0x00b672a3) stores the copy (relink 0x0105d468). `FUN_00d2eae0` (original 0x00d2eae3 `mov dword ptr [esi],
       0x010ce838`, relink 0x00b67723 `mov dword ptr [esi], 0x00fba400`) still stores, by its bytes, the decomp's
       `static void* g_vtblAgent[4]` kept in its object: 4 slots, then an unrelated function pointer, then 0. Launch 57's
       rule fixed the references bound by address; a static an object defines at an address of the original's
       read-only data keeps its own definition (pattern P1 below). The function's start (`push esi; mov esi, ecx;` the
       store; a call) fits a constructor's or a destructor's entry; either way, a virtual call on the object after
       that store reaches an unrelated function at slot 4, not the original's. One breakpoint at relink 0x00b67723
       shows whether the game runs it.
     - *D note*: slot -1 of the copy is the island's zero padding (the island starts at the vftable), not the original's
       locator 0x011328c4, which has no storage at all.
2. **The known debts**, flagged D, severity debt:
   - the 146 vftables of classes the original compiled without RTTI (slot -1 holds 0 in 73, an object's own locator in 31,
     the previous vftable's last slot or other bytes in the rest);
   - 110 relocated slots holding `_fnv_unreachable`, in 51 items: every one past its original vftable's or table's end
     (the next vftable or the end of the code pointers), none where the original has a slot;
   - the 9 imports the relink lacks;
   - the 3 runtime initialisers of the original's table. The relink runs the same code (matched by shape) from the
     runtime's own `.CRT$XCC` (`wferr`, `init_atexit`) and `.CRT$XCU` (`classic_locale`), in another order. The relink
     runs 16 runtime initialisers there, the original 3: the relink links more of libcpmt's iostreams (cout, cin, wcerr).
3. **Calibration**: the stage 1 gate above. The original's initialiser table was also found independently (its
   `__cinit` located by the relink's libcmt bytes, its pushes read: `__xc_a` 0x00fdf4a4, `__xc_z` 0x010113c0, as in
   findings section 11), and all 17,725 entries reach the original's initialisers slot for slot.
4. **Everything new**: below.

## Results

| class | stop | debt | note | what |
|---|---:|---:|---:|---|
| A extent | 1 | | 9 | a vftable cut by an island end; code.obj items short of the next original boundary (4 NVAPI, 3 unknown); the TLS template; a TLS bool |
| B content | 10 | | 13 | verified code reads other bytes than the original's (a float, doubles, vftables, descriptors) |
| C identity | 15 | | 76 | another storage or a second storage for one original address |
| D empty/trapped | | 209 | | the debts above; plus 1 note (slot -1 of 0x010ce838) inside the B item |
| F reach | | | 9 | vftables with no storage: all their original references are in code the relink does not place |
| OK | | | 171,548 | |

Counts of the checks (`_details.json`): of 346,581 relocated fields of the relink, 290,408 reach by identity, 4,285 by
the same content, 1 by ICF folding, 18 by another address with the same bytes; 6,398 cannot be judged (no record names
the target and its bytes are zeros); 45,162 lie outside every translated storage (unlisted objects' code and data: no
original counterpart) and 241 inside the runtime's own items. Aliases: 110,273 weak externals and 14,029
`/ALTERNATENAME`s reach their owner, 5 reach the same runtime code under another name, 10 cannot be judged; 1,238 are
unused and 1,708 name no address all units agree on. Bindings:
74,321 at a name and 2,597 rel32 ones agree with the original, 4 bind inside a named neighbour (globals.obj's own
layout, harmless). Locators: 2,182 slots -1 reach the copy of the original's locator.

## The stops, by pattern, with a suggested link rule each

Every stop is a place where verified code (a listed function or an island) reaches, in the relink, other bytes or
another storage than the original's item. The pointer findings were checked by hand against both images' bytes (not
copied here); the storage findings name the copies and the verified references that reach each.

| pattern | class | items (original address) |
|---|---|---|
| P1 static variable at a read-only address keeps the decomp's bytes | B | 0x01015f5c, 0x010ce838 |
| P2 a literal or a scalar standing for other data | C | 0x0102e46c, 0x010701c4, 0x010231d8 |
| P3 vftable several objects emit, some with other slots | B, C | 0x0102f13c, 0x004534f0, 0x010d7bb8, 0x01030b0c, 0x01030bf4, 0x01066c5c |
| P4 pointer bound inside a neighbour's storage | B, C | 0x010c92f0, 0x010cb448, 0x01201100 |
| P5 another class's type descriptor | B, C | 0x01183a1c, 0x01186a18, 0x011861dc, 0x011a11fc |
| P6 writable variable split between two storages verified code reaches | C | 0x011c33e0, 0x0126fd98, 0x011b1bd0, 0x012024f0, 0x011b1f3c, 0x011872b4 |
| P7 vftable split by an island end | A | 0x0104e3e8 |
| P8 pointer to another, not identical function | C | 0x0045cec0 |

A hypothesis for the manager, not a finding: launch 62's crash while walking, never seen again under a debugger, could
be a P1 or P3 vftable on a path the later runs did not take (0x010ce838's second store, above).

**P1 (B): a static variable at the original's read-only address keeps the decomp's bytes.** `plan_layout` gives the
original's bytes to *external* definitions at read-only addresses; its static and external-COMDAT loops take only
addresses of the original's `.data` and `.bss`, so a static there keeps what the decomp declares.
- *Worked example*: 0x01015f5c holds −FLT_MAX (`?DAT_01015f5c@@3MA`). Three fields of the listed `PathBounds69B`
  function at 0x0069be00 reach a zero item an object keeps after `?DAT_01014458@fnv_00411ea0@@3HA` (by its place, a
  static of that object); the other 147 fields reach the island copy.
- Also 0x010ce838 (acceptance 1): by its bytes, the decomp's `static void* g_vtblAgent[4]`.
- *Rule*: a static (or COMDAT variable) an object defines at an original read-only address keeps its definition only with
  the original's bytes over the original's item; otherwise its references go to the original's copy, as for externals.

**P2 (C): a literal or a scalar standing for other data.** The launch 1-4 class, through names the literal rule does not
match.
- *Worked example*: `??0FUN_00540b00_Class@@QAE@GG@Z` stores the 3-character string `"@\nT"` (the original's slot 0
  address as text, from a decomp name `?$SG6448@@3HA`) where the original stores the vftable at 0x0102e46c.
- Also 0x010701c4, 18 slots, stored as `int ?DAT_010701c4@@3HA` (`"@\nr"`).
- Also 0x010231d8, the double 256.0: eleven fields in listed functions (`EngageProc::UpdateEngagement`, `xActor`) read
  200.0 (the docs' "200.0 for 256.0" case). `?DAT_010231d8@@3NA` is a globals.obj `/ALTERNATENAME` onto the literal
  `__real@4069000000000000` (200.0), which a unit's map places at 0x010231d8. The literal rule binds references that
  name a literal; these name the alias. The other 13 fields reach the island copy.
- *Rule*: treat `?$SG<n>@...` like `$SG<n>` in `LITERAL`. An alias (`/ALTERNATENAME`, weak external) whose target is a
  literal names the original's copy unless the literal holds the original's bytes at the alias's address, as A1.4
  aliases at short vftables and copied RTTI already do. Any placement at an address where the original has a vftable
  (a locator before it, code pointers in it) is a vftable, whatever its name or declared type.

**P3 (B/C): a vftable several objects emit, all referenced, some with other slots.** The short-vftable rule replaces a
vftable only when *every* object's copy is shorter than the original's, and `unify()` does not unify references onto a
generated owner.
- *Worked example*: hkpEntityListener's vftable (0x0102f13c) has five storages, all pointed at. `T68D28`'s has 1 slot
  and then a path string, `hkpEntityListenerD0A`'s other slots; `Base28`'s 1 slot is followed by the next vftable's
  locator (the finding at 0x004534f0).
- Also `SpawnedBase` (3 identical slots and 0, for the original's 10 at 0x010d7bb8), and bhkShape, bhkSphereRepShape,
  bhkMultiSphereShape (0x01030bf4, 0x01030b0c, 0x01066c5c), which `FUN_00cb7920` reaches as entries of an object's table
  `g_0126832c_arg0`.
- *Rule*: decide "short" per placement, not per address; point every reference of a vftable address at one storage, the
  original's copy whenever any object's copy differs from it.

**P4 (B/C): a pointer bound inside a neighbour's storage.** `original_prefix` accepts "name + offset" when the object's
bytes match the original's one byte past the offset; zero bytes match by accident.
- *Worked example*: three Havok functions read the double at 0x010c92f0 (0.0935) as `_DAT_010c92e0 + 0x10`, past that
  object's 16-byte vector into another constant (`00000080 00000080`).
- Also 0x010cb448 (1.001, read as `?DAT_010cb442@@3QBCB + 6`: zeros); 0x01201100 (a `.bss` variable bound to
  `?DAT_01201170@ConstantMaps`, another variable); and as notes, where only the first scalar is known to agree,
  0x011ac04a (bound 6 bytes into a 4-byte island).
- *Rule*: a pointer binds inside an object's item only if the item holds the original's bytes over the whole original
  item at the target (its natural size), never just to the offset.

**P5 (B/C): verified code passes another class's type descriptor.**
- *Worked example*: `LowProcess::ResolvePackageTarget` (0x009088e2) and `BipedAnim::QueueBipedObjectLoads` pass
  `.?AVTESFaction@@` where the original passes `.?AVTESNPC@@` (0x01183a1c): a `dynamic_cast` there tests another class.
- Also `.?AVTESObjectANIO@@` for `.?AVTESIdleForm@@` (0x01186a18: 5 fields, in `HighProcess::LoadGame`,
  `BGSIdleCollection::InitItem` and others); a decomp `typeinfo_BGSPerk` holding ActorValue's descriptor for
  `.?AVBGSPerk@@` (0x011861dc); and `FUN_00853de0`'s reference to MagicBoltProjectile's descriptor (0x011a11fc), which
  lands 0xe0 bytes before it in the island, in front of another class's descriptor.
- *Rule*: at a verified site a descriptor reference binds by image (the original's descriptor at the original's
  address), never by its name. Where `link.py` lets these through was not traced here; the likely places are
  `redirect_descriptors`, which redirects by name, and the "trusted by name" path (14,256 references in `link.json`),
  which keeps names whose address the link does not know.

**P6 (C): a writable variable split between two storages that verified code reaches.** A write through one is not seen
through the other.
- *Worked example*: `std::codecvt<char,char,int>::id` (0x011c33e0) is libcpmt's own and the decomp's renamed copy, both
  reached from listed code. `locale::id` is assigned on first use, so the two get different ids.
- Also `__tls_index` against `_DAT_0126fd98`: right only because the executable's TLS index is 0; `magicQuad`, a
  `kNull` static, two `.data` strings or tables, likely never written.
- *Rule*: unify every reference to one storage per writable original address, the runtime's variable where it has one.

**P7 (A): a vftable split by an island end.** 0x0104e3e8 (2 slots, `void* DAT_0104e3e8`): the island ends after slot 0.
*Rule*: no island ends inside a vftable run.

**P8 (C): a pointer to another function, not identical.** 0x0045cec0: `GetOrCreateTexturePointer` passes
`NiPointer<NiTexture>::~NiPointer`, and the relink passes another instance of the template (optimized code, folded with
`NiPointer<NiD3DPixelShader>`'s). Probably the same behaviour, but not the same code. The original address has three
storages in the relink: the listed function and two template instances that units name for it. *Rule*: a verified
site's code pointer binds by image to the listed function at the original's address, never to a unit's template
instance of the same name.

**D (debt), the rules.** The 146 classes without RTTI need nothing (the original has no locator; the relink's own
locators are harmless as long as nothing casts them). The traps need nothing: none is where the original has a slot. The
9 imports go with their unreached callers. For the initialiser order, `plan_code` could put the runtime's 3 initialisers
at the original's slots instead of leaving them to `.CRT$XCC`/`.CRT$XCU`. The new D note: a vftable copied as an island
should start the island at its locator slot (vftable − 4), as `canon` does with `add_storage(a - 4)` for short vftables,
so slot -1 is the copy of the original's locator.

**F (note), the rule.** None needed: the 9 vftables with no storage are referenced only from code the relink does not
place. If that code becomes reachable, its references bind to them by address like any other.

## The notes

- 21 runtime names the recipe binds to game code or to another runtime function (findings section 11's list, plus
  `__tolower`, `__alloca_probe`, `__fclose_nolock`, `atol`/`atoi`); by-name references reach the library's function.
- 39 read-only constants with several storages, all with the original's bytes (a `__real@` literal and a decomp
  constant, both pointed at): harmless while nobody compares their addresses.
- 6 runtime-library vftables (std exceptions, `ios_base`) whose slot -1 is the library's own locator of the same class.
- 13 B notes: the relink matches the first scalar of an item of unknown size and differs after it; whether the code
  reads further is not visible statically.
- 7 TLS duplicates: up to 95 decomp names for one original TLS address, none pointed at (TLS goes through SECREL
  offsets); the TLS template is 106,560 bytes against 708.
- 9 F: vftables with no storage, referenced only from code the relink does not place.
- The rest of the C notes: functions with a second storage (2), an IAT slot's copy in globals.obj and a decomp pointer
  variable for an import that nothing reads (2), 4 globals.obj bindings inside its own layout (harmless: the original's
  layout), second data storages nothing points at (22).
- The A notes: 7 code.obj items ending before the next original boundary on bytes that are not padding (NVAPI's stubs,
  whose neighbours the relink does not need, and 3 unknown), the TLS template and a TLS `bool` that the decomp declares
  smaller than the original's item.

## What this method cannot see

- References with no address to check: 45,162 relocated fields of unlisted code and data. Calls (`rel32`) and TLS
  offsets (SECREL) are not compared either: only base-relocated fields are.
- 6,398 fields whose target no record names and whose original bytes are zero (bss): identity is not visible there.
- Relink extents are upper bounds (the map lists no data statics), so "shorter" findings are certain, "longer" ones are
  not made.
- EH tables are covered as items of the pointer round trip (the copies in islands, the objects' kept ones by content);
  no structural walk of `FuncInfo` state counts was done.
