# Static check W3 "ghidra": the relink's Ghidra analysis against the original's

(Worker W3 of the eight independent static checks of `docs/image_diff/spec.md`; branch `claude/a2-image-diff-w3-a9c988`.)

## The method in one paragraph

Ghidra analyses both executables from scratch, knowing nothing of the decomp: it finds functions by following code
from the entry points and from pointers, types data where code points, reads the RTTI records to find every class's
vftable and hierarchy, and records every reference it sees. The same script exports both analyses. Then every item
of the original's analysis (a function, a vftable, a descriptor, a locator, an import, a data item, and above all every
reference) is looked up in the relink's analysis at the place the translation T gives, and judged: the same, or one of
the spec's classes. The primary source of truth is therefore Ghidra's own view of the two programs, not the link's
records: where the link's model of an item and Ghidra's disagree, this check sees what the bytes do.

## Running it

```
python tools/image_diff/ghidra_run.py analyze relink      # import + auto-analysis (two headless runs, ~20 min)
python tools/image_diff/ghidra_run.py analyze original    # the same for your plain image
python tools/image_diff/ghidra_run.py export relink       # each analysis -> C:/fnv-toolchain/ghidra_relink/export/<which>/
python tools/image_diff/ghidra_run.py export original
python tools/image_diff/ghidra_eh.py                      # every function's exception handling, per export (eh.tsv)
python tools/image_diff/ghidra_compare.py gate            # stage 1: counts side by side, T on 200 sampled functions
python tools/image_diff/ghidra_compare.py compare         # stage 2: -> tools/out/image_diff_ghidra.json (5 min)
```

Files: `tools/image_diff/ghidra_run.py` (drives headless Ghidra 12.1.4), `ghidra_prescript.java` (analysis options),
`ghidra_export.java` (the export, one script for both programs), `ghidra_eh.py` (exception handling per function),
`ghidra_translate.py` (T), `ghidra_compare.py` (the comparison). The Ghidra projects and exports stay under
`C:/fnv-toolchain/ghidra_relink` (layout and names derived from your executable; nothing of it enters the repository);
the exports are published there read-only for the other workers, with a README. Outputs: `tools/out/image_diff_ghidra.json`
(the spec's format, one item per line, every item with a `rule` key when it is a finding) and
`tools/out/image_diff_ghidra_details.json` (the lists behind the counts below). Requirements: Ghidra 12.1.4 with its
JDK 21, Python 3.8 standard library; nothing else was installed.

## Stage 1: the gate (2026-11-03)

Both analyses complete, with the same 35 analyzers (Windows x86 PE RTTI, Exception Handling and TEB among them):
the relink in 1,132 s, the original in 1,154 s (Ghidra 12.1.4, 8 cores). Nothing was installed: Ghidra's own Java
scripting does the export and Python 3.8's standard library the rest.

| export | original | relink |
|---|---:|---:|
| functions (all in `.text`; the original has 7 more in the Steam wrapper's `.bind`) | 79,112 | 76,966 |
| of which exception-handling funclets (`Unwind@`, `Catch@`, `Catch_All@`) | 12,491 | 12,848 |
| data items | 483,695 | 479,280 |
| of which in `.rdata` / `.data` / `.text` | 81,292 / 13,907 / 31,169 | 84,752 / 13,923 / 28,902 |
| of which base-relocation words in `.reloc` | 357,097 | 351,474 |
| memory references | 966,703 | 941,295 |
| relocations | 353,648 | 348,166 |
| vftables (RTTI) / locators / type descriptors / hierarchies | 3,269 / 3,269 / 3,000 / 2,683 | 3,133 / 3,145 / 3,045 / 2,551 |

T on the original's 79,105 functions in `.text`: 64,922 have a function of the same body size at the translated
entry, 16 one of another size, 376 code but no function there, 13,791 no storage T knows. The 13,791 are mostly
compiler-made pieces no name translates (11,287 unwind funclets and 27 catch blocks: the relink has them, inside their
objects), the game functions the relink leaves out (about 2,000 `FUN_`), and runtime code no unit names. On 200
functions sampled among the placed ones (seed 3): 198 have a function of the same size at the translated entry; at
the other 2 (0x00a9a5f0 and 0x00dbbd70) the relink has exactly the original's instructions, 71 and 21 bytes of code,
but its analysis made no function there (nothing it follows reaches them). T is right on all 200.

## Design decisions

**Both programs analysed the same way, from scratch.** The brief offered the original's existing analysis (project
`fnv`, made by `tools/ghidra/analyze_image.ps1` for A1.3) for re-export. Exported, it has no RTTI at all: 0
vftables, 0 locators, 0 type descriptors. The reason is in the image, not in Ghidra's options. Ghidra runs its
Microsoft analyzers (RTTI and vftables, exception-handling tables, the thread environment block) only on a PE it
recognises as Visual Studio output, and it recognises that by the Rich header and the Microsoft DOS stub. The plain
image is the Steam executable with its code decrypted: its header is still the Steam wrapper's (`VLV` where the DOS
stub's text was, no Rich header), so Ghidra recorded the compiler as "unknown" and skipped those analyzers. The relink
has link.exe's header and gets them. Two analyses that ran different analyzers differ in more than RTTI (the
exception-handling analyzer turns every unwind funclet and catch handler into a function), so comparing them would
measure Ghidra, not the link. Both are therefore analysed here with the compiler set to Visual Studio
(`ghidra_prescript.java`), Ghidra's defaults otherwise, and "Decompiler Parameter ID" off as A1.3 had it (hours of
decompiling for parameter types nothing here reads). The A1.3 project is never opened: `export original_fnv` copies
it and exports the copy read-only, which is how the missing RTTI was seen. *For the manager:* anything built on
`tools/out/ghidra_functions.json` (A1.3's inventory) used an analysis without those analyzers.

**Two headless runs per program.** Headless Ghidra asks every analyzer whether it can analyse the program when it
sets up the analysis, before the pre-scripts of that run; a compiler set by a pre-script of the same run comes too
late. So `analyze` imports with the pre-script and no analysis, then analyses the saved program in a second run. (The
relink's project was made in one run with `tools/ghidra/ConfigureAnalysis.java` before this was understood: the relink's
own header gives Ghidra the compiler, so the options were the same; `ghidra_run.py analyze relink` reproduces it in two
runs.)

**The translation T** (`ghidra_translate.py`) is built from the snapshot alone. The link map says where each name is in
the relink; the original address a name stands for comes from the recipe (listed functions with their sizes, and every
name the units bind to one address), from globals.obj's map (each data name's original address and size; its islands
keep the original's layout from end to end, one piece each), from code.obj's items, and from names that spell their
address (`$fnv<address>`, `_fnv_code_`, `_fnv_data_`, `FUN_`/`DAT_`...). A piece is (original start, size, relink
start). An original address can have several storages in the relink (an object's copy of an item and globals.obj's):
T keeps them apart, so a reference can be judged against every storage, and a split is visible. Where the relink
places an original item under a name of its own (an object's vftable, literal or table), T knows only the item's
first byte; the comparison then gives that piece the original item's extent as the original's analysis measures it,
so that a reference into the middle of the item is checked too (offset k of the original's item stands for offset k
of the relink's storage, which is exactly what the check then tests).

**References are the engine.** Each reference of the original's analysis from a placed instruction or data item is
looked up at the translated place in the relink. Ghidra makes references from two things: real address fields, and
numbers that happen to fall inside the image (`push 0x01000000`). The same number falls elsewhere in the relink's
layout, so it would look like a wrong target. The original's base relocations decide: a data reference (read, write,
address taken) whose field the original does not relocate is a number in both and is not judged. For an address
field, Ghidra's reference picks the operand and the comparison reads the field itself on both sides: the original's
field holds the target, the relink's field at the same offset of the translated instruction holds the relink's. (A
reference Ghidra computes from a field, the entry of a switch table `jmp [ecx*4+table]` for one, differs between the
two analyses while the fields agree; 688 such references are skipped.) Calls and jumps are relative, so for them the
relink's analysis gives the target. A reference is judged only where the source function has the same body in both
analyses (a library function of another build would otherwise be compared instruction by instruction with different
code). A judged reference is the same when the relink's target is a storage T gives for the original's target, and
otherwise classed on the original target's item:
- **A** when the relink reaches another offset of the same original item, or reaches the right address but the relink
  has another item there (a name of the relink between the item's storage and the target that does not stand for
  the same original item: the storage is shorter than the original's, and the offset runs into the neighbour);
- **B** when one side relocates the field and the other holds a number;
- **C** when the relink reaches another storage, or the target has no storage in the relink at all;
- **D** when the relink reaches the trap `_fnv_unreachable` or holds no address where the original has one.
Relocated dwords of the original's data that Ghidra did not type as pointers (tables, records nobody reads directly)
get the same judgement in a second pass, and the reverse (the relink relocates where the original holds a number) a
third.

**T where no name reaches: islands, import slots, correspondence.** Three gaps of a T built from names showed up
on the first run, each as hundreds of false identity findings. (1) An island of globals.obj that holds no name (the
runtime's tables inside the original's `.text`, at 0x00ee6e60) had no piece: the map's section table places every
island anyway, as a contribution `<section>$G<address>` (3,454 of them) and every code item as `.text$fnv<address>`.
A contribution starts with padding, because globals.obj keeps each island's original offset modulo 16: the island
begins `contribution length - island size` bytes in (8 for the island of `s_TaskletManager`), which agrees with the
names inside. (2) Import slots: paired by the import's name, from Ghidra's external references on both sides. (3)
What the compiler makes and no unit names (the handler stub `__ehhandler$F`, its FuncInfo, unwind and try maps, the
unwind and catch funclets; RTTI records and literals an object keeps): **correspondence**. Where a place T translates
references such a target in the original, the relink's reference from the same place names the target's storage.
That would make the check judge a reference by itself, so it is accepted only under conditions the reference does not
decide: every reference to the target agrees on one storage; code is a function of the same body size and the same
kind of name in both analyses (two funclets, two default names; never two different library names), or unnamed code
up to the next entry; an exception-handling table or RTTI record has the same Ghidra type (a type descriptor the same
class name); any other data has the same bytes. A target references disagree on stays untranslated, and the engine
reports it. A name that stands for code by its first byte (a runtime function, a stub) gets the code's extent first,
so that the stub's own reference to its FuncInfo, 17 to 20 bytes in, is translated too.

**Constants are compared by content.** The link keeps an object's literal where its bytes are what the original
points at (17,804 references, `docs/link.md`), at the object's storage: `1.0f` is one COMDAT in the relink and
several copies in the original. A reference into read-only data that reaches another storage is therefore judged by
the bytes of the original's item against the bytes at the relink's target, read from both images (never copied out):
equal bytes are a constant at another storage, not a finding. Writable data and type descriptors are judged by
identity: a write to one copy is not seen through the other, and `dynamic_cast` compares descriptors by address
first, then by class name (the `struct`/`class` split of launch 47 is two names).

**Relocation padding.** A base-relocation block is padded with type-0 entries (IMAGE_REL_BASED_ABSOLUTE); Ghidra
records each at its page's first address (1,717 in the original, 1,585 in the relink), where nothing is relocated.
Counted as relocations, they made page-aligned dwords look like addresses; they are left out.

**The relink's own code.** The engine walks the original's references, so code the relink has and the original does
not (the decomp's own helpers, reached by name) is invisible to it. One pass covers it: a call or jump from such code
that lands inside an original function, not at its start.

**Vftables are measured, not taken from Ghidra's count.** Ghidra's RTTI analyzer ends a vftable at the first slot
that any non-analysis reference points at (`RttiUtil.getVfTableCount`), so a vftable whose slot the code calls
directly (`call [0x010c4660]`) is cut there: 37 slots for `bhkCharacterProxy` at 0x010c45cc, whose run is 49. That is
the very cut launch 63 found in the link. The check therefore measures each vftable as the run of aligned pointers
into code from its start, ending at the next item (a locator pointer, a place the code takes as a value, another
vftable's label); Ghidra's own count is reported alongside. A vftable is compared slot by slot through T; its locator
at slot -1 is an item of its own (kind `rtti`), so that a missing locator does not hide a correct extent.

**What this method cannot see.** A relocated 32-bit immediate in an instruction for which neither analysis made a
reference (Ghidra did not judge it an address, or never disassembled the instruction) is invisible here; W1 reloc
reads every relocation. Bytes that are not address fields (class B's other half) are W5's. Ghidra's typing of data
differs between the analyses where code reaching it differs, so the per-item reference counts are a note-level
signal, not a verdict.

## Stage 2: the comparison (2026-11-04)

`tools/out/image_diff_ghidra.json`: 143,304 items, counts A 17, B 16, C 158, D 600, E 0, F 4,331, OK 138,182. Of the
findings, 245 are `stop`, 179 `debt`, the rest `note`. Every finding names the link rule that would fix it (`rule`).
(Stage 1's T was built from names only: 64,922 of the original's functions at the same size. Stage 2's T adds the
islands placed by the section table, the items' extents and the correspondence: 76,384 of 79,105 functions have a
function of the same body size at the translated entry, 17 another size, 380 code but no function, 2,324 are not
placed.) The `unit` field is filled for listed functions only; other items carry their name.

### Calibration (spec acceptance 3)

The references from listed functions that have the same body in both analyses, judged through T:

| outcome | references |
|---|---:|
| the same target | 690,524 |
| the same target, T by correspondence (exception-handling pieces) | 1,985 |
| another storage with the same bytes (a constant the link keeps from an object) | 2,113 |
| another storage of a vftable holding every slot | 1 |
| **differ** | **90** |
| not judged: a number in both (no relocation in the original) | 4,201 |
| not judged: a reference Ghidra computes from a field (switch tables) | 538 |
| not judged: the TEB block (`fs:`), headers, resources | 19,745 |

694,623 of 694,713 judged references agree (99.987 %). The 90 that differ are findings, each below under its rule:
69 reach another storage, 8 a type descriptor of another class, 7 a second descriptor of the same class, 5 another
array where the original has a vftable, 1 a literal where the original has a vftable.

### The four fixed stops (spec acceptance 1)

- **`s_TaskletManager`** (0x011f8270, 0x878 bytes in the original): the relink's storage is 0x0118a690, inside
  globals.obj's island `.bss$G011c3208` with the original's layout; all 3 references into it reach the same offsets,
  and no other name of the relink lies inside its 0x878 bytes. OK at the right extent. (Ghidra leaves .bss
  undefined, so the extent comes from globals.obj's map, and the reference engine is the test.)
- **hkpBvTreeStreamAgent's vftable** (0x010ce838): the island holds all 14 slots, each reaching the original's
  function through T: the extent is OK. But two findings stand next to it. Slot -1 holds no locator (D, below). And the
  class's scalar deleting destructor (`FUN_00d2eae0`, `hkpbvtreestreamagent.cpp`: slot 0 of 0x010ce838, decorated
  signature `QAEPAXI@Z`, one unsigned int in and a pointer out; it stores the class's vftable at entry and hkBaseObject's
  at +0x47) stores another array as the vftable: at 0x00d2eae3 the original writes `mov [esi], 0x010ce838`, the relink
  `mov [esi], 0x00fba400`, an array next to `str_010cea04` whose slots 0-3 are the original's, slot 4 is another class's
  function (`FUN_00538e50`), slot 5 is 0, slots 6-7 are the trap. The scalar deleting destructor stores the 4-slot array
  during destruction; a virtual call through slot 4 or later during destruction reaches the wrong function, 0 or the
  trap. The link rule fixed the island, not this reference (C, stop, rule `vftable-reference`). The map names
  nothing at 0x00fba400: it lies after `hkpbvtreeagent.obj`'s last public name (its `"LtBvTree"` string at 0x00fba3f4)
  and before `hkpbvtreestreamagent.obj`'s first (0x00fba424), a static; by its four matching slots it is the decomp's
  own 16-byte `_g_vtblAgent`. Launch 57's rule redirected the references *by name* to the original's run (one
  reference of the original's two reaches the island); the object's own reference to its static is section-relative
  and kept the 16-byte array. So acceptance 1b holds for the island's extent and not for this reference: the JSON item
  for 0x010ce838 is class C here, where a method that checks the island alone reports OK.
- **TESWorldSpace's descriptor** (0x01183fd0): one storage, 0x011099c0, with the original's class name; 29 references
  reach it and nothing reaches a second TESWorldSpace descriptor. OK.
- **Slots the original's code points at inside a vftable**: 67 by Ghidra's references (`call [0x010c4660]`), all inside
  the same storage in the relink. 0x010c45cc (bhkCharacterProxy) runs 49 slots there (Ghidra's own RTTI count says
  37, its cut at the directly called slot), and its 3 references are OK. The docs' 244 is link.py's own count of
  boundaries it no longer cuts at, which no image shows; W2 counts 82 (24 inside image-identified vftables), W4 10.

### The known debts (spec acceptance 2)

- **No RTTI locator at slot -1**: the 146 classes the original compiled without RTTI are all placed; 117 have no locator
  in the relink either (D, debt, rule `no-rtti`), 29 carry the decomp's own locator where the original has none
  (`.?AUResource@@`, `.?AVFUN_00b60b10@@`: C, note).
- **`_fnv_unreachable`**: 110 dwords of the relink hold the trap's address, all past the end of an original item: 52
  vftables and 1 table (D, debt, rule `trap-past-end`). None stands where the original's item has code.
- **Imports**: 9 the original imports and the relink does not (D, debt): kernel32 `GlobalMemoryStatus`,
  `CreateFileW`; user32 `UnhookWindowsHookEx`, `GetWindowTextA`, `GetClassNameA`, `SetWindowsHookExA`,
  `EnumChildWindows`, `CallNextHookEx`; wsock32 `ioctlsocket` (#12). The relink imports nothing the original does not.

### Findings by rule (spec acceptance 4)

Each rule is what the link would have to do so that the class disappears; counts are items (one per original item
and kind); the worked example is the first of its kind in the JSON.

| rule | class | severity | items | what it is | suggested link rule |
|---|---|---|---:|---|---|
| `vftable-island-locator` | D, C | stop | 210 | a globals.obj island begins at an original vftable whose slot -1 holds a locator, so the relink's slot -1 is the island's padding (208: no locator) or the previous island's last dword (2: another class's locator, hkpConvexListAgent's reads hkpSimpleClosestContactCollector's); 207 of these vftables are stored by the relink's code | an island that begins at a vftable with a locator begins 4 bytes earlier and carries the locator (option A for vftables a unit names as plain data: `?kVtbl_ExtraDataList@@3PAPAXA`, `?DAT_01011d68@@3HA`) |
| `vftable-reference` | C | stop | 5 | verified code stores another array where the original stores a vftable: hkpBvTreeStreamAgent (4 of 14 slots agree), SpawnedBase (0 of 10), three 56-slot vftables of one function stored as offsets of `g_0126832c_arg0` (1 of 56) | a vftable reference from verified code binds by the image's address, like every other field (the launch-57 rule covered references by the declared name only) |
| `bind-by-address` | C | stop | 10 | verified code reaches another storage than the original's target: another global (`0x011a11fc` read as `0x011a111c`), a place past a literal (`"TtCpuKdTreeBuildFastDistributed"+0x20`, `__real@...+8`), the previous island plus an offset (`_fnv_data_011ff580+8` where the original's 0x011ff588 lies in the next island, the launch-63 kind), a constant of other bytes (1.001 read from a decomp array) | a field of verified code binds by the image's address, never as another name plus an offset |
| `address-fields` | B | stop | 9 | one side relocates a field the other holds as a number: QuantityMenu's vftable read through a decomp `int` at its address, code.obj's copies of two atexit stubs holding stale original addresses (0x00fde577), TrapEntry's second slot | a field is an address in the relink exactly where it is in the original (both directions of link.md's field rule, for code.obj's copies too) |
| `descriptor-by-address` | C | stop | 4 | a reference reaches the type descriptor of another class: `BipedAnim::QueueBipedObjectLoads` passes TESFaction's where the original passes TESNPC's, `TESTopicInfo::InitItem` ActorValueInfo's for BGSPerk's, `BGSIdleCollection::InitItem` TESObjectANIO's for TESIdleForm's, and an exception record names `.?AUExcQ@@` for `std::exception` | a descriptor reference from verified code keeps the image's descriptor address (the name-based `redirect_descriptors` must not move a reference the image verifies) |
| `literal-for-address` | C | stop | 2 | the literal `"@\nT"`, whose bytes spell NiTArray<NiAGDDataBlock*>'s first slot 0x00540a40, stands for that vftable in `FUN_00540b00` | a literal binds only where the original's item has no relocated field (link.md's literal rule, also for names a unit's map binds to the address) |
| `one-vftable-storage` | C | stop / note | 2 / 9 | a second storage of a vftable that something reaches: QuantityMenu's is an `int` (0 of 18 slots), one of hkpEntityListener's four holds 1 of 6; the other 9 hold every slot (an identical copy: only a vftable pointer comparison tells them apart) | one storage per original vftable, by address |
| `vftable-island-extent` | A | stop | 1 | TrapEntry's vftable island holds 1 of its 2 slots: the second slot's function (0x0062c5a0) is not placed | an island covers the original's whole vftable, and a function a placed vftable names is a root |
| `vftable-slots` | C | stop | 1 | NiTArray<NiPointer<NiRefObject>>'s vftable: slot 1 reaches another place (Camera's code + 0x37 where the original has 0x00444d57) | the island's slots bind by address |
| `call-into-function` | C | stop | 1 | relink-only code (`F139NewNode::operator delete`) calls 0x00d24430, 16 bytes into the original's `FUN_00aa13e0` (NiMemObject's operator new) | a by-address binding that lands inside a listed function, not at its start, is an error the link reports |
| `trap-past-end`, `no-rtti`, `imports` | D | debt | 53 / 117 / 9 | the known debts above | (recorded in docs/link.md) |
| `function-body` | A | note | 16 | Ghidra gives the function another body size: 9 catch-all blocks the original's analysis makes functions of their own and the relink's body takes in, 4 boundaries between neighbouring functions drawn differently, 3 other (the 17th, 0x00aa13e0, is the `call-into-function` finding) | none needed for the game; they mark where the two layouts differ around a function |
| `runtime-library`, `library-copy` | C, B | note | 64 / 1 | the relink reaches the runtime library's own copy of code the original had in game objects (`std::length_error`'s constructor, `runtime_error::what`, scalar deleting destructors), or library code of another build | by design (docs/link.md, step 1) |
| `one-descriptor-storage`, `locator-of-class` | C | note | 24 / 7 | a second storage of a descriptor or locator with the original's class name that something reaches (TESFaction: 7 code references reach the object's own `??_R0?AVTESFaction@@@8`) | one storage per original descriptor (dynamic_cast falls back to the name, so it costs a string compare) |
| `reach` | F, D | note | 4,544 | items the original has and the relink does not place, or places without any reference to them | W8's subject |

### The manager's list (2026-11-04)

**(a) The 17 functions of another body size** (both sizes and the reason in each item's detail): 9 catch-all blocks
(`Catch_All@0060b60d` and 8 more) that the original's analysis makes functions of their own and the relink's body
takes in; 5 functions the relink's analysis splits because it starts a function inside them: once because relink-only
code calls into the middle (0x00aa13e0 at +0x10 from `F139NewNode::operator delete`, reported under
`call-into-function`), four times where the two analyses draw the boundary between neighbouring functions differently
(`SetupRenderPasses`, whose original body runs 24,474 bytes, `_strchr`, an allocator reached through a table, a
runtime function); 1 the original splits; 1 relink body ends earlier, 1 runs on.

**(b) The 380 functions with code but no function in the relink**: 255 the relink reaches only by a pointer, never by a
call, and 248 of them are slots of the 210 vftables that lost their locator: the relink's RTTI analysis cannot find
those vftables, so it makes no functions at their slots. 95 have no reference at all in the relink (code it places
that nothing reaches: W8's). 23 were never disassembled; 7 lie inside another relink function.

**(c) RTTI.** Of the original's 3,269 vftables with RTTI, 3,044 are vftables of the relink's analysis too, 208 are not
because slot -1 holds no locator, 15 are not placed, and 2 share their locator with another vftable the relink's
analysis took instead. The relink's 3,133 are those 3,044 plus 89 the decomp's own classes add. Descriptors: 3,000 in
the original, 3,045 in the relink; 148 class names have more storages in the relink than in the original (all listed
in the details file with their references). Over all of the relink's hierarchies, the decomp's own records nothing
reaches included, 18 class names are named by more than one descriptor; over the hierarchies of the 3,053 placed
locators (the ones a vftable reaches) none is: every one names, base by base, the original's descriptors and offsets
through T (0 differ). One class per descriptor: 2,868 descriptors have one storage
with the original's name; 4 references reach a descriptor of another name (stop, above); 24 descriptors have a second
storage with the original's name that something reaches (note).

**(d) Items the original references and the relink does not**: functions not placed 2,324 (F) and placed but never a
function 380 (F, above); data items not placed 1,511 (F), placed with no reference in the relink 214 (D, note), and 457
not placed under their own name but served (every judged reference reaches an equal constant or the same table);
vftables not placed 15 (F); descriptors not placed 107 (F).

**(e) Exception handling through matching references.** The original's analysis has 12,491 funclets: through T 12,125
are funclets of the same body size in the relink, 350 not placed (their functions are not), 14 code with no function.
Per function (`eh.tsv` on both sides, FuncInfo against FuncInfo): 5,462 functions have the same states, try blocks and
handlers with every funclet reaching the relink's; 821 the same counts with some funclet not translated; 86 have no
FuncInfo at the relink's function; 133 are not placed. The FuncInfo and catch-handler totals equal W7's (4,346 /
4,561; 219 / 193).

## Corrections: measured against the docs' numbers

| what | docs / spec | measured on the snapshot (W3) |
|---|---|---|
| imports the relink lacks | 8 (spec); 272 against 280, `GetFullPathNameW` added (docs/link.md) | 9; the relink imports 271 and nothing the original does not (W4, W7 agree) |
| vftables with no RTTI locator at slot -1 | 146 (the classes compiled without RTTI) | those 146 (117 with no locator in either, 29 with the decomp's own), **plus 208** the original gives a locator and the relink's island drops, and 2 with another class's |
| `_fnv_unreachable` | 146 vftable slots and 2 table entries | 110 dwords of the image, all past an original item's end (53 items) |
| slots the original's code points at inside vftables | 244 | 67 by Ghidra's references, all inside one storage |
| one storage per original descriptor address | every reference reaches it (link.md's invariant) | 4 references from verified code reach a descriptor of another class; 24 descriptors have a reached second storage of the same name |
| hkpBvTreeStreamAgent's vftable | 14 slots since launch 57 | the island has 14, but the scalar deleting destructor stores an array with 4 of them during destruction |
| the A1.3 Ghidra analysis (`ghidra_functions.json`) | the reference inventory | ran without the RTTI, exception-handling and TEB analyzers (Steam header): 0 vftables, 2 funclets |
| FuncInfo / catch handlers | | 4,346 / 4,561 and 219 / 193 (W7: the same) |
