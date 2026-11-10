# Linking the decomp: `tools/link.py` (plan A2.1, Track A milestone 1)

Milestone 1 is "links": the 2,988 matched objects, the stock VC9 SP1 runtime and the import libraries become one PE
with no unresolved symbol and no symbol defined twice. `tools/link.py` does that:

```
python tools/build_objs.py                 # once: the 2,988 objects -> C:\fnv-toolchain\obj (2 min)
python tools/undefined_symbols.py          # once: tools/out/undefined.json (A1.4; link.py re-derives what it needs)
python tools/link.py                       # -> C:\fnv-toolchain\link\FalloutNV_relink.exe (+ .map), about 2 min
python tools/check_inittab.py              # every initialiser-table entry is the start of a function
python tools/launch_probe.py               # one run under a minimal debugger -> tools/out/launch.json
```

Apply `patches/*.patch` to the `fnv_decomp` clone first (`git am`, on a branch): they fix the source the objects are
built from (below). Everything `link.py` writes that holds bytes of the game (the executable, edited objects,
`globals.obj`, `code.obj`, `rsrc.obj`) goes to `C:\fnv-toolchain\link`, outside the repository; `tools/out/`
gets JSON with addresses and names only (gitignored). Nothing is ever shared.

Link options are the original's (findings section 10): `link.exe` 9.00.30729.01, `/SUBSYSTEM:WINDOWS /BASE:0x400000
/FIXED:NO /DYNAMICBASE:NO /NXCOMPAT:NO /LARGEADDRESSAWARE:NO /ENTRY:WinMainCRTStartup /SAFESEH:NO /INCREMENTAL:NO
/OPT:REF /OPT:ICF /RELEASE /MANIFEST:NO`, the stock `libcmt.lib`/`libcpmt.lib`/`oldnames.lib`, the SDK import
libraries plus the seven `tools/link_check.py` makes, and a `.res` rebuilt from the resources of your image at link
time (17 resources; the original's manifest comes with it, hence `/MANIFEST:NO`). `--pdb` adds a PDB for debugging.
The milestone 3 stages since changed several of these: `/OPT:NOREF,NOICF` (step 5), the runtime members and the import
table as objects (steps 7 and 9), `/DEBUG` (step 8), and since stage 3e `rsrc.obj` in place of the `.res` and
`/STUB:` with a stub of computed length (step 11).

## The problem: the recipe binds addresses, the linker binds names

Every unit's `symbols` map in `fnv_decomp/build/units.json` says which original address each name stands for in that
unit, and the matcher checks every relocation of a listed function through that map. Only the address has to be
right, so units disagree about names freely (findings section 12): one name means two functions in two units, one
function has twenty names, one global is three variables, a unit's own unverified compile of a helper shadows the
matched copy another unit lists, an import is called under the name of another API. A linker resolves each name once.
`link.py` therefore binds by address and rewrites copies of the objects (`tools/coff_edit.py`: rename a symbol,
point one relocation at another symbol plus an offset, turn a definition into a reference, add a public name, delete
or add relocations, patch a field) so that link.exe's by-name resolution lands where the original's code went.

## What `link.py` does, in order

1. **One owner per name** (`--step duplicates`). A name two objects define keeps the definition of the unit that
   lists the function (or, for data, the copy whose bytes equal the image, then the one the unit's listed functions
   use, such as a global object's initialiser); the others are renamed out of the way and their own references follow
   the owner. Two units listing two functions under one name (19 names) keep both: the second is renamed
   `<name>$fnv<address>`. Names the runtime libraries define go to the library, except 19 the original took from game
   code: `operator new`/`delete` and their array forms (the game's allocator at 0x00401000/0x00401030: strict
   definitions whose libcmt members the original never linked; they get a second public name on the listed function)
   and 15 `std::basic_string`/locale members that libcpmt defines as "any" COMDATs (a COMDAT thunk in `code.obj`,
   linked before the libraries, wins for every caller, the runtime's too). The two listed functions that are byte for
   byte libcmt code (`__c_exit`'s copy calls libcmt's static `doexit`) give their address to the library.
2. **Every relocation bound by original address** (`--step bindings`). Where the referencing piece's place in the
   original is known and verified (a listed function; a vftable, EH table, funclet, throw info or variable reached
   from one and equal to the image byte for byte), the original's pointer, rel32 or TLS offset at that spot gives the
   target; else the unit's own map; else the address every unit agrees on. If link.exe would resolve the name
   elsewhere, the relocation is pointed at the address's owner (with an offset inside a function or variable: COFF
   expresses symbol + addend). Names every unit binds to one address get a weak external to the owner
   (`aliases.obj`, about 113,000). Rules found while doing this, each fixing a case the matcher cannot see:
   - one variable defined under two names (two objects, two storages) becomes one: 86,000 references move;
   - the runtime's own variables own their address (the loader writes libcmt's `__tls_index`, not the decomp's copy);
   - an object's compiler-made piece that is not what the original has (an EH table or funclet that compiles
     differently, an atexit destructor, a throw info whose type omits its base classes) is replaced by the original's;
   - **a vftable every object emits shorter than the original's** (1,839 of 2,328 placed vftables, 34,726 slots: the
     decomp declares fewer virtual functions than the class has; `PlayerCharacter`'s constructor stores a vftable of 1
     slot where the original's has 315) is replaced by the original's, complete-object locator included, and so is
     every A1.4 alias to such a vftable (1,446 names in the current link, 1,081 when the rule was made; `link.json`
     counts 1,616 in that line, with the 170 aliases onto literals rule 7 adds). A reference an object made to its
     own symbol was not reached (`??_7SpawnedBase@@6B@`, 1 slot of 10, stored by `InitFromSource`; compiled.md, R4)
     until the vftable identity rule below;
   - image data is read only up to the end of the original's item: a decomp table longer than the original's
     (`DAT_0106cf68`) must not take the next item's pointers for its own;
   - vftable slots and table entries past the end of the original's item point at `_fnv_unreachable` (INT3):
     byte-identical code never reaches them (110 fields in the image, all past the end of the item they belong to;
     the rest of the 146 slots and 2 entries are in pieces the prune removes);
   - **a literal is kept only where its bytes are what the original points at** (in read-only data, with no pointer
     in them: 17,804 references); else the reference goes to the original's data (126). The matcher masks relocated
     fields, so a unit may point at any literal: `GameSettingCollection`'s vftable is the string `"\x40\x4b\x40"`
     (the address of its first slot), other 3-character strings stand for vftables and function pointers, `1.1`
     stands where the original reads `0.01` and `200.0` for `256.0`, message strings differ in text. References
     through a name that is not a literal were not reached (11 of 24 references to 0x010231d8, 256.0, read
     `__real@4069000000000000`, 200.0, through the alias `?DAT_010231d8@@3NA`; compiled.md, R6) until rule 7 below;
   - **a field verified code or data holds as a number where the original has an address gets a relocation** (88
     fields in 59 functions: `BSFile::SetEndianSwap` stores function pointers as integers), and **a field it
     relocates where the original has a number gets the number back** (10: `DAT_00ffffff` for the mask 0x00ffffff,
     a string for a constructor's argument 0x01000000, a Havok agent table's null; 48 more such names were already
     absolute symbols from A1.4, and 1,084 are `fs:[__tls_array]`). A verified RTTI array keeps an entry for a base
     the original's class lacks (161): the object's hierarchy descriptor counts it;
   - **writable variables get the original's layout** (6,390 in `.bss`, 1 in `.data`, and 4 the decomp declares
     const but the original writes): the definition becomes a reference and `globals.obj` provides the
     name at its original address among its original neighbours. The decomp declares most global objects as stubs
     (4 bytes where the original's object takes 12 to 28) and the matched constructors write the whole object.
     The same holds for static variables (486: 478 in `.bss`, 8 in `.data`), function-local statics and their
     guard flags among them: the audio manager is `static FUN_00ad90e0_shell sInstance`, an empty shell of 1 byte
     where the original's object takes 0x188, and its constructor wrote over its guard and neighbours. A static
     becomes an external name globals.obj provides; one in a COMDAT section of its own (each function-local static
     is) keeps its definition, which names the section (LNK1143 otherwise), and the object's relocations to it
     move to the new name;
   - **a placement ends the original's item only where the object's bytes are the original's** (relocated fields
     where the original has pointers, equal bytes elsewhere): a char array declared longer than the original's
     string, a vftable longer than the class's, a type descriptor of another name, a literal padded to 4 bytes (the
     original packs strings) would otherwise cut the generated copy of what follows (setting names lost their
     `:section` part);
   - **at an address of the original's read-only data a definition is kept only when its bytes are the
     original's** (21: 20 zero-filled, 1 other bytes): a unit defines a writable, zero `int DAT_010173f0` where the
     original has the constant `basic_string::npos` (0xffffffff), every unit's `npos` had been unified onto it, and
     `find_last_of` returned 0. globals.obj provides the original's bytes;
   - **a pointer binds inside an object's item only as far as the item's bytes are the original's** (148
     addresses in the current link; 139 when the rule was made): the decomp names classes its own way, so its type descriptor at 0x011bba44 (`.?AUFUN_00e3ed80@@`)
     is longer than the original's, and the `hkClass` the original has right after it (0x011bba5c) had become
     "descriptor + 0x18". Past the first differing byte a pointer gets the original's bytes;
   - **an RTTI record (object locator, hierarchy, base class array or descriptor) owns its original address only
     with the original's bytes over the original's extent** (1,467: 303 go to another placement there that has
     them, 1,164 to the original's copy). The records are placed by following the original's pointers from each
     vftable a unit binds, and a unit that names `TESObject`'s vftable `AED0Model` placed `AED0Model`'s hierarchy
     (1 base) on `TESObject`'s (3): `dynamic_cast` walked past a 1-entry base class array. Type descriptors keep
     their owner: RTTI identity is the descriptor's address, whatever name it carries.

   - **every placed class gets the original's RTTI hierarchy** (option A of "RTTI hierarchies" below, decided
     2026-11-03): for the placed vftables whose original has a locator (2,187 in the current link), that locator,
     its hierarchy, base class arrays and base descriptors (and the hierarchies of bases) come from your image
     (8,615 records), and the 4,022 relocations that named an object's locator there point at the copy (a vftable
     kept from an object reaches its locator by name where its piece is not verified). Type descriptors keep their
     owner where it carries the original's class name; 1,779 owners carried another one and 74 descriptors had
     none, and those are the original's copies, in `.data` with the first field bound to the runtime's `type_info`
     vftable. The 146 classes the original compiled without RTTI keep what they have. `--no-original-rtti` turns
     this off. The 211 vftables the link copies as plain data (`?DAT_01011d68@@3HA`,
     `?kVtbl_ExtraDataList@@3PAPAXA`, …) were not covered: their globals.obj island started at the vftable, so slot -1
     held 0, another item's pointer or another class's locator where the original has a locator (compiled.md, R5),
     until rule 2 below began every copy at its locator slot;
   - **every reference that names a type descriptor goes to the descriptor at its original address**
     (`redirect_descriptors`, launch 47): 3,202 relocations in code, 74 in exception tables, 11,375 in RTTI records,
     for 5,113 names. A unit that spells a class `struct` where the original has `class` compiles its own
     descriptor (`.?AUTESWorldSpace@@`), placed at the original's; `dynamic_cast` and `catch` find a type by address,
     then by name, so against the original's copy that option A uses it matched neither, and `coc` to an exterior
     cell found no world. This makes the `struct` against `class` residual harmless at run time; the source fix
     stays a readability change. A name placed at several addresses, or where the original has no descriptor,
     is left alone. There are four such names, each bound at another class's descriptor by some units:
     `??_R0?AVTESObjectANIO@@@8` at TESIdleForm's, `??_R0?AVTESFaction@@@8` at TESNPC's, and
     `??_R0?AVActorValueInfo@@@8` and `??_R0?AVBGSPerk@@@8` at each other's. link.exe resolved each to one
     COMDAT, so 8 casts and 29 catch clauses tested another class (compiled.md, R2), until rule 3 below bound every
     such site by the original's pointer. The invariant, checked and
     logged by the link, is that for each of the 1,970 original descriptor addresses the references reach, exactly
     one storage is the target of all of them, it carries the original's class name, and it is writable
     (type_info writes its spare field). It holds for references that name a descriptor. Fields compared through
     the image found 17 descriptor addresses reached at two storages (14 with other bytes; TESFaction's
     0x01184704: 9 fields at globals.obj's copy, 5 at the decomp object's `??_R0?AVTESFaction@@@8`); since rule 3,
     none. 191 are an owner that already has the original's name (an object's `.data$r` descriptor, kept); 1,763
     are the original's copy in globals.obj's `.data`; 16, of a runtime class (`std::exception`, `length_error`,
     ...), are the runtime's own (rule 3);
   - **an external variable in a COMDAT section gets the original's layout too** (launch 54): the static of an
     inline function (18), its guard flag (17), a template's static member (2). The static of an inline function is
     one storage shared by every unit that inlines it, so it needs the original's layout as any global does. Every
     object's references go to a name globals.obj provides at the original address; the COMDAT definitions stay,
     unreferenced (undefining one gives LNK1143). 36 are in the original's `.bss` (zeros, none of your bytes), 1 in
     its `.data`: `hkVector4Util`'s 16-byte constant `magicQuad`, from your image. `GetTaskletManager`'s `s_TaskletManager` was 0x44 bytes where the original's has 0x878, its
     neighbours wrote a new handle over its job semaphore, and the job threads slept through the navmesh tasks a
     cell load waits for (type descriptors, writable COMDATs too, keep their own rules);
   - **a vftable the decomp declares as plain data is a vftable** (launch 57): a placement of another name (not a
     literal) where the original has a longer run of code pointers is treated as a short vftable. The run is
     measured as for every vftable (`vftable_extent`): it ends at the first slot that is not a relocated pointer
     into code or at the next placed name, whichever comes first, so the extension never runs into a neighbour
     another unit places. The 5 cases, declared size against the original's run:

     | address | name | declared | original's run |
     |---|---|---:|---:|
     | 0x0101ca98 | `?DAT_0101ca98@@3HA` | 4 | 28 |
     | 0x01075794 | `_DAT_01075794` | 4 | 16 |
     | 0x010cb864 | `?DAT_010cb864@@3HA` | 4 | 12 |
     | 0x010ce838 | `_g_vtblAgent` (`hkpBvTreeStreamAgent`, whose slot 4 a collision dispatch called as 0) | 16 | 56 |
     | 0x010e33dc | `?DAT_010e33dc@@3IA` | 4 | 12 |

     The rule worked on names. A static is resolved inside its own object, so `hkpBvTreeStreamAgent`'s deleting
     destructor (FUN_00d2eae0) still stored the unit's 4-slot `_g_vtblAgent`, 73 times in one play (`runtime.md`),
     and the 14-slot copy had 0 at slot -1; both are fixed by the vftable identity rule below (launch 76);
   - **a vftable run is one item** (launch 63): a slot the original's code points at does not start a new item.
     An address inside a run that the original's code points at (it calls some slots directly, `call
     [0x010c4660]`) no longer ends a copy. link.py's log counts 244 of its own boundaries inside runs; the image has
     16 such interior slots (relocated code fields strictly inside a vftable run), all inside their copies
     (compiled.md, "The interior slots"). Cut there, the slots after it were dropped, and the decomp's reference to
     the same slot, written as vftable + 0x94, landed in the next island.

   The eight static checks (`docs/image_diff/`, compiled in `compiled.md`) found every remaining place of these kinds
   at once; seven rules followed, in the compile step's order of attack, each measured by the checks before and
   after and, where it changes behaviour, by a play (launches 74-93):
   - **one storage per original thread-local variable, in the original's template** (rule 1, compiled.md R1;
     launches 74-75). A `__declspec(thread)` variable lives in every thread's own copy of the executable's TLS
     template: the loader allocates the copy for each thread, and code reaches a variable through `fs:[2Ch]` (the
     thread's array of blocks), indexed by `_tls_index`, plus the variable's offset in `.tls` (a SECREL fixup: a
     plain number in the linked code, which no base relocation marks). The units declare the original's 708-byte
     block their own way, one struct or variable per function, and link.exe gave every name its own storage: a
     template of 106,560 bytes in which 21 of the 30 variables the code uses had 2 to 104 copies. A setter in one
     unit wrote a copy its getter in another never read: the "record no change while loading" flag (+0x294) set by
     `SetThreadAllowChanges` never reached `GetThreadAllowChanges`, so every relink save recorded placed references
     as changed that the original refuses. Now the template is the original's, read from its TLS directory: byte 0
     is tlssup.obj's 1-byte `_tls_start`, bytes 1-7 are zeros, the game's first variable is at +8, the end at
     +0x2c4. globals.obj holds the 707 bytes after `_tls_start` as one island aligned 1, so it lands at `.tls`
     offset 1 and every variable keeps the original's offset (code.obj's copies of the original's code read some as
     plain numbers), initial values included (0x3b at +0x2b4, -1 at +0x274 and +0x280). W1's independent first
     version of the rule put the island at +8, the first variable; the template is the same either way, since the
     original's bytes 1-7 are zeros. Every thread-local definition an object makes at a known address becomes a
     reference to a name the island provides there (at the template's first byte: `_tls_start` itself). Every SECREL
     relocation binds by original address: 2,966, the total W1's version bound too, of which 2,931 by a name that now
     resolves there, 24 by the image's offset at a verified site, 8 by the unit's own map where the name means
     another variable for that unit (blk_00cc0000_o2.cpp binds `g_tlsBlock` 4 bytes further than twelve other
     units), 3 by name at sites with neither (the address every unit agrees on is the fallback). The objects' own
     `.tls$` sections leave the image (`IMAGE_SCN_LNK_REMOVE`, 62 sections, 105,060 bytes), renamed `.tls$Z` and
     aligned 1: a first link with them 8-aligned gave a template of 712 bytes, because an emptied group still
     aligns. The runtime's TLS variables own their addresses by the TLS directory, so `__tls_index` is one storage
     (the units' `DAT_0126fd98` names had become a decomp TLS variable nothing writes, read as 0). `check_exe`
     compares the template with the original's, byte for byte (708 bytes, the gate), and every name in it at its
     offset (596);
   - **one storage per original vftable, with the original's extent, and every copy from its locator slot**
     (rule 2, R4 and R5; launch 76). Every vftable start of the original (the 3,269 classes with RTTI, every `??_7`
     address, the short vftables: 3,415) has one owner, measured from the image (relocated code pointers up to the
     next vftable start, never cut at a slot a unit names): an object's definition that holds the whole run (490),
     else globals.obj's copy of the original's. Every reference whose original target is such a start binds to the
     owner unless it already names a complete copy there: a unit's own static too (`_g_vtblAgent`, three one-slot
     `_g_vtbl*` of bhkMultiSphereShape's constructor), a name no longer "trusted" when it stands for another class
     (`??_7SpawnedBase@@6B@`, which units give four classes), an A1.4 alias onto a literal that spells the first
     slot's address or onto a short copy (1,085). Every copy begins at slot -1, where RTTI reads the
     complete-object locator (210 copies had 0 or another item's dword there), and no island ends inside a
     vftable's run (TrapEntry's second slot);
   - **a type descriptor reference binds by the site's original pointer** (rule 3, R2). Where a verified piece (a
     listed function, an EH table, a throw info, an RTTI record) points at one of the original's descriptors, that
     descriptor is the target, whatever name the reference carries: names units bind to two classes' descriptors
     (`TESObjectANIO` at TESIdleForm's, `TESFaction` at TESNPC's), testopicinfo.cpp's swapped pair (BGSPerk,
     ActorValueInfo), and the SpeedTree catch clauses and throws that named classes of their own where the original
     catches `std::exception` (611 sites in code, 41 in EH tables and throw infos, 65 in RTTI records). A piece that
     relocates exactly the original's fields binds the same way even where a plain byte differs, and the descriptor
     of a runtime class (`std::exception`, `length_error`, ...) is the runtime's own, one storage for game and
     library as in the original (16). The two pieces that still differ are a source residual, not a link rule:
     SpeedTree's FUN_00b08ec0 and FUN_00b0ab20 catch `const std::exception&` where the original's catch has no
     `const` (the same exceptions caught, one adjective in the handler array), an upstream readability candidate;
   - **an island covers the original item's whole extent, and name + offset past its storage binds by address**
     (rule 4, R3; launch 85). At a verified site a reference written as a name plus a positive offset that runs past
     the storage the name has (`shaderConstants + 16`, `DAT_010cb440 + 8`) binds by the original address it stands
     for: at once where the extent is exact (an object's definition: 91), else once globals.obj's islands are built
     (a target outside the name's island: 10). A compare exactly one past the end is a loop's bound and stays
     (RayMask's `cmp ecx, offset components+0x10`), and so does a negative offset (a base biased by an index).
     Islands the original keeps 1 to 16 bytes apart with nothing placed between them become one (the water shader's
     light array), and an island ending inside a table of records that point at one function runs to the table's
     zero terminator: the NVAPI table is 360 pairs its loader walks to the zero pair (only the first pair was bound
     before; launch 85 reads the original's state). The trap on the way: a first version measured a name's extent
     by the next name of the image and rebound 2,248 references; islands then began in the middle of items, and
     1,101 listed functions only their first bytes reached fell out of the image. Only exact extents decide;
   - **a call or code pointer of verified code binds to the original's target where it has a storage** (rule 5,
     R7). Not to a name trusted to resolve elsewhere: HashString called `_tolower` where the original calls
     `tolower` (a source error, masked here), 119 calls went to libcmt's `_sprintf_s` where the original calls the
     game's wrapper, 71 to a decomp memset; 470 relocations in all;
   - **one storage per writable address** (rule 6, R9): statics the decomp declares const at an address the
     original writes get the original's layout too (6: `_sweepBias` had an island cut at the declaration's 16 bytes
     of 32), A1.4 aliases onto a moved COMDAT variable follow it (7), and `canon()` answers the moved name for its
     address (magicQuad, kNull);
   - **literals, statics, constants and aliases keep the original's read-only bytes** (rule 7, R6): an A1.4 alias
     onto a literal names the original's copy unless the literal holds the original's bytes there (172: the double
     the original reads as 256.0 had been an alias onto `__real@...` 200.0; the writable "CELL:" buffer an alias onto
     the string "CELL:"); a static or COMDAT at a read-only address stays only with the original's bytes (5 statics
     given the original's). kNegMax is the case the compile step named: blk_00680000_od.cpp's `static const float
     NEG_INFINITY_69B = -NI_INFINITY_69B;` is initialised at run time by the object's own `.CRT$XCU` entry, which
     the link drops (it runs the original's initialiser table), so the static stayed 0.0 where the original's
     constant is -FLT_MAX.

   The eighth, a library object with an initialiser never replaced by an image stub (R8, `codecvt<char>::id`), is
   left as analysed (Hazards, "Copies of data").

   What the checks still report on the final relink, so nobody chases it again: W4's `linkrecords.py` reads every
   globals.obj island from a 16-aligned base, so it puts 28 thread-local items of rule 1's template one byte off (a
   tool defect; the offsets are the original's by `check_exe`, W1, W5 and W7); RayMask's three `cmp` against
   `components+0x10` (0x010c92f0, in W4's and W5's columns) are a loop's end bound, one past the item, and false
   positives; the two `const` handler arrays above; the codecvt id (R8); W2 reads 0x010cb448 by a literal's 8 bytes
   where the indexed read reaches globals.obj's copy of the original's 16; one RTTI hierarchy record (W1); a funclet
   that calls a decomp-only destructor (W7: both run `DeleteCriticalSection(this)`); an `/OPT:ICF` fold at
   0x0045cec0 (W4).

   Runtime code is named through the A1.3 inventory (`tools/out/out_of_scope.json`): a game call bound by address
   to 0x00ec68e4 takes the name the inventory gives that address. Several runtime functions compile to the same
   bytes, relocated fields aside (`_stricmp` and `_wcscoll` each call their own helpers; `_getcwd` and
   `_wgetcwd`), and the inventory kept whichever its search tried first, so every `_stricmp` of the relink ran
   `_wcscoll` (launch 13). `tools/out_of_scope.py` now chooses among them by evidence (findings section 11).
3. **Code nothing defines comes from the image** (`--step code`; `tools/gen_code.py`, debt below). The original's
   C++ initialiser table is reproduced slot for slot (17,725 game initialisers; the objects register only the 6,266
   their units list, and one `_variant` twin registers 4,253 a second time): its registrations are dropped.
4. **What the link reaches** (`--step final`). link.exe reports unresolved names even from COMDATs `/OPT:REF` then
   discards (measured below), so `link.py` computes reachability itself: from every listed function, every
   non-COMDAT section, the runtime libraries' references, the generated objects' references and `_WinMain@16`
   (aliased to `?FUN_0086a850@@YGHIIII@Z`, the recipe's WinMain), through weak externals and every copy of a mergeable
   COMDAT. Pieces of always-linked sections nothing live reaches (the funclets of an EH table replaced by the
   original's, a decomp-only variable such as `g_DCD6A0GetAgentId`) are dead too. Unreachable sections lose their
   relocations; then every emptied section whose references all resolve gets them back (114,585 of 121,838), so what
   link.exe keeps on its own initiative is intact. If the final generated data uses a definition the prune emptied,
   that name becomes a root and the prune runs again (it ran twice).
5. **The kept set, by original address** (milestone 3, stage 3a: `docs/milestone3_plan.md`, Part 2 "Unreferenced
   code" and "The kept set, counted"; in place of step 4's prune). The original was linked without identical-code
   folding and pruned no listed function (2,799 that nothing reaches are in it), so link.exe runs with
   `/OPT:NOREF /OPT:NOICF`: it keeps every section it is given and folds nothing, and `link.py` decides what is kept
   (`plan_kept_set`). The kept set is every listed function, one section per original address (the listing unit's: the
   17 names link.exe had taken from another object's copy are the listed unit's now), and what kept sections reach
   through their relocations once the bindings point every reference at its address's owner. Its other roots are the
   generated objects' and aliases.obj's references, WinMain, the objects' plain `.CRT$X*` sections (their
   registrations emptied in step 3, kept as `/OPT:REF` kept them, so the table is unchanged), the objects' own
   `/include`, and the runtime libraries' references to a definition with an original address. Names resolve as
   link.exe resolves them: a definition, else an alias of aliases.obj, of globals.obj's `/ALTERNATENAME` (A1.4's) or of
   an object's own `/alternatename`. A name several COMDATs define keeps one copy (5,904 names): the listed unit's,
   else what link.exe's own selection takes ("largest"), else one verified at its original address, else the first
   linked. Every other object section is removed: `IMAGE_SCN_LNK_REMOVE`, aligned 1 (an emptied section still aligns
   its group), its relocations deleted, its associative sections and debug records with it (40,238), and its symbols'
   values past the image (link.exe lists a removed section's symbols at section 0 with their offsets for addresses,
   which tools reading the map took for the image's first page). Emptied is removed too: a reached associative section
   none of whose pieces a live relocation reaches goes (1). Dead pieces of kept sections lose their relocations
   (17,588), and those that reach a kept section get them back (17,126; the 343 left name another symbol in `.text$x`
   (217), a removed definition in `.text$x` (122) and 4 things in `.data`). A modified build keeps its pieces the same
   way: a changed function still owns its original address, and a new piece without one stays because a kept piece
   reaches it.

   What the first link showed: **link.exe does not honour `IMAGE_SCN_LNK_REMOVE` in name resolution.** A name
   resolves to the first definition link.exe reads, a removed one too, with no error: the 17 listed functions another
   object's removed copy came first for were absent from the map and their call sites bound to 0x00400000 (RVA 0);
   literals whose first copy was removed pulled runtime members that define the same name. So a removed section
   defines nothing: its external definitions are renamed `<name>$fnvrm<object>_<symbol>` (100,251; one name per
   symbol, `_fabsf` being two COMDATs of one Havok object, LNK1179 otherwise), the object's own references and weak
   defaults follow the name to its kept definition (10,362 references), and a name only removed sections define is an
   unresolved external, reported. Weak externals no kept relocation uses (`??_E` of a removed vftable, which pulled
   libcpmt's `cout.obj`) become `ORPHAN` like unused undefined externals.

   The census (`tools/out/link.json`, `final`, "kept set census"; sections, bytes). Kept: 68,655 listed functions
   (11,458,031), 6,441 other code sections at a verified place (350,216), 13,743 data sections at an original address
   (6,419 literals kept as the original's bytes, 7,322 verified places, 2 placed by a unit's map only) and 16 `.CRT$`
   sections. Removed, in the classes of the plan's table: decomp-only helpers 27,946 code sections (1,008,170 bytes;
   the plan's count) and 19,315 in `_variant` twins (1,289,205; the plan counted 19,310 and 1,287,729 before the
   stage's bindings), the objects' own initialisers 7,292 (162,366), link.py's `$fnvdup` duplicates 2,598 code and 251
   data sections, copies of an addressed name 321 code and 6 data, the decomp's RTTI records 10,967, vftables 2,353
   (27,516), EH tables 1,827 and literals 59 without an address; and sections with an original address whose address
   another kept storage holds (37,055 data, 217 code) or that nothing kept reaches or holds (229 data, 112,297 bytes;
   7 code, 66 bytes). Those last are the stage's one deviation from a kept set by address (the manager's decision):
   they come back in stages 3b1 and 3c1, from these objects' verified sections, never from islands.

   The binding rules it took, found by the census or by the static checks on the stage's relink, all in milestone 2's
   style (a reference goes to what the original's pointer names, verified at the site); counts are the stage relink's:
   1. **a runtime COMDAT name the objects define keeps the game's copy** (50 names): step 1 had handed every name a
     runtime library defines to the library and killed the objects' copies (240 names), so a kept reference to 2.0
     (`__real@4000000000000000`, which nibsplinebasis.obj defines itself) pulled libcmt's `_bessel_.obj`, "true"
     libcpmt's `wlocale.obj`, and so on: whole under `/OPT:NOREF`, and pulling more. The original's linker read the
     objects first, and the runtime's code reads the game's copy by its name. The rule covers literals and float
     constants, and other names no member of the original defines;
   2. **a kept vftable's locator slot holds what the original has at vftable - 4**: the original's locator (option A's
     copy) where it has one (82), else the original's dword (200, classes without RTTI in the original, none with a
     fixup there: 174 dwords that are no image address, 26 image-range values that are another item's tail, string
     bytes such as `"ask\0"`, and none pointing at a locator-shaped record, so no locator Ghidra missed); the 227
     sections of decomp RTTI records behind about 34 vftables leave;
   3. **a copy of a listed function is not bound "here"**: code verified at an address a listed function owns is a
     copy, and the reference goes to the listed function (244; tesobject_ob1_variant.obj's inline copy constructors of
     `ios_base::failure` and `runtime_error`, byte for byte 0x00aca390 and 0x00aca270, came in with its newly kept
     throw);
   4. **the runtime's own variable owns its address**: a non-COMDAT variable of libcmt or libcpmt a unit's map places
     (`std::locale::id::_Id_cnt` at 0x0126fba0, two counters of facet ids before), and a name globals.obj would store
     there follows it (6 references); R8's `codecvt<char>::id`, a COMDAT, stays as analysed (Hazards);
   5. **read-only data shorter than the original's item gives way to the original's copy** where a verified site
     reaches it and the rest of the item holds data (4 items, 124 bytes, 56 references: `?DAT_010ec990@@3MB` is 4 of
     the original's 0x50 bytes that its listed functions index; zeros after a definition are alignment padding);
   6. **a removed section's symbols lie past the image in the map** (`coff_edit.set_value`; a symbol step 1 made a
     reference keeps 0, a value would make it COMMON): the image base that `___tmainCRTStartup` addresses had read as
     a removed funclet;
   7. **a literal the original's runtime reads under another name owns its address**. The original's linker folded
     identical read-only COMDATs: libcmt's `L"\0"` (`??_C@_13NOLLCAOD@...`, which `__crtLCMapStringA_stat` and
     `__crtGetStringTypeA_stat` read) and the units' `__real@00000000` are one item of four zero bytes at
     0x01011d78, with 18 more unit names. Under `/OPT:NOICF` they were two storages. Now the units' literal takes the
     runtime's name at every site (662 references; `runtime_literals_at` names the member's own literal by its
     bytes, as the survey keys it by section), the runtime's literal owns the address (`lib_data_at`, like the
     runtime's variables), an object's definition there with the same bytes gives way (hkdisplaybox_rtm_variant.obj's
     `?DAT_01011d78@@3MB`), A1.4 aliases onto it name the runtime's literal itself (14: `/ALTERNATENAME` does not
     chain), and the debt's rule 7 (an alias onto a literal of other bytes gets the original's) counts the runtime's
     literal as holding the original's bytes. Rule B of commit ce08f99, withdrawn, gave such names to the library
     instead: it never made one storage, and link.exe took the first member defining each name, pulling
     `undname.obj` for `""`, `wild.obj` for `"."` and `_xmmi2_fp_emul_.obj` for `__real@00000000`, and
     `mbsnbcpy_s.obj` behind `wild.obj`. Three such addresses are left as they were, a game `$SG` static and the
     runtime's literal in two storages with the same bytes (0x01011584 `""`, 0x0101ffbc `"*"`, 0x01020760 `"0"`): no
     check stops there.

   Left after the stage: 23 runtime members the relink has and the original lacks (19 pulled by members the original
   has, through code its own `/OPT:REF` discarded: the original pruned library COMDATs, and 155 of its 318 members are
   partial in its image, `wcerr.obj` 1 of 240 code sections; 4 by game references: `nomemoryh`, `wiostrea`, `cout`,
   `cin`) with 6 kernel32 imports the original lacks, and 8 the original has and the relink lacks (7 for stage 3b2,
   and `wperror`); 28 symbols of kept object sections outside every verified piece of their section (26 in
   `.rdata`, 2 in `.data`: 18 of the decomp's string-end markers such as `?g_szPipboyEnd@@3QBDB`, Havok constants,
   two function pointers, zlib's copyright strings), unreferenced, which only stage 3c1's split separates (the 25
   COMMON variables `tools/layout_diff.py` had counted with them are the runtime's).
6. **The keys: the game's code in the original's order, at its original address plus K** (milestone 3, stage 3b1:
   `docs/milestone3_plan.md`, Part 2 "Section-name sorting" and "The funclets"; `plan_keys`, after the kept set).
   This step describes stage 3b1's relink. Step 7 (stage 3b2) gives every span below its provider, so K is 0 and no
   placeholder is left.
   link.exe sorts the contributions of one image section by the name after the `$` (plain `.text` first, then every
   `.text$<key>`, then `.text$x`, `.text$yc`, `.text$yd`), so every kept code section of the objects is named by its
   original address, `.text$<eight lowercase hex digits>` (a COFF long name, `/<offset>` into the string table:
   `tools/coff_edit.py`), and so are code.obj's islands (`tools/gen_code.py`, each island its own bytes, no padding):
   74,809 keys, 68,655 listed functions (the 2 libcmt twins stay with the runtime), 3,883 funclet sections whole and
   843 pieces of split ones, 43 other sections of verified code, 1,385 islands. A section's key is where its offset
   0 stands in the original, the base its verified places give. Each is aligned by the rule of the plan: the
   smallest power of two that divides its original address and exceeds the gap after the original's previous piece,
   at most 16 (`code_alignment`; the previous piece is the latest end at or before it among the recipe's functions
   and EH tails, the inventory's items, the keyed sections and the islands). The objects' sections take 16 (32,182),
   8 (15,673), 4 (6,288), 2 (15,308) or 1 (3,973), the islands 16 (660), 8 (271), 4 (122), 2 (100) or 1 (232).
   link.exe takes 48 s with the 75,000 section names.

   Everything the keys do not name sits in plain `.text`, before the first key: the runtime's code (libcmt 216,822
   bytes, libcpmt 19,392) and link.exe's import thunks (1,716), 237,930 bytes, nothing of the objects'. So the keyed
   code is the original's shifted by **K = 237,936** (0x3a170, the plain `.text` rounded up to 16; the first key,
   0x00401000's, is aligned 16, so the rule holds behind it). Stage 3b2 keys the runtime and makes K 0. Until then the
   original's code that stage provides (the runtime's sections, the 11 WSOCK32 thunks, NVAPI's stubs no island holds,
   DirectInput's data formats, the library's `.text$x`, `.text$yc` and `.text$yd` pieces) is not where the original
   has it, and every key after such a span would move by the span's size. So `link.py` writes a placeholder there
   instead, an INT3 section of the span's size keyed at its address (14, 154,144 bytes, none of your image's bytes,
   nothing reaches them), and every key sits at its original address plus K. The stage's relink is the link with
   them (the manager's decision); `--no-placeholders` leaves them out, to measure what they do.

   The placeholders (code.obj, `?fnvph_<address>@@` at each one's start; not debt: none of your image's bytes is in
   them, only the span's address and size; stage 3b2 replaces each with its provider and has none left):

   | placeholder | bytes | what the original has there | stage 3b2's provider |
   |---|---:|---|---|
   | 0x009feac4..0x009fead0 | 12 | NVAPI's lazily bound stubs (2) | generated `jmp dword ptr [slot]` with their `.data` slots |
   | 0x009feadc..0x009feae2 | 6 | NVAPI's stub (1) | the same |
   | 0x009feaee..0x009febd8 | 234 | NVAPI's stubs (39) | the same |
   | 0x009febde..0x009ff334 | 1,878 | NVAPI's stubs (313) | the same |
   | 0x00ec3093..0x00ee6d86 | 146,675 | libcpmt and libcmt (689 sections), the 2 listed functions libcmt owns, the 11 WSOCK32 import thunks | the 318 members extracted and keyed; the thunks generated |
   | 0x00ee6e60..0x00ee7f10 | 4,272 | DirectInput's `c_dfDIMouse2` and `c_dfDIKeyboard` (dinput8.lib's data in code) | a code contribution from globals.obj's copy |
   | 0x00ee7f20..0x00ee81e0 | 704 | DirectInput's `c_dfDIJoystick` | the same |
   | 0x00f34d95..0x00f34eab | 278 | the library's `.text$x` (libcpmt `string`, `locale0` x4, `wcout`; libcmt `frame`) | the members' keyed `.text$x` |
   | 0x00fc78bc..0x00fc78c8 | 12 | libcpmt `locale0`'s `.text$yc` | the member's keyed `.text$yc` |
   | 0x00fc78de..0x00fc78fd | 31 | libcpmt `wclog`'s `.text$yc` | the same |
   | 0x00fc793c..0x00fc7948 | 12 | libcpmt `iosptrs`'s `.text$yc` | the same |
   | 0x00fde54f..0x00fde559 | 10 | `locale0`'s `.text$yd` | the member's keyed `.text$yd` |
   | 0x00fde56d..0x00fde577 | 10 | `wclog`'s `.text$yd` | the same |
   | 0x00fde581..0x00fde58b | 10 | `iosptrs`'s `.text$yd` | the same |

   They are never reached: `check_exe` fails the gate (exit 3, `checks`, `placeholders`) when a base relocation's target
   or a rel32 call or jump target (decoded from every symbol of the map in `.text`) lies inside one; in the stage's
   relink none does (0 and 0, 12,612,374 bytes decoded). The code that the original calls in those spans, the runtime
   above all, is called at the front, in plain `.text`: the 26,082 rel32 of the game's code whose original target lies
   in a placeholder's span were bound, in stage 3b1's relink, to the runtime at the front and to link.exe's import
   thunks (`tools/layout_diff.py` follows each one), none to a placeholder.

   What proves the bindings right is that byte comparison, made on the stage's relink (`tools/layout_diff.py`, `keys`,
   `shifted_code`): its one run is the whole of 0x00401000..0x00fde58b (12,440,971 bytes, the original's `.text`) at
   the original address plus K, the 74,809 keys and the 14 placeholders, 0 breaks, and every byte of it equals the
   original's but the dwords either image relocates, the fields stage 3b2's code explains and the placeholders' bytes.
   Those fields are the 26,082 rel32 into a placeholder's span, 128 calls through code.obj's runtime-name thunks
   (placement `operator new` 68, `basic_string`'s members 45), and 12 calls into plain `.text`: objects call d3dx9's
   and libvorbisfile's functions by their import names, so link.exe's own import thunks answer, where the original
   calls its thunks at 0x00ee6dc8..0x00ee6e4c and 0x00ee81ec..0x00ee81fe (keyed, listed, in their places). Every code
   pointer among the relocated dwords (26,423) points at the original's target plus K. Without placeholders (`link_m3b1/k11`, the same
   code: the measured reason for them) the keys fall into 16 runs with 15 breaks, all at stage 3b2's spans (NVAPI 4,
   the runtime 1, DirectInput 2, `.text$x` 1, `.text$yc` 3, `.text$yd` 2) and 2 alignment shifts right behind them,
   and the comparison, made per run of one displacement, cannot see a rel32 whose original target lies in another run
   (a funclet's jump to a destructor): its 0 differing bytes (12,286,765 compared) prove only the layout inside each
   run. Both links come from the same code; only code.obj's placeholders differ.

   The rules the keys took, each found on a trial link (`C:/fnv-toolchain/link_m3b1/k1` to `k11`):
   1. **one owner per folded code piece** (`code_piece_owner`): the original's linker folded identical EH. One
      FuncInfo (0x0113f3b0) and one funclet with its handler stub (0x00eeb0f0, 38 bytes) serve 209 functions, while
      every unit compiles its own copy, each verified at the same address. The first keyed link carried 598 keys on
      2,689 sections, stacked side by side (853 breaks). The copy whose section has the most verified pieces, then
      the first linked, owns the address; every reference of a copy goes to the owner (`bind_static`, 5,038), as
      stage 3a's copies rule of `plan_bindings` binds a call to a copy of a listed function (247 now, 244 in 3a),
      and the copies' funclets and FuncInfos leave as dead pieces. Each of the 5,285 rebound references is checked
      at its site (`link_keys.json`, `owner_rebinds`; `tools/layout_diff.py`): the 2,264 in kept code each reach the
      relink's address of what the original's pointer names there, 0 elsewhere; 3,004 left the image with the
      copies' pieces; 17 sit in kept data (vftable slots and throw infos, `.rdata` and `.xdata$x`), whose place is
      stage 3c1's. The FuncInfo is such a data piece: its one copy is this stage's, its key and place 3c1's. A piece
      another object reaches by name is live (it had counted only for plain data).
   2. **one section per piece** (`split_plan`, `Obj.write` with `coff_edit.split_section`): a kept funclet section
      whose pieces are not all verified at one base, or that holds dead ones, is cut at its funclets and handler
      stub. 359 sections: 843 live verified pieces keyed at their own addresses, 598 dead pieces (7,063 bytes:
      funclets a unit compiles to other bytes than the original's, whose island owns the address) removed. Before,
      171 such sections had stood unkeyed. A piece's symbols move to new records after its own section symbol
      (link.exe wants a COMDAT section's section symbol first: LNK1162), the old records become absolute statics
      (`$fnvsplit`), outside the image in the map.
   3. **a label starts no piece**: `$LN33` inside a funclet (storage class 6) had cut it in `place_sections`,
      `dead_pieces` and the split (74 splits refused: a branch would leave its piece; the code after the label a dead
      piece of its own).
   4. **a code piece is verified only as a whole**: one that ends inside the inventory's item there is no place
      (a unit's 10-byte atexit destructor matched the first 10 bytes of the 26-byte function at 0x00fdcc30); where a
      verified piece that owns its address begins inside an item, the inventory took two functions for one, and that
      item's island ends there (4 items, 73 bytes fewer).
   5. **the objects' verified code before islands**: standalone verified code (an adjustor thunk a verified vftable
      reaches, a static helper a listed function calls) owns its address after the listed functions and their EH,
      and is a root of the kept set (43 sections; code.obj 4 islands fewer, 70 bytes), and an EH piece that owns its
      address is live. Stage 3a's 7 deferred code sections: 4 come back keyed; 3 are copies (the 2 of listed
      functions, and one of the two adjustor thunks at 0x00631840).
   6. **an EH piece no verified table reached, at its section's base**: in an EH section whose verified pieces stand
      at one base, such a piece is the original's at that base where the inventory's EH item starts there and its
      bytes match (`place_sections`). The rule places 6 pieces, hkpworldoperationutil.obj's six funclets of
      `??1FUN_00c6aca0` (0x00f30a90 on), which
      compile byte for byte but had been islands: the unit's FuncInfo differs, so the original's copy replaces it and
      points at the original's funclets, while the unit's stub, which the parent pushes, was verified. code.obj's EH
      islands now hold only EH the units compile differently (598) or EH of unlisted parents (476).
   7. **islands kept for identity** (`identity_islands`, once everything else has said what it needs): the
      original's code nothing references and nothing provides gets an island all the same, 3 (the 1-byte functions
      at 0x00d96520, 0x00e2abe0 and 0x00e5cef0): the debt grows by these 3 islands only, 3 bytes, against the 192
      of the plan's Part 3 (154 EH pieces and 38 functions). The EH pieces are the units' own once split and owned,
      and 35 of the functions code.obj holds since 3a's kept set reaches them.

   **A modified build** (the plan's rule, Part 4): a changed listed function keeps its key, its original address,
   and takes the compiler's 16 where its section is another size than the recipe's (bytes past the recipe's size
   that are the original's fill there change nothing: `UVController::UpdateUVTransform`'s section is 574 bytes, the
   recipe's 573); a kept code section with no original address, a new piece, takes `.text$~<n>`, which sorts after
   every key and moves nothing while `.text` stays within its last page (none in this build; no modified build is
   linked in the stage).

   Stage 3a's leftovers in code: of the 765 funclets no verified place covered, 6 are verified and keyed at their
   original addresses (the six of `??1FUN_00c6aca0`, rule 6) and 759 left, as dead pieces of split sections or with
   the folded copies: each is a unit's copy whose bytes differ from the original's, and the original's piece at its
   address comes from an island already counted (the EH tails of listed functions whose compiled EH differs) or from
   the owner's verified copy; no original EH piece is without a key. Of the 343 dead-piece relocations, 334 left with
   their pieces, 5 are restored (now bound to the owner of what the original's pointer names there) and 4 are in
   `.data` (stage 3c1's). The only original code no key covers is stage 3b2's:
   the runtime's 702 sections with the 2 listed functions it owns, the 11 import thunks, NVAPI's 355 stubs and
   DirectInput's 3 tables.

7. **The runtime as objects at its original addresses, and K = 0** (milestone 3, stage 3b2: `docs/milestone3_plan.md`,
   "The runtime's members"; `extract_runtime_members`, `load_runtime_members` and `plan_runtime_members`, after the
   keys). At link time `link.py` copies the original's 318 runtime members out of your own SP1 `libcmt.lib` and
   `libcpmt.lib` into the out-dir's `rt\` (your libraries are only read). It edits each member as it edits the
   objects: a kept set by the original's linker's rule, and the code keyed `.text$<original address>`. **The out-dir's
   `rt\libcmt.lib` and `rt\libcpmt.lib` are link.py's edited extractions of your members; your libraries follow them
   on the line, and the pulls from your libraries are measured per library path (link.exe's `/VERBOSE`) and must be
   0.** Each member is pulled whole, by an `/INCLUDE` of a name its kept sections define. So the map names its code
   `libcmt:<member>`, as the RVA-0 gate and the static checks expect.
   - **The members' kept set.** This is `/OPT:REF` as the original's link applied it to whole members. The roots are:
     - the inventory's 702 placements, each section at the address where its bytes stand in your image;
     - every section that is no COMDAT;
     - the entry point;
     - every name the objects' side references that only a member defines.

     A placement whose same bytes another member holds goes to the copy that the kept code reaches. There are 9 such
     moves: `qsort_s` to `qsort`, `stati64` and `wstati64` to `stati32`, `inputs` (5 sections) to `input`, and
     `wsetenv` to `setenv`. A member with no kept section leaves: `qsort_s`, `wstati64`, `inputs` and `wsetenv`.
     `stati64` stays for its data only.

     17 members the inventory does not list have no code in the original's `.text`, but each defines a data or
     absolute name that a kept section needs. They are `tlssup` (the TLS index the objects reference), `atlssup`,
     `crt0init`, `gs_cookie`, `lconv`, `strftime`, `outputformat`, `days`, `txtmode`, `ncommode`, `_newmode`,
     `glstatus`, `nlsdata1`, `nlsdata2`, `_huge_`, `_atan_table_` and `_constpow_`. They are linked for that data, as
     the original's link did. So 331 members go into the archives: 314 of the inventory's 318, and these 17.

     The members' debug records leave (2,833 sections). A removed section's `.debug$S` kept its names in use, and
     link.exe then pulled `stdexcpt.obj` and `string.obj` from your library for them (15 LNK2005 on the second trial
     link).
   - **Step 1's runtime-owner rule, as the original's linker applied it** (the manager's D3). The objects come first
     on the line. So a COMDAT name that both the objects and a member define is the objects', unless the member's copy
     is placed code or a strict definition of an original member. This gives `codecvt<char>::id` one storage (R8,
     Hazards).
   - **Every relocation of a placed member section leads where the original's pointer at its site leads**
     (`bind_member_relocations`). It covers the placed code sections, and the 192 data sections that the placed
     code's pointers place, each verified by its bytes there. Of the 5,555 relocations:
     - 3,191 already lead there by name, and 491 through a name the link itself provides;
     - 31 reach data the objects define, by name;
     - 25 are bound to the objects' code, which the original resolved them to (libcpmt's `??_Gbad_alloc` is the
       game's 0x0044d710);
     - 37 are bound to code the original holds, where the member's name led to code it does not hold;
     - 20 are bound to the placed copy of identical COMDATs the original folded (4 statics got public names,
       `__fnvrt_<address>`);
     - 52 are bound to read-only data the objects' side owns at the original's target (the game's vftable, which
       libcpmt's wide filebuf constructor stores);
     - 6 are bound to writable storage that the objects' code uses where the member's own variable starts in the
       original (the gate G2 decision; below);
     - 1,690 stay bound to the runtime's own data by name (its places are stage 3c1's);
     - 12 name `___ImageBase`, which link.exe defines.

     The writable rule takes where the variable starts, the original's pointer less the field, so that every
     relocation of one variable is decided by one address. The first form of the rule keyed on the pointer itself.
     It rebound `xlock.obj`'s `mtx + 96` to the variable the original has after the array, at 0x0126fb90. That field
     is the end of the lock loops in `_Init_locks`' constructor and destructor, so the loops would have run over
     another range. It also left `wcerr`'s field at +44 in the member's own copy. The 6 relocations bound are:
     - slot 3's initialiser of the wide-stderr filebuf (0x0126fbc0) and its destructor;
     - `_Init_wcerr`'s 4 references to `wcerr` (0x0126fc10).
   - **The import table is an object of our own** (`tools/gen_imports.py`, the manager's D1); no import library is on
     the line. `imports.obj` holds:
     - `.idata$5` and `.idata$4`, one block per DLL, in the order of the original's IAT and lookup tables;
     - `.idata$2` and `.idata$6`, in the original's directory and address order;
     - the `.idata$3` terminator.

     It is written from facts of your image (the DLLs' names, the imported names and ordinals, their orders) and the
     hints of your toolchain's import libraries (204; 52 names have none, which stage 3c2 takes from the DLLs' export
     name tables and your image's record: step 9). The `__imp_` names are spelled as the import libraries spell them,
     and the layout is checked against your image's tables (0 offsets differ).
     link.exe fills the import and IAT directories from it and makes no thunk.

     code.obj generates the 11 WSOCK32 thunks that no unit lists, at 0x00ee6d44 (`jmp dword ptr [slot]` under the
     import's thunk name). The recipe's 47 listed thunk functions carry their import's thunk name as a second public
     name. So the objects' calls by import name (d3dx9, libvorbisfile) and libcmt's `RtlUnwind` reach the original's
     thunks.
   - **The rest of the original's code:**
     - NVAPI's 358 lazily bound stubs are generated (`jmp dword ptr [slot]`, 2-byte alignment);
     - DirectInput's three tables are globals.obj's islands in `.text`, at 0x00ee6e60 and 0x00ee7f20;
     - the trap `_fnv_unreachable` moves to `.rdata`;
     - the 14 runtime-name thunks are gone, since the members are linked;
     - code.obj's C++ table names the 3 runtime initialisers in their original slots (entries 3, 7 and 17,719 of
       17,728), and the members' own 16 registrations are deleted.

   So plain `.text` is empty and **K = 0**. The stage's relink is `link_m3b2/k15`, linked twice and into the link
   folder with the same checkpoint. Measured by `tools/layout_diff.py --label 3b2`:
   - `.text` is at 0x00401000 and 12,440,971 bytes, the original's size;
   - its 75,881 keys are in one run at their original addresses, with 0 placeholders;
   - every byte equals the original's but the 201,766 dwords both images relocate (0 relocated on one side only),
     and the 26,644 code pointers among those dwords reach the original's target;
   - the runtime's 702 sections stand at their original addresses (316 equal raw, 386 equal outside relocated dwords);
   - the imports are the original's 280, at their slots;
   - link.exe reports 0 unresolved, 0 LNK2005 and 7 LNK4078, and 0 members come from your libraries.

   The members' findings (the 9 moves, the 17 data-only members, the 140 relocations bound) are in
   `tools/out/link_keys.json`, `member_findings`.
8. **Read-only data at its original addresses** (milestone 3, stage 3c1: `docs/milestone3_plan.md`, section 3c1;
   `data_groups`, `data_shapes`, `section_rows`, `rebind_copies`, `plan_data_keys`, `Globals.hole_starts` and
   `member_data_bases`, after the runtime's members). `link.py` reads the original's groups of `.rdata` from your image:
   the IAT, the CRT tables, the debug directory (link.exe's own, at the head of plain `.rdata`), the plain data `G`, the
   TLS directory (`.rdata$T`), the CodeView record (`.rdata$debug`), the RTTI records `r`, the `.rtc` pointers, the EH
   tables `x` and the import directory. Every kept read-only piece is named by its original address with the prefix of
   the group the original has it in (`.rdata$G<address>`, `.rdata$r<address>`, `.xdata$x<address>`), because link.exe
   lays a group's plain contributions before its keyed ones: anything left unkeyed shifts its whole group.
   - **The data alignment rule**: a piece takes its own alignment as far as its address allows, never less than the
     smallest power of two that exceeds the gap after the piece before it. A gap no alignment can make is a hole.
   - **One owner per original address** (the manager's D3). The runtime's own item comes first: rule 7's literals, and
     what only a member defines (its read-only sections placed by `plan_runtime_members`' pointers, or by a unique match
     of their bytes: timeset.obj's day and month names at 0x01100854, `_libm_error_.obj`'s table at 0x010f3100). Then an
     object's verified piece, then globals.obj's island. A COMDAT name an object and a member both define follows stage
     3b2's D3 as the original's linker applied it, objects first (10 member pieces leave, `wcerr.obj`'s
     `??_8basic_ostream<wchar_t>` at 0x010a3190 among them; it is R8's unit's). The members' 6 RTTI records at addresses
     option A copies stay the original's copies, as every hierarchy record of a placed class: owned by the members,
     their hierarchies reached other base descriptors, two class hierarchy descriptors W1 stopped on (0x01106438,
     0x01128764). A copy leaves and every reference to it goes to the owner: 2,019 references rebound, 2,012 of them at
     a verified site where the original's pointer names the address (0 mismatch). A copy whose owner is globals.obj's
     island has its external names defined by globals.obj at their addresses (left in the removed section, link.exe
     bound 511 references of `_DAT_01011d78` to RVA 0, which the RVA-0 gate stopped).
   - **The shapes** (`coff_edit.trim_section`, and `split_section` as stage 3b1 wrote it for code): a section whole,
     trimmed to the original's item, or split one piece per item. The stage's relink has 11,311 sections whole, 104
     trimmed, 218 split (about 2,335 pieces keyed, 4,049 dead pieces removed, 60,902 bytes) and 182 removed as copies.
     The trims took the trap's 108 referents with the vftable slots past the original's run: the trap is gone.
   - **The extent rule**: a section with one base keeps its bytes past its last verified item over its own items, to a
     symbol's start or its end, where they are the original's at that base and no other piece starts inside them (6
     pieces, 7,196 bytes). zlib's `crc32.obj` holds `crc_table[8][256]` in one section, of which the inventory names
     the first table; trimmed to it, `crc32_little` and `crc32_big` read tables 1 to 7 in `trees.obj`'s. `zutil.obj`'s
     `z_errmsg[10]` had been kept to its first 4 entries.
   - **Rule 2's slot -1**: a vftable of a class the original compiled without RTTI never starts at its slot -1, whatever
     the dword there reads as (60 sections), and globals.obj makes storage at a vftable's slot -1 only where the
     original has a locator. Both had cut 16 vftables one slot short (ImageSpaceShaderBlur's and HDR's, `BlobObj`,
     `SsArr`, ...).
   - **Rule 6 for read-only pieces**: a piece at a writable original address is dead in read-only data, and globals.obj's
     storage there owns it (3 sections, 56 bytes: hkpExtendedMeshShape's `_DAT_011b2e90` had been read from a 20-byte
     copy in `.rdata` with a zero where the original has an address).
   - **A COMDAT holding items of several places** cannot be split: globals.obj's copies own them and the unit's section
     leaves (the 2 SpeedTree EH tables whose tail differs, 240 bytes).
   - **The CRT tables at the original's size**: the registration sections whose every entry plan_code and
     plan_runtime_members deleted leave (17 of the objects', 6 of the members', 42,172 bytes).
   - **Every hole held** (the manager's G1 rows): the islands are built once more after the runtime's members, around
     their pieces, and every run of the original's bytes in G, r and x that no owned piece, island or runtime piece holds
     gets storage at its first byte the alignment rule cannot reach and at every address inside it something points at
     (154 rows for identity, 108 referenced). The ranges touch and merge into one island, or into the island they touch.
     `ios.obj`'s `?_BADOFF` (no original address, no live reference) is removed.
   - **A data-only member found by its bytes** (stage 3c1b, `add_data_only_members_by_bytes`): the original links
     `undname.obj` for its name table and strings only (its code COMDATs pruned by its `/OPT:REF`, so the inventory,
     which places code, does not name it). A member of your libraries not linked is taken when it is pure data (its
     code all COMDATs, and what it keeps pointing only at its own read-only data, debug records aside) and one of its
     read-only sections of 16 bytes or more stands exactly once in a hole of your image (no owned piece, no island
     there). The kept set roots the sections found, `member_data_bases` places the table by the reverse of its pointers
     (the original holds the strings' addresses at the table's offsets) and the strings by unique matches and the
     table's pointers: 87 pieces, 1,668 bytes, and the islands that held them leave. Two counter-examples forced the
     rules: without the pure-data rule `tmpfile.obj`'s and `wtempnam.obj`'s data reached code that link.exe then
     pulled from your libraries (16 members); without the hole rule `assert.obj`'s strings, which are the game's own
     copies, were taken. `crtmboxw.obj` is found and left out, its matched sections being objects' copies.
   - **`/DEBUG /INCREMENTAL:NO /PDB:<out-dir>\FalloutNV_relink.pdb /PDBALTPATH:<the path in your image's record>`**: the
     debug directory at the head of plain `.rdata` and the record in `.rdata$debug`, the original's places.
     `/INCREMENTAL:NO` stays because `/DEBUG` turns incremental linking on otherwise. `CONST` is its own section;
     removed sections are named `.fnvrm` (Hazards).
   - **The alignment gate** (`check_exe`, `alignment`, exit 3 like RVA 0's; launch 113): every packed SSE instruction
     with an absolute operand reaches a target aligned as the original's (1,502 operands), and every keyed piece stands
     at its original address modulo 16.

   A modified build: a changed piece keeps its key, its original address, and the alignment the rule gave it; a new
   read-only piece takes `.xdata$x~<n>` (it moves only the import directory), since an unkeyed piece sits in plain
   `.rdata` before G and shifts all of it.

   The midpoint relink (the first session's link 7) linked clean, but W1 found 27 stops on it against stage 3b2's 3:
   the extent rule, rule 2's slot -1 and rule 6 above closed 24 of them. Its first boot, launch 113, failed (an aligned
   SSE load off its alignment), and the stage then held every hole (3c1a's end, `link_m3c1b/10`, launches 114 and 115).
   The stage's relink, `link_m3c1b/19` (linked twice, and into the link folder, with the same checkpoint), measured by
   `tools/layout_diff.py`:
   - `.rdata` is at 0x00fdf000 and 1,716,300 bytes, the original's size; plain `.rdata` is the debug directory alone,
     28 bytes;
   - the IAT (1,188 of 1,188 bytes equal raw), the CRT tables, the debug directory (0x01011410), G, the TLS directory
     (0x0110147c), the record (0x01101494), r, `.rtc` (0x0113ec30), x (0x0113ec40) and the import directory (0x0118062c)
     stand at their original addresses;
   - every keyed piece is at its original address, 15,674 of 15,674; G's, r's and x's bytes differ only in relocated
     dwords; the other differing bytes are the import directory's 55 (its hints, stage 3c2), the debug directory's time
     stamp and the record's GUID;
   - 28,528 of 28,533 `.rdata` data symbols are at their original address. The 5 are literal names a site reads at an
     address another object's copy holds: their bytes are in place, the attribution is by name (the plan's 3c1, its
     open item);
   - globals.obj holds 732,456 bytes of your image in 2,076 islands;
   - link.exe reports 0 unresolved, 0 LNK2005 and 4 LNK4078 (all `.fnvrm`), and 0 members come from your libraries.
9. **The import table's hints and `CONST`** (milestone 3, stage 3c2: `docs/milestone3_plan.md`, section 3c2;
   `write_import_object`, `gen_imports.export_name_index`, `Globals.island_flags`). A hint is a number of the build
   environment: the index of the imported name in the DLL's export name pointer table that the import library carried
   when the original was linked. **It changes nothing at run time**: the loader tries that index first and, on a miss,
   searches the names, so any hint binds the same function. Stage 3b2's `imports.obj` wrote 0 where your toolchain has
   no import library, and 50 of the original's 256 named imports' hints differed: 55 bytes, steam_api 11, d3dx9_38 24
   (29 bytes: 5 hints are 256 or more), binkw32 9 and libvorbisfile 6. `D3DXAssembleShader`'s and dinput8's
   `DirectInput8Create`'s hints are 0 in the original too, so they were equal by chance. `link.py` now takes each
   hint in this order (the manager's decision at gate G1):
   - your toolchain's import library, where it has one: 204 (kernel32 138, user32 37, winmm 8, ole32 7, advapi32 6,
     comctl32 3, shell32 3, gdi32 1, d3d9 1);
   - else the DLL's own export name table, which `link.py` reads and never copies: 44. The DLLs the game ships come
     from your game folder (`--game`: steam_api 11 of 11, libvorbisfile 6 of 6, binkw32 1 of 9), the others from
     Windows' 32-bit system folder (`--system-dlls`: d3dx9_38 25 of 25, dinput8 1 of 1);
   - else your image's own hint, a number of the list of names `imports.obj` already reads there: binkw32's other 8.
     The Bink import library the original was linked with was newer than the `binkw32.dll` the game ships (version
     1.7d, 86 names). Its hints run 2 to 9 above this DLL's indexes, so no library or DLL on your machine gives them.

   A DLL that is not found stops the link with a message naming it and the two options. `--hints-without-source`
   writes 0 for its names instead, counted in `tools/out/link.json` (`imports`, `hints_without_a_source`), and the
   checkpoint then differs.

   **`CONST`** holds NVAPI's two strings (`nvapi.dll`, `nvapi_QueryInterface`: 31 bytes). Its one contribution is
   globals.obj's island, which ran to the raw section's end (512 bytes) and took read-only data's characteristics. A
   section's data ends at its virtual size (past it the file holds only padding), so the island now ends there. It is
   writable as the original's section is (0xc0000040, `Globals.island_flags`). Nothing else changed among globals.obj's
   2,078 sections. `CONST`'s address follows `.data`'s end: the relink's `.data` is 987,872 bytes [977,564], so `.tls`
   stands at 0x01275000 [0x01272000] and `CONST` at 0x01276000 [0x01273000] until stage 3d, which brings both to their
   original addresses (step 10).

   The stage's relink, `link_m3c2/s1` (linked twice, and into the link folder, with the same checkpoint; booted by
   launches 118 and 119), measured by `tools/layout_diff.py --label 3c2`:
   - the imports are the original's 280 at their slots, and the IAT is 1,188 of 1,188 bytes equal;
   - the import directory, its lookup tables, its hint-name entries and its DLL names (6,688 bytes from 0x0118062c)
     equal the original's byte for byte, with all 256 hints the original's;
   - `CONST` is 31 bytes [512] with characteristics 0xc0000040 [0x40000040], its bytes equal to the original's
     (compared from its own start, since its address is stage 3d's);
   - the rest is as stage 3c1 left it. `.rdata` still differs from the original only in the relocated dwords that point
     into writable data, the record's GUID and the debug directory's time stamp;
   - globals.obj holds 731,975 bytes of your image in 2,076 islands;
   - link.exe reports 0 unresolved, 0 LNK2005 and 4 LNK4078 (all `.fnvrm`), and 0 members come from your libraries.
10. **Writable data at its original addresses** (milestone 3, stage 3d: `docs/milestone3_plan.md`, section 3d;
    `writable_groups`, `member_writable_bases`, `plan_common`, `object_writable_bases`, `writable_rows`,
    `bind_writable_sites`, `bind_member_literals`, `plan_literal_addresses`, `lend_literals_to_constants` and
    `Globals.hole_starts`, with the read-only data's keys). The original's `.data` has two parts. **D** is its
    initialised data, from 0x01183000 to the end of its raw data at 0x011c3200 (262,656 bytes in the file). **B** is
    the zero-filled rest, up to 0x01271a9c, where link.exe lays the `.bss` contributions after the initialised ones.
    Every kept writable piece is named by its original address, `.data$G<address>` in D and `.bss$G<address>` in B, for
    step 8's reason: link.exe lays plain `.data` and plain `.bss` before every keyed contribution of their name. Stage
    3c2's relink had 14,216 bytes of plain `.data` and 8,348 of plain `.bss` (4,460 of them the runtime's COMMON
    variables), so every key stood off its address; this one has none. D has 492 keys: globals.obj's 223 islands
    (248,406 bytes), the objects' 202 sections (7,152) and the runtime members' 67 (6,412). B has 57: globals.obj's 7
    islands (711,524 bytes), the members' 47 sections (3,344) and the objects' 3 (10 bytes).
    - **One owner per original address**, as in step 8: the runtime's own variable first, then an object's verified
      piece, else globals.obj's storage. `.bss` has no bytes to compare. So a `.bss` piece owns its address only where
      it ends where the original's next item starts, or before it by alignment only (`writable_rows`, the size test; 0
      refused). A section that also holds variables `plan_layout` gave globals.obj's storage keeps exactly its live
      items, one piece each, so that no extent takes their storage back.
    - **The runtime's writable sections, by the original's pointers** (`member_writable_bases`). A member's `.data` or
      `.bss` section takes the base that the original's pointers vote for. The votes come from the sites of the
      member's placed code and data, the objects' verified sites that name it, and the inventory's places of its names.
      D's sections are verified by their bytes there, B's by their part. A unique match of its bytes in D places a
      section that no pointer reaches. 114 sections are placed and 0 refused. By source (a section may have votes from
      several):
      - 104 by the placed runtime code;
      - 4 by verified sites of the objects' code;
      - 12 by the placed runtime data;
      - 38 by the inventory's names;
      - 3 by their bytes: `wcerr.obj`'s `.data` at 0x011ac634 and 0x011ac8e0, and `_fpinit_.obj`'s 8 bytes at
        0x011c1730.

      Where votes disagree, the member's own stand: `iosptrs.obj`'s `.bss` goes at 0x0126fc4c on its own 4 votes,
      against 4 votes of `wcerr.obj`'s placed code for 0x0126fc3c.
    - **The original's iostreams there are not your SP1 libcpmt's.** By its pointers, the code at 0x00ec3a1b is the
      narrow `_Init_cerr`: it reads `_Ptr_cout` and writes `_Ptr_cerr`, iosptrs' variables at 0x0126fc50 and
      0x0126fc54. The inventory places it as `wcerr.obj`'s `_Init_wcerr`, which has the same bytes.
      - The region before iosptrs, 0x0126fbc0..0x0126fc4c, is `cerr.obj`'s layout: the filebuf, the stream, a flag at
        0x0126fc48 and `_Init_locks` at 0x0126fc49 (SP1's `wcerr.obj` has its flags first). The link does not take
        `cerr.obj`, and globals.obj's storage holds the region.
      - The placed code's 2 references to `_Ptr_wcout` and `_Ptr_wcerr` are bound by the original's pointer to
        `_Ptr_cout` and `_Ptr_cerr` (`bind_writable_sites`).
      - `tools/layout_diff.py` counts those two names where the relink binds them (`link_data_keys.json`,
        `writable_names`; the manager's D3).
      - `wcerr.obj`'s, `wcout.obj`'s and `wclog.obj`'s own streams (`.bss`, 144 bytes each) leave: nothing kept refers
        to them.
    - **COMMON variables** (`plan_common`). These are names the members declare COMMON (a size and no section) that
      nothing defines; link.exe allocates them in plain `.bss`, before every key. There are 25. The original's
      pointers and the inventory place 22 of them unanimously in B, and those become globals.obj's storage at their
      original addresses: the original's block 0x01270930..0x01271a9c, 4,460 bytes of zeros. Their 23 declarations
      become references to it. The 3 that no pointer places and nothing kept names leave (`___sbh_initialized`,
      `___setlc_active`, `___unguarded_readlc_active`). Some members also declare `__FPinit`,
      `__pDestructExceptionObject` and `__matherr_flag` COMMON, but those are defined (members' `.rdata`,
      `_matherr_.obj`'s `.data`), so they are not COMMON variables.
    - **The objects' writable sections with no verified place** (`object_writable_bases`) are placed by the pointers of
      their own kept pieces. zlib's `zutil.obj` is placed this way: its strings at 0x011ad694, which `z_errmsg` points
      at, and its 2 bytes of `.bss` at 0x011f9130. Failing that, a unique match of their bytes in D places them:
      `blk_00ac0000`'s type descriptors of `facet` at 0x011ac8c0 and `codecvt_base` at 0x011ac91c.
    - **Decomp constants at read-only addresses** (the manager's D4). 13 of the objects' `.data` sections (100 bytes)
      hold items the original has in `.rdata`: `_NEG_FLT_MAX`, `_INVALID_FLOAT` and `_DAT_01015f5c` among them, and the
      2 sections of items at several places (20 bytes). They leave, and their references go to the owner of the
      read-only address: globals.obj's island, or a unit's literal copy (below). The source fix that retires them: the
      declarations made const, re-matched (The debt).
    - **The members' writable sections that no pointer places** leave: the 47 empty ones that define nothing, and the
      19 that nothing kept refers to (14 `.data`, 57 bytes; 5 `.bss`, 510 bytes). 13 of those `.data` sections are the
      members' own `_bad_alloc_Message` statics (next item), and the 14th is `heapinit.obj`'s `__amblksiz`. The 5 `.bss`
      are the three wide streams above, `crtmboxw.obj`'s 20 bytes and `undname.obj`'s flags.
    - **Every hole held** (step 8's rule, for D and B; the manager's G2 rows). Every run that the original holds and no
      owned piece, island or runtime piece holds gets storage: 77 rows (1,032 bytes) in D, and 2 in B (68 bytes of
      zeros: 0x011c3200..0x011c3208 and 0x012707c4..0x01270800).
      - 108 of D's dwords (432 bytes) point at "bad allocation" (0x0101142c). VC9's `<new>` gives every unit that
        includes it `static const char *_bad_alloc_Message`, which nothing reads. So no relocation or map places it, and
        the original keeps each unit's copy among that unit's `.data`.
      - The units cannot provide them: the decomp's 28 objects that define the static hold it alone in a 4-byte
        section, so no placed variable gives a base to place it by. 27 have no placed variable there, and the one base
        the 28th gives does not hold the original's pointer. A rule that placed each at such a base (the manager's D2
        at G1) placed none, and is gone. The source fix: the units' statics declared as the original's units had
        them, beside their variables.
      - Your libraries' members hold 13 such statics, each in a `.data` section of its own: 4 bytes, or 5 for
        `ios.obj`, whose section also holds `_Sync`. They leave as unreferenced. One of them is reached by a pointer:
        libcmt's `___initstdio` points one past `__iob`'s
        end, 0x011c1c88. There the original holds a pointer to "bad allocation" right before `frame.obj`'s type
        descriptor at 0x011c1c8c: by its place, `frame.obj`'s own copy. That row counts as referenced; the other 76 rows
        are kept for identity.
      - The rest of D's holes: 33 other pointers (132 bytes), 219 other bytes and 249 zeros.
    - **The placeholders** (the manager's D1): globals.obj's `.bss$Gplaceholders`, 140 names of 7,278 bytes (7,616 with
      padding) after all of `.bss`, is no longer written: no kept section references one of them.
    - **One literal copy per address** (stage 3c1's open item; the manager's D5).
      - `bind_literal` records the sites whose object's copy step 1 let go (372) and the A1.4 aliases onto a literal
        (7,084 sites). `plan_literal_addresses` keys the `$SG` statics by object, so only 9 names are read at several
        original addresses.
      - For each of those names, the copy kept for the name stays at the address the units' maps agree on (else the
        one read most). One unit's copy is lent to each other address, renamed `<name>$fnvlit<address>` and keyed there
        (9 copies); the 316 sites that read there are bound to it.
      - Where a D4 constant holds a literal's bytes (FLT_MAX at 0x01099908, 0x010f1ad0 and 0x010f1b24), a unit's copy of
        `__real@7f7fffff` is lent there too (`lend_literals_to_constants`). A copy read only where its name stands gives
        way, and its 1 site is bound to the kept copy.
      - A lent copy is kept for identity as a root of the kept set, since nothing references it until the constants'
        references are bound to the owner there. FLT_MAX's row of the debt is retired.
      - A member's reference to a literal it does not define is bound by the original's pointer to the copy at that
        address (`bind_member_literals`: 9, `undname.obj`'s "," at 0x01063cd8 among them; 16 already led there).
    - **`.tls` and `CONST` at their addresses**: with `.data` at the original's size, `.tls` (the original's template,
      rule 1) stands at 0x01272000 and `CONST` (step 9) at 0x01273000.
    - **The alignment gate covers the writable keys** (`check_exe`, `alignment`): every keyed piece of `.data$G`,
      `.bss$G` and `.tls$G` stands at its original address modulo 16 too, by the map's section.

    A modified build follows `docs/milestone3_plan.md`'s rule 5. A kept writable section with no original address takes
    `.data$G~<n>` or `.bss$G~<n>`, after every original piece of its part. `.data$G~` moves `.bss`, which follows it,
    and `.bss$G~` moves nothing while `.data` stays inside its last page (1,380 bytes before `.tls`). Plain `.data` or
    `.bss` would sort before every key and move them all. The unmodified build has none.

    The stage's relink is `link_m3d/s2`. It was linked twice and into the link folder with the same checkpoint, linked
    again as `link_m3d/s3` after D2's rule was removed (the same checkpoint and generated objects), and booted by
    launches 120 and 121. Measured by `tools/layout_diff.py --label 3d`:
    - `.data` is at 0x01183000, 977,564 bytes virtual and 262,656 raw, the original's sizes, every raw byte equal.
      `.tls` is at 0x01272000 (1,024 of 1,024 raw bytes equal), and `CONST` at 0x01273000 (512 of 512).
    - Every data symbol is at its original address, in one run with 0 breaks:
      - `.data`: 28,220 of 28,220 (D 4,049, B 24,171) [0 of 28,073 after 3c2];
      - `.rdata`: 28,530 of 28,530 [28,528 of 28,533]. It lists 4 addresses fewer than at G1 (28,534), because their
        only names are now lent copies' names, which no unit's map lists (FLT_MAX's at 0x010f1ad0 and 0x010f1b24 among
        them);
      - `.tls` 28 and `CONST` 2.
    - D's 492 keys and B's 57 are at their original addresses, one run each, 0 breaks.
    - 0 relocated dwords differ in any section. `.text` is equal raw (12,441,088 of 12,441,088 bytes). `.rdata` has
      1,716,716 of 1,716,736 bytes equal; the 20 that differ are the record's GUID (16) and the debug directory's time
      stamp (4).
    - The base relocations are the original's: 351,931 in both, none on one side only [341,935 in common after 3c2].
    - The runtime's 702 sections are equal raw.
    - globals.obj holds 732,375 bytes of your image in 2,098 islands.
    - link.exe reports 0 unresolved, 0 LNK2005 and 4 LNK4078 (all `.fnvrm`). The RVA-0, placeholder, alignment (16,230
      keyed pieces at their address: `.rdata` 15,680, `.data` 549, `.tls` 1) and TLS (708 bytes, 596 names) gates
      pass.
    - The file has 15,198,974 of the original's 16,549,704 bytes equal at the same offset (the relink is 16,003,072
      bytes). What differs is stage 3e's and 3f's: the headers, `.rsrc`, `.reloc`'s size, the record's GUID and the
      debug time stamp, and the wrapper's `.bind` and signature.

11. **The headers, `.rsrc` and `.reloc`** (milestone 3, stage 3e: `docs/milestone3_plan.md`, section 3e; `plan_stub`,
    `default_stub`, `rich_records`, `rich_checksum`, `pe_header_offset`, `stub_check`, `post_link`, `pe_checksum`, and
    `tools/gen_rsrc.py`). The PE header stands at the original's offset, the resource section is the original's byte
    for byte, and what still differs in the headers has a stated cause.
    - **The PE header at the original's e_lfanew, 0x120** (the plan's decision c). link.exe writes, in order:
      - its DOS stub;
      - the Rich header: DanS and three zero dwords (16 bytes), 8 bytes per record, then `Rich` and the key (8);
      - 8, 16 or 24 bytes of zeros: 8 × (1 + ((key >> 5) mod 3));
      - the PE header.

      The key is the Rich header's checksum. It adds the stub's length, each stub byte rotated left by its offset
      (e_lfanew's four bytes skipped), and each record's `@comp.id` value rotated left by its count. So the zeros follow
      the stub's length, its content, and every record's count. Measured at the stage's gate G1 on 69 links, with 0
      mismatches: probe links over stub lengths, record counts and stub contents, and the relinks of every stage. The
      plan's "24 bytes of zeros" was one of the three values. With stage 3d's 8 records, a 176-byte stub would have put
      the PE header at 0x118.
      - **The length, computed at every link.** A probe link of one object of link.py's own, a `ret`, into
        `stub_probe\` gives two things: link.exe's own default stub (the 128 bytes before the probe's Rich header) and
        link.exe's own record (145.30729, count 1). The probe also checks the rule on your link.exe.
      - **The records.** link.exe counts every object on the line and every member it pulls by its `@comp.id`; an
        object without one counts under 0.0. `rich_records` tallies the same for the link's inputs: each object, and
        each member of link.py's own archives (/INCLUDE pulls them whole). The tally reproduces stage 3d's 8 records
        count for count.
      - **The stub.** It is the default stub padded with zeros to the shortest length, a multiple of 8, whose checksum
        puts the PE header at your image's e_lfanew: `stub.bin`, `/STUB`. Today that is 184 bytes, with 7 records
        (key 747d6917, 24 zeros):
        - 0.0 ×5 (the 5 generated objects);
        - 110.50727 ×1 (the vc8 unit);
        - 131.30729 ×198 and 132.30729 ×2,783 (SP1, C and C++);
        - 132.21022 ×274 (RTM);
        - 149.30729 ×64 (MASM);
        - 145.30729 ×1 (link.exe itself).

        cvtres's record (148.30729) left with `original.res`.
      - **The DOS header.** The stub keeps link.exe's DOS header fields (bytes in the last page 144, pages 3), which
        are your image's, so the DOS header before e_lfanew is equal. The bytes 0x40..0x120 are link.exe's stub and
        Rich header: a known difference of 224 bytes (Part 3).
      - **After the link**, `stub_check` (`checks`, `stub`) confirms e_lfanew 0x120 [0x120], the records and the key
        as planned, and the DOS header equal. It is not a gate: the image runs with its PE header anywhere.
      - **A modified build.** The key sums every record's count, so an added object can need another length.
        link.py computes it at every link; the probe and the tally take 0.6 s.
    - **`.rsrc`, laid out as Windows' resource updater laid out the original's.** Every padding run in the original's
      section is the pattern `PADDINGXXPADDING` from the run's start: the 6 bytes between resources, the 2 after the
      last, and the 376 bytes of file-alignment slack past the virtual size. That is the signature of
      BeginUpdateResource, UpdateResource and EndUpdateResource. A probe of our own, linked by link.exe and cvtres and
      then given new resources by the updater, came out with exactly the original's traits:
      - version 4.0 in every directory table (cvtres writes 0.0);
      - GetACP()'s code page in every data entry (1252; cvtres writes 0);
      - the data from the directory's end, every item aligned to 4 (cvtres: from a 16-byte boundary, aligned to 8);
      - every gap and the section's slack filled with the pattern;
      - SizeOfInitializedData rewritten as the sum of the initialized sections' raw sizes;
      - `.reloc` and the CheckSum left as link.exe wrote them.

      So the original's `.rsrc` was written after its link, by a post-build step through that updater.
      `tools/gen_rsrc.py` writes `rsrc.obj` in place of `original.res` through cvtres. It holds one `.rsrc$01`,
      read-only (0x40000040: link.exe keeps an object's flags, where it makes cvtres's `.rsrc` read-only itself), with
      the directory and the data in the updater's layout and a DIR32NB relocation at each of the 17 data entries. From
      your image, as `original.res` was made: the resources and each entry's code page. The updater's rules: the
      version, the alignment and the fill. The tables, entries and strings are in cvtres's order, which is also the
      original's: the tables breadth first, then the data entries, then the name strings. Every table, entry, string
      and data item is checked against your image's offsets.
    - **After the link, the updater's slack and the CheckSum** (`post_link`; the manager's D3a at G1). link.exe writes
      the slack past `.rsrc`'s virtual size as zeros. `post_link` fills it with the updater's pattern, by its rule, and
      recomputes the CheckSum as `/RELEASE` computes it (`pe_checksum`, which first reproduces link.exe's own CheckSum
      on the file link.exe wrote). It writes no byte of your image. The updater left the original's CheckSum as
      link.exe wrote it; the checkpoint zeroes the field either way.
    - **SizeOfInitializedData: a known difference of 4 bytes** (D3b). link.exe writes the sum of the initialized
      sections' virtual sizes, each rounded up to the file alignment, which counts `.data`'s merged `.bss` tail: 4,276,224.
      That holds under every input form and all three linkers, measured with probe links. The original holds the
      updater's rewrite, the sum of the raw sizes, 3,637,248. `.reloc`'s raw size is in that sum, so the updater's rule
      would still differ here by 76,288.
    - **`.reloc`'s size: link.exe's own, a known difference** (D4). link.exe sizes `.reloc` before it writes the base
      relocations: VirtualSize = 2c + 10 × min(c, P). P is the image's pages before `.reloc` ((RVA − 0x1000) / 0x1000,
      every section counted). c is the DIR32 fixups of every contribution that ends up in the image, whatever the
      target: fixups to absolute symbols count, though they get no base relocation. A LARGEST COMDAT counts every copy
      that becomes the current one in link order. Not counted: discarded ANY, SAME_SIZE and EXACT_MATCH copies,
      LNK_REMOVE and LNK_INFO sections, `.debug$S`, DIR32NB and REL32.
      - Measured with probe links, and predicted from the inputs of the stage relinks by a script: 745,156 for this
        stage and stage 3d (c 353,063, P 3,903), and 744,932 for stage 3c2, all exactly.
      - The 10,268 zero bytes after our directory: 2 × 1,132 fixups with no base relocation (1,084 to `__tls_array`, 48
        to globals.obj's absolute constants), and 8,004 from the page term.
      - The original's 821,732, at the same P, would need 39,420 such fixups. The unedited objects and the original's
        runtime members give 360,266 under the rule, so nothing of the original's kind of inputs supplies the 38,000
        more.
      - The updater moves `.reloc` when `.rsrc` changes pages but keeps its sizes (a probe). So the original's size
        is link.exe's estimate at a link we cannot see (with a larger pre-update `.rsrc`, say) or another tool's.
      - Not padded: a record that lands on 821,732 would be a fitted object. Known: `.reloc`'s VirtualSize and
        SizeOfRawData, and the original's 76,288 bytes of zeros past the relink's end. The base relocation directory
        is equal.
    - **The debt does not change.** The resources are your own, read from your image at link time as `original.res`
      held them before, and they stay in the out-dir. The stub is link.exe's own. The layout facts are numbers and
      rules (the record count, the version, the code pages read with the resources, the alignment, the updater's fill).
      No byte of your image is new in the relink.

    The stage's relink is `link_m3e/s1`. It was linked a second time as `s1b` and into the link folder, with the same
    checkpoint (`23c1fa3b...`) and generated objects, and booted by launches 122 and 123 (the main menu; Goodsprings,
    the walk and the save; the game's own exit with code 0). Measured by `tools/layout_diff.py --label 3e`, which now
    also prints every header field and section header field at its file offset, the stub and Rich header, `.rsrc` item
    by item, `.reloc`, and every differing run of the file by what it is:
    - e_lfanew 0x120 [0x120]; the DOS header before it is equal.
    - `.rsrc` is at 0x01274000, 834,184 bytes virtual [834,184], with **834,560 of 834,560 raw bytes equal** [30,928]:
      tables 24 of 24, strings 2 of 2, data entries 17 of 17, data 17 of 17 (833,164 bytes), gaps 4 of 4 (8 bytes), and
      the slack 376 of 376.
    - Every directory but the security directory is equal, the resource directory's entry among them.
    - 20 of 151 header fields differ, each a known difference:
      - the wrapper's: NumberOfSections, AddressOfEntryPoint (ours `_WinMainCRTStartup`, 0x00ecc4db), the security
        entry's 2, and `.bind`'s section header (10 fields, none in the relink);
      - the link's own: TimeDateStamp and CheckSum;
      - SizeOfInitializedData;
      - `.reloc`'s: its VirtualSize and SizeOfRawData, and SizeOfImage (the wrapper's too).
    - Everything stage 3d measured is unchanged:
      - `.text`, `.data`, `.tls` and `CONST` are equal raw;
      - `.rdata` but the record's GUID and the debug time stamp (20 bytes);
      - the base relocations: 351,931 in both, none on one side only;
      - every symbol at its original address.
    - The file: 16,002,821 of 16,549,704 bytes equal at the same offset [15,198,974]. 24 runs differ, 258 bytes in
      all, each on the list of known differences ("Checks of the executable"), and the original has 546,632 bytes past
      the relink's end.
12. **The checkpoint: the whole image as one value** (milestone 3, stage 3f: `docs/milestone3_plan.md`, section 3f;
    `tools/layout_diff.py`'s `known_differences`, `checkpoint`, `checkpoint_runs`, `checkpoint_five`, and `check_exe`).
    The stage changes no byte of the relink. It turns the list of known differences ("Checks of the executable") into
    `docs/rebuild.md` step 7's checkpoint: the SHA-256 of a file up to the end of its base relocation directory, with
    the known differences zeroed (zeroed, not removed, so both files keep their offsets).
    - **Every offset from the file's own headers**: e_lfanew from 0x3c, the area 0x40..e_lfanew; NumberOfSections and
      TimeDateStamp in the COFF header; SizeOfInitializedData, AddressOfEntryPoint, SizeOfImage and CheckSum in the
      optional header; data directory 4, the security entry; the section that holds data directory 5 (`.reloc`), its
      VirtualSize and SizeOfRawData, and the section header slot after it (the original's `.bind`, zeros in the
      relink); through data directory 6, each debug entry's time stamp and the CodeView record's GUID and age. 14
      items, 326 bytes, at the same offsets in both files. The record's path is the original's (`/PDBALTPATH`), a
      record, not on the list.
    - **The cut** is the end of the base relocation directory, 0x00f406a8 in both: the one offset inside `.reloc` that
      both files' headers give, since `.reloc`'s sizes are themselves known differences. The command refuses unless
      the rest of `.reloc` is zeros (the relink's 10,584 bytes, the original's 86,872) and the file reaches `.reloc`'s
      raw end, so every byte of the relink is hashed, zeroed as a listed item, or checked to be zero. Past `.reloc` the
      original has `.bind` and the signature (470,344 bytes).
    - **The value**: `8dcc62789d44e1014036fbd1f08278e1e8977df0a395fd89c87c606512c29490` for the relink and for your
      plain image (and for stage 3e's relink). Of the raw comparison's runs, none lies outside the 14 items; after the
      zeroing, none differs. One flipped bit in `.text`, the PDB path or the relocation directory changes it; in the
      GUID or the stub area it does not; in the rest of `.reloc` the command refuses.
    - **A check, not a gate** (the manager's G1): `check_exe` records both values (`checks`, `checkpoint`), and
      `link.py` prints them last, with "equal" or every run that differs by offset, size and what it is. A modified
      build (Track B) differs by design, and a kit user whose game or system folder holds other copies of the DLLs
      the import hints are read from (step 9) gets another value against the same image; neither must stop a link.
    - The five-field checkpoint of stages 3c1b to 3e stays for their rows (`--checkpoint-five`): `23c1fa3b...` for
      this stage's relink, as for stage 3e's.

    **Milestone 3's result** (the stage relink `link_m3f/s1`, linked twice and into the link folder with both values;
    booted, played, saved and loaded by launches 124 to 126). The relink is your plain image but for the listed
    differences:
    - Of its 16,003,072 bytes, all but 258 equal the original's at the same offset (24 runs, all in the 14 items).
      That is 16,002,821 of the original's 16,549,704; the original's other 546,632 bytes are `.reloc`'s tail of
      zeros, `.bind` and the signature.
    - At their original addresses: every one of the 68,657 listed functions, the 1,986 code islands, the 75,881 code
      keys and the 56,778 data symbols with a known address (`.data` 28,220, `.rdata` 28,530, `.tls` 28).
    - Equal raw: `.text`, `.data`, `.tls`, `CONST` and `.rsrc`; `.rdata` but the record's GUID and the debug time
      stamp (20 bytes).
    - The original's: the 351,931 base relocations, the 280 imports at their slots with every hint, the 17 resources.

    Before milestone 3 nothing stood at its original address (`docs/milestone3_plan.md`). What the milestone leaves
    is the debt of your image's bytes in `code.obj` and `globals.obj` ("The debt"), each row a place where source
    should replace them.
13. **The first modified build** (plan item A3, change 1: `docs/a3_modified_build.md`; `changed_function`,
    `unsurvey_changed_functions`, `code_keys`, and rule 5's read-only branch in the data keys). One call added to
    `OnActorValueStageChange` (0x008c5350, the radiation-stage callback, `patches/a3/`): the function is 724 bytes where
    the recipe lists 690, and it brings a new literal. Milestone 3 let every tool take a listed function for the
    original's bytes and every piece for its original address. This build is the first to break both, and four places
    relied on them, each now a rule:
    - **A changed function is placed by its address, never verified.** `place_sections` placed every listed function as
      verified, so `intended()` bound its relocations by the original's pointers at the same offsets and `plan_fields`
      wrote the original's fields into it. Planned without the rule, 51 of its bytes were rewritten in 18 runs, 14
      targets pointed at no address, and the canonical name of the 0.0 double at 0x01012060 flipped, which renamed
      references in 10 other objects. A listed function whose bytes are not the original's (over the recipe's extent,
      outside its relocated fields, or past it where its section runs on with other than the original's fill) keeps its
      key and stays its address's owner, but its relocations bind by name and nothing is followed from it. The plain
      objects have none: 68,667 of 68,667 listed functions are the original's.
    - **A changed function's references are no evidence for the survey.** The A1.4 survey counts a name as a constant
      when no reference to it is a relocated site of the original, reading sites at the listed function's offsets. The
      four `Setting`s only the changed function names became absolute symbols, with no base relocation. The changed
      function's 28 references now leave the survey's count before the classification.
    - **The alignment gate finds each SSE site through the code keys.** It read the relink's operand at the original's
      site, and in this build every piece from 0x008c5610 on stands 32 bytes later. The site is now the original's site
      in the relink: its keyed piece's address there plus its offset in the piece.
    - **A new read-only piece takes `.xdata$x~<n>`**, the rule step 8 states, which `link.py` had not implemented: the
      message would have stayed in plain `.rdata`, before G, and moved all of it.

    None of the four changes the plain build: the plain objects linked with them give 8dcc6278 again, every generated
    object byte for byte the baseline's.

    **The placement, measured** on `C:\fnv-a3\link1`, `link2` and the link folder's link. All three give the
    whole-image checkpoint `445dc114ceedd3cf7a4c213333c34fabc0f6d531520091b815b32c9e66841bf4` and five fields
    `c781eb3cc9e4ffbed9f0751410e5912d01d917a61907ac402cb2820fb4a197c9`, with generated objects byte for byte the
    baseline's (`tools/layout_diff.py --label a3c1`, and the maps compared by symbol and by section line):
    - the changed function keeps its key, `.text$008c5350`, and grows in place to 0x2d4 bytes. The next key,
      `.text$008c5610`, aligned 16, starts at 0x008c5630. So every one of the 54,694 code keys from 0x008c5610 to the
      end of `.text` (7,110,677 bytes) stands at its original address + 32: 34 bytes of growth, less the 14 of fill the
      original had after the function, rounded up to 16. The 21,187 keys up to it, its own among them, are at their
      original addresses: 2 runs, 1 break;
    - the message takes `.xdata$x~00001`, after the last EH table, at 0x0118062c. The import directory, its lookup
      tables and names (5 contributions, 6,688 bytes) follow it at + 60; the IAT does not move;
    - nothing else moves: 37,447 contributions stand at their original addresses, and so do every data key (`.rdata`
      15,680, `.data` 549, `.tls` 1) and every data symbol (56,780). `.text` is 32 bytes longer and `.rdata` 60, both
      within their raw sizes; `.reloc` is 6 bytes longer (three DIR32 more); the entry point is 0x00ecc4fb. 24 of 151
      header fields differ: the plain relink's 20, the IMPORT directory's RVA, BASERELOC's size and the two
      VirtualSizes;
    - by symbol: 173,247 at their address, 108,107 at + 32, 1 at + 60 (`__NULL_IMPORT_DESCRIPTOR`), 1 new (the
      message), none lost;
    - the base relocations: of the original's 351,931, the 18 inside the changed function are its own. The other
      351,913 all stand at their piece's displacement, each holding the original's target moved the same way, and the
      relink's only other 21 are the changed function's;
    - the function as linked: no byte written outside its relocated fields. Its 40 old relocations reach, by name, the
      targets the plain relink's same instructions reach. The 4 new reach 4.0f at 0x0101e570 (the original's copy), the
      block's icon path at 0x0103a830, the message at 0x0118062c and `QueueUIMessage` at 0x007052f0.

    The checks that stop by design on a modified build: the checkpoint, the "at its original address" counts (listed
    functions 21,146 of 68,657), the header fields above. The ones that pass: 0 unresolved, 0 LNK2005, 4 LNK4078 (all
    `.fnvrm`), 0 members from your libraries, the RVA-0, placeholder, alignment (1,502 SSE operands, 1,498 found
    through the keys) and TLS (708 bytes, 596 names) gates, the stub, the 280 imports with their hints, and
    `check_inittab.py` (8, and 17,728).

    The relink boots, plays, saves and loads, and the added call fires: launches 130 to 133, the last with the
    debugger's trace of `QueueUIMessage` (`docs/a3_modified_build.md`, "The runs").

    This placement is the policy of growing in place. What it moves, NVSE's loader addresses by number: the CRT's
    `call WinMain`, whose rel32 the loader rewrites at 0x00ecc46b, stands at 0x00ecc48b. The other policy, appending the
    changed code after every original piece and holding its original extent, is in `docs/a3_modified_build.md`, "The
    placement policy".
14. **The second placement policy: append and hold** (plan item A3, pass 2: `docs/a3_linker_pass2.md`; `--placement`,
    `plan_keys`, `hold_rows`, `plan_holds`, `interior_references`, `appended_layout`, rule 5's read-only branch, and
    `tools/gen_code.py`'s holds). Step 13's build moved every piece after the changed function, the CRT's `call WinMain`
    among them, so NVSE's loader cannot load it. `--placement append`, now the default, moves no original piece:
    - **a changed function's code** is keyed `.text$~<n>`, after every original piece of `.text`, aligned 16;
    - **its original extent is held**: `code.obj` holds a piece keyed `.text$<its address>` with the plain build's
      alignment, the recipe's size (at least 5 bytes), `E9` and a rel32 to the new copy, then INT3. The next key lands
      where the original has it; the fill to it is link.exe's padding, as in the plain build;
    - **the names**: the hold defines the function's name and the unit's definition becomes `<name>$fnvnew`, so every
      relocation that names the function, every caller and every pointer slot, binds to the hold at the original
      address with the original's bytes. The renaming is the last edit before the objects are written, after every
      binding (an owner is named by `obj.name_of()`), and `code.obj` is written once more with the holds before it;
    - **new pieces**: code `.text$~<n>`; read-only data `.idata$~<n>` with the import sections' attributes
      (0xc0000040), which link.exe merges into `.rdata` after the import names, so nothing moves (under grow,
      `.xdata$x~<n>` as in step 13, before the import directory); uninitialised data `.bss$G~<n>`; new initialised
      writable data is refused, since link.exe lays it before `.bss` and it would move all of `.bss`;
    - **the refusals**, before link.exe runs: the appended pieces of a group laid out in key order past the end of the
      original's layout of their section, against the next section's page (`.text` 2,677 bytes, `.rdata` 4,020,
      `.data` 1,380, read from your image's section table); a reference to a changed function's name plus an offset
      other than 0 (it would land in the hold's INT3), in the objects, the members and the generated objects; a changed
      function too short for the jmp before the next original piece.

    `--placement grow` is step 13's placement. The policies differ only in changed and new pieces, so the plain objects
    give 8dcc6278 under both, every generated object byte for byte the baseline's.

    **The placement, measured** on change 1 (`C:\fnv-a3\a3c1h` and `a3c1h2`, the whole-image checkpoint `b72b534c...`,
    five fields `2551e4e5...`; the generated objects the baseline's but `code.obj`):
    - the hold at 0x008c5350, 690 bytes, `E9 3B 92 71 00` and 685 bytes of INT3: the jmp reaches the new copy,
      `.text$~00001` at 0x00fde590 (724 bytes, `...$fnvnew`); the message is `.idata$~00001` at 0x0118204c, after the
      import names, in `.rdata`'s slack;
    - nothing moves: the 75,880 other code keys stand at their original addresses with their bytes raw, and so do the
      16,173 data keys with bytes (the 57 `.bss` keys at their addresses), every data symbol, the import directory,
      its lookup tables and names (6,688 of 6,688 bytes), the IAT, the entry point 0x00ecc4db and the CRT's
      `call WinMain` at 0x00ecc46b (`E8 E0 E3 99 FF`); by symbol, 281,314 at their address, none moved;
    - `.text` is 729 bytes longer (12,441,700) and `.rdata` 58 (1,716,358), each within its page; `.text`'s raw end is
      passed, so the sections after it move by 0x400 in the file, at the same addresses. 31 of 151 header fields
      differ: the plain relink's 20, SizeOfCode, BASERELOC's size, `.text`'s VirtualSize and raw size, `.rdata`'s
      VirtualSize and the six raw pointers;
    - the base relocations: 351,913 at the original's sites; the 18 inside the held function left with it, and the
      only other 21 are the new copy's;
    - the checks pass as in step 13, the alignment gate with 1,502 of 1,502 SSE operands found through a key and 0 off
      their original address (step 13's build: 1,498).

    It boots, plays and saves, and the call fires from the new copy: launches 134 to 136 (`docs/a3_linker_pass2.md`,
    "The runs").

    **A changed function's EH and a changed data item** (pass 2, Part B: `plan_changed_eh`, `eh_tables`, `changed_data`,
    and `tools/gen_code.py`'s fills). A changed function's own EH (the handler stub its prologue pushes, the funclets,
    the FuncInfo and the tables it names) is found from the original's code and moves with it: the funclets and stub
    keyed whole as `.text$~<n>`, the tables as `.idata$~<n>` (`.xdata$x~<n>` under grow). Its original extents are never
    islands; they are held by fill under the plain build's keys, INT3 for the funclets and stub under append and zeros
    for the tables under both policies, since grow moves code only, never data (without the tables' fill the alignment
    gate refuses a grow build: 651 keyed pieces off their address modulo 16). Folded EH, which many functions share,
    stays as it is. A changed initialised data item of the original's size is placed at its address, not verified,
    under both policies, and its section keeps the plain build's shape. The plain objects still give 8dcc6278 under
    both policies. Measured on the synthetic build 1b (`patches/a3/0002-...` and `0003-...`, the whole-image checkpoint
    `58f61d23...`): five changed extents (two holds, the EH's two fills, the changed double), seven appended pieces,
    nothing moved. It boots, plays, saves and loads, both calls fire from their new copies, and the double reads 266.0
    at its address: launches 137 to 139 (`docs/a3_linker_pass2.md`, Part B, which also lists what the second change
    still lacks).
15. **The new image sections, literals by bytes, data of another size** (plan item A3, pass 3:
    `docs/a3_linker_pass3.md`; `--appended-section`, `plan_appended_section`, `key_flags`, the order object,
    `next_new_key`, `bind_changed_literals`, `changed_item` and `place_changed_item` with `--plain-objs`, and
    `tools/gen_code.py`'s fills by kind). Step 14 refused appended code past `.text`'s 2,677 bytes and every new
    initialised writable item, so a build with hundreds of changed functions could not be linked. This step adds the
    following.
    - **Two image sections after `CONST`**, made only when a build keys a contribution into them. Both move only
      `.rsrc` and `.reloc`, by whole pages, with the RESOURCE and BASERELOC directories that find them.
      - **`.fnvx`** (INITIALIZED_DATA | EXECUTE | READ, 0x60000040) holds the appended code. It is executable but not
        CNT_CODE, since link.exe lays every CNT_CODE section right after `.text`, which would move `.rdata` and every
        data address.
      - **`.fnvd`** (INITIALIZED_DATA | READ | WRITE, 0xC0000040) holds new initialised writable data.
    - **Their order.** link.exe creates `.text`, `.rdata` and `.data` first, then every other image section in the
      order the line first names it, with `.rsrc` and `.reloc` last (measured with synthetic objects). So a decomp
      object naming `.fnvx` before `globals.obj` names `CONST` would put `.fnvx` before `.tls` and `CONST`, and move
      them.
      - The fix is **`order.obj`**, written in the out-dir and put first on the line when the new sections are used.
        It names `.tls`, `CONST`, `.fnvx` and `.fnvd`, each with an empty contribution aligned 1.
      - The order is then fixed, `.tls` and `CONST` keep their addresses and sizes, and an empty contribution alone
        creates no section.
    - **`--appended-section auto|always|never`.** Its code half applies under append only.
      - `auto`, the default, keeps the appended code in `.text`'s slack while all of it fits (the section table stays
        the plain relink's), and moves all of it to `.fnvx` when it does not, never half and half.
      - Moving renames every key `.text$~<n>` to `.fnvx$~<n>` with the same numbers. In the object, CNT_CODE goes off
        and INITIALIZED_DATA on. The holds stay in `.text`, and their jmp is a REL32 into `.fnvx`.
      - `always` uses `.fnvx` whenever there is appended code.
      - `never` keeps step 14's refusal.
      - New initialised writable data goes to `.fnvd$~<n>` under both placements, which retires grow's `.data$G~<n>`
        (that key moved `.bss`). It is refused under `never`.
    - **Rule 1.** A changed function's reference to a `$SG` literal of its own object binds to the lowest original
      address among the unit's literals with the same bytes, never by the map's name. A literal no original matches is
      a new read-only piece.
      - Before this rule, such a literal lost its piece, and the reference resolved to RVA 0. The RVA-0 gate refused
        the image, under grow; under append another refusal came first.
    - **Rule b's reference.** A named data item is a change of the build when its extent, bytes or relocations differ
      from the same symbol (keyed by name and occurrence) in the plain object of the same unit (`--plain-objs`, default
      `C:\fnv-toolchain\obj`: the same recipe without the patches). Differing from your image is not enough.
      `plan_layout` leaves a changed item the object's.
      - Step 14's test, the item's extent against your image's next known item, missed a 4-byte writable item, and
        `plan_layout` took the item anyway.
    - **Rule 3**, a changed item of another size.
      - A smaller item is placed at its address, with zeros to the original's extent.
      - A larger item becomes a new piece of its kind (`.idata$~`, `.fnvd$~` or `.bss$G~`), and its original extent is
        held by fill under both policies. Every reference to that extent binds to the new place.
    - **The hold report's new rows**:
      - the sections the original lacks;
      - `.rsrc` and `.reloc` moved by whole pages;
      - NumberOfSections and SizeOfCode;
      - where the appended code went;
      - rule 3's moved items and fills.

    The plain objects give 8dcc6278 under `auto`, `always`, `never` and grow. No order object is written, and every
    generated object is the baseline's. `--plain-objs` defaults to the kit's obj folder, not to `--objs`: a plain
    build linked from another folder names that folder as `--plain-objs` too, since objects left in the default
    folder would otherwise be taken as the reference (the count of changed items in the log shows it).

    **The placement, measured** on the synthetic build 1c (`patches/a3/0004-...` to `0007-...`; `C:\fnv-pass3\c1` and
    `c1b`; the whole-image checkpoint `ff6c5873...`, five fields `fb6178d3...`):
    - **Where the new pieces went.** 4,467 bytes of appended code (four copies and three EH code pieces; 2,677 bytes
      free in `.text`'s slack) are in `.fnvx` at 0x01274000 (VirtualSize 4,462). The new counter is in `.fnvd` at
      0x01276000. Each hold is an `E9` to its copy.
    - **Nothing else moved.** These keep their original addresses:
      - the 75,874 code keys and the 16,225 data keys;
      - every data symbol but the moved `kStr_Speaker`;
      - the import directory, the IAT, the TLS directory and the entry point.

      `.rsrc` and `.reloc` are 3 pages on. NumberOfSections is 9, and SizeOfCode is the plain relink's.
    - **The rules, in the linked bytes**:
      - rule 1: SaveGame's copy reaches its three literals at your image's addresses, and its new message at
        0x011820c8;
      - rule 3: `kStr_Speaker` is at 0x01182088, with zeros at 0x0107de34, and `kStr_Remapped` is at its address, with
        fill;
      - rule b: `s_iLastState` holds 5 at 0x011a081c.
    - **The checkpoint covers the new sections**: one flipped bit in `.fnvx` or `.fnvd` changes both values.

    It boots, plays, saves and loads, with every traced call coming from its copy in `.fnvx`: launches 140 to 150.
    Now and then its exit after a load faults inside the game's own Ogg Vorbis decoder (`libvorbis.dll`) during the
    audio shutdown: 3 of 16 loads for 1c and 0 of 13 for the plain relink, with none of our code on the path
    (`docs/a3_linker_pass3.md`, "Finding").

16. **More new sections, changes in place, and the rules for a build at scale** (plan item A3, pass 4:
    `docs/a3_linker_pass4.md`; `plan_appended_data`, `--in-place`, `shape_test`, `place_in_place_eh`, `bind_as_plain`
    and `check_binding_drift`, `plan_copies`, `prove_eh` and `plan_eh_gate`; `tools/x86_len.py`'s `decode_fields`).
    Step 15 refused read-only data past `.rdata`'s slack and uninitialised data past `.data`'s, appended every changed
    function however small its change, and bound a changed piece by the decomp's names. This step adds the following.
    - **`.fnvr`** (INITIALIZED_DATA | READ, 0x40000040) holds new read-only data past `.rdata`'s 4,020 bytes of slack
      (under append; `--appended-section` decides as for the code). The order object names it after `.fnvd`, only when
      a build uses it. EH tables there work: the handler stub is code, the runtime reads the tables as data.
    - **`.fnvu`** holds new uninitialised data past `.data`'s 1,380 bytes. A section of uninitialised data only is laid
      right after `.text` whatever the order object says (measured), so `.fnvu` is merged into `.fnvd`
      (`/MERGE:.fnvu=.fnvd`, only when used): it lies at `.fnvd`'s tail, VirtualSize past RawSize, and its one LNK4254
      is accepted by its exact text.
    - **Changed in place** (`--in-place auto|never`, `auto` the default). A changed function whose new bytes decode to
      the original's instruction boundaries with the same heads, every differing byte in a displacement, immediate or
      branch field, keeps its address: no copy, no hold. Its EH stays where it is when it has none, when every piece
      verifies, when a funclet differs only in a field, or on the original's folded EH when its edited EH is the
      original's; any other case is declined and the function placed as any changed function. The hold report proves
      each one statically.
    - **The binding rule and its gate.** A changed piece binds a reference as its plain piece binds it in your image
      (the plain object's same piece, same name and addend); a reference the plain piece lacks binds by name. After the
      link, every such reference must reach the plain site's target; anything else (binding drift) refuses the build.
    - **K4**: a copy of a listed function changed while its owner is not, or otherwise than its owner, is refused.
    - **K6, the EH gate**: a changed function's EH is used only where the plain build proves it the original's; else
      the function is refused, naming the piece. 510 listed functions are in that debt today
      (`docs/scout/a3_k6_debt_2026-11-10.md`).
    - Rule a holds a changed function's original EH code by its proved pieces; a changed piece's own literals stay at
      their plain address; rule 3 splits a shared `.bss`.

    The plain objects give 8dcc6278 under every value of `--placement`, `--appended-section` and `--in-place`. 1c gives
    ff6c5873.

    **Measured** on the synthetic builds 1d and 1e (`patches/a3/0008..0013`) and the scale build S1c (360 changed
    functions in 156 objects): every original piece at its address with its bytes, only `.rsrc` and `.reloc` moved by
    whole pages; 1d's three functions in place, proved; S1c's 360 copies binding as the plain functions do (10,296
    references) and the gate's 10,074 references with 0 drift. 1d and S1c boot, play, save and load (launches 177 to
    187): a throw, a catch and an unwind run through copies whose EH tables are in `.fnvr`, 143 of S1c's copies ran in
    its play, and every load exited with code 0 (1d 0 of 2 faulted, S1c 0 of 2, the plain relink 0 of 14).

## Measured, step by step

Each row is `python tools/link.py --step <step>` on the objects built from the patched clone (the steps are
cumulative). "Unresolved" is link.exe's LNK1120 count; "LNK2005" counts the names in its LNK2005 messages; "model" is
`link.py`'s own prediction before link.exe runs (the difference is what the generated objects reference).

| step | what it adds | unresolved | LNK2005 | model | edited objects |
|---|---|---:|---:|---:|---:|
| `baseline` | `tools/link_check.py --implibs --alias-functions` (2,978 objects, one per source) | 5,993 | 5,199 | 5,966 | 0 |
| `duplicates` | all 2,988 objects, one owner per name | 5,772 | **0** | 5,746 | 1,639 |
| `bindings` | every relocation bound by original address; fields, literals, layout | 4,100 | 0 | 4,060 | 2,238 |
| `code` | code from the image, the initialiser table | 3,748 | 0 | 3,747 | 2,263 |
| `final` | reachability, `_WinMain@16`, traps, the executable | **0** | **0** | 0 | 2,280 |

- **`/OPT:REF`**: with the baseline inputs, as many unresolved with `/OPT:REF` as with `/OPT:NOREF` (5,982 each,
  measured before the string-extent fix moved the baseline to 5,993). link.exe resolves every included COMDAT's
  references before it discards the unreferenced ones, hence step 4.
- The 5,128 object-versus-object duplicates of A1.4 are 4,253 global objects (the `_variant` twin of
  `generated/global_object_initializers.cpp` defines them all again), 431 + 153 code COMDATs (unlisted compiles of a
  function another unit lists, or no binding at all), and 291 other variables; LNK2005 also named 71 more between a
  strict and an "any" COMDAT and against libcmt's members. `duplicates` killed 6,843 definitions and renamed 33.
- `bindings`: of 900,000 relocations, 35,653 were rebound because the image says another address than the name's,
  3,791 because the unit's map does, 1,472 because all units agree on an address the name does not reach, 1,235
  pieces were replaced by the original's, 126 literals and 22 TLS offsets were rebound; 69,116 references were
  unified onto one owner. 353,223 stay bound through an alias, 142,081 by their own name, 46,806 inside their
  object. Fields: 88 relocations added, 10 numbers restored, 161 RTTI entries kept. Layout: 6,395 variables moved
  to `globals.obj`, 1,444 A1.4 aliases at a short vftable given the original's bytes, 14,134 placement ends found
  not to be the original's. (The rebound, unified, alias and A1.4 figures are the current link's `link.json`,
  read by W4, `docs/image_diff/linkrecords.md`; the others are an earlier link's, not re-measured.)
- `final`: the prune emptied 121,838 COMDATs (228,538 relocations) and 17,943 relocations in dead pieces, then gave
  back 114,585 sections and 17,718 relocations whose references all resolve; 7,253 sections and 225 relocations
  stay emptied. All of those are unreachable from any root.

## The debt: what comes from your image, not from source

Two kinds (stage 3b1): what something in the link **references**, which a missing provider costs, and what is kept
**for identity**, the original's code nothing references and nothing provides, which only byte identity needs.

| what | where | kind | count | bytes |
|---|---|---|---:|---:|
| unlisted game functions (since the v2 inventory, `docs/ghidra_reanalysis.md`: 89 and 4,250 before, three islands that copied runs of adjustor thunks, two of them dead, now six islands of one thunk each; since stage 3b1, 4 that an object's verified code holds are the object's: 92 and 4,194 before) | `code.obj` | referenced | 88 | 4,124 |
| unlisted game functions nothing references (stage 3b1: the 1-byte functions at 0x00d96520, 0x00e2abe0, 0x00e5cef0) | `code.obj` | for identity | 3 | 3 |
| NVAPI's loader (since stage 3b2 its 358 stubs are generated, `jmp dword ptr [slot]`, none of your bytes; 4 items and 172 bytes before) | `code.obj` | referenced | 1 | 154 |
| dynamic initialisers no unit lists | `code.obj` | referenced | 534 | 51,682 |
| atexit destructors they register (since stage 3b1, 4 items end where an object's verified destructor begins: 14,709 bytes before) | `code.obj` | referenced | 286 | 14,636 |
| EH pieces of those | `code.obj` | referenced | 476 | 7,262 |
| EH tails of listed functions whose compiled EH differs (since stage 3b1, 6 funclets their unit compiles byte for byte are the unit's: 604 and 9,902 before) | `code.obj` | referenced | 598 | 9,842 |
| C++ initialiser table (51,142 slots between the original's `__xc_a` and `__xc_z`, 51,144 counting both; since stage 3b2 the runtime's 3 initialisers sit in their original slots too, by their names, none of your bytes) | `code.obj` `.CRT$XCT`/`.CRT$XCV` | referenced | 17,725 entries (+3 by name) | |
| runtime-name thunks ("any" COMDAT; none since stage 3b2, which links the runtime's members: 14 and 70 bytes before) | `code.obj` | referenced | 0 | 0 |
| the import table (stage 3b2, `tools/gen_imports.py`): the DLLs' names, the imported names and ordinals and their orders, read from your image as facts; since stage 3c2 the hints in order from your import libraries (204), else the DLLs' own export name tables (44), else your image's record, read there like the names (binkw32's 8: step 9) | `imports.obj` | referenced | 17 DLLs, 280 imports | 5,140 (names) |
| data no object defines (A1.4) | `globals.obj` | referenced | 36,715 names | 0.5 MB in all |
| data added for the link: the original's vftables, EH tables, throw infos, literals' targets, and (milestone 2) the constants, item tails and RTTI records objects define with other bytes | `globals.obj` | referenced | 6,145 names |  |
| writable variables given the original's layout (6,390 in `.bss`: zeros, none of your bytes), and 486 statics | `globals.obj` | referenced | 6,881 names |  |
| A1.4 aliases at a short vftable, now the original's bytes (stage 3a; 1,616 in the link before it) | `globals.obj` | referenced | 1,455 names |  |
| external COMDAT variables given the original's layout (milestone 2 part 2: statics of inline functions, guard flags, template static members): 36 in `.bss` (zeros) and 1 in `.data` (`magicQuad`, your bytes); and the 5 vftables the decomp declares as plain data, as the original's | `globals.obj` | referenced | 37 + 5 names | 16 (`magicQuad`) + 124 (the 5 vftables' runs, all relocated slots) |
| the original's RTTI of every placed class (option A): 2,187 locators, 2,018 hierarchies, 2,018 base class arrays and 2,392 base descriptors; 1,837 type descriptors (1,763 owners of another class name renamed to the original's, 74 that had no owner; since rule 3 the 16 of runtime classes are the runtime's own); 361 A1.4 aliases moved to the copies; the per-class work list of what the decomp declares differently is `tools/out/rtti_worklist.json` (2,154 declarations) | `globals.obj` | referenced | 8,615 records, 1,837 descriptors, 361 names | about 180 KB |
| the original's TLS template (rule 1): the 707 bytes after `_tls_start`, 24 of them nonzero (the six initial values); it replaces the 106,560 bytes of the objects' own copies | `globals.obj` | referenced | 1 island | 707 |
| vftables from their locator slot, whole (rule 2): slot -1 of the 210 copies that lacked it, with the locators and records behind them, and runs no longer cut at a slot a unit names; since stage 3c1 the storage at slot -1 only where the original has a locator (a class compiled without RTTI has the item before's last dword there) | `globals.obj` | referenced | 210 slots | +12,096 (rule 2's link against rule 1's) |
| an owner longer than the original's vftable (rule 2): an object's complete `??_7hkpEntityListener@@6B@`, now the owner, declares two slots past the original's six; they hold the trap (`_fnv_unreachable`, since stage 3b2 a byte of `.rdata`), which byte-identical code never reaches | the object | referenced | 2 slots |  |
| whole items (rule 4): the gaps of 1 to 16 bytes between islands of one item, and tables to their terminator (the NVAPI table, 360 pairs: 2,888 bytes) | `globals.obj` | referenced | 3,184 -> 2,029 islands | +4,904 |
| writable and read-only bytes (rules 6 and 7): 6 statics the decomp declares const at an address the original writes; 5 statics of other bytes at a read-only address (kNegMax among them) and 172 A1.4 aliases onto literals of other bytes, now the original's (stage 3a: 11 aliases, as the objects keep their literals, binding rule 1 of the stage) | `globals.obj` | referenced | 183 names (22 since stage 3a) | +183 |
| read-only data shorter than the original's item (stage 3a, binding rule 5): where a verified site reaches an object's definition that ends before the original's item does and the rest of the item holds data, the original's copy of the item (0x01015f5c, 0x01017d10, 0x010959f4, 0x010ec990; the one at 0x01015f5c was inside an island already). A source fix retires each: the declaration's size, re-matched byte for byte | `globals.obj` | referenced | 4 items | 124 (112 new) |
| holes of `.rdata` held for identity (stage 3c1, the manager's G1 rows): the float-block heads before the runtime-initialised constants (FLT_MAX and the like), Havok units' unreferenced SSE constant pairs, text no unit names (AbstractHeap's messages, a source path) and a 492-byte run in the runtime's region (0x011008c0). No unit names those bytes: they are the price of byte identity | `globals.obj` | for identity | 139 runs: 24 new islands, 115 islands extended back | 2,556 |
| holes of `.rdata` the original references, data no object defines (A1.4's kind, stage 3c1): MapMenu's 14 icon path strings (692 bytes, read by its `.data` table at 0x011a0408; source fix: the strings declared in its unit, re-matched), 3 strings at 0x01065620 read by a `.data` table at 0x0119b40c (36; their unit likewise) and 8 bytes at 0x01032754 (read from `.data`, 0x0118c354; likewise) | `globals.obj` | referenced | 3 islands | 736 |
| FLT_MAX at 0x010f1ad0 (stage 3c1), which a unit read there through a copy step 1 let go while the kept copy stood elsewhere: **retired by stage 3d**, one literal copy per address (a unit's copy of `__real@7f7fffff` is lent to that address, step 10). (`undname.obj`'s name table and strings, 1,752 bytes held here at 3c1a's end, are the data-only member's own since stage 3c1b) | `globals.obj` | referenced | 0 | 0 |
| the 2 SpeedTree EH tables whose tail differs (stage 3c1, G1): globals.obj's copies own them, the unit's COMDATs leave. Source fix: the functions' EH as the original's | `globals.obj` | referenced | 2 tables | 240 |
| holes of `.data` held for identity (stage 3d, the manager's G2 rows): 107 of the 108 dead `_bad_alloc_Message` pointers to "bad allocation" (428 bytes). VC9's `<new>` gives every unit that includes it the static, which nothing reads. The decomp's 28 objects that define it hold it alone in a 4-byte section, so no placed variable gives a base to place it by. Source fix: the units' statics declared as the original's units had them, beside their variables. Also 33 other pointers (132 bytes), 219 other bytes and 249 zeros. No unit names those bytes | `globals.obj` | for identity | 76 runs | 1,028 |
| a hole of `.data` the original references (stage 3d): the 108th `_bad_alloc_Message` pointer, at 0x011c1c88, one past libcmt's `__iob`. `___initstdio` points there as its loop's end. By its place before `frame.obj`'s type descriptor (0x011c1c8c) it is `frame.obj`'s own copy, which leaves with the members' unreferenced sections (step 10). Placing the members' statics by their neighbours would make it the member's | `globals.obj` | referenced | 1 run | 4 |
| holes of `.bss` (stage 3d): zeros that no piece holds, at 0x011c3200..0x011c3208 and 0x012707c4..0x01270800; none of your bytes | `globals.obj` | for identity | 2 runs | 68 (zeros) |
| the decomp's writable constants at read-only addresses (stage 3d, the manager's D4): 13 objects' `.data` sections whose items the original has in `.rdata` (`_NEG_FLT_MAX`, `_INVALID_FLOAT`, `_DAT_01015f5c` among them) leave. Their references go to the owner there: globals.obj's island (those bytes were in it since stage 3c1), or, at FLT_MAX's three addresses, a unit's lent literal copy. Source fix: the declarations made const, re-matched | `globals.obj` | referenced | 13 sections | 100 |
| the runtime's COMMON variables (stage 3d): the 22 that link.exe would allocate in plain `.bss`, before every key, now globals.obj's storage at the original's block 0x01270930..0x01271a9c. The members' 23 declarations reference it. Zeros, none of your bytes: a record of the layout, like the `.bss` variables' row | `globals.obj` | referenced | 22 names | 4,460 (zeros) |

After the seven rules globals.obj held 737,610 bytes of your image in 2,033 islands; after stage 3a it holds 737,624
in 2,029 (`tools/out/link.json`, `globals`). The change, island by island against the baseline link
(`link_globals_map.json`): binding rule 5 adds 112 bytes (the island at 0x01017d20 now starts at 0x01017d10, +16; the
islands around 0x010959f4 and 0x010ec990 join, +16 and +80, two islands fewer); binding rule 1, the objects keeping
their own literals, takes 98 (three islands leave: 0x01011584, `""`, 1 byte; 0x01012648, 2; 0x01015890, 8; thirteen
lose the 2 to 16 bytes at their ends that are an object's literal now; the island at 0x01063a18 splits at 0x01063cbc,
one island more): +14 bytes, 4 islands fewer.

After stage 3b2 globals.obj holds 737,950 bytes in 2,029 islands:
- +326 bytes are 5 type descriptors of runtime classes near 0x011ac5e0 (`basic_ios`'s among them). A runtime member
  provided them in stage 3b1's link; now they are the original's copies.
- DirectInput's three tables (2 islands, 4,976 bytes) are the same bytes as before, now in `.text` at their original
  addresses instead of `.rdata`.

After stage 3c1a globals.obj holds 733,858 bytes in 2,073 islands. One owner per original address took about 9 KB from
it, to the objects' and the runtime's own pieces (728,954 bytes in 2,047 islands at the stage's midpoint, `link_m3c1b/2`).
The holes' rows above add 4,904. After stage 3c1b it holds 732,456 bytes in 2,076 islands: `undname.obj`'s data left
it (1,402 bytes). After stage 3c2 it holds 731,975 bytes in 2,076 islands: `CONST`'s island is NVAPI's 31 bytes, no
longer the raw section's 512 (step 9).

After stage 3d it holds 732,375 bytes of your image in 2,098 islands. The count leaves out relocated dwords, so the
holes' pointers add nothing to it. Island by island against stage 3c2's (`link_globals_map.json`, bytes of the islands):
- `.data`: 247,430 to 248,406 bytes, in 223 islands [206]. The 77 holes held add 1,032. The sections of the members
  and objects that now stand at their addresses take 56, 40 of them `zutil.obj`'s strings at 0x011ad694.
- `.bss`: 707,465 to 711,524 bytes, in 7 islands [5].
  - Added: the COMMON block (+4,460) and the 2 holes (+68).
  - Taken by members' and objects' own sections: the six member sections now at their addresses (−464, the 454
    bytes of the dead copies they replace and 10 of padding between them); `codecvt<char>::id` at 0x011c33e0, now the
    objects' COMDAT (−4); and a byte at `zutil.obj`'s `.bss` (−1).
- `.rdata`: 905,979 to 905,967 bytes, in 1,864 islands [1,861]. Three islands are split around the units' literal
  copies at 0x0109a918, 0x010f1ad0 and 0x010f1b24 (−12).

`tools/out/code_islands.json` lists every range with the reason it was needed; `tools/out/link_globals_map.json`
every data island. Each is a place where source should replace the original's bytes.

## Checks of the executable (no launch needed)

`link.py` compares the output with your image after every link (`tools/out/link.json`, `checks`):

- **Headers**: subsystem (Windows GUI), image base 0x00400000, DLL characteristics (terminal-server aware only: no
  ASLR, no DEP opt-in), OS and subsystem version 5.0, section alignment 0x1000, file alignment 0x200, 1 MB stack and
  heap reserve, linker version 9.0, file characteristics (executable, 32-bit): all equal to the original's. Since
  stage 3e the PE header stands at the original's e_lfanew, 0x120 (`checks`, `stub`: the records and the key as
  planned, the DOS header before it equal). Every header field, directory and section header equals the original's
  except the known differences below (`tools/layout_diff.py`, `header_fields`).
- **Entry point**: `_WinMainCRTStartup`, the runtime's; `_WinMain@16` is the recipe's WinMain
  (`?FUN_0086a850@@YGHIIII@Z`).
- **Imports**: since stage 3b2, exactly the original's 280 functions from its 17 DLLs, each at the original's IAT
  slot, with the DLLs in the original's order (step 7, `imports.obj`). Since stage 3c2 every hint is the original's
  too, so the import directory and its tables equal the original's byte for byte (step 9). Stage 3a's link had 286:
  the original's 280 and 6 more from kernel32 (`FatalAppExitA`, `GetDateFormatA`, `GetTimeFormatA`, `HeapDestroy`,
  `SetConsoleCtrlHandler`, `SetCurrentDirectoryA`), which came with runtime members the original lacks (step 5).
  Before stage 3a, 271: kernel32 lacked `CreateFileW` and `GlobalMemoryStatus`, user32 the six window-hook and
  window-text functions, wsock32 #12, all called from listed functions the prune left out and dead in the original
  too (`docs/image_diff/reach.md`, `pe.md`).
- **Sections** since stage 3e (the original's in brackets):
  - `.text` 12,440,971, `.rdata` 1,716,300, `.data` 977,564 (262,656 of it in the file), `.tls` 709, `CONST` 31 and
    `.rsrc` 834,184: each the original's size, at the original's address. `.rsrc` is equal raw since stage 3e
    (834,560 of 834,560 bytes; 834,208 bytes [834,184] before it);
  - `.reloc` 745,156 [821,732]. Its base relocation directory is the original's, 734,888 bytes. The rest of both
    sections is zeros. The size is link.exe's estimate, 2c + 10 × min(c, P) (step 11), and a known difference;
  - no `.bind` (the Steam wrapper's).

  The file is 16,003,072 bytes [16,549,704]. Stage 3b2's relink, in bytes (the original's in brackets, stage 3b1's in
  parentheses):
  - `.text`: 12,440,971 [12,440,971] (12,681,274)
  - `.rdata`: 1,847,380 [1,716,300] (1,861,422)
  - `.data`: 987,808, of which 264,704 in the file [977,564, 262,656] (988,336, 265,216)
  - `.tls`: 709, as in the original
  - `.rsrc`: 834,208 [834,184]
  - `.reloc`: 745,842 [821,732] (749,944)

  The file is 16,136,192 bytes (16,395,264). Stage 3b1's relink, with the placeholders (the original's in brackets,
  stage 3a's in parentheses): `.text` 12,681,274 [12,440,971] (12,655,837; 11,762,825 before stage 3a: plain `.text`
  holds the runtime and link.exe's import thunks, 237,930 bytes, before every key, and the 14 placeholders hold 154,144;
  without them 12,527,114, since the folded EH's copies left with stage 3b1, and the dead funclet pieces), `.rdata`
  1,861,422 [1,716,300] (1,963,398: the FuncInfo copies left with their funclets), `.data` 988,336 of which 265,216 in
  the file [977,564, 262,656] (988,368, 265,216), `.tls` 709 bytes as in the original (106,561 before rule 1), `.rsrc`
  834,208 bytes [834,184: the same 17 resources, rebuilt], `.reloc` 749,944 [821,732] (764,960; 749,564 without the
  placeholders). The file: 16,395,264 bytes. No `CONST` (31 bytes in the original) and no `.bind` (the Steam
  wrapper's).
  Since stage 3c1a `.rdata` is 1,716,300 bytes, the original's size, every group of it at its original address, and
  `CONST` is a section of its own (512 bytes [31]; read-only where the original's is writable: stage 3c2). Since stage
  3c2 `CONST` is the original's 31 bytes, writable (0xc0000040), at 0x01276000 [0x01273000] until stage 3d brings
  `.data` (987,872 bytes [977,564]) to the original's size; since stage 3d it stands there.
- **Directories**: TLS present without callbacks, resources, base relocations; since stage 3c1 a debug directory with
  the CodeView record (`/DEBUG`), both at their original addresses; no load-config. Since stage 3e every directory
  entry equals the original's but the security directory's (the wrapper's signature).
- **Known differences, by file offset** (since stage 3e; the original's file, the relink's where they differ). Since
  stage 3f this is the checkpoint's list (step 12; `docs/rebuild.md` step 7): the first 14 rows are zeroed, each read
  from the file's own headers, and the last three lie past the cut, the end of the base relocation directory
  (0x00f406a8), as does the relink's own rest of `.reloc` (10,584 bytes of zeros, checked). The cause of each is the
  wrapper's, the resource updater's, the link's own, or `.reloc`'s size:

  | offset | bytes | what | cause |
  |---|---:|---|---|
  | 0x40..0x120 | 224 | link.exe's DOS stub and Rich header; the original's area holds neither | the wrapper rewrote it (Part 3) |
  | 0x126 | 2 | NumberOfSections: 7 [8] | the wrapper's `.bind` |
  | 0x128 | 4 | TimeDateStamp | the link's own |
  | 0x140 | 4 | SizeOfInitializedData: 4,276,224 [3,637,248] | the updater's rewrite (the sum of the raw sizes), `.reloc`'s raw size in it |
  | 0x148 | 4 | AddressOfEntryPoint: 0x00acc4db, `_WinMainCRTStartup` [0x010092ee] | the wrapper's stub in `.bind` |
  | 0x170 | 4 | SizeOfImage: 0xff6000 [0x107b000] | the wrapper's `.bind`, and `.reloc`'s size |
  | 0x178 | 4 | CheckSum | the link's own (recomputed by `post_link`) |
  | 0x1b8 | 8 | the security directory entry: 0, 0 [0xfc7200, 5,448] | the wrapper's stripped signature |
  | 0x310 | 4 | `.reloc`'s VirtualSize: 745,156 [821,732] | `.reloc`'s size (step 11) |
  | 0x318 | 4 | `.reloc`'s SizeOfRawData: 745,472 [821,760] | `.reloc`'s size |
  | 0x330..0x358 | 40 | `.bind`'s section header (none in the relink) | the wrapper's |
  | 0xc0fe14 | 4 | the debug directory's time stamp | the link's own |
  | 0xcffe98 | 16 | the CodeView record's GUID | the link's own |
  | 0xcffea8 | 4 | the record's age (equal while the PDB is new) | the link's own |
  | 0xf43000..0xf55a00 | 76,288 | the original's `.reloc` past the relink's end (zeros) | `.reloc`'s size |
  | 0xf55a00..0xfc7200 | 464,896 | `.bind` | the wrapper's |
  | 0xfc7200..0xfc8748 | 5,448 | the signature, past the original's last section | the wrapper's |

  Nothing else differs: the relink's 16,003,072 bytes equal the original's at the same offset but in the first 14
  rows (`tools/layout_diff.py`, `file_runs`). Stage 3f's measure (`checkpoint`) puts every differing run of the raw
  comparison in its row: 24 runs, 258 bytes, none outside the list, none left after the zeroing.
- **The checkpoint** (since stage 3f; `checks`, `checkpoint`): the whole-image checkpoint of the relink and of your
  image (step 12), equal, with the five-field value of the stages before; when the two differ, the runs that differ
  by offset, size and what they are. `link.py` prints it as its last lines. A check, not a gate.
- **Alignment** (since stage 3c1, a gate like RVA 0's, exit 3; `checks`, `alignment`): every packed SSE instruction
  with an absolute operand reaches a target aligned as the original's (1,502 of 1,502), every keyed piece of `.rdata`
  at its original address (15,585 of 15,585 after 3c1a, 15,674 of 15,674 after 3c1b). Since stage 3d the gate covers
  every keyed piece of `.data` and `.tls` too: 16,230 of 16,230 (`.rdata` 15,680, `.data` 549, `.tls` 1).
- **Static checks on stage 3c1's relink** (`C:\fnv-toolchain\image_diff\snapshot_3c1`, of `link_m3c1b/19`; stop / debt
  / note / OK, stage 3b2's in brackets): W1 1 / 270 / 4,209 / 144,659 [3 / 270 / 4,242 / 144,445]; W5 1 / 0 / 1,127 /
  171,649 [5 / 0 / 1,143 / 172,938]; W7 0 / 0 / 146 / 49,204 [2 / 0 / 146 / 49,202]; W8 0 / 146 / 82 / 85,460 [0 / 146
  / 82 / 85,462], coarse 0 / 146 / 83 / 85,291 [0 / 146 / 83 / 85,293]. W1's stop is stage 3b2's class hierarchy
  descriptor at 0x0113e89c; W5's is a loop bound 4 bytes past a table's end (`hkxEnvironmentParser`, `cmp eax,
  0x010ebd54`), which the relink keeps at the table + 0x200 as the original does; the SpeedTree stops and R8's
  RayMask stops are gone.
- **Static checks on stage 3c2's relink** (`C:\fnv-toolchain\image_diff\snapshot_3c2`, of `link_m3c2/s1`): W1, W5 and W8
  (both variants) as on stage 3c1's; W7 0 / 0 / 95 / 49,255 [0 / 0 / 146 / 49,204]. W7's 51 notes that turned OK are
  the stage's own: the section `CONST` (now the original's size and characteristics) and the 50 hints that differed.
  Item by item W1 and W5 are unchanged. In W8, 57 debt items (51 coarse) carry another of the names their address
  has: the map lists the names that share an address in an order that follows the objects' folder. Keyed by address,
  kind, class and severity, both variants equal stage 3c1's.
- **Static checks on stage 3d's relink** (`C:\fnv-toolchain\image_diff\snapshot_3d`, of `link_m3d/s2`, its files
  verified against its `SNAPSHOT.txt` before and after; stop / debt / note / OK, stage 3c2's in brackets; the record is
  `C:\fnv-toolchain\link_m3d\checks_3d.txt`):

  | check | stage 3d | [stage 3c2] |
  |---|---|---|
  | W1 | 1 / 270 / 4,136 / 144,739 | 1 / 270 / 4,209 / 144,659 |
  | W5 | 1 / 0 / 1,110 / 171,744 | 1 / 0 / 1,127 / 171,649 |
  | W7 | 0 / 0 / 93 / 49,257 | 0 / 0 / 95 / 49,255 |
  | W8 | 0 / 146 / 82 / 85,460 | the same |
  | W8 coarse | 0 / 146 / 85 / 85,291 | 0 / 146 / 83 / 85,291 |

  The stops are 3c2's: W1's class hierarchy descriptor at 0x0113e89c, and W5's loop bound in `hkxEnvironmentParser`.
  The debts are 3c2's, item by item, by address and kind. The notes, by kind:
  - W1 −73: data and table items at writable addresses where "the relink places nothing" are now placed (holes held,
    the runtime's sections at their bases) or OK. Other items are re-keyed by a few bytes, where the relink's names
    now start at the original address. 2 notes are new: 0x011c1650, an 8-byte identity hole read as a longer table,
    and 0x01180610, the same item as one of 3c2's table notes, read as data.
  - W5 −17:
    - 23 data notes "no storage stands for it" are gone, since storage stands at the address now;
    - 8 OK became notes: runtime variables that the members' own sections now hold, which W5's placements do not know;
    - 5 strings became OK;
    - 1 new note is an identity hole (0x011c1650);
    - 7 items went with D4's 13 constants.
  - W7 −2: the base relocation directory (734,888 bytes) and the section `.data` now equal the original's.
  - W8 coarse +2: 0x011c1750 and 0x011c1cd0, identity holes of 8 and 4 bytes before the runtime's floating-point
    tables. The coarse variant reads an item that ends at the names as the hole island's copy of the tables after it;
    the fine variant reads each piece by itself (OK).

  **W5's one classification for this stage** (`tools/image_diff/bytes.py`, commit 55fa33f): a zero-filled cut is a
  note, not a stop, where the relink's storage ends at the start of a runtime member's own section and that section
  stands at the same address in both images. W5 reads the item before such a section as running on to the next name
  it knows, past the member's first variable, which nothing names: `ios.obj`'s `_Fpz` at 0x0126faf0 and
  `iosptrs.obj`'s `_Ptr_cin` at 0x0126fc4c. So it saw the storage cut at 0x0126fae8 and 0x0126fc49, which were the
  stage's two new stops before the classification (3 / 0 / 1,108 / 171,744). Rerun on `snapshot_3c2`, it changes
  nothing (`C:\fnv-toolchain\link_m3d\checks_3c2_rerun`).
- **Static checks on stage 3e's relink** (`C:\fnv-toolchain\image_diff\snapshot_3e`, of `link_m3e/s1`, its files
  verified against its `SNAPSHOT.txt` before and after; stop / debt / note / OK; the record is
  `C:\fnv-toolchain\link_m3e\checks_3e.txt`): W1 1 / 270 / 4,136 / 144,739, W5 1 / 0 / 1,110 / 171,744, W8 0 / 146 / 82
  / 85,460 and coarse 0 / 146 / 85 / 85,291, all stage 3d's; W7 0 / 0 / 74 / 49,276 [0 / 0 / 93 / 49,257].
  - W1 and W5 equal stage 3d's item by item.
  - W7's 19 notes that turned OK are the stage's own: the resource directory entry, the section `.rsrc`, and the 17
    resources, whose data entries' code pages are now the original's.
  - W8 equals stage 3d's by original address, kind, class and severity, in both variants. The name an item carries
    can be another of its address's names, which varies even between two runs on one snapshot.
  - A first run met a flipped bit in the snapshot's map (Hazards); the numbers are the rerun's after the map was copied
    again, and the first run gave the same items.
- **Static checks on stage 3f's relink** (`C:\fnv-toolchain\image_diff\snapshot_3f`, of `link_m3f/s1`, its files
  verified against its `SNAPSHOT.txt` after it was taken and after the checks; the record is
  `C:\fnv-toolchain\link_m3f\checks_3f.txt`): W1 1 / 270 / 4,136 / 144,739, W5 1 / 0 / 1,110 / 171,744, W7 0 / 0 / 74 /
  49,276, W8 0 / 146 / 82 / 85,460 and coarse 0 / 146 / 85 / 85,291, all stage 3e's. W1, W5 and W7 equal stage 3e's item
  by item; W8 equals them by original address, kind, class and severity in both variants (98 and 88 items carry another
  of their address's names, which varies between runs). The stage changes no byte of the relink, and no count moved.
- **Initialiser tables** (`tools/check_inittab.py`): since stage 3b2, `__xc_a..__xc_z` has 51,142 slots (61,685 until stage 3c1 removed the emptied registration sections) holding
  17,728 entries, the original's count: the 17,725 game initialisers and the runtime's 3, in the original's slots.
  Stage 3b1 had 61,684 slots and 17,741 entries, with 16 of the runtime libraries' own. `__xi_a..__xi_z` has 8. Every
  entry is the start of a function in `.text`.
- **Removed sections in the image** (stage 3a): none of the 116,960 removed sections, the 116,668 with symbols
  checked, has a symbol in the map's image range (`checks`, `removed_sections_checked`; since stage 3b1 121,275 and
  120,983, the folded EH's copies among them; a split section's dead pieces leave as removed sections do, their
  symbols past the image; since stage 3b2 126,783 and 123,658, the members' removed sections among them). Before
  stage 3a, 10 code sections the prune emptied were in the executable anyway, identical to a kept copy (`/OPT:ICF`
  folded them; `operator delete` forwarders), and 1 data section.
- **Placeholders** (stage 3b1, a gate like RVA 0's, exit 3): 14 of 14 in the map by their `?fnvph_` symbols, no base
  relocation whose target lies inside one and no rel32 call or jump target inside one (`checks`, `placeholders`:
  0 and 0, 12,612,374 bytes of `.text` decoded, from every symbol of the map to the next). Since stage 3b2 there are
  none (0 of 0): each span holds its provider.
- **Reached**: since stage 3a every listed address is placed: 68,655 by their own object's symbol (11,458,030 bytes)
  and the 2 link.py gives to libcmt by the runtime member (`listed_functions_in_image`; `tools/layout_diff.py`:
  68,657 of 68,657, 0 folds). Before it, 65,794 of the 68,657 (10.80 of 11.46 MB); of the 2,860 link.py did not place,
  2,799 the original cannot reach either (its linker kept code nothing reaches) and the two programs' reach differed
  on 61 (`docs/image_diff/compiled.md`, "The listed functions the relink does not place").
- One-off checks against the image (scratch scripts, not in `tools/`): every field `plan_fields` changed holds the
  original's number or a base-relocated pointer to the intended target (94 of 94 in placed functions); every pointer a
  listed function aims at a C string reaches the same string in the relink (20,392, after the placement-end rule).

## Launches

`tools/launch_probe.py` starts the executable from `C:\fnv-toolchain\link` with your game folder as the working
directory (the game finds `Data\` and its DLLs there; nothing is copied) and `SteamAppId=22380`, under a minimal
debugger, and records the first unhandled exception with registers and the call chain read off the stack, each address
named from the link map and, where known, the original address it stands for. Steam was running for every launch.
Launches 1-11 are milestone 1's; 12 on are milestone 2's; 42 on are its second part's (plays: no debugger, a game, a
save), where the probe also runs the game with no debugger and drives it (below the table). 74-93 measure the link
rules of the static checks. 106 boots the relink of the inventory on the redone Ghidra analysis
(`docs/ghidra_reanalysis.md`, "The switch, measured"). 107 and 108 boot milestone 3's stage 3a (step 5), 109 and 110
its stage 3b1 (step 6), 111 and 112 its stage 3b2 (step 7), 113 to 117 its stage 3c1 (step 8), 118 and 119 its stage
3c2 (step 9), 120 and 121 its stage 3d (step 10), 122 and 123 its stage 3e (step 11), and 124 to 126 its stage 3f (step
12), the milestone's closing tests: the boot, the play with its save, and that save loaded.

| launch | link | outcome | cause | fix |
|---|---|---|---|---|
| 1-3 | first links | access violation at 0.04 s, executing a complete-object locator, in the C++ initialisers: `??__Eg_011c3264` constructs a `Setting`, whose constructor calls `GameSettingCollection::Instance()->vfn[1]` | the decomp writes `GameSettingCollection`'s vftable as the string literal `"\x40\x4b\x40"`, the address of its first slot: the constructor's store compiles to the original's bytes (`$SG2541` is mapped to 0x0101212c), but the program's vftable was that string, and slot 1 whatever the linker put after it | literals bound by what the original points at (step 2) |
| 4 | + literals, fields | same place, `call 0` | the original's vftable was copied with one slot: the unit's map places the 4-byte literal at 0x0101212c, and that end counted as the end of the original's item | a literal's placement ends nothing (as for short vftables); its locator slot comes too |
| 5 | + RTTI entries kept | the process exits at 0.03 s with 0xC0000417 (invalid CRT parameter) and no exception | the runtime's invalid-parameter handler terminates the process itself | `launch_probe.py` stops at INT3s in `__invoke_watson`, `__amsg_exit`, `_abort`, `___crtExitProcess` |
| 6 | same | stopped in `__invoke_watson` at 0.09 s: `_stricmp(NULL, ...)` from `Registry::AddSettingKey`, constructing the `Setting` `g_011c555c` | its name, `"bWarnOnMissingFileEntry:General"`, was copied from the image with 4 bytes, so it had no `:` and no section: tesmodel.cpp places its message literal at 0x0101d020 with the compiler's padding (96 bytes), the original packs the next string at 0x0101d07c, and the padded end cut it | a string literal's extent ends at its terminator (`tools/undefined_symbols.py`) |
| 7-8 | + string extents, placement ends | same stop | the stack shows `_stricmp(NULL, name)`: the NULL is the name of an entry already in the list, `g_011c3e54`, a `FloatSetting` the decomp declares as a 4-byte stub; the next global sat 4 bytes after it and the matched constructors wrote over each other's fields. (A check of every string pointer of the listed functions also found 3 more truncated strings, fixed by the placement-end rule) | writable variables get the original's layout |
| 9 | + original layout | access violation at 0.1 s in `NiRTTI`'s constructor (`??__Eg_011c7d74`): `this` in read-only data | the original's object there is `BSAnimGroupSequence::ms_kRTTI`, which the decomp declares const | variables the decomp declares const but the original writes get the original's layout too |
| 10 | + const variables | 0.13 s, 58 DLLs loaded: `AbstractHeap::BaseAllocate` calls slot 5 of an object's vftable, which holds the text `"s %s"` | a constructor stores its vftable by the name `DAT_010c1604`, which A1.4 aliased to the decomp's 1-slot copy of that vftable | A1.4 aliases at a short vftable get the original's bytes |
| 11 | + aliases | **every C++ initialiser runs and `WinMain` runs**: Steam (`steamclient.dll`, the overlay) and Direct3D (the NVIDIA driver) load, 106 DLLs; at 1.8 s `WinMain` starts `FalloutNVLauncher.exe` through `ShellExecuteA` and returns; an atexit destructor then closes an invalid handle (0xC0000008, raised only under a debugger) | `FUN_004da570` sends the game to its launcher when the adapter named in the settings (`sD3DDevice`) is not the one Direct3D reports | see 12-13 |
| 12 | as 11 | stopped at the comparison (`FUN_004da570+0x69`): both strings are `"NVIDIA GeForce RTX 3080"`, so the INI files were read, the `Setting` is intact and Direct3D's description arrives intact | | |
| 13 | same | `_stricmp` returns 1 for the two equal strings: the call lands on `_wcscoll` | A1.3 placed `wcscoll.obj` at 0x00ec68e4: `_stricmp` and `_wcscoll` have the same bytes but for their call targets, its search kept the first it tried, and the link binds the game's calls by address to that name | `tools/out_of_scope.py` chooses among same-bytes runtime functions by evidence: 9 changed, `_getcwd` (was `_wgetcwd`), `_printf`, `_vprintf`, `_wcsicmp` among them |
| 14 | + runtime identification | **past the hardware check**, no launcher; uncaught `std::length_error` at 3.0 s | | |
| 15-17 | same | `basic_string::append("InterfaceShared0.dds", 20)` throws in the interface atlas parser (`FUN_00a06dd0`, reading `InterfaceShared.tai`): the string it appends to has a garbage size | | |
| 18-19 | same, and the original | traced after each string call of the parser: after `find_last_of('\\')` the original has 9, the relink 0; the `npos` it reads is 0 | a unit defines a writable zero `int DAT_010173f0` where the original has the constant `basic_string::npos`; every unit's `npos` was unified onto it | read-only data keeps a definition only with the original's bytes (21) |
| 20 | + read-only data | access violation reading 0x4040 in `hkStringMap::insert` (0x00d874d0), registering Havok's classes, at 3.8 s | | |
| 21-22 | same, and the original | the first registrations agree; entry 232 of the class table (0x010d5430) is original 0x011bba5c, an `hkClass`, and in the relink "type descriptor 0x011bba44 + 0x18" | the decomp's descriptor there has another, longer class name, so the object after it fell inside it | a pointer binds inside an item only as far as the item's bytes are the original's (139) |
| 23 | + item extents | uncaught `std::__non_rtti_object` ("no RTTI data") from `dynamic_cast` in `FUN_004603b0` at 5.0 s | | |
| 24-26 | same | the access violation it converts: `FindMITargetTypeInstance` reads a NULL base class descriptor walking `BGSTextureSet`'s hierarchy, whose `TESObject` entry points to `AED0Model`'s hierarchy (1 base) | RTTI records placed by following the original's pointers from a vftable a unit names under another class | RTTI records own an address only with the original's bytes (1,467) |
| 27 | + RTTI records | null write in `CopyFrom` (0x00ae7990) on a sound thread at 3.9 s, called by the audio manager (`FUN_00adbb30`) with no message slot | the pool is empty and may not grow: in the original it holds 256 messages before its first use. The audio manager is the function-local static `sInstance` of `FUN_00ad9060`, in the relink a 1-byte static at an odd address whose constructor overwrote its guard | static variables get the original's layout too (486) |
| 28 | same | main thread traced: `FUN_00866ff0` (WinMain, about 50 lines before the main loop) at 2.45 s; the crash comes first | | |
| 29 | + statics | no sound crash; the main thread loads your data files (`TESDataHandler::LoadDataFiles`) and faults at 3.5 s in `CopyVariableList` (0x005ac020), called from `TESQuest::InitItem`: the script's variable list pointer is 0x32e3d | | see 30-33 |
| 30-31 | same, and the original | aligned by order, the 165th `CopyVariableList` gets Script 0x28050f60 in the original and 0x00032df1, a raw form ID, in the relink | | |
| 32-33 | same, and the original (with a write watchpoint armed in the run) | the quest is loaded twice (an override). `TESScriptableForm::InitItem` resolves the ID only while its flag (+8) is 0, then sets it. In the original the reload clears the flag: `ConstructObject` → `TESQuest::ClearData` → `ClearFormData` → `FormComponentArray::InitializeFromForm` collects the form's components by `dynamic_cast` and resets each. In the relink `dynamic_cast<TESScriptableForm*>(quest)` returns NULL | the relink's `TESQuest` hierarchy is the decomp's (class `FUN_0060c4b0`, `QuestBase` where the original has `TESForm`), so the cast's source type is not in it; only 44 of 2,333 placed vftables point to the original's hierarchy | open: decision below |
| 34 | same, and the original | confirmed at run time: on that quest's reload `dynamic_cast<TESScriptableForm*>` in `InitializeFromForm` returns the component in the original (then `FUN_0048cc80` writes 0, `InitItem` resolves again) and NULL in the relink (no reset; the crash follows) | | diagnostic run; option A decided |
| 35 | + the original's RTTI hierarchies (option A) | the quest stop is gone; an access violation in `GetSkillAttributeAndBase` (0x00643bf0) at 3.7 s, reading 0x55413f32 ("2?AU", descriptor text) during the NPCs' `InitItem` | `?DAT_0119b17c`, a name no object defines, is the original's type descriptor of `Sun` with the table of skill settings right after it; A1.4 aliased it to the object's descriptor of another name, followed by unrelated data | aliases at an address whose owner became the original's copy get it too (361) |
| 36 | + those aliases | **data loading passes and the main loop runs** (its per-frame function from 4.36 s); no exception in 150 s; 141 DLLs, the last Windows' MPEG audio decoders (the title music) | | |
| 37 | same | `InitStartMenu` (0x007cb7d0, loads `start_menu.xml`) returns true at 4.3 s; a screenshot shows the title artwork, as a corner of the screen (the probe was not DPI-aware) | | screenshots DPI-aware |
| 38-39 | same | **frames are rendered**: Obsidian's logo at 30 s, "PLEASE STAND BY" at 35 s; later shots show the desktop: a fullscreen game minimises when it loses the focus | | `--windowed` |
| 40 | same, in a window (`bFull Screen=0` for the run, your file put back) | **the main menu**: at 70 s the window shows the title screen with Continue, New, Load, Settings, Credits, Downloadable Content and Quit, on your installed data | | milestone 2 |
| 41 | same, in a window | the evidence, by code and picture: `InitStartMenu` (0x007cb7d0, reads `start_menu.xml`) called at 4.26 s from `FUN_007053f0`, returns true at 4.31 s; the main loop's per-frame function (0x0086e650) first at 4.37 s; the start menu's per-frame `Update` (its vftable slot 11, 0x007cf9a0) first at 4.58 s, called by the interface's per-frame update (`UpdateInterface`) on every frame after (4.61, 4.63, 4.64 s ...); the window at 72 s shows the menu, its background cross-fading between two images. No exception in 80 s | | |
| 42 | same, **no debugger** (`--no-debugger --windowed`), saves redirected | **the main menu without a debugger**: Obsidian's logo at 30 s, "PLEASE STAND BY" at 45 s, the title screen at 60 s; alive at 75 s, its window of class and title `Fallout: New Vegas`, 3840x2139, in front. Nothing differs from the probed runs | | milestone 2 part 2, step 0 |
| 43 | same, no debugger, `--play tools/play/input_check.txt`, one save placed in the run's folder | **input reaches the game**: the console opens on `~` (scan code 0x29) and shows the typed text; three Downs and Enter open Load from the untouched menu. The Load menu lists the placed save and nothing else, so the redirect governs the game's saves. (The save placed was `Autosave - 4.fos`, 10.7 MB, a copy of one of your saves taken from the verified copy in `owner_saves`; listed, never loaded; it stays in that run's folder under `C:\fnv-toolchain\link\saves`, and your Saves folder was not touched) | | |
| 44 | same, no debugger, `tools/play/coc_probe.txt`, and the original the same way | `coc Goodsprings` from the main menu: the console takes the command and closes, and the relink stays at the menu; the original loads Goodsprings (and shows the Tribal Pack's "items added" box) | | see 45-47 |
| 45-46 | same, under the debugger, both images | both run the same path: the console's handler (0x005bd5e0), `CenterOnCell` (0x0093db60), no interior of that name (0x00461ae0 returns 0), then the worldspace lookup (0x00461cf0): a world in the original, 0 in the relink; the record-type constants it compares (`GRUP`, `WRLD`, `CELL`) are equal | | |
| 47 | same, both images, traces inside 0x00461cf0 | the relink reads the same records (the same `WRLD` form IDs, the same `EDID` comparisons), but `dynamic_cast<TESWorldSpace*>(LookupFormByID(id))` (+0x2d2) returns NULL for every world, the original the world | the function names `??_R0?AUTESWorldSpace@@@8`, its unit's `struct` spelling of the original's descriptor 0x01183fd0; option A gives the hierarchies the original's copy (`.?AVTESWorldSpace@@`), so the cast's target matches neither by address nor by name | references name the descriptor at their address (`redirect_descriptors`) |
| 48 | + descriptors at their address | the world is found; then the window stops answering (black, no frames) | | see 49-54 |
| 49 | same, no debugger, `--sample` | three samples agree: the main thread sleeps in `NavMeshObstacleManager::ForceUpdate` (0x006c39c0, named by its own profiling string) until its two task arrays are the same size | | |
| 50-53 | same, both images, traces and watchpoints | both queue the same 8 navmesh obstacle tasks; in the original 8 job threads run `ObstacleTaskData::Process` within 10 ms (thread procedure `FUN_00b023f0`, `JobThread::FUN_00b02460`) and file them; in the relink none does | | |
| 54 | same, both images | in both, the 6 job threads and `QueueItem` (0x00b02130) use one manager, but in the relink its semaphore handle is another one at every `QueueItem` (0xfdc, 0xee0, 0x1004 ...) while the threads wait on 0xb4c | the manager is `s_TaskletManager`, the static of the inline `GetTaskletManager`, an external COMDAT variable the layout rule skipped: 0x44 bytes declared where the original's has 0x878, and other functions' statics after it | external COMDAT variables get the original's layout (37) |
| 55-57 | + those variables | no hang: 2 s after `coc` a call to address 0 from `hkpCachingShapePhantomEx::DispatchCollisionAgents` (0x00d4c920), slot 4 of a collision agent's vftable | the vftable at 0x010ce838 is `static void* g_vtblAgent[4]` in its unit: 4 slots of the original's 14, and the copy ended there | vftables under other names (5) |
| 58 | + those vftables | **in Goodsprings without a debugger**: the exterior, with the Tribal Pack's box, as in the original | | |
| 59-61 | same, `goodsprings_save.txt` | the boxes (4 packs, 4 DLCs, later Gun Runners' Arsenal's) are modal: Down highlights the OK, Enter takes it (launch 60); the game puts off a save until they are gone | | play script |
| 62 | same, no debugger | an access violation about 21 s into the walk (exit code 0xC0000005) | | not seen again in launches 65-73, 77-83 and 87-93 (Hazards) |
| 63-64 | same, under the debugger (64 with `--no-debug-heap`) | the walk passes and **the save is written** (1.59 MB, in the run's folder); after `qqq` the exit executes data (0x0112cb24) called from the destructor `FUN_00cabf50` | its `call [0x010c4660]` (slot 37 of a vftable of 49) is bound as vftable + 0x94; the copy ended at 0x010c4660, a slot the original's own code points at, and the next island followed | a vftable run is one item: no slot the original's code points at cuts a copy any more (link.py's log: 244 of its boundaries; the image: 16 interior slots, `docs/image_diff/compiled.md`) |
| 65 | as 62, no debugger | the walk passes and the save is written without a debugger; the same exit stop (0x4000001F) | | |
| 66 | + whole vftable runs | **no debugger, from end to end**: new game, the boxes, 60 s of walking, `save fnvrelink01` (1,599,227 bytes, in the run's folder; your Saves folder's digest unchanged), `qqq`, exit code 0 | | |
| 67-68 | same, `load_save.txt`, that save placed in the run's folder | **the save loads after a relaunch, through the Load menu**: "#0001 fnvrelink01", its details as the relink wrote them (level 1, Drifter, 3 min 3 s, its screenshot), "Load this game?" Yes (67 waited there), the saved view, 30 s of walking, exit code 0 | | milestone 2 part 2 |
| 72-73 | as 66, the debugger attached at 60 s (`--attach 60`) | the whole sequence again, twice (saves of 1,597,574 and 1,598,562 bytes); `qqq` reaches the runtime's exit (`___crtExitProcess`); no crash | | the hunt for 62, bounded at two runs |
| 74 | + rule 1 (TLS) | W6's Goodsprings play (`coc`, the boxes, a save, no walking), no debugger: save 1,544,852 bytes; placed references recorded as changed: 0 added against both of the original's saves (before: 2,072, 2,070 of them with change flag 0x1 alone); type 0 has 200 records against the original's 205 and 203 | | |
| 75 | same | W6's round trip of your `autosave.fos` (loaded through the Load menu, saved at once), no debugger: every change-form type record for record the original's, 3,893 = 3,893, form ID array 7,545 = 7,545 (before: 4,283, 390 added, 7,935) | | rule 1 accepted |
| 76 | + rule 2 (vftables) | `goodsprings_save.txt`, the debugger attached at 60 s, trace points at FUN_00d2eae0+0x3 and +0x9 reading `[esi]`: 59 destructions on 2 threads from the load to the quit, every one stores the 14-slot copy (0x0105e548); the save (1,549,882 bytes), `qqq` to `___crtExitProcess` | | rule 2 accepted |
| 77-83 | same | milestone 2's sequence (77: new game, 60 s walk, save; 78: relaunch, the Load menu, 30 s) and five walks (79-83), no debugger: all exit code 0, every save written | | |
| 84 | + rule 3 (descriptors) | W6's Goodsprings play, no debugger: `coc`, the boxes, the save (1,546,679 bytes), the script's end | | |
| 85 | + rule 4 (islands) | `InitStartMenu`, the debugger from the start, the NVAPI table read: 341 entries bound to NVIDIA's functions, 19 at the stub, the zero pair, as in the original at the same moment (before: the first pair only) | | rule 4 accepted |
| 86 | same | W6's Goodsprings play: the late Gun Runners' Arsenal box was still up when the script typed `save`, so the game refused the save (W6 saw this once for each image); it ran on normally to the time limit | script timing, not the build | the final sequence's script (`goodsprings_save.txt`, a new game) left as it is: every save of 87-93 was written |
| 87-93 | + rules 5-7 | the final sequence: 87 new game, walk, save (1,551,364 bytes); 88 relaunch, load; 89-93 five walks with their saves; no debugger: all exit code 0 | | |
| 94 | your plain image (`_oep`), W6's p1 (`runtime.py run --mode p1`: the debugger from the start, a dump at the first instruction of `InitStartMenu`) | `InitStartMenu` at 3.39 s, the dump taken | | the final acceptance's W6 |
| 95 | + rules 1-7 (`snapshot_rules`), the same | `InitStartMenu` at 3.42 s, the dump taken; against 94 and W6's four earlier runs of your image: no stop, the 9 import slots, 19 notes (`docs/rebuild.md`, section 5) | | |
| 96-98 | snap_rule2 (before rule 3), + rules 1-7, your plain image (`_oep`): the idle comparison (the manager's: settlers in Goodsprings at fixed views, a save and its load, pictures under `C:\fnv-toolchain\link\shots`) | the same in all three: after `player.moveto` the game closed the console itself, the script's closing key opened it again, and every later command went in as game keys; no store, saloon or save | the play script | no closing key after a command that loads a cell |
| 99 | snap_rule2, run from its own folder | the window is DPI-virtualised (Windows keeps a HIGHDPIAWARE compatibility entry for the link folder's exe path and the original's, not for another folder): the shots are a quarter of the view or black | where the exe ran | snapshots run from the link folder's path, the final relink put back after (SHA-256 checked) |
| 100-102 | + rules 1-7, your plain image, snap_rule2 from the link folder | the store and the saloon at four headings each, a save in the saloon and its load: Chet upright behind the counter in all three (at the register in 101 and 102, in the back doorway in 100); the saloon's coc marker is in a back hallway, with no settler in its views | | |
| 103-105 | snap_rule2 from the link folder, + rules 1-7, your plain image; `tools/play/goodsprings_idles.txt` (cameras aimed by the master file's editor positions) | Chet upright behind the register in 103 and 104 (away from it in 105); the bar camera stood against a wall in all three; the south-east view shows Sunny Smiles and Cheyenne at the same spot and in the same pose in all three. **Inconclusive: a walk does not reach the paths the lone casts affect** (the casts are proven from the bytes and bound right by rule 3's counts) | | the last set (the manager's bound). The mouse was moved during 105: its views are the scripted ones; its console shows one line no step typed and its save is 240 KB larger. Each run ended at the probe's time limit (the console stays open after `load`, so the closing `qqq` went in as game keys); your files as they were after every run |
| 106 | + the v2 inventory (three islands re-cut into six thunks; `C:\fnv-toolchain\image_diff\snapshot_v2`), no debugger, `--windowed --seconds 120`, with `--shot 90` added for one picture (kept under `C:\fnv-toolchain\link\shots`, outside the repository) | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions; your files as they were | | the switch's one boot |
| 107 | + milestone 3 stage 3a (`/OPT:NOREF /OPT:NOICF`, the kept set by original address, binding rules 1-7; `C:\fnv-toolchain\image_diff\snapshot_3a`), linked into the link folder after its checkpoint was reproduced (38013e85...), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | stage 3a's boot |
| 108 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt` | the menu at 64 s, Goodsprings at 93 s, the DLC boxes, the walk, the save at 187 s (1,549,801 bytes), the game's own exit, code 0, at 193 s; 0 exceptions; your files as they were | | stage 3a's play |
| 109 | + milestone 3 stage 3b1 (the game's code keyed by original address at original + K, the 14 placeholders; `C:\fnv-toolchain\image_diff\snapshot_3b1`), linked into the link folder after its checkpoint was reproduced (97d47c46...), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | stage 3b1's boot |
| 110 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt` | the menu at 64 s, Goodsprings at 94 s, the DLC boxes, the walk, the save at 186 s (1,548,638 bytes), the game's own exit, code 0, at 192 s; 0 exceptions, no game program started; your files as they were | | stage 3b1's play |
| 111 | + milestone 3 stage 3b2 (the runtime's members keyed at their original addresses, the import table generated, K = 0, no placeholders, the runtime's initialisers in their original slots, the wide-stderr filebuf and `wcerr` at one storage; `C:\fnv-toolchain\image_diff\snapshot_3b2`), linked into the link folder after its checkpoint was reproduced (bd358f91...), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | stage 3b2's boot |
| 112 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt` | the menu at 64 s, Goodsprings at 94 s, the DLC boxes, the walk, the save at 186 s (1,544,113 bytes), the game's own exit, code 0, at 192 s; 0 exceptions, no game program started; your files as they were | | stage 3b2's play |
| 113 | + milestone 3 stage 3c1's midpoint (`link_m3c1b/2`: the first session's link 7 with the extent rule, rule 2's slot -1 and rule 6's writable pieces; the read-only data keyed by original address but not yet at it), linked into the link folder after its checkpoint was reproduced (8ee2b456..., five fields zeroed), no debugger, `--windowed --seconds 120 --shot 90` | **failed**: the window at 1.03 s, `RendererInfo.txt` written, then the process exited with 0xc0000005 (an access violation) at 1.98 s, before the main menu; no exception record (no debugger); your files as they were. The cause, found statically: three packed SSE instructions in `hkRotation::set` (`movaps` at 0x00cb2da9 and 0x00cb2dd6, `xorps` at 0x00cb2dea) read constants at 0x010c8770 and 0x010c8780, 16-aligned in the original and 8 off in the relink. Their island (0x010c8738) was keyed with alignment 8 while G stood 172 bytes off its address and the holes shifted what followed them. The fix: every hole held, every piece at its original address, and the alignment gate (step 8) | | stage 3c1's midpoint boot |
| 114 | + stage 3c1a's end (`link_m3c1b/10`: every hole held, every keyed piece at its original address, the alignment gate), linked into the link folder after its checkpoint was reproduced (b4935dfb...), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | stage 3c1a's boot |
| 115 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt` | the menu at 64 s, Goodsprings at 93 s, the DLC boxes, the walk, the save at 187 s (1,544,220 bytes), the game's own exit, code 0, at 192 s; 0 exceptions, no game program started; your files as they were | | stage 3c1a's play |
| 116 | + stage 3c1b (`link_m3c1b/19`: `undname.obj` a data-only member found by its bytes; `C:\fnv-toolchain\image_diff\snapshot_3c1`), linked into the link folder after its checkpoint was reproduced (8dc71410...), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | stage 3c1's boot |
| 117 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt` | the menu at 64 s, Goodsprings at 93 s, the DLC boxes, the walk, the save at 187 s (1,551,497 bytes), the game's own exit, code 0, at 192 s; 0 exceptions, no game program started; your files as they were | | stage 3c1's play |
| 118 | + stage 3c2 (`link_m3c2/s1`: the import table's hints from your import libraries, the DLLs' export name tables and your image's record; `CONST` as the original's 31 writable bytes; `C:\fnv-toolchain\image_diff\snapshot_3c2`), linked into the link folder after its checkpoint was reproduced (b7b55a83...), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | stage 3c2's boot |
| 119 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt` | the menu at 64 s, Goodsprings at 93 s, the DLC boxes, the walk, the save at 186 s (1,554,760 bytes), the game's own exit, code 0, at 192 s; 0 exceptions, no game program started; your files as they were | | stage 3c2's play |
| 120 | + stage 3d (`link_m3d/s2`: the writable data keyed by original address, `.data` at the original's size, `.tls` and `CONST` at their addresses, the runtime's state at one storage, one literal copy per address; `C:\fnv-toolchain\image_diff\snapshot_3d`), linked into the link folder after its checkpoint was reproduced (268391f6...), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | stage 3d's boot |
| 121 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt` | the menu at 64 s, Goodsprings at 94 s, the DLC boxes, the walk, the save at 186 s (1,553,514 bytes), the game's own exit, code 0, at 192 s; 0 exceptions, no game program started; your files as they were | | stage 3d's play |
| 122 | + stage 3e (`link_m3e/s1`: the PE header at 0x120 by a stub of computed length, `.rsrc` in the resource updater's layout and equal raw, the updater's slack and the CheckSum after the link; `C:\fnv-toolchain\image_diff\snapshot_3e`), linked into the link folder after its checkpoint was reproduced (23c1fa3b...), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | stage 3e's boot |
| 123 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt` | the menu at 64 s, Goodsprings at 93 s, the DLC boxes, the walk, the save at 187 s (1,553,362 bytes), the game's own exit, code 0, at 192 s; 0 exceptions, no game program started; your files as they were | | stage 3e's play |
| 124 | + stage 3f (`link_m3f/s1`: stage 3e's code and layout, no byte changed; `link.py` records and prints the whole-image checkpoint; `C:\fnv-toolchain\image_diff\snapshot_3f`), linked into the link folder after both checkpoints were reproduced (8dcc6278..., equal to your image's; 23c1fa3b... by five fields), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | stage 3f's boot |
| 125 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt` | the menu at 64 s, Goodsprings at 94 s, the DLC boxes, the walk, the save at 186 s (1,555,958 bytes), the game's own exit, code 0, at 192 s; 0 exceptions, no game program started; your files as they were | | stage 3f's play |
| 126 | same, no debugger, `--windowed --seconds 330 --play tools/play/load_save.txt`, with 125's save placed in the run's folder (`--place-save`) | **the save loads after a relaunch, through the Load menu**: the Load menu at 68 s; "#0001 fnvrelink01" (level 1, Drifter, 3 min 2 s) and "Load this game?" at 72 s; loaded at 102 s into 125's saved view; five play pictures to 142 s; the game's own exit, code 0, at 145 s; 0 exceptions, no game program started; the placed save unchanged; your files as they were | | milestone 3's closing load |
| 127 | the kit re-trial (`docs/kit_trial_2026-11-05.md`): the relink made from a fresh clone and root (`C:\fnv-kit-trial2`) by following `docs/rebuild.md` from scratch after milestone 3, both checkpoints the project's (8dcc6278..., equal to your image's; 23c1fa3b... by five fields), run from the trial's own link folder with the probe's default save folder (the root on the Documents drive), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: alive at the time limit (120 s), its window behind a Windows Firewall prompt that step 6's Java had raised (the picture at 90 s: the title art in one quarter, the rest black); 0 exceptions, no game program started; your files as they were | | the kit re-trial's boot |
| 128 | same, no debugger, `--windowed --seconds 330 --play tools/play/goodsprings_save.txt`; a first run stopped at the script's first key (Windows refused the game the foreground while the firewall prompt stood: no save, your files as they were), the second after the owner dismissed the prompt | the menu at 64 s, Goodsprings at 94 s, the DLC boxes, the walk, the save at 187 s (1,548,648 bytes), the game's own exit, code 0, at 193 s; 0 exceptions, no game program started; your files as they were (one read of an owner save differed once in the listing after the run, equal on the re-listing and three reads after: Hazards, the fifth flip) | | the kit re-trial's play |
| 129 | same, no debugger, `--windowed --seconds 330 --play tools/play/load_save.txt`, with 128's save placed in the run's folder (`--place-save`) | **the save loads after a relaunch, through the Load menu**: the Load menu at 69 s, "Load this game?" at 72 s, loaded at 102 s, five play pictures to 142 s, the game's own exit, code 0, at 145 s; its window in front from the first second; 0 exceptions; the placed save unchanged; your files as they were | | the kit re-trial's load |
| 130 | A3's change 1, the first modified build (`patches/a3/`, link.py's four modified-build rules; `docs/a3_modified_build.md`), linked into the link folder after its checkpoint was reproduced (445dc114..., not your image's, by design), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | the modified build's boot |
| 131 | same, no debugger, `--windowed --seconds 330 --play tools/play/a3_radiation.txt --shot 137` | the menu at 64 s, Goodsprings at 93 s, the DLC boxes, the first walk, `player.modav radiationrads 250` at about 127 s (the console echoed "Perk Rank >> 0", unexplained, to compare on the plain relink); the game's modal radiation tutorial box stood in front of the HUD in every picture (133 to 139 s), so the message is not pictured; the save at 202.5 s (1,542,368 bytes), the game's own exit, code 0, at 208.6 s; 0 exceptions; your files as they were | | the modified build's play |
| 132 | same, no debugger, `--windowed --seconds 330 --play tools/play/load_save.txt`, 131's save placed | the Load menu at 68 s, "#0001 fnva3c1" (level 1, Drifter, 3 min 19 s) and "Load this game?" at 71 s, loaded at 102 s into 131's view, play pictures to 141 s (the RAD indicator shows), the game's own exit, code 0, at 144.9 s; 0 exceptions; the placed save unchanged; your files as they were | | the modified build's load |
| 133 | same, `--windowed --seconds 330 --play tools/play/a3_radiation.txt` (the script now takes the tutorial box) `--attach 120 --trace 0x007052f0 --hits 16 --shot 137` | the debugger attached at 120.1 s; **the added call fires**: 3 records at 129.7 s, `QueueUIMessage` called from `OnActorValueStageChange+0x185` with "fnv-spellcraft A3 change 1: the modified build is running" and the very-happy icon, then the original's two ("Your radiation level has increased", "You are now sick with Minor Rad Poison."); **the message on the HUD** in the picture at 178 s (the queue held the packs' "items added" messages until then); the save at 204.3 s (1,562,381 bytes); the game's own exit reached `___crtExitProcess` at 210.4 s (no exit code under a debugger, as launches 72 and 73); your files as they were | | the change proved |
| 134 | A3's change 1 under append and hold (`--placement append`, link.py at 55efa21; `docs/a3_linker_pass2.md`), linked into the link folder after its checkpoint was reproduced (b72b534c..., a3c1h2's; not your image's, by design), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | append and hold's boot |
| 135 | same, `--windowed --seconds 330 --play tools/play/a3_radiation.txt --attach 120 --trace 0x007052f0 --hits 16 --shot 137 --shot 178` | the debugger attached at 120.1 s; **the call fires from the new copy**: 3 records at 129.85 s, `QueueUIMessage` called from `OnActorValueStageChange...$fnvnew+0x185` (return address 0x00fde715, past 0x00fde590) with "fnv-spellcraft A3 change 1: the modified build is running" (its literal at 0x0118204c, `.idata$~`) and the very-happy icon, then the original's two from `+0x1d3` and `+0x26f` ("Your radiation level has increased", "You are now sick with Minor Rad Poison."), the caller under them the actor-value code (`FUN_005accb0+0x11b0`), no frame of the hold (a jmp pushes nothing); **the message on the HUD** in the picture at 179 s (the queue showed "4 Weapon Repair Kit(s) added" at 167 s and a radio signal at 178 s); the save at 204.9 s (1,558,796 bytes); the game's own exit reached `___crtExitProcess` at 211.05 s (no exit code under a debugger, as 133); 2 "exceptions" = the attach and its loader breakpoint; your files as they were | | append and hold proved: every original piece at its address, the stub routes the call |
| 136 | same, no debugger, `--windowed --seconds 330 --play tools/play/load_save.txt`, 135's save placed | the Load menu at 68 s, "#0001 fnva3c1" (level 1, Drifter, 3 min 21 s) and "Load this game?" at 71 s, loaded at 102 s into 135's view (the RAD indicator shows), play pictures to 142 s, the game's own exit, code 0, at 145.1 s; 0 exceptions; the placed save unchanged; your files as they were | | append and hold's load |
| 137 | A3's synthetic build 1b under append and hold (change 1 plus `patches/a3/0002` and `0003`: `SaveCompiledFileList` with EH pieces of its own, and `DAT_010718b0` 265.0 to 266.0; link.py at 53b5859, rules a and b, 5709549 giving the same build; `docs/a3_linker_pass2.md`, Part B), linked into the link folder after its checkpoint was reproduced (58f61d23..., a3_1b2's; not your image's, by design), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | rules a and b's boot |
| 138 | same, `--windowed --seconds 330 --play tools/play/a3_radiation.txt --attach 120 --trace 0x007052f0 --hits 24 --dump ?DAT_010718b0@@3NB:8 --shot 179 --shot 207` | the debugger attached at 120.02 s; **both calls fire from their new copies**: records #1 to #3 at 129.63 s as in 135 (change 1's message from `OnActorValueStageChange...$fnvnew+0x185`, return address 0x00fde715, then the original's two from `+0x1d3` and `+0x26f`); **record #4 at 202.57 s, in the save, `QueueUIMessage` called from `SaveCompiledFileList...$fnvnew+0x56`** (return address 0x00fde8c6, past 0x00fde870) with "fnv-spellcraft A3 change 1b: a function with EH pieces runs from its new copy" (its literal at 0x01182088, `.idata$~`) and the very-happy icon; on its stack the new copy's EH handler stub 0x00fde978 (the frame's registration, so the new FuncInfo at 0x01182124) and `SaveGame`'s return address 0x0084791a (through the hold, no frame of it); **the dump of `?DAT_010718b0@@3NB` at 0x010718b0 reads `00 00 00 00 00 a0 70 40` = 266.0** at all four records and at the exit (your image: 265.0); **the 1b message on the HUD** in the picture at 207 s; the save at 204.21 s (1,554,333 bytes); the game's own exit reached `___crtExitProcess` at 210.26 s (no exit code under a debugger, as 135); 2 "exceptions" = the attach and its loader breakpoint; your files as they were | | rules a and b proved: a function with EH pieces runs from its new copy, a changed data item reads its new value at its address |
| 139 | same, no debugger, `--windowed --seconds 330 --play tools/play/load_save.txt`, 138's save placed | the Load menu at 68 s, "#0001 fnva3c1" (level 1, Drifter, 3 min 21 s) and "Load this game?" at 71 s, loaded at 102 s into 138's view, play pictures to 141 s, the game's own exit, code 0, at 144.82 s; 0 exceptions; the placed save unchanged; your files as they were | | rules a and b's load |
| 140 | A3's synthetic build 1c under append and hold with the new image sections (change 1 and 1b plus `patches/a3/0004..0007`: a function with try blocks and a new writable counter, SaveGame with a new literal and its own renumbered ones, two strings of another size, a writable item; link.py 8dbedb76 (6eaf56f), `--appended-section auto` put all 4,467 bytes of appended code in `.fnvx` after CONST and the counter in `.fnvd`; `docs/a3_linker_pass3.md`), linked into the link folder after its checkpoint was reproduced (ff6c5873..., c1b's; not your image's, by design), no debugger, `--windowed --seconds 120 --shot 90` | **the main menu**: the picture at 90 s shows Continue, New, Load, Settings, Credits, Downloadable Content and Quit; alive at the time limit, its window in front, 0 exceptions, no game program started; your files as they were | | the new sections boot |
| 141 | same, `--windowed --seconds 330 --play tools/play/a3_radiation.txt --attach 120 --trace 0x007052f0 --trace 0x0084dff0 --trace 0x00abca90 --hits 32 --dump ?g_fnvA3Change1cVec3Inserts@@3HA:4 --dump _fnv_data_011a0800+0x1c:4 --dump _kStr_Speaker:64 --dump ?fnvfill_0107de34@@:8 --shot 179 --shot 205 --shot 208` | the debugger attached at 120.05 s; **every call from its copy in `.fnvx`**: #1 to #3 at 129.64 s, QueueUIMessage from `OnActorValueStageChange...$fnvnew` (+0x185, return address 0x01274185, change 1's message; then the original's two, from +0x1d3 and +0x26f); #4 at 202.13 s from SaveGame's copy (+0x50, 0x01274460) with "fnv-spellcraft A3 change 1c: SaveGame runs from its new copy" (rule 1's new piece); #5 and #7, the history logger 0x0084dff0 from SaveGame's copy (0x012744c4, 0x0127483b) with "***Saving game: %s (%s)" and "---Finished saving game: %s", the unit's literals bound by their bytes; #6 from `SaveCompiledFileList...$fnvnew+0x56` (0x01274336), 1b's message; **at all seven records** the `.fnvd` counter 0x00100097 (151 calls of 0x00abca90's copy, through its hold, before the attach), 05 at 0x011a081c (your image: 04), kStr_Speaker's 64 bytes at its new place 0x01182088, zeros at its old 0x0107de34; the hold of 0x00abca90 no hit after the attach; **change 1's message on the HUD** at 179 s; the save at about 204 s (1,550,451 bytes, bdd80546...); the game's own exit reached `___crtExitProcess` at 209.83 s (no exit code under a debugger); 2 "exceptions" = the attach and its loader breakpoint; your files as they were | | the new sections proved: appended code runs from `.fnvx`, new writable data in `.fnvd`; rules 1, 3, a with try blocks and b on a writable item |
| 142 | same, no debugger, `--windowed --seconds 330 --play tools/play/load_save.txt`, 141's save placed | the Load menu at 68 s, "#0001 fnva3c1" (level 1, Drifter, 3 min 20 s) and "Load this game?" at 71 s, loaded on the first Enter (141's world in the 101 s picture), play pictures to 141 s; then **exit code 0xC0000005 (access violation) at 143.95 s, 0.16 s after the console's `qqq` Enter** (143.79 s); 0 exceptions recorded (no debugger, and the probe's error mode leaves no WER record); the placed save unchanged; your files as they were | not located (`docs/a3_linker_pass3.md`, "Open finding") | |
| 143 | same (142's retry) | the same load (the first Enter; the world at 102 s) and play; **exit code 0xC0000005 at 144.10 s, 0.17 s after the Enter** (143.93 s): reproduced, back to back; the placed save unchanged; your files as they were | as 142 | |
| 144 | same, the debugger attached at 120 s, `--trace 0x00abca90 --hits 32` and 141's four dumps | the debugger attached at 120.01 s; **the load took on the script's second Enter** (the 101 s picture still shows "Load this game?"; the world at 108 s); `qqq` Enter at 143.94 s; **no exception on any thread**; the game's own exit reached `___crtExitProcess` at 144.81 s, 0.87 s after the Enter, where the probe stops every runtime exit; at the stop the counter 0x001000de (222 calls, all before the attach), 05 at 0x011a081c, kStr_Speaker at its new place, zeros at its old; the placed save unchanged; your files as they were | not separable: the debugger and the late load | |
| 145 | the plain relink (21bb127e..., checkpoint 8dcc6278...), 142's command, 141's save placed, no debugger | the load took on the script's second Enter (the prompt still in the 102 s picture; the world at 108 s); `qqq` Enter at 143.97 s; **exit code 0 at 144.91 s, 0.94 s after the Enter**; the placed save unchanged; your files as they were | | the plain control: 141's save is not the trigger (one run, a late load); the undebugged teardown takes 0.94 s |
| 146 | B1, half of 1c (1b's objects with 1c's `blk_00aa0000_od_ob1_variant.obj`: edit (a) and the counter; `.fnvx` 3,214 bytes and `.fnvd`; a7259060... / d8054815..., linked twice), 142's command, 141's save placed | the load on the first Enter (the world at 101 s); `qqq` Enter at 144.14 s; **exit code 0 at 145.09 s, 0.95 s after the Enter**; the placed save unchanged; your files as they were | | one half clean, once |
| 147 | B2, the other half (1b's objects with 1c's `bgssaveloadgame`, `bgschangeflags` and `roulettemenu` objects: edits (b) to (d), 2,280 bytes in `.text`'s slack, no new section; c721b0bb... / 210f2dc8..., linked twice), 142's command, 141's save placed | the load on the first Enter (the world at 102 s); `qqq` Enter at 144.29 s; **exit code 0 at 145.22 s, 0.93 s after the Enter**; the placed save unchanged; your files as they were | | the other half clean, once |
| 148 | not run: set aside for a second run of a crashing half; neither half crashed | | | |
| 149 | 1c again (c1 reinstalled by its hashes, both checkpoints read back), 142's command, 141's save placed | the load on the first Enter (the world at 102 s); `qqq` Enter at 144.02 s; **exit code 0 at 144.98 s, 0.96 s after the Enter**; the placed save unchanged; your files as they were | | 1c: 2 crashes in 3 runs |
| 150 | same | the load on the first Enter (the world at 102 s); `qqq` Enter at 144.16 s; **exit code 0 at 145.06 s, 0.90 s after the Enter**; the placed save unchanged; your files as they were | the crash is intermittent: 2 of 4 for 1c, both in the first two loads after the save was written | the faulting address needs an undebugged crash with WER logging on (option 0, the owner's word) |
| 151 | A3's synthetic build 1c (c1 reinstalled by its hashes, checkpoints ff6c5873.../fb6178d3... read back), the crash hunt with Windows Error Reporting's logging on (the owner's consent of 2026-11-08): `--no-debugger --windowed --seconds 330 --play tools/play/load_save.txt` with 141's save placed, `--wer` (probe 425e43e: error mode 0x8001 instead of 0x8003) | loaded on the first Enter (141's world at 102 s); `qqq` Enter at 143.96 s; **exit code 0** at 144.92 s, 0.96 s after it; no event 1000 or 1001 for the game; no WerFault.exe; the placed save unchanged; your files as they were | | 1c clean with WER on |
| 152 to 158 | same, each run at once after the one before (12:12 to 12:32), nothing else on the machine | each loaded on the first Enter; **exit code 0**, 0.92 to 0.97 s after the Enter (152 0.96, 153 0.94, 154 0.97, 155 0.97, 156 0.95, 157 0.92, 158 0.94); no event; no WerFault.exe; saves unchanged; your files as they were | | eight of eight clean: no address. The count: 1c 2 of 12 undebugged loads |
| 159 | 1c, the fresh-save repeat, cycle 1: `--no-debugger --windowed --seconds 330 --play tools/play/a3_radiation.txt --saves C:/fnv-pass3/hunt_saves/cycle1 --wer` | a new game by `coc Goodsprings`, the rads, the walk; the save `fnva3c1.fos` written at 204.3 s (1,566,012 bytes, 274b10f5...); the game's own exit, **code 0**, 0.96 s after the `qqq` Enter; no event; your files as they were | | the cycle's fresh save |
| 160 | same build, at once: 142's command with cycle 1's save placed, `--wer` | loaded on the first Enter; **exit code 0**, 0.96 s; no event; the save unchanged; your files as they were | | the first load of a fresh save: clean |
| 161 | same, at once | the same; **exit code 0**, 0.99 s | | cycle 1 clean |
| 162 | as 159, cycle 2 (`--saves C:/fnv-pass3/hunt_saves/cycle2`) | the save written at 204.1 s (1,554,193 bytes, 5cc3163a...); **exit code 0**, 0.97 s; no event | | the cycle's fresh save |
| 163 | as 160, with cycle 2's save | loaded on the first Enter; **exit code 0**, 0.95 s; no event | | |
| 164 | as 161, with cycle 2's save, at once after 163 | loaded on the first Enter; `qqq` Enter at 144.03 s; **exit code 0xC0000005 at 147.85 s** (3.82 s, WER's handling included; event 1000 logged 0.61 s after the Enter); **event 1000: FalloutNV_relink.exe 1.4.0.525, faulting module libvorbis.dll 1.2.0.0 (time stamp 481a29c9), exception c0000005, offset 0x000251f8**, process 0xc2f4; event 1001 APPCRASH with the same P1 to P8, the report in ProgramData's ReportArchive (admin-only, not read); no WerFault.exe at the end; the save unchanged; your files as they were | the game's Ogg Vorbis decoder: libvorbis's `_vds_shared_init` (lib/block.c), the re-read of `ci->book_param[i]` after `vorbis_book_init_decode`, a slot read without fault four instructions earlier; our image imports nothing of libvorbis.dll; no code of ours on the path (`docs/a3_linker_pass3.md`, "Finding") | the address read; the fresh-save trigger disproved (cycle 1 clean, and cycle 2's first load clean) |
| 165 | the plain relink as it stood in the link folder (21bb127e..., never replaced), 142's command with cycle 2's save (5cc3163a...) placed, `--wer` | loaded on the first Enter; **exit code 0**, 0.94 s; no event; the save unchanged; your files as they were | | the baseline on 1c's faulting save |
| 166 to 176 | same, each run at once after the one before (13:07 to 13:39), nothing else on the machine; from 166 the conditions check and the launch in one command, the launch only when the check passes (for 167 the check was piped into `tail`, so the gate read `tail`'s status; its logged check shows every condition held) | each loaded on the first Enter; **exit code 0**, 0.92 to 0.96 s; no event; saves unchanged; your files as they were | | the plain relink 0 of 12 on 1c's faulting save (0 of 13 with 145): at 1c's rate of 3 in 16 that has about an 8 percent chance; Fisher one-sided p about 0.15. It weighs, it does not prove |
| 177 | 1d under `--appended-section always` (da7befab), `--no-debugger --windowed --seconds 120 --shot 90` | the main menu at 90 s; alive at the limit, its window in front; 0 exceptions; your files as they were | | the boot |
| 178 | same, `--windowed --seconds 330 --play tools/play/a3_pass4_1d.txt --attach 120 --trace 0x007052f0 --trace 0x0093e878 --trace '__unwindfunclet$?SaveCompiledFileList@FUN_00847590_shell@@QAEXPAX@Z$0' --hits 32` and dumps of the counters and items | played and saved `fnva3d1` (1,555,966 bytes, a3c3a7df...); the game's own exit reached `___crtExitProcess` at 245.17 s; 43 records; two first-chance C++ throws of an int at 237.33 s | | (d): 0x008c5610 fires in a game without Hardcore, its first message's type 1 from 0x008c578f, its second and its sibling 0x008c5890's 0; the karma message type 1 from 0x0094ff14; TickPlayer's interior hit every frame. (a) the catch counter 0x00200000 -> 0x00200001. (b) the copy's unwind funclet ran from the runtime's unwinder, the unwind counter 0x00300000 -> 0x00300001, the tables in `.fnvr`. (c) `s_iLastState` 05 00 00 00 1d 00 00 00 |
| 179 | same, `--no-debugger --windowed --seconds 330 --play tools/play/load_save.txt --place-save` 178's save `--wer` | loaded; **exit code 0**, 1.09 s after the `qqq` Enter; no WER event | | 1d's load, 1 of 2 |
| 180 | same | loaded; **exit code 0**, 1.01 s; no WER event | | 1d's load, 2 of 2 |
| 181 | change 1 under `always` (b9d0a96f), 177's command | the main menu at 90 s; alive at the limit; 0 exceptions | | (e): `always` on a build that fits |
| 182 | S1c (5e41403b), 177's command | the main menu at 90 s; alive at the limit; 0 exceptions | | S1's boot |
| 183 | same, `--windowed --seconds 330 --play tools/play/a3_radiation.txt --attach 120 --trace 0x007052f0 --hits 32 --dump _g_fnvScaleHits:400` | **the play stopped at 155.55 s**: the probe's foreground guard ("the game lost the front while a key was held", line 76); the game alive, no fault, no key sent elsewhere | another window took the front (an AnyDesk process started on the machine 31 s before) | retried as 184; not counted against the build |
| 184 | same | played and saved `fnva3c1` (1,558,166 bytes, 119c3056...); the game's own exit at 211.20 s | | the hit map: 143 of the 360 copies ran |
| 185 | same, 179's command with 184's save | loaded; **exit code 0**, 1.10 s; no WER event | | S1c's load, 1 of 2 |
| 186 | same | loaded; **exit code 0**, 1.08 s; no WER event | | S1c's load, 2 of 2 |
| 187 | the plain relink (21bb127e), 179's command with 184's save | loaded; **exit code 0**, 1.01 s; no WER event | | the baseline |
| original 69-71 | your plain image (`_oep`), no debugger, the same scripts | new game, walk, save (1,552,441 bytes), exit 0; its save through the Load menu, exit 0; **the relink's save, loaded by the original, shows the view the relink shows** (71) | | compared below |
| original | your plain image under the same probe (erratum to milestone 1's row, which read "still running after 12 s, no launcher, settings unchanged" as a pass) | the Steam stub never hands over: 64 DLLs, no Direct3D or steam_api, nothing of the game in 45 s. The earlier "still running after 12 s" was this, not a pass | the stub is the image's entry point | the probe runs `<image>_oep.exe`, a copy with the real entry point 0x00ecc4db in the header |
| original | `_oep` copy (runs 6-10 of the original) | adapter check at 0.5 s (returns false), atlas parser at 2.9 s, Havok registration; still running at the time limit | | |

**Compared with your original** (launches 66-71, both without a debugger, the same scripts). The same points come
in the same order and at the same times: the menu at 60 s, Goodsprings 25 s after `coc`, the same eight boxes, the
save, a clean exit. Pictures after loading are the same view (68 and 71 both load the relink's save). Where a walk
ends differs from run to run in both images (the keys are the same, frame timing and collisions are not: the
original's walk of 69 ran into a hillside). The two saves have the same header (version 48, form version 27, a
512x288 screenshot, save 1, "Drifter", level 1, Goodsprings, play time 000.03.03) and the same ten plugins in the
same order; the relink's is 1,599,227 bytes with 8,477 form IDs, the original's 1,552,441 with 5,830. That gap is
not the walks: it stays with no walking at all (7,853 against 5,813) and on a load-and-save round trip of your
`autosave.fos` (7,935 against 7,545). The relink records flag changes of placed references that the original
refuses (390 on the round trip, all REFRs of FalloutNV.esm with change flag 0x1; 2,071 in a Goodsprings save),
because of the TLS split ("Hazards", TLS; `docs/image_diff/runtime.md`). The original loads the relink's save to
the same view, so the format is the original's; the extra records are content.

**Where it stands**: the relink plays on your installed data with no debugger attached (launches 66-68; 77-83 and
87-93 after the static checks' rules): from the
main menu a new game in Goodsprings, 60 s of walking among the town's actors, a save, the game's own quit, and that
save loaded through the Load menu after a relaunch. Getting there took the C runtime's start-up, all 17,725 game
initialisers, Steam and Direct3D, the hardware check, the interface atlas, Havok's class registration, the audio
manager, the data files, the intro, and since launch 42 the worldspace lookup, the job threads, collision agents
and the exit. Each stop since launch 12 was a binding the matcher cannot see, and each fix is a rule that changed
many places at once (9 runtime functions, 21 constants, 139 pointers, 1,467 RTTI records, 486 statics, the
original's hierarchy for 2,182 classes, 361 aliases; then 14,651 descriptor references, 37 COMDAT variables, 5
vftables under other names, whole vftable runs; then the seven rules of the static checks). Launch 62's crash has
not come back in 12 debugger-free walks since (Hazards).

The probe (`tools/launch_probe.py`) names points by what they are in the original, so one command line runs both
images: `--break`/`--trace`/`--trace-ret SPEC` (a recipe or map name, or an original address, `+0x<offset>`),
`--dump SPEC[:N]` and `--dump @esp+0x154:28` (memory at each record, with the strings its dwords point at). In the
relink a table from the link map translates original addresses (listed functions and globals.obj's islands keep
the original's bytes and layout, so an offset inside one is the same offset). Records hold registers, 12 stack
dwords, what registers and arguments point at, `this`, and for a C++ throw the thrown types. `--watch ADDR` is a
write watchpoint (a debug register on every thread) and `--watch-arm` arms one inside the run, the first time a
trace point's dump matches (heap addresses move with the probe's own timing); `--shot SECONDS` takes a picture,
and `--windowed` runs the game in a window for that (`bFull Screen=0` in `FalloutPrefs.ini` for the run only).
Comparing a function's call targets and data references in both images, tracing its call sites with a dump of the
local that goes wrong, and watching the byte that differs found every stop from launch 13 on.

The probe also protects your settings and saves. The game writes `Documents\My Games\FalloutNV\` (the INIs on exit,
`RendererInfo.txt` on every start, its saves, and the launcher writes the INIs on start), and there Documents may be
in OneDrive and the Saves folder synced by Steam Cloud (both are, on the machine this was built on, with 72 saves of a
2025 playthrough and a read-only `Fallout.ini`). So every run backs that folder up (its Saves folder once, to
`C:\fnv-toolchain\link\owner_saves\`, verified and kept in step) with `%LOCALAPPDATA%\FalloutNV`, points the game's
saves at a folder of the run's own (`sLocalSavePath`, below), puts back everything the run changed (keeping the
run's versions in `prefs_backup\<time>\after\`), and checks every file's size, time, attributes and SHA-256 against
the digests taken before; it closes any program of the game folder the run started. Launch 11 started the launcher
before that safeguard existed; `FalloutPrefs.ini` was rewritten then (by the launcher or the relink's exit) and
checked by hand: 903 lines, every section, the same adapter and resolution.

**Saves go to a folder of the run's own.** The game builds every save path as `<My Games\FalloutNV\>` +
`sLocalSavePath` + name (`OpenSaveFile` 0x00857370, `LoadSaveFiles` 0x0085f900 and the `.fos` list of the start menu:
plain concatenation; `CreateDirectoryA` of the last level only), so for the run that setting becomes a relative path
with `..\` steps to `C:\fnv-toolchain\link\saves\<time>\` (in `Fallout.ini` and `FalloutPrefs.ini`, read-only bit
cleared for the run and restored). The game never opens your Saves folder, nothing reaches OneDrive or Steam Cloud,
autosaves land there too, and `--place-save FILE` puts a save there to load. Launch 43 checked it: the Load menu
listed exactly the one save placed in the run's folder. Launches 63-66 checked it for writing: every save appeared in
the run's folder, and the digest of your Saves folder (72 files) was the one taken before the run. A probe killed
before it put things back leaves `prefs_backup\pending.json`, and the next run refuses to start until `--restore`
has done it.

**This is a safety the shareable kit must keep** (milestone 4): a kit user has real saves, Steam Cloud syncing them,
and often OneDrive under Documents too. So the kit's run script redirects the saves the same way by default, backs
up and puts back the INIs, and checks the digests after. A test of a rebuilt executable never writes into the
player's own Saves folder. Of the files the game writes itself, only `RendererInfo.txt` changes on every start
(both images rewrite it); it is put back like the rest. A digest that differs anywhere else after a run, an
unexpected change to `Saves\steam_autocloud.vdf`, or a Steam Cloud conflict dialog stops all launches until you
have looked (the manager's rule, 2026-11-03).

**Without a debugger** (`--no-debugger`) the game starts as a double-click starts it: nothing armed, the run watches
the process, records its exit code, its windows (class, title, size, foreground) and pictures by window handle.
`--no-debug-heap` sets `_NO_DEBUG_HEAP=1` for a probed run (a process Windows starts under a debugger gets the debug
heap: extra checks and fill patterns), the A/B for a difference between the two. `--play SCRIPT` drives the game in
either mode (`tools/game_input.py`): keys as scan codes through `SendInput`, mouse moves, pictures, waiting for a save
to be written; a key is sent only while the game's window is the foreground window, else the step fails and nothing
is sent. Scripts live in `tools/play/`.

## Hazards for milestone 2

Things the link resolves but a boot may still trip on, in rough order of likely impact:

- **Data off its original alignment faults** (milestone 3, stage 3c1, launch 113). The game's code reads constants with
  aligned SSE loads (`movaps` and the packed arithmetic), which fault on an address not 16-aligned. A relink whose
  read-only data stands off its original addresses by other than a multiple of 16 puts such constants off their
  alignment inside any piece the data rule aligns to less than 16: at launch 113 an island keyed with alignment 8
  held `hkRotation::set`'s constants 8 bytes off, and the game exited with an access violation at 1.98 s. Since then a
  gate in `check_exe` (`alignment`, exit 3) requires every packed SSE instruction with an absolute operand to reach a
  target aligned as the original's (1,502 operands) and every keyed piece to stand at its original address modulo 16.
  A register-based SSE access no static check sees is safe only with the data at its original addresses.
- **link.exe gives a group the attributes of the first contribution it meets, a removed one included** (stage 3c1's
  first link). A removed `.CRT$XCU` met first made `.CRT` an image section of its own (LNK4254). Removed sections are
  named `.fnvrm` since, so link.exe meets them under one name of their own: the 4 LNK4078 are all `.fnvrm`.
- **This machine flips a bit in a generated file now and then**: once in stage 3a, and twice in stage 3c1. In link 8
  one bit of a symbol name in globals.obj changed `runtimeFloatSettingKey506` into `runtieeFloatSettingKey506` and the
  link failed with one unresolved name; later one byte of a snapshot's copy of `link_globals_map.json` changed from
  0x0a to 0x02 after it was written (W1 had parsed it, W5 then failed to). A flip in data or code would link and run.
  So every relink that is booted is linked twice, and the two must give the same checkpoint; and before a static
  check's numbers are taken, every file of its snapshot is verified against the SHA-256 its `SNAPSHOT.txt` recorded
  when it was taken (a file that differs is copied again from the link folder, verified, and every check run again).
  Relaxed on 2026-11-09: the Windows Memory Diagnostic found hardware errors on 2026-11-05 with the XMP profile on
  and none on 2026-11-09 with it off, so the double link and the double build are no longer required; every link
  still verifies the plain pieces against the image, and every copy is still verified by its hashes.
  A fourth flip, in stage 3e: one byte of `snapshot_3e`'s copy of the map changed from 0x39 to 0x31 (a symbol name's
  `FUN_009398d0` read `FUN_009318d0`) while the file sat on disk, with its size and time unchanged, between the verify
  after the snapshot was taken and the one after the checks. The map was copied again from the stage's out-dir (whose
  copy still had the recorded SHA-256), the snapshot verified, and the four checks run again; they gave the same
  items. A fifth, in the kit re-trial (2026-11-05, launch 128): in the probe's listing of the owner's Saves after the
  run, one save read with another SHA-256 (size, time and attributes unchanged) and read equal 2 s later; all 72
  saves then compared equal to the probe's verified copy, that save read three times equal. The first flip seen at
  read time: the file never changed, one read of it did. **The cause is the machine's memory**: the Windows Memory
  Diagnostic, run on 2026-11-05 at the owner's reboot (System log, `MemoryDiagnostics-Results` events 1202 and
  1102 at 23:50), "tested the computer's memory and detected hardware errors". Until the memory is fixed (the
  XMP profile off, a module replaced), the double link and the snapshot verification stay, every checkpoint is
  reproduced before it is trusted, and the modified build (A3) waits: its failures would not be attributable.

- **A first radiation poisoning raises a modal tutorial box, and the HUD queue holds messages** (A3's change 1,
  launches 131 and 133): the box stands in front of the HUD until a play script takes it (`key down enter`), and the
  message queue plays older messages first (the pre-order packs' and Gun Runners' Arsenal's "items added" lines),
  so a message queued at a stage change reached the HUD only at 178 s. A picture of a queued message needs the box
  taken and time; the probe's debugger trace of `QueueUIMessage` (0x007052f0) records the call whatever the HUD shows.
- **A removed section still defines its names to link.exe** (milestone 3, stage 3a's first link, k1). link.exe
  resolves a name to the first definition it reads, also when that definition sits in an `IMAGE_SCN_LNK_REMOVE`
  section; it then drops the section, binds every reference to the name to RVA 0 (the image base, 0x00400000) and
  reports nothing: no unresolved external, no warning. In k1, 17 listed functions another object's removed copy came
  first for were missing from the map, 14,259 calls and jumps went to the image base and 1,412 base relocations
  pointed into the headers. `link.py` renames every definition of a removed section (step 5), and since the stage
  every link passes a gate in `check_exe` (`tools/out/link.json`, `checks`, `rva0`): no base relocation whose target
  lies in the header page outside the runtime's own (`___ImageBase` in `___tmainCRTStartup`, `_check_managed_app` and
  `__IsNonwritableInCurrentImage`: 10 in the original, 16 in the relink before stage 3b2 and 10 since, as only the
  original's members are linked), and no rel32 call or jump to the image base. A link that fails it exits with
  status 3; its image must not be run.

- **The hardware check** (launch 11): resolved, launch 14. The adapter check was right; `_stricmp` was `_wcscoll`.
- **The audio manager** (launch 27): resolved, launch 29 (a function-local static of 1 byte).
- **Loading the data files** (launches 29-35): resolved, launch 36 (the original's class hierarchies; aliases at
  copied descriptors).
- **Under a debugger**: resolved, launch 42 (the main menu with no debugger attached). Both images call
  `IsDebuggerPresent` from the same three places, all on fatal paths: the game's "exit the process" warning response
  (`FUN_0086a530`, a breakpoint first under a debugger, `ExitProcess(0)` either way) and the runtime's
  `_invoke_watson` and `__report_gsfailure`. What a debugger does change is the heap Windows gives the process (the
  debug heap, unless `_NO_DEBUG_HEAP=1`), timing, and an invalid handle raising 0xC0000008 (launch 11).
- **What the matcher cannot see.** Every launch failure so far was the same kind of thing: the matcher compares code
  with relocated fields masked, so the decomp can name any symbol at a relocated field (a string for a vftable, a
  4-byte stub for a 28-byte object, a const for a written variable, an alias to a vftable of 1 slot), and only a
  link shows it. `link.py` now checks every relocation of verified code and data against the image (step 2), but
  the declared sizes and constness of everything else are unverified.
- **Code reached only by name.** 57,000 relocations have no address to check against: references from code whose place
  in the original is unknown (functions units compile but do not list, decomp-only helpers) and, through them, more of
  the same. They link by name, to whatever defines that name, which is unverified code. 2,860 listed functions are
  not in the relink by link.py's count (2,863 by their own symbol). 2,799 of them (653 KB) the original cannot
  reach either: its linker kept code nothing reaches, which `/Gy` and `/OPT:REF` drop here. The original reaches
  only 61 (6 KB), and 25 of those are in the relink under another name, the same bytes (`docs/image_diff/reach.md`).
  `tools/out/link.json` (`final (details)`) holds the reachability paths of every unresolved name a change
  introduces; the same machinery can list which listed functions are missing and why.
- **RTTI class identity** (findings section 12): every reference whose original address is known now goes to one
  owner per original vftable and type descriptor (69,116 references unified in the current link). What is left is quantified by
  `tools/rtti_split.py`: 3,520 references by name to a non-owner copy of a type descriptor (638 classes) and 131 to
  a non-owner vftable (6 classes), an upper bound (it counts sections the prune empties). Each makes a second class
  for `dynamic_cast` and `catch`. Since launch 35 every placed class has the original's hierarchy and every
  descriptor reached by address carries the original's class name (below, "RTTI hierarchies"). What was left, code
  that names a descriptor itself and got the decomp's (523 references by `tools/rtti_split.py`, 558 counted over
  the objects as linked), now goes to the descriptor at its address (`redirect_descriptors`, launch 47).
- **Launch 62's crash**: not seen in 12 debugger-free walks (77, 79-83, 87, 89-93) plus 2 loads (78, 88), against 1
  in 5 debugger-free walks before (61-68). Both suspects were fixed before the first of these walks, so the runs
  cannot say which one it was:
  - the TLS split (rule 1): the per-thread allocation context +0x2b4 now has one storage starting at 0x3b, where 44
    of its 51 copies started at 0;
  - the Havok agent destructor's 4-slot store (rule 2): now the 14-slot copy, 59 of 59 stores.

  At the old 1-in-5 rate, 12 clean walks in a row would have a probability of about 7% (0.8^12). That points to the
  crash being gone; it does not prove it. What it was, a crash while walking without a debugger: exit code
  0xC0000005 at 137.93 s, about 21 s into the walk of `goodsprings_save.txt`, while strafing (`hold a 3`, then
  `hold d 3`, during which the window
  went); on the build before the vftable-run rule; no dialog or other window (crash dialogs are off for runs), no
  Windows Error Reporting record, no sample (it was not a hang), so no faulting address. One crash in the five
  debugger-free runs that walked (61, 62, 65, 66, 68); none under the debugger, with or without the debug heap
  (63, 64), and none in two runs with the debugger attached after start-up (72, 73: normal heap, start-up without
  a debugger). If it comes back, `--attach 60 --play tools/play/goodsprings_save.txt` records where. The first
  suspect for a failure seen only without a debugger is a read of memory nothing initialised: in this project, an
  object the decomp declares smaller than the original's, or a field no matched constructor sets.
- **Items shorter than, or different from, the original's.** The last stops of milestone 2 were all one kind: a
  decomp item laid out shorter than the original's (a 0x44-byte static for an 0x878-byte object, a 4-slot vftable
  for a 14-slot one, a copy cut at a slot) or under another identity (a `struct`-spelled descriptor). A static check
  over the whole image (for every address verified code and data point at, the relink's bytes over the original's
  item extent, relocated fields compared through the map) would find the rest without launches. Done as eight
  independent checks (`docs/image_diff/`), compiled in `docs/image_diff/compiled.md` with the rules they lead to.
- **The Ghidra analysis behind the A1.3 inventory** (`tools/out/out_of_scope.json`, which the link reads) ran
  without Ghidra's RTTI, exception-handling and TEB analyzers. The plain image keeps the Steam wrapper's header, so
  Ghidra took the compiler for unknown, and the analysis had no vftables and 2 exception funclets. Redone with the
  Microsoft analyzers (2026-11-04), it finds 79,112 functions against 62,976. Yet the inventory changes in only 3 of
  its 10,634 items: three items A1.3 took for one unlisted function each are runs of 2, 2 and 4 adjustor thunks,
  which are code islands of the link. The switch is a three-step recipe (one link, one boot, a rerun of the static
  checks that read the inventory), to run after the link-rules work lands: `docs/ghidra_reanalysis.md`.
- **Initialiser order**: resolved by stage 3b2 (step 7; launches 111-112). The C++ table holds the original's 17,728
  entries in the original's order: the game's 17,725, and libcpmt's 3 at slots 3, 7 and 51,133 (entries 3, 7 and
  17,719). The 3 are the wide-stderr filebuf's initialiser, `iosptrs`' and `locale0`'s, and code.obj's table names
  each by its runtime name. The members' own 16 registrations are deleted, so no runtime initialiser runs anywhere
  else (W1: 0 out of order, 0 lacking).

  What it was: the relink ran 16 runtime initialisers instead of the 3:
  - 15 in `.CRT$XCC`, before every game initialiser (cout ×4, cin ×4, xlock, wcerr ×4, iosptrs ×2);
  - `locale0`'s after the first two game ones, in `.CRT$XCU`.

  It linked more of libcpmt's iostreams, so the original's slot-3 initialiser had no counterpart
  (`docs/image_diff/pe.md`).
- **TLS**: resolved by rule 1 (launches 74-75): the template is the original's 708 bytes, one storage per variable.
  What it was: the TLS template was 106,560 bytes (the original's: 708; 709 is the `.tls` section's size). Every object
  that defines the decomp's TLS block structure adds its own copy, and each field binds by name to its own object's
  copy (`link.json`: 1,980 "TLS bound by name"). So this is **not harmless**. Of the original's 30 per-thread
  variables that placed code uses, 21 are split into 2 to 104 storages each: 1,994 fields reach 32 original
  offsets through 221 relink offsets (`reloc.md`; `pe.md` counts 1,998 accesses to 30 offsets, two of W1's fields
  read a byte late). 13 offsets are
  written through one copy and read through another, 7 copies start with other initial values, and the original's
  +0x288 has no storage at all (one access lands past the template's end). Measured at run time: the save-load
  flag word at +0x294 has six users at six relink offsets (0x2a1c, 0xc07c, 0x12074, 0x1230c, 0x1b60, 0x1dfc). So
  "changes disallowed", set by one unit while loading, never reaches `ShouldSaveForm` in another, and every save
  records 390 placed references as changed (`runtime.md`). The rule: one storage per original TLS offset
  (`compiled.md`, R1).
- **Copies of data** (A1.4): names at an address a unit's static owns are generated copies of the original's bytes:
  right for constants, wrong if written. (A name inside another object's writable external variable now shares its
  storage: `plan_layout` provides both from `globals.obj`.) Statics at a known writable address now get the
  original's layout too (launch 29). Until stage 3d the C and C++ runtime's state at the original's addresses was such
  a copy too. The relink never wrote it, while the libraries kept the live state in their own variables elsewhere in
  `.bss`, and a copied initialiser even built a second `std::wcout` at the original's address (`runtime.md`).

  **Since stage 3d the runtime's state has one storage, at the original's address** (step 10). 114 of the members'
  writable sections stand at their original addresses, so the game's code and the runtime's code reach the same
  variables (`__iob`, `___security_cookie`, the locale tables and the rest).
  - Six of them stand where globals.obj's islands held copies that nothing wrote. They are 522 bytes, in place of 454
    bytes of island:
    - `ios.obj`'s `.bss` at 0x0126faf0;
    - `xlock.obj`'s mutex at 0x0126fb30, in which the game's `g_0126fb90` (its `_Init_locks`, 2 references) is now
      defined;
    - `locale0.obj`'s two sections, at 0x0126fb94 (with the game's `id` of `CharFacet38` at 0x0126fba4, 4 references)
      and at 0x0126fbbc;
    - `iosptrs.obj`'s at 0x0126fc4c (with the game's `g_0126fc94`, iosptrs' `_Init_locks`, 2 references);
    - `xmbtowc.obj`'s `__CPLocHash` at 0x0126fc98.
  - The 22 COMMON variables are globals.obj's storage at the original's addresses (0x01270930..0x01271a9c), and every
    member's declaration references it: `___sbh_cntHeaderList`, `___sbh_pHeaderList`, `___sbh_threshold`,
    `___sbh_pHeaderScan`, `___sbh_sizeHeaderList`, `___sbh_indGroupDefer`, `___active_heap`, `__nhandle`,
    `___pioinfo`, `__debugger_hook_dummy`, `___use_sse2_mathfcns`, `__pmatherr`, `___sse2_available`, `___piob`,
    `__bufin`, `__nstream`, `___env_initialized`, `___onexitend`, `___onexitbegin`, `___mbctype_initialized`,
    `___dyn_tls_init_callback` and `__acmdln`. Before, link.exe allocated them in plain `.bss`, apart from the
    original's addresses that the game's code reads.
  - The members' own wide streams (`wcerr.obj`'s, `wcout.obj`'s and `wclog.obj`'s, 144 bytes each) are gone, as
    nothing kept referred to them.
  - The region before iosptrs, 0x0126fbc0..0x0126fc4c (`cerr.obj`'s layout), is globals.obj's storage, the one storage
    the game's initialiser and slot 3's runtime initialiser both build on since stage 3b2 (the wide-stderr filebuf,
    below).

  What a static check sees of it: W5's placements do not know the members' own sections, so 8 runtime variables there
  are notes, and W5's one classification for the stage covers the two members whose first variable nothing names
  ("Checks of the executable").

  **R8 (`compiled.md`) is closed by stage 3b2**, earlier than planned, by step 1's runtime-owner rule as the original's
  linker applied it (step 7; the manager's D3): objects first, and the library's copy only where it is placed code or
  a strict definition of an original member. The 5 references to `codecvt<char>::id` (0x011c33e0) reach one storage,
  globals.obj's `g_011c33e0`: the game's initialiser and 4 reads in `FUN_00ad4fd0`. A sixth reference, to
  0x011c33e4, reaches the variable there. No member references the id, and the objects' COMDAT copy of it has 0
  references. Since stage 3d that COMDAT stands at 0x011c33e0 as the owner, with `g_011c33e0` defined in it: still one
  storage, now at the original's address.

  **The wide-stderr filebuf** (0x0126fbc0, `wflog` here before) **is closed by stage 3b2** too, by step 7's binding
  of writable storage (the manager's decision at G2). Slot 3's initialiser and its destructor now build and destroy
  the objects' storage, the one the game's initialiser of `wcerr` hands the stream. `_Init_wcerr` ties and sets the
  stream the game constructs (6 relocations). Before, the initialiser built the member's own `.bss` copy, and the game's
  stream pointed at a copy nothing constructed, harmless only while nothing wrote to it. The two storages dated from
  the first link; W5 saw them once slot 3 held the initialiser.

  By the original's own pointers the filebuf is `wcerr.cpp`'s, not `wclog`'s: `wcerr.obj`'s placed `_Init_wcerr`
  (0x00ec3a1b) points at 0x0126fc10 as `wcerr`, the stream the game builds on 0x0126fbc0. The inventory places the two
  functions, byte for byte the same in `wclog.obj` and `wcerr.obj`, in `wclog.obj` by name. That is an attribution for
  the inventory to correct (`docs/milestone3_plan.md`, 3b2). Stage 3d reads it further (step 10). By its pointers, the
  code at 0x00ec3a1b is the narrow `_Init_cerr`: it reads `_Ptr_cout` and writes `_Ptr_cerr` (0x0126fc50,
  0x0126fc54). The region 0x0126fbc0..0x0126fc4c is `cerr.obj`'s layout, not SP1's `wcerr.obj`'s, which has its flags
  first. So the correction is `cerr.obj` (`docs/milestone3_plan.md`, 3d).
- **Traps**: 110 fields of the image point at `_fnv_unreachable` (INT3), all past the end of the item they belong
  to (the rest of the 146 vftable slots and 2 table entries are in pruned pieces). A crash there means the decomp's
  class or table is longer than the original's and something calls into the extra part. One was reachable that way
  until rule 2: `hkpBvTreeStreamAgent`'s destructor stored a 4-slot static whose slots 6-7 were the trap, where the
  original's vftable has code (`reach.md`; R4); it stores the original's 14-slot copy now (launch 76). Since stage
  3b2 the trap is a byte of `.rdata` (code.obj's `.rdata$Gfnvtrap`), so plain `.text` holds nothing. W8 counts the
  same 108 fields as in stage 3b1.
- **Imports**: resolved by stage 3b2: the original's 280, at the original's slots, in the original's DLL order
  (step 7). Milestone 2 had 271, all from the same DLLs. Not imported then: `CreateFileW`, `GlobalMemoryStatus`,
  user32's window hook and window-text functions, and wsock32 #12. Their callers were among the functions not placed,
  and every one of them is dead in the original too.
- **Layout**: since stage 3d the code and all the data stand at their original addresses. `.text`, `.data`, `.tls`
  and `CONST` equal the original's raw, and `.rdata` does too but for the record's GUID and the debug directory's time
  stamp; the 351,931 base relocations are the original's. So the game's own pointer arithmetic across variables, and
  hard-coded addresses in scripts or plugins such as NVSE, meet the original's layout; no plugin has been run on the
  relink yet. Since stage 3e the PE header stands at the original's offset and `.rsrc` equals the original's raw; what
  still differs is the list of known differences ("Checks of the executable"): the stub area, the wrapper's fields,
  `.bind` and signature, the link's stamps, SizeOfInitializedData and `.reloc`'s size. Before milestone 3 the layout
  did not hold still between links either. A change in
  `code.obj` alone (the v2 inventory's six thunk islands for three) made link.exe keep other copies of identical code
  for 3,260 static names, by our reading its `/OPT:ICF` folding, and moved `WinMain` by 320 bytes
  (`docs/ghidra_reanalysis.md`, "The switch, measured"). Milestone 3 pins those choices: `/OPT:NOICF` since stage
  3a, and every piece keyed by its original address. `docs/rebuild.md` step 7 states the result as one value, the
  whole-image checkpoint (step 12).

## RTTI hierarchies: option A (decided by the manager, 2026-11-03)

**What fails.** A quest overridden by a later plugin is cleared before it loads again: `TESQuest::ClearData` →
`ClearFormData` → `FormComponentArray::InitializeFromForm`, which fills 38 slots with `dynamic_cast<TESAIForm*>(form)`,
`dynamic_cast<TESScriptableForm*>(form)` and so on, then resets each component. A cross-cast like that must find
both the source type (`TESForm`, at the form's offset 0) and the target in the complete object's hierarchy, by
descriptor address or, failing that, by name. The relink's vftables point to the decomp's hierarchies: for
`TESQuest` that is class `FUN_0060c4b0` with `QuestBase` where the original has `TESForm`, and the descriptor the
code passes for `TESForm` is in none of its entries. The cast returns NULL, the script component keeps its "resolved"
flag, the reload's raw script ID is never resolved, and `CopyVariableList` reads through it.

**How wide.** `tools/rtti_classes.py` compares, for each of the 2,328 vftables the link places, the relink's
hierarchy with the original's (a base agrees when its descriptor stands for the original's, carries the original's
class name, and sits at the same offset). On the relink before option A: 1,144 classes have another number of bases,
1,010 the same number with other descriptors or offsets, 18 are the original's, 146 have no RTTI in the original, 10
cannot be read on the relink's side. (A first scan said 44 equal and 467 uncomparable: it could not translate the
units' names for vftables and descriptors, and did not compare names.) Any `dynamic_cast` or `catch` across classes
could fail or answer wrongly.

**Options.**

| option | what | cost | identity |
|---|---|---|---|
| **A** (chosen) | every placed vftable's locator slot (`vftable[-1]`) points to a copy of the original's locator, hierarchy, base class arrays and descriptors (globals.obj, from your image); their type-descriptor pointers bind by original address to the descriptor the game's code already passes to `dynamic_cast` and `catch` | 8,618 records (2,400 locators, 2,294 hierarchies, 1,428 base class arrays, 2,496 base descriptors), about 180 KB of RTTI metadata from your image, as data debt; one rule in `link.py`; one relink | descriptors unchanged (one owner per original descriptor address); every placed class gets the original's hierarchy. Code reached only by name that uses its own descriptors keeps mismatching, as today |
| B | A, narrowed to the records whose pointers do not reach what the original's reach (a recursive check) | fewer copies, but the scan says most hierarchies differ, so little saved; a more involved rule | as A |
| C | source patches giving each class the original's bases | thousands of units, each re-matched; beyond the 20-unit guard | the decomp's classes become the original's |
| D | leave RTTI; patch the casts that fail, one by one | hundreds of call sites, found one launch at a time | unchanged |

A extends what the link already does for the 1,839 vftables every object emits too short (the original's vftable,
locator included) to every placed vftable.

**Outcome** (`plan_original_rtti`, `redirect_locators`, step 2 above; launch 36 passed data loading). For the 2,182
placed vftables whose original has a locator (the 18 equal and the 10 unreadable included, so the rule needs no
measurement; the 146 without RTTI untouched): 2,182 locators, 2,015 hierarchies, 2,015 base class arrays and 2,389
base descriptors come from your image, and 4,022 relocations that named an object's locator point at the copy. (The
current link's `link.json`: 2,187, 2,018, 2,018 and 2,392, with the 5 vftables launch 57 added. The 211 vftables the
link copies as plain data lacked their locator at slot -1, `docs/image_diff/compiled.md`, R5, until rule 2.)
Afterwards 2,173 classes read as the original's; the other 9 are template classes whose vftable the classifier
cannot find (the units bind their names to several addresses), and the link treats them like the rest. The checks:

1. *Descriptors with no owner*: 71, copied (74 in the current link). Every descriptor the copied hierarchies reach (2,011) sits in `.data` and
   starts with the runtime's `type_info` vftable, which now owns the original's address of it.
2. *Owners of another class name*: 1,779 (the decomp's `FUN_0060c4b0` for `TESQuest`, and `struct` for `class`
   throughout), replaced by the original's descriptor (1,763 in the current link: since rule 3 the 16 descriptors of
   runtime classes are the runtime's own); A1.4 aliases at those addresses follow (361, launch 35).
   `tools/rtti_split.py`, before and after, references by name to a descriptor at an address several names share:

   | from | before: original name | before: another name | after: original name | after: another name | + descriptor rule: original name | + descriptor rule: another name |
   |---|---:|---:|---:|---:|---:|---:|
   | code | 208 | 225 | 2,868 | 523 | 209 | **0** |
   | exception tables | 0 | 11 | 0 | 21 | 0 | **0** |
   | RTTI records | 500 | 6,407 | 1,603 | 8,358 | 488 | **0** |

   After the descriptor rule (`redirect_descriptors`, launch 47) every reference goes to the descriptor at its
   original address: references to a non-owner descriptor fell from 3,520 to 0, and what is left by name (209 in
   code, 488 in RTTI records) names the owner itself, with the original's name. Measured over the objects as
   linked: code references to a descriptor of another class name went from 532 (111 descriptors) to 0,
   exception-table ones from 26 (7) to 0, and the 2,659 code references with the original's name that had matched
   by name only (159 descriptors) now match by address. `tools/rtti_classes.py` on the relink: of 2,328 placed
   vftables, 2,173 have the original's hierarchy, as before the rule; 146 have no RTTI in the original, 9 cannot be
   read. Vftables are unchanged: 131 references to a non-owner vftable (6 classes) are left, an upper bound.

   The counter reads every linked object, duplicates the linker discards and the objects' own RTTI records (which
   no vftable reaches any more) included, so it is an upper bound. What can still fail is a reference from code to a
   descriptor of another name: 523, and 521 of them differ from the original's only by `struct` against `class`
   (`.?AUTESForm@@` for `.?AVTESForm@@`); the decomp declares `struct` where the original has `class`. That is a
   mechanical, byte-preserving source fix (the keyword changes the class's decorated name, never a matched byte;
   units whose symbol maps spell the old name need the new spelling), and a candidate upstream readability pull
   request; it touches far more than 20 units, so it is not done here, and the manager decides when and how it
   goes upstream. It is not needed to boot. In the work list, 4 classes differ by nothing else (`only`:
   `struct-vs-class`); the others also have bases the decomp declares its own way.
3. *The 10 unreadable*: listed in the work list by class (iostream templates, Havok classes, `TESIcon`); their
   hierarchy is the original's without a cross-check.
4. *Work list*: `tools/out/rtti_worklist.json` (`tools/rtti_classes.py --exe <a relink linked with
   --no-original-rtti> --out tools/out/rtti_worklist.json`) gives per class the original's
   name, the decomp's names, the category and, with `tools/out/link_rtti.json`, whether its own descriptor was
   copied. The 2,154 classes of the first two categories are exactly the class declarations the decomp gets wrong:
   each is a candidate source fix (option C, one class at a time), and since a class declaration does not change
   matched function bytes, each is a candidate byte-preserving upstream change. That makes A measured debt.
5. *Store offsets* (withdrawn as a gate): a store of a vftable at `[reg+disp]` has the locator's offset as its
   displacement only in the class's own constructor storing into `this`. Of 5,146 stores of placed vftables, in code
   from the original 4,717 agree, 24 cannot be judged (`this` adjusted first) and 378 differ legitimately (stores into
   a member, `[esi+8]`, or a local, `[ebp-0x94]`); code from the original stores the original's vftable by
   construction, so the pairing of vftable and locator is the original's. In other code 24 agree and 3 differ: two
   `std::basic_ostream`/`basic_istream` constructors (virtual bases) and one decomp-only destructor storing into a
   member.

## Files

- `tools/link.py`: the planner and driver (this page). `tools/coff_edit.py`: COFF symbol and relocation edits, adding
  relocations and patching fields included. `tools/gen_code.py`: code islands, the initialiser table and, since stage
  3b2, the generated stubs (NVAPI's, WSOCK32's thunks). `tools/gen_imports.py` (stage 3b2): the import table as an
  object, `imports.obj` in the out-dir; since stage 3c2 it also reads a DLL's export name table for the hints (step 9;
  the DLLs are only read). The out-dir's `rt\` holds the runtime's members as link.py extracts and edits
  them, and its two archives (step 7); it is your toolchain's code, never committed.
  `tools/x86_len.py`: IA-32 instruction lengths (it finds all 119,845 REL32 fields of the compiled objects).
- Checks: `tools/check_inittab.py` (every initialiser-table entry is a function start), `tools/rtti_split.py`
  (references to a non-owner copy of a vftable or type descriptor), `tools/launch_probe.py` (one run under a minimal
  debugger: exceptions, `--break` stops, `--trace`/`--trace-ret` records, dumps, call chains named in both images,
  settings backup, programs the run started; your plain image runs through `<image>_oep.exe`, outside the repo).
- `tools/out_of_scope.py` (A1.3) chooses among runtime functions with the same bytes by evidence (findings 11).
- `tools/rtti_classes.py`: every placed class's RTTI hierarchy in a relink against the original's (categories,
  `--offsets` for where each vftable is stored); run on a `--no-original-rtti` link it writes the work list of class
  declarations the decomp gets wrong. `tools/rtti_split.py` now also breaks descriptor references down by where they
  are (code, exception tables, RTTI records) and whether the descriptor carries the original's class name.
- `tools/launch_probe.py --windowed` sets `bFull Screen=0` for the run, and every run sets `sLocalSavePath` (above);
  both INIs come back from the run's backup. A hard kill of the probe (a shell `timeout` firing) skips that and
  leaves `prefs_backup\pending.json`: `--restore` puts things back. `--no-debugger`, `--no-debug-heap`, `--play`,
  `--saves`, `--place-save`: above, "Launches". `--sample SECONDS` stops every thread for a moment and records where
  each is, with or without the debugger (it found the hang of launch 49); `--attach SECONDS` starts the game
  without a debugger and attaches one later (a double-click's heap and start-up, then exceptions as usual).
  Pictures are named `<run start>_<seconds>s[_<label>].png` and taken by the game's window handle only.
- `tools/game_input.py`: the play-script steps and the input to the game's window. `tools/play/`: the scripts
  (`input_check.txt`, launch 43; `coc_probe.txt`, launches 44-58; `boxes_check.txt`, launch 60;
  `goodsprings_save.txt`, a new game, 60 s of walking, a save and the quit; `load_save.txt`, the Load menu, 30 s and
  the quit; the `_debugger` variants wait for the menu about 16 s longer, as runs under the debugger need).
- `tools/gen_globals.py` gained COMDAT sections, pointer-reached storage roots and a clearer error; it still writes
  the A1.4 `globals.obj` on its own. `tools/undefined_symbols.py`: a string literal's extent ends at its terminator.
- `patches/0001-Call-the-API-each-IAT-slot-imports-12-imports-were-c.patch`: the first source patch (14 units and
  `build/units.json`), on branch `fnv-spellcraft/a2.1-import-names` of the clone.
