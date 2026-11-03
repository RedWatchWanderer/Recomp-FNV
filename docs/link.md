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
`globals.obj`, `code.obj`, `original.res`) goes to `C:\fnv-toolchain\link`, outside the repository; `tools/out/`
gets JSON with addresses and names only (gitignored). Nothing is ever shared.

Link options are the original's (findings section 10): `link.exe` 9.00.30729.01, `/SUBSYSTEM:WINDOWS /BASE:0x400000
/FIXED:NO /DYNAMICBASE:NO /NXCOMPAT:NO /LARGEADDRESSAWARE:NO /ENTRY:WinMainCRTStartup /SAFESEH:NO /INCREMENTAL:NO
/OPT:REF /OPT:ICF /RELEASE /MANIFEST:NO`, the stock `libcmt.lib`/`libcpmt.lib`/`oldnames.lib`, the SDK import
libraries plus the seven `tools/link_check.py` makes, and a `.res` rebuilt from the resources of your image at link
time (17 resources; the original's manifest comes with it, hence `/MANIFEST:NO`). `--pdb` adds a PDB for debugging.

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
     every A1.4 alias to such a vftable (1,081 names);
   - image data is read only up to the end of the original's item: a decomp table longer than the original's
     (`DAT_0106cf68`) must not take the next item's pointers for its own;
   - vftable slots and table entries past the end of the original's item point at `_fnv_unreachable` (INT3):
     byte-identical code never reaches them (146 slots, 2 entries);
   - **a literal is kept only where its bytes are what the original points at** (in read-only data, with no pointer
     in them: 17,804 references); else the reference goes to the original's data (126). The matcher masks relocated
     fields, so a unit may point at any literal: `GameSettingCollection`'s vftable is the string `"\x40\x4b\x40"`
     (the address of its first slot), other 3-character strings stand for vftables and function pointers, `1.1`
     stands where the original reads `0.01` and `200.0` for `256.0`, message strings differ in text;
   - **a field verified code or data holds as a number where the original has an address gets a relocation** (88
     fields in 59 functions: `BSFile::SetEndianSwap` stores function pointers as integers), and **a field it
     relocates where the original has a number gets the number back** (10: `DAT_00ffffff` for the mask 0x00ffffff,
     a string for a constructor's argument 0x01000000, a Havok agent table's null; 48 more such names were already
     absolute symbols from A1.4, and 1,084 are `fs:[__tls_array]`). A verified RTTI array keeps an entry for a base
     the original's class lacks (161): the object's hierarchy descriptor counts it;
   - **writable variables get the original's layout** (6,390 in `.bss`, 1 in `.data`, and 4 the decomp declares
     const but the original writes): the definition becomes a reference and `globals.obj` provides the
     name at its original address among its original neighbours. The decomp declares most global objects as stubs
     (4 bytes where the original's object takes 12 to 28) and the matched constructors write the whole object;
   - **a placement ends the original's item only where the object's bytes are the original's** (relocated fields
     where the original has pointers, equal bytes elsewhere): a char array declared longer than the original's
     string, a vftable longer than the class's, a type descriptor of another name, a literal padded to 4 bytes (the
     original packs strings) would otherwise cut the generated copy of what follows (setting names lost their
     `:section` part).
3. **Code nothing defines comes from the image** (`--step code`; `tools/gen_code.py`, debt below). The original's
   C++ initialiser table is reproduced slot for slot (17,725 game initialisers; the objects register only the 6,266
   their units list, and one `_variant` twin registers 4,253 a second time): its registrations are dropped.
4. **What the link reaches** (`--step final`). link.exe reports unresolved names even from COMDATs `/OPT:REF` then
   discards (measured below), so `link.py` computes reachability itself: from every listed function, every
   non-COMDAT section, the runtime libraries' references, the generated objects' references and `_WinMain@16`
   (aliased to `?FUN_0086a850@@YGHIIII@Z`, the recipe's WinMain), through weak externals and every copy of a mergeable
   COMDAT. Pieces of always-linked sections nothing live reaches (the funclets of an EH table replaced by the
   original's, a decomp-only variable such as `g_DCD6A0GetAgentId`) are dead too. Unreachable sections lose their
   relocations; then every emptied section whose references all resolve gets them back (97,532 of 104,192), so what
   link.exe keeps on its own initiative is intact. If the final generated data uses a definition the prune emptied,
   that name becomes a root and the prune runs again (it ran twice).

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
| `final` | reachability, `_WinMain@16`, traps, the executable | **0** | **0** | 0 | 2,277 |

- **`/OPT:REF`**: with the baseline inputs, as many unresolved with `/OPT:REF` as with `/OPT:NOREF` (5,982 each,
  measured before the string-extent fix moved the baseline to 5,993). link.exe resolves every included COMDAT's
  references before it discards the unreferenced ones, hence step 4.
- The 5,128 object-versus-object duplicates of A1.4 are 4,253 global objects (the `_variant` twin of
  `generated/global_object_initializers.cpp` defines them all again), 431 + 153 code COMDATs (unlisted compiles of a
  function another unit lists, or no binding at all), and 291 other variables; LNK2005 also named 71 more between a
  strict and an "any" COMDAT and against libcmt's members. `duplicates` killed 6,843 definitions and renamed 33.
- `bindings`: of 900,000 relocations, 51,897 were rebound because the image says another address than the name's,
  3,842 because the unit's map does, 1,791 because all units agree on an address the name does not reach, 1,235
  pieces were replaced by the original's, 126 literals and 22 TLS offsets were rebound; 86,263 references were
  unified onto one owner. 353,756 stay bound through an alias, 133,927 by their own name, 30,189 inside their
  object. Fields: 88 relocations added, 10 numbers restored, 161 RTTI entries kept. Layout: 6,395 variables moved
  to `globals.obj`, 1,081 A1.4 aliases at a short vftable given the original's bytes, 14,134 placement ends found
  not to be the original's.
- `final`: the prune emptied 104,192 COMDATs (200,653 relocations) and 17,943 relocations in dead pieces, then gave
  back 97,532 sections and 17,718 relocations whose references all resolve; 6,660 sections and 225 relocations stay
  emptied. All of those are unreachable from any root.

## The debt: what comes from your image, not from source

| what | where | count | bytes |
|---|---|---:|---:|
| unlisted game functions | `code.obj` | 89 | 4,250 |
| NVAPI stubs and loader | `code.obj` | 4 | 172 |
| dynamic initialisers no unit lists | `code.obj` | 534 | 51,682 |
| atexit destructors they register | `code.obj` | 286 | 14,709 |
| EH pieces of those | `code.obj` | 476 | 7,262 |
| EH tails of listed functions whose compiled EH differs | `code.obj` | 604 | 9,902 |
| C++ initialiser table (51,144 slots) | `code.obj` `.CRT$XCT`/`.CRT$XCV` | 17,725 entries | |
| runtime-name thunks ("any" COMDAT) | `code.obj` | 14 | 70 |
| data no object defines (A1.4) | `globals.obj` | 36,715 names | 0.5 MB in all |
| data added for the link: the original's vftables, EH tables, throw infos, literals' targets | `globals.obj` | 6,102 names | |
| writable variables given the original's layout (6,390 in `.bss`: zeros, none of your bytes) | `globals.obj` | 6,395 names | |
| A1.4 aliases at a short vftable, now the original's bytes | `globals.obj` | 1,081 names | |

`tools/out/code_islands.json` lists every range with the reason it was needed; `tools/out/link_globals_map.json`
every data island. Each is a place where source should replace the original's bytes.

## Checks of the executable (no launch needed)

`link.py` compares the output with your image after every link (`tools/out/link.json`, `checks`):

- **Headers**: subsystem (Windows GUI), image base 0x00400000, DLL characteristics (terminal-server aware only: no
  ASLR, no DEP opt-in), OS and subsystem version 5.0, section alignment 0x1000, file alignment 0x200, 1 MB stack and
  heap reserve, linker version 9.0, file characteristics (executable, 32-bit): all equal to the original's.
- **Entry point**: `_WinMainCRTStartup`, the runtime's; `_WinMain@16` is the recipe's WinMain
  (`?FUN_0086a850@@YGHIIII@Z`).
- **Imports**: 272 functions from the original's 17 DLLs, against 280. Fifteen DLLs import exactly the original's
  functions; kernel32 lacks `CreateFileW` and `GlobalMemoryStatus` and adds `GetFullPathNameW` (the runtime's), user32
  lacks the six window-hook and window-text functions, wsock32 lacks #12. Their callers are among the functions the
  relink does not reach.
- **Sections**: `.text` 11.2 MB (original 11.9), `.rdata` 1.80 MB (1.64), `.data` 1.01 MB of which 266 KB in the file
  (0.93 MB, 257 KB), `.tls` 106,561 bytes (709), `.rsrc` 834,208 bytes (834,184: the same 17 resources, rebuilt),
  `.reloc` 0.89 MB (0.78). No `CONST` (31 bytes in the original) and no `.bind` (the Steam wrapper's).
- **Directories**: TLS present without callbacks, resources, base relocations; no load-config or debug directory.
- **Initialiser tables** (`tools/check_inittab.py`): `__xc_a..__xc_z` has 61,684 slots holding 17,741 entries
  (the 17,725 game initialisers, the rest the runtime libraries'), `__xi_a..__xi_z` 8; every entry is the start of a
  function in `.text`.
- **Pruned COMDATs in the image**: 10 code sections the prune emptied are in the executable anyway, identical to a
  kept copy (`/OPT:ICF` folds them; `operator delete` forwarders) and 1 data section; all inert.
- **Reached**: 65,774 of the 68,655 listed functions are in the image (10.80 of 11.46 MB).
- One-off checks against the image (scratch scripts, not in `tools/`): every field `plan_fields` changed holds the
  original's number or a base-relocated pointer to the intended target (94 of 94 in placed functions); every pointer a
  listed function aims at a C string reaches the same string in the relink (20,392, after the placement-end rule).

## Launches

`tools/launch_probe.py` starts the executable from `C:\fnv-toolchain\link` with your game folder as the working
directory (the game finds `Data\` and its DLLs there; nothing is copied) and `SteamAppId=22380`, under a minimal
debugger, and records the first unhandled exception with registers and the call chain read off the stack, each address
named from the link map. Steam was running for every launch.

| launch | link | outcome | cause | fix |
|---|---|---|---|---|
| 1-3 | first links | access violation at 0.04 s, executing a complete-object locator, in the C++ initialisers: `??__Eg_011c3264` constructs a `Setting`, whose constructor calls `GameSettingCollection::Instance()->vfn[1]` | the decomp writes `GameSettingCollection`'s vftable as the string literal `"\x40\x4b\x40"`, the address of its first slot: the constructor's store compiles to the original's bytes (`$SG2541` is mapped to 0x0101212c), but the program's vftable was that string, and slot 1 whatever the linker put after it | literals bound by what the original points at (step 2) |
| 4 | + literals, fields | same place, `call 0` | the original's vftable was copied with one slot: the unit's map places the 4-byte literal at 0x0101212c, and that end counted as the end of the original's item | a literal's placement ends nothing (as for short vftables); its locator slot comes too |
| 5 | + RTTI entries kept | the process exits at 0.03 s with 0xC0000417 (invalid CRT parameter) and no exception | the runtime's invalid-parameter handler terminates the process itself | `launch_probe.py` stops at INT3s in `__invoke_watson`, `__amsg_exit`, `_abort`, `___crtExitProcess` |
| 6 | same | stopped in `__invoke_watson` at 0.09 s: `_stricmp(NULL, ...)` from `Registry::AddSettingKey`, constructing the `Setting` `g_011c555c` | its name, `"bWarnOnMissingFileEntry:General"`, was copied from the image with 4 bytes, so it had no `:` and no section: tesmodel.cpp places its message literal at 0x0101d020 with the compiler's padding (96 bytes), the original packs the next string at 0x0101d07c, and the padded end cut it | a string literal's extent ends at its terminator (`tools/undefined_symbols.py`) |
| 7-8 | + string extents, placement ends | same stop | the stack shows `_stricmp(NULL, name)`: the NULL is the name of an entry already in the list, `g_011c3e54`, a `FloatSetting` the decomp declares as a 4-byte stub; the next global sat 4 bytes after it and the matched constructors wrote over each other's fields. (A check of every string pointer of the listed functions also found 3 more truncated strings, fixed by the placement-end rule) | writable variables get the original's layout |
| 9 | + original layout | access violation at 0.1 s in `NiRTTI`'s constructor (`??__Eg_011c7d74`): `this` in read-only data | the original's object there is `BSAnimGroupSequence::ms_kRTTI`, which the decomp declares const | variables the decomp declares const but the original writes get the original's layout too |
| 10 | + const variables | 0.13 s, 58 DLLs loaded: `AbstractHeap::BaseAllocate` calls slot 5 of an object's vftable, which holds the text `"s %s"` | a constructor stores its vftable by the name `DAT_010c1604`, which A1.4 aliased to the decomp's 1-slot copy of that vftable | A1.4 aliases at a short vftable get the original's bytes |
| 11 | + aliases | **every C++ initialiser runs and `WinMain` runs**: Steam (`steamclient.dll`, the overlay) and Direct3D (the NVIDIA driver) load, 106 DLLs; at 1.8 s `WinMain` starts `FalloutNVLauncher.exe` through `ShellExecuteA` and returns; an atexit destructor then closes an invalid handle (0xC0000008, raised only under a debugger) | `FUN_004da570` sends the game to its launcher when the adapter named in the settings (`sD3DDevice`, `"NVIDIA GeForce RTX 3080"` in FalloutPrefs.ini) is not the one Direct3D reports: in the relink they differ | open (milestone 2) |
| original | your plain image under the same probe | still running after 12 s, no launcher, settings unchanged | | |

**Where it stands**: the relink gets through the C runtime's start-up, all 17,725 game initialisers (most construct a
global object; 4,666 of those objects were declared smaller than the original's and overwrote their neighbours until
launch 9), Steam and Direct3D initialisation, and `WinMain`'s start-up as far as its hardware check, which the
original passes and the relink fails. The next step (milestone 2) is to find why: the settings may not have been read
from the INI files, or the adapter description differs. The probe supports that kind of work: `--break NAME` stops at
any function of the map with the call chain and 64 dwords of the stack.

The probe also protects your settings: the game writes `Documents\My Games\FalloutNV\*.ini` (on exit, and its launcher
on start), so each run first copies them to `C:\fnv-toolchain\link\prefs_backup\<time>\` and reports any that changed,
and it closes any program of the game folder the run started. Launch 11 started the launcher this way before that
safeguard existed; `FalloutPrefs.ini` was rewritten then (by the launcher or the relink's exit) and checked by hand:
903 lines, every section, the same adapter and resolution.

## Hazards for milestone 2

Things the link resolves but a boot may still trip on, in rough order of likely impact:

- **The hardware check** (launch 11): `WinMain` decides the adapter changed and starts the launcher instead of the
  game. The first thing to find out for milestone 2.
- **What the matcher cannot see.** Every launch failure so far was the same kind of thing: the matcher compares code
  with relocated fields masked, so the decomp can name any symbol at a relocated field (a string for a vftable, a
  4-byte stub for a 28-byte object, a const for a written variable, an alias to a vftable of 1 slot), and only a
  link shows it. `link.py` now checks every relocation of verified code and data against the image (step 2), but
  the declared sizes and constness of everything else are unverified.
- **Code reached only by name.** 57,000 relocations have no address to check against: references from code whose place
  in the original is unknown (functions units compile but do not list, decomp-only helpers) and, through them, more of
  the same. They link by name, to whatever defines that name, which is unverified code. 2,881 listed functions
  (645 KB) are not reached at all in the relink; the original reached them, so some path into them goes through such
  code. `tools/out/link.json` (`final (details)`) holds the reachability paths of every unresolved name a change
  introduces; the same machinery can list which listed functions are missing and why.
- **RTTI class identity** (findings section 12): every reference whose original address is known now goes to one
  owner per original vftable and type descriptor (86,263 references unified). What is left is quantified by
  `tools/rtti_split.py`: 3,520 references by name to a non-owner copy of a type descriptor (638 classes) and 131 to
  a non-owner vftable (6 classes), an upper bound (it counts sections the prune empties). Each makes a second class
  for `dynamic_cast` and `catch`.
- **Initialiser order**: the game's 17,725 initialisers run in the original's order, but the three libcpmt
  initialisers (`wclog`, `iosptrs`, `locale0`) run together after the first two game initialisers instead of at slots
  3, ~8,000 and ~17,700.
- **TLS**: the TLS template is 106,560 bytes (the original's: 709). Every object that defines the decomp's TLS block
  structure adds its own copy; the binding sends every access to one of them. Harmless, but each thread copies it.
- **Copies of data** (A1.4): names at an address a unit's static owns are generated copies of the original's bytes:
  right for constants, wrong if written. (A name inside another object's writable external variable now shares its
  storage: `plan_layout` provides both from `globals.obj`.) Statics keep the decomp's declared size and layout.
- **Traps**: 146 vftable slots and 2 table entries past the end of the original's item point at `_fnv_unreachable`
  (INT3). A crash there means the decomp's class or table is longer than the original's and something calls into the
  extra part.
- **Imports**: 272 against the original's 280, all from the same DLLs. Not imported: `CreateFileW`,
  `GlobalMemoryStatus`, user32's window hook and window-text functions, wsock32 #12: their callers are among the
  functions not reached. Imported in addition: `GetFullPathNameW` (a runtime function the relink pulls in).
- **Layout**: nothing is at its original address; anything that relies on addresses (the game's own pointer
  arithmetic across variables, hard-coded addresses in scripts or plugins such as NVSE) will not work until milestone
  3.

## Files

- `tools/link.py`: the planner and driver (this page). `tools/coff_edit.py`: COFF symbol and relocation edits, adding
  relocations and patching fields included. `tools/gen_code.py`: code islands and the initialiser table.
  `tools/x86_len.py`: IA-32 instruction lengths (it finds all 119,845 REL32 fields of the compiled objects).
- Checks: `tools/check_inittab.py` (every initialiser-table entry is a function start), `tools/rtti_split.py`
  (references to a non-owner copy of a vftable or type descriptor), `tools/launch_probe.py` (one run under a minimal
  debugger: exceptions, `--break` stops, call chains, settings backup, programs the run started).
- `tools/gen_globals.py` gained COMDAT sections, pointer-reached storage roots and a clearer error; it still writes
  the A1.4 `globals.obj` on its own. `tools/undefined_symbols.py`: a string literal's extent ends at its terminator.
- `patches/0001-Call-the-API-each-IAT-slot-imports-12-imports-were-c.patch`: the first source patch (14 units and
  `build/units.json`), on branch `fnv-spellcraft/a2.1-import-names` of the clone.
