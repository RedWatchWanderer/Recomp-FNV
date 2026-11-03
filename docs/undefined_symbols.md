# What the decomp's objects reference and nothing defines (plan A1.4)

Every one of the 2,988 units compiles and matches, but a linker never saw them together. This page is what `link.exe`
says when it does: every external symbol the objects reference that no object, runtime library or import library
defines, what each one is in the original, and how a relink can provide it. The data half is solved here
(`tools/gen_globals.py`); the function half is A2's.

Regenerate (each step reads the previous one's output; nothing here needs network access):

```
python tools/build_objs.py                                   # 2,988 objects -> C:\fnv-toolchain\obj (2 min)
python tools/undefined_symbols.py --doc docs/undefined_symbols.md   # -> tools/out/undefined.json + the tables below
python tools/gen_globals.py                                  # -> C:\fnv-toolchain\link\globals.obj + tools/out/globals_map.json
python tools/link_check.py --no-globals --implibs            # trial link, "before" (about 1 min each)
python tools/link_check.py --implibs                         # trial link, "after"
python tools/link_check.py --implibs --alias-functions       # preview: function names bound by address too
```

`undefined_symbols.py` also needs `tools/out/out_of_scope.json` (plan A1.3) and your plain image. The JSON outputs
hold names, addresses and counts only and stay in `tools/out/` (gitignored). `globals.obj` holds bytes of your game,
so it is written outside the repository and must never be shared.

## Why 174,378 names and not 5,648

The A1 survey counted 5,648 `DAT_` names that the source declares `extern` and never defines. The objects leave
**174,378** names undefined, plus `_WinMain@16`, which libcmt's `wincrt0.obj` needs (the decomp names WinMain
`?FUN_0086a850@@YGHIIII@Z`). The trial link without generated data reports exactly that: 174,379.

The reason is how the recipe is checked. `build_and_match.py` compares each relocation of a compiled function with
the original through the unit's `symbols` map, which binds a *name* to an *address*. Only the address has to be
right, so every unit is free to call or read anything under a name of its own: one global is `?DAT_011dea3c@@3PAUPlayerVirtual@@A`
in one unit and `?_g_thePlayer@@3PAUFUN_00950c20_self@@A` in another; a method the defining unit calls
`?Init@BaseFormComponent@@...` is `?FUN_00402d30@@...` elsewhere. A linker resolves by name, so nearly every
cross-unit reference is undefined. 115,000 of the function names and 15,000 of the data names are exactly this:
something *is* defined at that address, under another name.

What is undefined, by where the original has it (tables below, generated):

- **Address**: the recipe's own binding for 94% of names; else the slot of a compiler-emitted vftable whose address the
  recipe knows (the slot's value is read from your image); else the address a `DAT_`/`FUN_` name spells. 5,570
  names (all referenced only from code the recipe does not place) have none.
- **What objects define, and where**: the recipe binds the variables units define; the vftables and RTTI records the
  compiler emits are mostly unnamed, so the tool follows the original's pointers from each vftable the recipe binds
  (the locator before slot 0 leads to the type descriptor and the class hierarchy) and places 24,443 of them. A name
  at one of those addresses becomes an alias rather than a copy, and a generated pointer to one names it.
- **Kind**: data or function by the original section the address falls in, else by the declaration.
- **Resolution**: how a relink provides it. For data: `storage` (nothing defines the address: generated from your
  image), `alias` (an object defines that address under another name), `absolute` (a constant dressed as an address:
  no reference to it from a listed function is relocated in the original, or the "address" lies outside the image —
  `?DAT_01400000@@3HA` is the number 0x01400000), `import-slot` (an IAT slot), `library-data`, `placeholder`
  (referenced only by unplaced code, no address: zero storage, nothing from the image). For functions: `alias`,
  `alias-ambiguous` (defined at that address only under names that also stand for other functions), `library`
  (runtime code the decomp calls by a name of its own), `import-thunk`, `unlisted` (game code no unit compiles),
  `compiler-generated` (EH funclets, initialisers, atexit destructors), `nvapi`, `interior-code` (an address inside a
  recipe function), `library-interior`, `no-address`, `conflict`.

## How `tools/gen_globals.py` provides the data

`globals.obj` is a COFF object written byte by byte by the tool rather than a generated `.cpp`, because the decomp
references these variables under ~37,000 decorated names of every type (`?DAT_0118c710@@3PAUFoo@@A`, `_DAT_011c6d50`,
`?g_011c4ffc_arg0@@3QBDB`): a C++ file would have to reproduce each declaration exactly to get the same mangled name.
COFF lets the tool define any name at any offset, give it initial bytes, mark which words are pointers, and alias
names.

- **Storage keeps the original layout.** Each storage address starts a range that runs to the next address something
  else is known to own (a variable an object defines, runtime data, an IAT slot, another name, a directory, an EH
  table). Touching ranges merge into islands; each island is one section, `.rdata$G<address>`, `.data$G...`, `.bss$G...`
  (the zero-filled tail of `.data`) or `.tls$G...` (the `G` sorts before the linker's `.tls$ZZZ` end marker). Code that
  reaches a neighbouring variable through an offset from another still finds it. An island starts on a 16-byte
  boundary, padded, so `double` and SSE data keep their alignment.
- **Pointers are relocations, not numbers.** Your image's base relocations say which dwords are addresses (the
  original was linked `/FIXED:NO`, findings §10). Each becomes a DIR32 relocation: to the recipe function's symbol, the
  library symbol, the import, the variable an object defines (+ offset), or another island. A pointer to data nothing
  defines makes a new island, followed until nothing new turns up; such copies stop at the next address any pointer
  stored in data targets, because nothing names them (named variables keep the longer bound: code indexes into them
  with offsets no pointer reveals). An island never ends inside a pointer. So the generated data stays right wherever
  A2's linker puts things, long before the layout is byte-identical.
- **Aliases** are `/ALTERNATENAME:<name>=<definition>` directives in the object's `.drectve`: the linker uses the
  definition only when nothing defines the name itself. One variable stays one variable. A function name serves as a
  pointer target or alias only if the recipe binds it to that one address: some names stand for different functions in
  different units, and a link keeps one of them.
- **Constants** are absolute symbols; **placeholders** zero storage of the mangled type's size (64 bytes if unknown).
- **It checks itself.** After writing, the tool reads the object back and lays it out at the original addresses: every
  byte must equal your image, every relocation must resolve to the pointer the image holds, every name must sit at its
  own address. Last run: 504,316 bytes, 39,848 relocations, 36,715 names, 0 differences.

## Trial link

`tools/link_check.py` links every object (one per source: the recipe compiles ten sources twice, and both objects
define the same names), the SP1 runtime libraries and the import libraries, with the original's options
(`/SUBSYSTEM:WINDOWS /FIXED:NO /ENTRY:WinMainCRTStartup /SAFESEH:NO`), and classifies every name in link.exe's
LNK2001/LNK2019 messages. It writes nothing to the repository but `tools/out/link_check.json`.

Results of the last run (2026-11-03). The counts are link.exe's own LNK1120 number, and every name it lists is
classified; "import" is an `__imp_` name.

| run | inputs | unresolved | data | import | functions | LNK2005 | time |
|---|---|---:|---:|---:|---:|---:|---:|
| `before` | objects + SP1 runtime + the SDK's import libraries | 174,379 | 52,307 | 161 | 121,911 | 5,199 | 53 s |
| `before+implibs` | + import libraries made for the 7 DLLs the toolchain lacks | 174,323 | 52,307 | 115 | 121,901 | 5,199 | 53 s |
| `after` | objects + `globals.obj` + runtime + SDK import libraries | 121,984 | 6 | 52 | 121,926 | 5,199 | 69 s |
| **`after+implibs`** | **+ the 7 made import libraries** | **121,916** | **0** | **0** | **121,916** | 5,199 | 70 s |
| `after+implibs+function-aliases` | + an object of weak externals binding function names by address | 5,982 | 0 | 0 | 5,982 | 5,199 | 11 s |

- The 6 data names left in `after` are aliases of IAT slots whose DLL has no import library in the toolchain, so the
  name they alias is undefined too.
- `after` has 15 more function names than `before`: generated pointers to code nothing defines. They are named by the
  recipe's name for that address, or `_fnv_code_<address>`.
- The last run is a preview of A2. What it leaves: 5,095 names with no address, 335 bound to two addresses and 245 at
  unlisted game code (53 addresses). Also 196 reachable only through ambiguous names, 45 inside runtime sections, 38
  inside recipe functions, 15 generated code pointers, 7 compiler-generated, 4 NVAPI, 1 absolute, and `_WinMain@16`.
- The 5,199 LNK2005 messages cover the 5,128 names below, plus libcmt members that the decomp also defines.
- Binding 116,000 function names with `/ALTERNATENAME` on the command line kept link.exe busy for more than five
  minutes before it was stopped. The same aliases as COFF weak externals (storage class 105, search-alias) link in 11 s.

<!-- BEGIN GENERATED by tools/undefined_symbols.py; edit the script, not this part -->

Objects: 2,988 (`C:/fnv-toolchain/obj`). Referenced names no object defines: **174,378** — 52,468 declared or placed as data, 121,910 as functions. The runtime and import libraries resolve another 271 names.

### Data

One row per class of name, one column per way a relink can provide it (see the top of this page).

| class | storage | alias | absolute | import-slot | library-data | placeholder | total |
|---|---:|---:|---:|---:|---:|---:|---:|
| DAT_ | 13,364 | 7,135 | 15 | 126 | 1 |  | 20,641 |
| named | 23,349 | 8,122 | 18 | 38 |  | 139 | 31,666 |
| import | 2 |  |  | 158 |  | 1 | 161 |
| **all** | 36,715 | 15,257 | 33 | 322 | 1 | 140 | **52,468** |

`storage` names occupy 30,443 distinct addresses (bss 20,473, data 1,778, rdata 14,458, tls 6). Hazards among them: conflict 14, interior 109, static 554.

### Functions

| resolution | names | addresses |
|---|---:|---:|
| alias | 115,110 | 29,896 |
| alias-ambiguous | 196 | 33 |
| library | 823 | 145 |
| import-thunk | 11 | 10 |
| unlisted | 245 | 53 |
| compiler-generated | 7 | 7 |
| nvapi | 4 | 4 |
| library-interior | 45 | 2 |
| interior-code | 38 | 27 |
| absolute | 1 | 1 |
| conflict | 335 | 0 |
| no-address | 5,095 | 0 |
| **all** | **121,910** | |

Where the addresses come from: name 1,090, none 5,570, recipe 163,791, vftable 3,927.

### Functions with no definition at their address

Every function name whose address no unit and no library defines (A2 work). `alias`, `library` and `import-thunk` names are not listed: they need only a name binding.

| address | resolution | names | example |
|---|---|---:|---|
| 0x00401460 | unlisted | 41 | `?CopyMemoryBlock@@YAPAXPAXPBXI@Z` |
| 0x00402d40 | interior-code | 1 | `?Init@BaseFormComponent@@UAEXXZ` |
| 0x00402d60 | interior-code | 1 | `?CopyFromBase@BaseFormComponent@@UAEXPAV1@@Z` |
| 0x00402d70 | interior-code | 1 | `?CompareWithBase@BaseFormComponent@@UAE_NPAV1@@Z` |
| 0x00404d80 | unlisted | 2 | `?FUN_00404d80@fnv_00a65400@@YAHPADIPBD@Z` |
| 0x00404da0 | unlisted | 2 | `??1SettingPointerMap@@UAE@XZ` |
| 0x00406cc0 | unlisted | 11 | `?FUN_00406cc0@@YAMM@Z` |
| 0x00406d50 | unlisted | 29 | `?AppendPreview@@YAHPADIPBD@Z` |
| 0x0042f570 | unlisted | 2 | `??0BoundObjectArray@@QAE@XZ` |
| 0x0042f5a0 | unlisted | 6 | `?FUN_0042f5a0@@YAIII@Z` |
| 0x0043b9d0 | unlisted | 5 | `?BNStrchr@@YAPADPADH@Z` |
| 0x00447300 | unlisted | 4 | `?F447300@xLoader@fnv_00950c20@@QAEPAUxList@2@PBD0H@Z` |
| 0x0044a6f0 | interior-code | 1 | `?FUN_0044a6f0@TriString@fnv_00ab5ec0@@QAEXII@Z` |
| 0x0044aa30 | interior-code | 1 | `?FUN_0044aa30@FnvString@@QAE_NI@Z` |
| 0x0044ab60 | interior-code | 1 | `?FUN_0044ab60@FnvString@@QAEXI@Z` |
| 0x004564f0 | unlisted | 9 | `?BatchCompare@@YAHPBD0I@Z` |
| 0x0045cfe0 | unlisted | 3 | `??0GlobalObject2_0045cfe0@@QAE@PBD0@Z` |
| 0x00462d40 | unlisted | 4 | `?FUN_00462d40@@YAHPBDHHHHPADH1H@Z` |
| 0x0046fd30 | unlisted | 1 | `?_mbsicmp@@YAHPBE0@Z` |
| 0x00481230 | unlisted | 3 | `?FUN_00481230@BipedHelper_46ec10@@QAEPBDH@Z` |
| 0x00481280 | unlisted | 2 | `?FUN_00481280@ArmorNames@@QAEPBDH@Z` |
| 0x004812f0 | unlisted | 9 | `?AudStrStr@@YAHPADPBD@Z` |
| 0x00481310 | unlisted | 1 | `?FUN_00481310@FUN_00481310_shell@@QAEXXZ` |
| 0x004e4430 | unlisted | 8 | `?CeilF@@YAMM@Z` |
| 0x004e4470 | unlisted | 6 | `?FUN_004e4470@fnv_008ad1c0@@YAMM@Z` |
| 0x004e44d0 | unlisted | 1 | `?FUN_004e44d0@@YAMM@Z` |
| 0x004f6e40 | unlisted | 4 | `?ArcCos@fnv_00952290@@YAMM@Z` |
| 0x004f6e60 | unlisted | 1 | `?FUN_004f6e60@RegionAnswer@@QAE_NXZ` |
| 0x0050f9a0 | unlisted | 11 | `?FUN_0050f9a0@ABDHelper_47d220@fnv_0047d220@@QAEXPAVTESLevItem@@@Z` |
| 0x005dc270 | unlisted | 1 | `?FUN_005dc270@fnv_0094ae40@@YAMM@Z` |
| 0x00631840 | unlisted | 1 | `?Update@FUN_0061ffb0@@UAEXXZ` |
| 0x0065de30 | unlisted | 8 | `??0FUN_0065de30@@QAE@ABU0@@Z` |
| 0x0065de40 | unlisted | 1 | `?Alloc@FUN_0065d4e0_Pool@@QAEII@Z` |
| 0x007cad50 | interior-code | 1 | `?FUN_007cad50@FUN_00438690@@QAEIXZ` |
| 0x008d0420 | unlisted | 1 | `?vfn_250@MiddleHighProcess@@UAEXXZ` |
| 0x008d0430 | unlisted | 13 | `?FUN_008d0430@ActorShell@fnv_0090f3f0@@QAEPAUInfo@2@XZ` |
| 0x009fea2a | nvapi | 1 | `?FUN_009fea2a@fnv_004da670@@YAHXZ` |
| 0x009fead6 | nvapi | 1 | `?FUN_009fead6@fnv_004da670@@YAHHPAH@Z` |
| 0x009feae8 | nvapi | 1 | `?FUN_009feae8@fnv_004da670@@YAHPAHPAI@Z` |
| 0x009febd8 | nvapi | 1 | `?FUN_009febd8@fnv_004da670@@YAHPAXPAH@Z` |
| 0x00a62110 | interior-code | 1 | `?FUN_00a62110@@YAXXZ` |
| 0x00aa13f0 | interior-code | 1 | `?FUN_00aa13f0@@YAXPAX@Z` |
| 0x00aa1450 | interior-code | 1 | `?FUN_00aa1450@@YAXPAX@Z` |
| 0x00aa1750 | unlisted | 2 | `?FileRead@NiFile@@QAEIPAXI@Z` |
| 0x00aa1810 | unlisted | 2 | `?FUN_00aa1810@FUN_00aff950_shell@@QAEIPAXI@Z` |
| 0x00aa3e90 | interior-code | 1 | `?FUN_00aa3e90@Pool_b899a0@@QAEXPAX@Z` |
| 0x00aa77e0 | unlisted | 1 | `?v00@FUN_00aa7400@@UAEXXZ` |
| 0x00aa7830 | unlisted | 15 | `??1BVecQ@fnv_00b044a0@@QAE@XZ` |
| 0x00aa7840 | unlisted | 1 | `?v00@HeapBlockBase@@UAEXXZ` |
| 0x00aa78a0 | unlisted | 1 | `??0FUN_00aa78a0@@QAE@IIPBD_N@Z` |
| 0x00aa7930 | unlisted | 1 | `?FUN_00aa7930@FakeHeap@@QAEXXZ` |
| 0x00aa8610 | unlisted | 1 | `?_access_s@@YAIPBXIIPAX@Z` |
| 0x00aa8660 | unlisted | 1 | `?WriteBytesToFile@NiFile@@KAIPBXIIPAU_iobuf@@@Z` |
| 0x00ad7000 | unlisted | 1 | `?FUN_00ad7000@FUN_00ad7000_stub@@QAEXXZ` |
| 0x00ad7020 | unlisted | 1 | `?FUN_00ad7020@C@@QAEXH@Z` |
| 0x00af25b0 | unlisted | 1 | `?FUN_00af25b0@FUN_00af2420_class@@QAEXPAPAX@Z` |
| 0x00c8b4f0 | interior-code | 1 | `?FUN_00c8b4f0@fnv_00cc6830@@YAXPAXH@Z` |
| 0x00c926a0 | interior-code | 1 | `?AddBodiesToSystem@@YA?AUMatchStatus@@PAUMatchWorld@@PAUFUN_00d065e0@@@Z` |
| 0x00c92950 | interior-code | 1 | `_FUN_00c92950` |
| 0x00cb0ad0 | interior-code | 1 | `_FUN_00cb0ad0` |
| 0x00cb26e0 | unlisted | 15 | `?CallSub@SubObj@@QAEXPAUBlock64@@@Z` |
| 0x00cf8690 | unlisted | 2 | `?FUN_00cf8690@@YAXPAUhkAabbUint32@@PBU1@@Z` |
| 0x00d234e0 | interior-code | 1 | `?FUN_00d234e0@@YAXPAUIntersectionContext@@PAUPlaneRecord@@PBT__m128@@@Z` |
| 0x00d470f0 | interior-code | 12 | `?GetLastNodeFlag@ClassInfo@@QBE?AUhkBoolRet@@XZ` |
| 0x00d48950 | interior-code | 1 | `?FUN_00d48950@@YAHPAX000@Z` |
| 0x00d63430 | unlisted | 1 | `?ActionAddedCallback@hkpWorldMemoryViewer@FUN_00d63340@fnv_00d63340@@UAEXPAX@Z` |
| 0x00d63440 | interior-code | 1 | `?WorldDeletedCallback@hkpWorldMemoryViewer@FUN_00d63340@fnv_00d63340@@UAEXPAX@Z` |
| 0x00d68220 | unlisted | 1 | `?entity0@FUN_00d67ce0@@UAEXXZ` |
| 0x00d6c030 | interior-code | 1 | `?FUN_00d6c030@@YAXPAUD6Owner@@PAUV16@@PAUD6Idx@@PAX3@Z` |
| 0x00da8390 | interior-code | 1 | `?FUN_00da8390@@YAHPBUCollision_vector@@0@Z` |
| 0x00dd9d70 | interior-code | 1 | `?FUN_00dd9d70@@YAIXZ` |
| 0x00df9ae0 | interior-code | 1 | `?FUN_00df9ae0@@YANXZ` |
| 0x00e012b0 | unlisted | 1 | `?d8@FUN_00e49fe0@@UAEXXZ` |
| 0x00e012d0 | interior-code | 1 | `?Test@RayCollectionE49@@UAEXXZ` |
| 0x00e012e0 | interior-code | 1 | `?d14@FUN_00e49fe0@@UAEXXZ` |
| 0x00e08380 | interior-code | 1 | `_FUN_00e08380` |
| 0x00e349c0 | interior-code | 1 | `?FUN_00e349c0@fnv_00e359f0@@YAXHHHHHHHH@Z` |
| 0x00ec7c6b | library-interior | 44 | `?FUN_00ec7c6b@addb18@@YAHPAXIPBXI@Z` |
| 0x00eccd99 | library-interior | 1 | `_doexit` |
| 0x00fda290 | unlisted | 1 | `?FUN_00fda290@@YAXXZ` |
| 0x00fda2a0 | unlisted | 1 | `?FUN_00fda2a0@fnv_00a01000@@YAXXZ` |
| 0x00fdad30 | compiler-generated | 1 | `_FUN_00fdad30` |
| 0x00fdad60 | compiler-generated | 1 | `?FUN_00fdad60@@YAXXZ` |
| 0x00fdad80 | compiler-generated | 1 | `?FUN_00fdad80@@YAXXZ` |
| 0x00fdae10 | compiler-generated | 1 | `?FUN_00fdae10@@YAXXZ` |
| 0x00fdb140 | compiler-generated | 1 | `_FUN_00fdb140` |
| 0x00fdb2a0 | unlisted | 1 | `?FUN_00fdb2a0@@YAXXZ` |
| 0x00fdb2b0 | unlisted | 1 | `?FUN_00fdb2b0@@YAXXZ` |
| 0x00fdc3f0 | unlisted | 1 | `?FUN_00fdc3f0@fnv_00b00980@@YAXXZ` |
| 0x00fdd3b0 | unlisted | 1 | `?UNK_00fdd3b0@@3DA` |
| 0x00fdd690 | unlisted | 1 | `?FUN_00fdd690@@YAXXZ` |
| 0x00fde2a0 | compiler-generated | 1 | `?FUN_00fde2a0@@3PAXA` |
| 0x00fde350 | compiler-generated | 1 | `_FUN_00fde350` |

### Names without a usable address

5,095 function names have no recipe binding, no vftable slot and no `DAT_`/`FUN_` address (the data names in that state are the `placeholder` column); 335 function names are bound to two or more addresses, none of which their own name spells.

### Resolved by the libraries

AdvAPI32.Lib 5, Gdi32.Lib 1, Kernel32.Lib 81, Ole32.Lib 8, User32.Lib 25, WSock32.Lib 7, WinMM.Lib 1, d3d9.lib 1, libcmt.lib 127, libcpmt.lib 13, oldnames.lib 1, shell32.lib 1. Of the names the recipe binds to an address, 27 disagree with where the library puts them (`docs/out_of_scope.md`, "Recipe names a relink would resolve differently").

### Link hazards the symbol tables show

A link resolves each name once, so wherever the recipe lets one name mean two things, one of the meanings is lost without an error. None of these stops the link; each makes a relink run something the original did not.

- 26 names are defined by an object and bound by the recipe to more than one address: a link sends every reference to the definition.
- 365 undefined names are bound to two or more addresses (14 data, 351 functions). The generator keeps the binding a `DAT_` name spells, else the one most units use.
- 5,128 names are defined by more than one linked object outside a COMDAT, or in a no-duplicates COMDAT (LNK2005).
- One class of the original is several classes in the objects: 1,214 of 2,328 placed vftables and 1,096 of 1,970 placed type descriptors carry two or more names (up to 153 for one descriptor), each unit its own. A relink gives each name its own vftable and RTTI; RTTI compares classes by name, so a `dynamic_cast` or `catch` across units that named the class differently fails.
- Import libraries the toolchain lacks: binkw32.dll, d3dx9_38.dll, dinput8.dll, dsound.dll, libvorbisfile.dll, steam_api.dll, xinput1_3.dll.
- 12 import names a toolchain library resolves to another function than the IAT slot the recipe binds them to (the matcher compares the slot address, never the name):

| name | slot | the original imports | a link imports |
|---|---|---|---|
| `__imp__GetComputerNameA@8` | 0x00fdf014 | ADVAPI32.dll!GetUserNameA | KERNEL32.dll!GetComputerNameA |
| `__imp__DestroyWindow@4` | 0x00fdf058 | KERNEL32.dll!DeleteCriticalSection | USER32.dll!DestroyWindow |
| `__imp__lstrcpyA@8` | 0x00fdf06c | KERNEL32.dll!CompareFileTime | KERNEL32.dll!lstrcpyA |
| `__imp__lstrcpy@8` | 0x00fdf078 | KERNEL32.dll!lstrcpyA | KERNEL32.dll!lstrcpy |
| `__imp__DeleteObject@4` | 0x00fdf07c | KERNEL32.dll!CloseHandle | GDI32.dll!DeleteObject |
| `__imp__GetSystemTime@4` | 0x00fdf0d8 | KERNEL32.dll!GetLocalTime | KERNEL32.dll!GetSystemTime |
| `__imp__CoCreateGuid@4` | 0x00fdf0e0 | KERNEL32.dll!GetSystemTime | ole32.dll!CoCreateGuid |
| `__imp__TryEnterCriticalSection@4` | 0x00fdf1c4 | KERNEL32.dll!InterlockedDecrement | KERNEL32.dll!TryEnterCriticalSection |
| `__imp__IsBadCodePtr@4` | 0x00fdf1c4 | KERNEL32.dll!InterlockedDecrement | KERNEL32.dll!IsBadCodePtr |
| `__imp__GetForegroundWindow@0` | 0x00fdf2fc | USER32.dll!GetActiveWindow | USER32.dll!GetForegroundWindow |
| `__imp__SetThreadPriorityBoost@8` | 0x00fdf3b0 | binkw32.dll!_BinkPause@8 | KERNEL32.dll!SetThreadPriorityBoost |
| `__imp__GetModuleHandleA@4` | 0x00fdf454 | ole32.dll!CoInitialize | KERNEL32.dll!GetModuleHandleA |

<!-- END GENERATED -->
