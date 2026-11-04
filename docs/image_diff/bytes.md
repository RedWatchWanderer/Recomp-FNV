# Static check W5 "bytes": the relink against the original, item by item, from the objects the link consumed

(Worker W5 of eight, 2026-11-03/04; the common spec is `docs/image_diff/spec.md`. Tools: `tools/image_diff/bytes.py`
(standard library only) and `tools/image_diff/bytes_calls.py` (the behaviour evidence; needs capstone 5.0.9,
installed per user for the Python 3.8.2 on PATH). Output: `tools/out/image_diff_bytes.json`, gitignored, 34.6 MB,
173,131 items, names, addresses and sizes only.)

```
python tools/image_diff/bytes.py              # stages 1 and 2, about 1 minute, Python 3.8, standard library
python tools/image_diff/bytes.py --stage 1    # the calibration only (30 s)
python tools/image_diff/bytes_calls.py        # what the call sites of the stop groups do with the result
```

## What this method looks at, and why it is a different view

The other workers start from the executable (its relocations, its symbols, Ghidra, the link's records, a running
game). W5 starts from the **input side of the link**: the COFF objects link.exe was handed. An object says, for
every relocated field of every piece, *where* the field is and *what kind* it is (an absolute address, a
call-relative displacement, a TLS offset), *which symbol plus which addend* it names, and how long each piece is.
That is exactly what the byte matcher masks and never checks: it compares a function's bytes with the relocated
fields masked, and checks each field only through the unit's own name for it. So this check compares, for every
item the relink places:

- **every byte outside the object's fields directly** (class B when one differs);
- **every field through T**: the original's target X is read from the original's bytes at the field, the relink's
  target Y from the relink's bytes at the same offset (DIR32: the dword; REL32: site + 4 + displacement; SECREL: the
  offset into .tls), and Y must be T(X), the storage the relink places for X (class C when Y is another storage, D
  when Y is 0 or the trap `_fnv_unreachable`);
- **both images' base relocations as a second opinion** on every absolute field: an address on one side and a
  number on the other is B (the matcher cannot see that either: the field is masked);
- **the relink's storage against the original's extent**: a storage that ends before the original's item does (the
  next placed symbol, or the object section's next symbol, comes first) is A, with both lengths.

**Inputs (accepted by the manager).** The snapshot holds the exe, the map and the three generated objects, but not
the 2,280 objects link.py edited. W5 takes every object from the path the response file
`C:/fnv-toolchain/link/FalloutNV_relink.rsp` names (2,280 edited copies in `C:/fnv-toolchain/link/obj`, 708 unedited
ones in `C:/fnv-toolchain/obj`), and checks that every edited object is older than the exe and that the link
folder's exe and generated objects hash-equal the snapshot's (they do; the rsp's SHA-256 is in the JSON). The
pristine objects would have been wrong: link.py added 88 relocations (addresses the decomp holds as numbers),
deleted 10 (numbers the decomp relocates) and redirected tens of thousands. Runtime code's original addresses come
from the A1.3 inventory (`tools/out/out_of_scope.json` of the main checkout, the one the link read; SHA-256 in the
JSON): an identification that is wrong there is invisible here (W3 and W1 do not depend on it).

## T: what the relink places for an original address

T is a placement table built from the inputs' names and section names, never from the fields it then checks
(a field cannot vouch for itself):

| placement | original address from | relink address from | count |
|---|---|---|---:|
| listed function | `build/units.json` | the map, through the edited object's symbol at the listed symbol's index (renames such as `$fnv<address>` follow) | 65,794 |
| code.obj island | section `.text$fnv<address>` | its own section group in the map | 1,384 |
| globals.obj island | section `.<kind>$G<address>` | its own section group in the map | 3,454 |
| runtime section | the A1.3 inventory's items | the map's name in the same `libcmt:`/`libcpmt:` member | 581 |
| import slot / thunk | both import directories, by DLL and name or ordinal | | 271 / 10 |
| object data | a name every unit's map binds to one address | the map | 6,759 |
| runtime data | the same, only where the original holds the member's bytes at that address | the map | 57 |

Two details of the islands cost the most time and are worth knowing for any tool that reads globals.obj (the
compile step included): an island section's name carries the original address of its **first item**, but the
section starts with padding that keeps the original address modulo the section's alignment (offset 8 of
`.bss$G011c3208` is 0x011c3208), and it can end in padding too. The names inside an island say where offset 0 is; an
island with no names inside (1 in 3) has only the section alignment to say it, and the island's own end comes from
`link_globals_map.json`. Getting this wrong by 4 to 12 bytes produced 96,829 false C fields in the first run and
about 1,300 false data findings later; both are fixed.

**Code is identity, data is settled over every reference.** A call or a function pointer must reach exactly the
placement for its target. Data that two placements stand for (a decomp object's descriptor and the original's copy,
a decomp vftable and the copy link.py gave it) is not judged field by field: every field's (X, Y) is recorded, and
at the end an address reached at two or more storages is C when the storage carries identity (code, writable data, a
vftable, a type descriptor). Each extra storage's bytes are compared with the original's then: equal bytes make the
split a note (equal code behaves the same; a descriptor with the original's name still matches by name), other bytes
or writable storage a stop (a write through one copy is not seen through the other). Read-only copies of equal bytes
are counted and not flagged: the original pooled its literals, and a unit's own copy is the same constant (1,508).

**Targets no placement stands for are followed.** A field that reaches a literal, an EH handler or funclet, an EH
table, a locator or a base class array no name places is followed to the object piece the relink holds there (an
object section placed by a public symbol, or learned from the relink's own field values: Y minus the addend minus the
symbol's value), and that piece is compared in its turn over the original's extent at X, its own relocations as
fields, until nothing new turns up (29,825 pieces, 686 KB, 43,794 fields). A string's extent is its terminator, a
type descriptor's ends after its name, a `__real@`/`__xmm@` constant has its size in its name, code ends before its
INT3 padding, and a runtime member's piece is the member's own size. A followed piece that lands in a storage the
relink places for another original address is C (a neighbour) when its bytes differ, and always when it is writable.

**A symbol plus an addend past its own storage** (found while checking W1's island-boundary bindings, below): the
object's relocation names a symbol and an addend; when the addend runs past the end of the storage that symbol has
in the relink (its globals.obj island, or its own object section), the field reaches whatever follows that storage in
the relink, not the original's next item. That is C, whatever bytes happen to be there.

## Stage 1, the calibration: code (passed, the manager's review)

| what | items | bytes | fields |
|---|---:|---:|---:|
| placed listed functions | 65,794 | 10,798,622 | 475,607 |
| code.obj islands | 1,384 | 87,977 | 7,411 |
| code they reach that no placement names (EH handlers, funclets, unlisted code) | 4,535 | 130,674 | 14,052 |
| listed functions not in the map | 2,873 entries | | |

**0 bytes differ outside the fields.** Fields: 481,423 reach T(X); 15,361 reach data no placement names (followed in
stage 2); 0 B; 0 D; **286 C**: 239 calls and pointers that reach another function than the original's, and 47 data
references bound past the end of an island (below). Those are findings, not calibration error: each is checked by
name and in both images' bytes.

### The calls that reach other code, grouped, with their behaviour

One rule candidate covers all of them, `bind-call-by-address`: *a call or reference whose original target address has
a storage in the relink binds to that storage (identity by address, as type descriptors are bound now); by name only
where no original address is known.* The JSON's `groups` lists every group (`rule`, fields, functions, the original
target and the relink target with addresses through T, `severity`, `reason`, the sites). Severity is by behaviour:
equal semantics and return value is a note (identity debt, the layout for milestone 3), anything a caller can observe
is a stop. The evidence comes from `bytes_calls.py`, which disassembles both sides. The table has every group code
reaches: 334 fields, the 239 of stage 1 and 95 in EH funclets and runtime code the comparison followed in stage 2.

| fields | functions | the original calls | the relink calls | behaviour | severity |
|---:|---:|---|---|---|---|
| 119 | 52 | 0x00406d00, the game's wrapper (the recipe names it `_sprintf_s`) | libcmt `_sprintf_s` | both end in libcmt's `_vsprintf_s_l(buffer, size, format, NULL, arguments)`: the wrapper through `_vsprintf_s`, `sprintf_s` directly. Truncation, the invalid-parameter handler and the return value are that one routine's, so **no site can differ** | note |
| 71 | 40 | 0x00ec61c0, libcmt `memset` | the decomp's `_FUN_00ec61c0` (blk_00d80000_o2.cpp) | the byte loop compiles at /O2 to a call of the runtime's `memset` and returns `destination`: memset's contract, size 0 included (nothing written); the original's memset only adds an SSE2 path. No call site reads the return value (36 overwrite EAX, 30 call on, the rest branch or return without reading it; one `xor eax, eax`) | note |
| 67 + 3 + 1 | 63 | 0x0040fbe0, 0x00a29680 and zlib's `_tr_static_init`, empty functions | libcmt's empty placement `operator delete`, an ICF-folded empty destructor | both return at once | note |
| 15 | 8 | 0x004e4470, the original's float `cos` (an island) | a decomp `?cos@@YAMM@Z` COMDAT | the same inline function by name | note |
| 15 + 1 | 16 | 0x0044a540 and 0x00b09f70, the game's copies of `std::string::~basic_string` | libcpmt's | both call `_Tidy`, which frees through `operator delete`, the game's allocator in the relink (listed FUN_00401030, relink 0x00762c90) | note |
| 25 | 22 | inline `NiPointer` destructors and closures, small constructors (21), atexit destructors (4) | another unit's COMDAT copy | the original's code | note |
| 9 | 6 | 0x004564f0, game code the recipe names `__mbsnicmp` | libcmt `__mbsnicmp` | the same function by name | note |
| 4 | 4 | 0x0043b9d0, a strchr copy (island) | the listed copy at 0x00cb1140 | the same function by name | note |
| 1 + 1 | 2 | the game's `basic_ios<wchar_t>::init` (listed FUN_00ad0470, not placed), the game's `basic_ios` destructor | libcpmt's | the same std template: both call `ios_base::_Init`, `widen`, `clear` / ios_base's destructor | note |
| 1 | 1 | 0x00404dc0, the game's stricmp copy | libcmt `_stricmp` | the same function by name | note |
| **1** | **1** | 0x00ec67aa, libcmt `tolower` | libcmt `__tolower` (C `_tolower`) | the caller, `FUN_00ec1d50_class::HashString` (blk_00ec0000_od.cpp), uses the result: `_tolower` returns `c - 'A' + 'a'` for every character where `tolower` changes only A..Z, so the hash of any string with a lowercase letter, digit or punctuation differs from the original's. Harmless only if every insert and lookup of that table goes through this function and nothing keeps or orders by the hashes. **Source fix**: the unit declares `_tolower` (line 2373) where the original calls `tolower` | **stop** |

("By name" uses the recipe's names for game code and only the A1.3 inventory's for runtime code: a unit's map names
0x00ec67aa both `_tolower` and `__tolower`, two runtime functions that behave differently.)

The same rule covers 36 groups that data reaches (vftable slots and throw infos of `std::logic_error`, `length_error`,
`out_of_range`, `runtime_error`, `bad_alloc`, `basic_ios`, `basic_ostream`): the original's linker took the game's
copies for libcpmt's own references, the relink keeps libcpmt's. `bytes_calls.py` shows both sides calling the same
routines (`std::exception`'s copy constructor and destructor, `basic_string`'s copy constructor or `_Tidy`, the game's
`operator delete`): 35 notes. The 36th is a stop: slot 0 of the decomp's 1-slot `??_7SpawnedBase@@6B@` (below)
reaches an empty function (`ret`, ICF-folded destructors) where the original's slot holds CpuObject's deleting
destructor (0x00dd55a0), which destroys a member, frees the object and makes a virtual call.

## Stage 2: data

globals.obj's 3,454 islands (1.85 MB, 104,942 fields) cut into the original's items at the known starts; 6,759 object
data placements and 57 runtime ones (167 KB); the 29,825 followed pieces; the 280 import slots; the 51,142 slots of
the C++ initialiser table against code.obj's `.CRT$XCT`/`.CRT$XCV` (17,725 fields); slot -1 of every vftable; the
identity of every address any compared field reaches; and every target of the original's base relocations that
nothing in the relink stands for.

### W1's island-boundary bindings, from the objects' side: confirmed, and the class counted

Rule candidate `bind-offset-by-address`: *a reference written as a name plus an offset that runs past the end of the
name's island binds by the original address it stands for, not by the name.* The test is the object's own
relocation: its symbol, its addend, and the end of the storage that symbol has in the relink. Across the image:
**47 fields in 25 functions, 11 original addresses (9 writable)**, every one in a listed function:

| original target | fields | the relocation | where it lands in the relink | W1 |
|---|---:|---|---|---|
| 0x011ff588 (water shader constants) | 2 | `?g_akPixelConstantsB824B0@@3PAUShaderConstantB824B0@@A` + 0x10 (watershader.cpp's destructor, field at 0x00b82619); the name's island is 0x011ff548..0x011ff584 | 0x01191958, 16 bytes below the island the relink gives 0x011ff588 (0x01191968): the `rep movsd` source | confirmed |
| 0x01201100 | 2 | an island's symbol + its size (island 0x011ff588..0x012010fc) | 0x011934e0, the storage of 0x01201170 (lighting30shader) | confirmed |
| 0x010c92f0 (a double) | 3 | `?components@RayMask@@2QBW4Component@1@B` + 0x10 (hkp) | past the 16-byte RayMask table, not the relink's 0x01059400 | the hkp table: confirmed |
| 0x010cb448 (`__real@3ff0041893780000`) | 1 | island 0x010cb438..0x010cb448's symbol + 0x10 (hkpCollideTriangleUtil) | past that island, not the relink's 0x00fbaf98 | |
| 0x011fa0cc, 0x011ff4d4, 0x011ff4d8, 0x011ff584, 0x012010fc, 0x01201b3c, 0x011ac04a | 20, 2, 2, 2, 2, 9, 2 | an island's symbol + its size (shader light constants, water, refraction, a renderer table) | just past those islands, where the relink places nothing | |

**PathBounds's -FLT_MAX read as 0.0**: confirmed, but another class. The field at 0x0069be0c
(`PathBounds69B::FUN_0069be00`) reaches the decomp's own `kNegMax`, a zero variable blk_00680000_od.cpp defines;
`kNegMax` (0x01015f5c) has 19 storages in the relink and this is the one with other bytes (B, stop).

**The TLS split**: confirmed. The compared fields reach 30 original TLS offsets at **219** relink TLS offsets; 21 of the
30 are reached at two or more (W1 counts 221 for 32 over every relink TLS field). The flag at .tls+0x268 (`bEcho`,
the console echo of condition functions) is reached at 104: each condition function in tesconditionfunctions.cpp
names it its own way, and each name became its own TLS variable.

**W4's zero slot -1 at 0x010ce838**: confirmed: the globals copy of `hkpBvTreeStreamAgent`'s vftable (relink
0x0105d468) holds 0 at slot -1, one of the 205 vftables without their locator.

## Results

`tools/out/image_diff_bytes.json`: 173,131 items, one per original address (the worst class of its rows; `copies`
says how many relink storages were compared for it).

| class | stop | debt | note | total |
|---|---:|---:|---:|---:|
| A extent or layout | 5 | | 1,114 | 1,119 |
| B content | 6 | | 1 | 7 |
| C identity | 91 | | 1,305 | 1,396 |
| D empty or trapped | 205 | 12 | 1 | 218 |
| F not in the relink | | | 6,885 | 6,885 |
| OK | | | | 163,506 |

A difference in a storage nothing reaches (no compared field, no address field of the relink) is a dead copy and
only a note: 5 such (4 object data, 1 vftable).

### The findings that matter (stop, 307 items), by kind, with a suggested link rule each

| group | items | worked example | suggested link rule |
|---|---:|---|---|
| **D: vftable without its locator** | 205 | `BaseFormComponent`'s vftable at 0x01011d68 is in a globals.obj island that starts at the vftable; slot -1 (0x01011d64, the pointer to the complete object locator) is outside it, so the relink holds 0 there. Something in the relink stores or points at each of the 205 (a 206th is a dead copy). They are vftables the decomp declares as plain data (`?DAT_01011d68@@3HA`, `?kVtbl_ExtraDataList@@3PAPAXA`, 18 `BSSimpleArray`, 7 `NiTMapBase`, launch 57's `hkpBvTreeStreamAgent`, ...), which option A does not see as vftables. `dynamic_cast` or `typeid` on such an object reads a null locator | an island that starts at a vftable the original gives a locator starts 4 bytes earlier (the locator pointer, bound to option A's copy): option A for every run the original has a locator for, not only for `??_7` names |
| **C: a reference bound past its name's island** | 25 | the 47 fields above, one row per function holding them | `bind-offset-by-address` |
| **C: TLS variable reached at several storages** | 21 | .tls+0x268 at 104 relink offsets (above); `_g_tlsMode` (.tls+0x2b4) at 51 | bind every SECREL relocation by the original TLS offset, as DIR32 ones are bound by address: one storage per original TLS variable (link.json still counts 1,980 TLS fields "bound by name") |
| **C: a call or slot reaches other behaviour** | 3 | the `tolower` call of `HashString` (2 rows: the caller and the address); SpawnedBase's slot 0 | `bind-call-by-address`; for `tolower` a source fix |
| **C: descriptor, vftable, static, string or data reached at two storages** | 42 | `TESFaction`'s descriptor 0x01184704: 9 fields reach the original's copy, 5 the decomp object's `??_R0?AVTESFaction@@@8`. `__tls_index`: 1,060 fields reach libcmt's (the loader writes it), 11 the decomp's `?DAT_0126fd98@@3IA`, which nothing writes. `codecvt<char,char,int>::id` has two storages. The writable 0x011872b4 is reached 8 times at the read-only literal "CELL:" (`??_C@_05NKAJLMPP@CELL?3?$AA@`). Launch 57's agent vftable: the listed `hkpBvTreeStreamAgent::FUN_00d2eae0` still stores the decomp's 4-slot static `_g_vtblAgent` (field +5, relink 0x00fba400), a static of the defining object the by-name rule never reached. `hkVector4Util::magicQuad` (0x011b1bd0) has 3 storages, `NiTObjectArray::Set`'s `kNull` (0x012024f0) 2 | every reference to an original address goes to the one storage the link gives it, the references of the defining object to its own (static) symbols included |
| **A: a vftable or TLS variable cut short** | 4 | the listed `FUN_00dd52a0_cls::InitFromSource` (hkpmoppshapemediator.cpp) stores `??_7SpawnedBase@@6B@`, the decomp's **1-slot** vftable, where the original stores a 10-slot one (0x010d7bb8); `g_LowProcessState` (TLS 0x01272000) is 1 byte of the original's 4 | a short vftable the original's code stores is replaced by the original's for references by any symbol, its own object's included (launch 57 handled references by other names); a TLS variable gets the original's TLS layout |
| **B: a constant with another value; A: an RTTI array cut short** | 6 + 1 | `kNegMax`'s zero copy (PathBounds, above); `__real@4069000000000000` (200.0) stands where the original reads 256.0 (0x010231d8); SpawnedBase's own base class array (`??_R2SpawnedBase@@8`, 1 entry of the original's 5), read by the RTTI runtime | read-only data keeps an object's definition only with the original's bytes over the original's extent (link.py's literal rule, extended to every object piece a verified field reaches) |

### The constants stored shorter than the original's item: every read decoded

Eight constants (and zlib's `inflate::order`) have a relink storage shorter than the gap to the next known start in
the original. Whether that matters depends on how wide the reads are, so `bytes_calls.py --widths` decodes every
instruction of the original that reads each item (its base relocations into it, inside code) and every instruction of
the relink that reads the decomp's storage. Severity follows: a read wider than the decomp's storage reads its
neighbour (stop, the instruction named); otherwise a note. None reads past the storage:

| original | item / decomp's storage | the original's reads | the relink's reads of this storage | severity |
|---|---|---|---|---|
| `?DAT_010959f4@@3MB` | 16 / 4 | 33, 4 bytes at +0 (`fld`, `fcomp`) | 3, 4 bytes at +0 | note |
| `_fnvNegMax` 0x0109696c | 12 / 4 | 33, 4 bytes at +0 (`fld`) | 4, the same | note |
| `_DAT_01096b8c` | 8 / 4 | 31, 4 bytes at +0 | 2, the same | note |
| `_NI_INFINITY` 0x01099908 | 16 / 4 | 2, 4 bytes at +0 | 1, the same | note |
| `_INVALID_FLOAT` 0x0109a918 | 8 / 4 | 14, 4 bytes at +0 | 2, the same | note |
| `_DAT_010c71e0` | 32 / 16 | 169, 16 bytes at +0 (`movaps`, `addps`) | 142, the same | note |
| zlib `inflate::order` 0x010a6318 | 96 / 38 | 2, indexed 2-byte reads (`movzx`): `order[i]`, i below 19 by inflate's own loop | 2, the same | note |
| zlib `_base_dist` 0x010a8f10 | 124 / 120 | 1, an indexed 4-byte read: `base_dist[code]`, code below `D_CODES` (30) | 1, the same | note |

The relink's reads at +4, +0xc or +0x10 of those storages start past their end: they are reads of the relink's next
item, through fields bound to it. What follows each constant in the original is another constant no name marks.

### Debt (recorded in docs/link.md) and notes

- **D debt, 12**: the 9 imports the relink lacks (kernel32 `CreateFileW`, `GlobalMemoryStatus`; user32
  `CallNextHookEx`, `EnumChildWindows`, `GetClassNameA`, `GetWindowTextA`, `SetWindowsHookExA`,
  `UnhookWindowsHookEx`; wsock32 #12: 280 against 271, none extra); the 3 initialiser slots of the libcpmt
  initialisers, which the relink runs from libcpmt's own `.CRT$XCU`.
- **C note, 1,305**: calls and pointers that reach another storage with the same behaviour (the groups above, and
  1,059 addresses reached at a second storage holding the original's code: ICF folds, inline copies, two copies of
  one funclet). "By name" trusts the recipe's names for game code, and the recipe misnames things: the `_sprintf_s`
  and `memset` groups are notes on checked behaviour, the `cos` and `__mbsnicmp` ones on names alone.
- **A note, 1,114**: 1,106 read-only items whose relink storage is shorter than the gap to the next known start
  while the rest is zero in the original (alignment padding in all the cases looked at), and the 8 constants whose
  every read is decoded above.
- **F note, 6,885** (W8's class, listed so that every relocation target has a row): 2,863 listed functions and
  1,313 other code targets, 1,528 data, 690 strings, 369 tables, 106 descriptors, 15 vftables and 1 TLS variable
  that nothing in the relink stands for: the relink places nothing that refers to them.

## Acceptance (spec, section "Acceptance"), measured

1. *The four fixed stops*: `s_TaskletManager` (0x011f8270) is OK at 0x878 bytes (globals island, relink 0x0118a690).
   `hkpBvTreeStreamAgent`'s vftable: the copy the references reach is OK at 14 slots (relink 0x0105d468), but one
   listed function still stores the 4-slot decomp array, and slot -1 of the copy is 0 (above): C and D. Descriptor
   0x01183fd0: one storage (relink 0x011099c0), 29 fields reach it, OK. Slots inside a vftable run: 73, all inside
   their copy (the corrections table says why not 244).
2. *The known debts*: the 9 missing imports are D; no `_fnv_unreachable` is inside an item; the 146 no-RTTI
   vftables are not D, the 206 with a locator in the original and none in the relink are.
3. *Calibration*: stage 1 above, passed: 0 differences of the tool's making over all placed listed functions.
4. *Everything new, classed and counted*: the tables above; one worked example per class:
   A `??_7SpawnedBase@@6B@` (1 slot of 10), B `kNegMax` read as 0.0 by PathBounds, C the TLS flag at .tls+0x268 (104
   storages), D `BaseFormComponent`'s missing locator, F listed `FUN_00504ff0` (not in the relink).

## What this method cannot see

- It trusts the names T is built from: the recipe's per-unit maps (only names every unit binds to one address), the
  A1.3 inventory for runtime code, and link.py's island tables. If link.py and this tool read the same wrong name,
  both agree.
- An item's extent is the gap to the next known start, so a decomp item shorter than the original's is caught, but a
  read past the end of an item into an unnamed neighbour with equal bytes is not a difference (counted:
  "read-only items continued by the original's following bytes"), and a zero rest in read-only data is only a note.
- It compares what placed items reach. Code that only names reach (decomp functions no unit lists) is compared only
  where a placed item's field leads to it; W1 (all relocations) and W8 (reachability) cover the rest.
- Severity is static: a stop is "the game would read or call another storage than the original's, or code that
  behaves differently"; whether a given run ever does (a `dynamic_cast` on a class with a missing locator, a write to
  a split TLS flag) is W6's question.

## Files and libraries

- `tools/image_diff/bytes.py` (standard library only): the check. `W5_ROWS=<path>` also writes the uncombined rows
  (several per address: one per storage compared), which is how every group above was inspected. `VERIFIED` (the
  calls' behaviour) and `WIDTHS` (the constants' reads) at its end hold what `bytes_calls.py` showed, with reasons.
- `tools/image_diff/bytes_calls.py`: the evidence for the call groups and, with `--widths`, for the constants stored
  shorter. **Requires capstone 5.0.9**, installed per user with `python -m pip install --user capstone` for the
  Python 3.8.2 on PATH (nothing system-wide, no other library; run it without `-I`, which hides user packages).
- `tools/out/image_diff_bytes.json`: the spec's format (`method`, `snapshot` with the commit and both SHA-256s,
  `counts`, `items`), with additive extras: `snapshot.objects` (the inputs' check, the rsp's and the inventory's
  SHA-256), `copies` on items compared at several storages, `gate` (the stage 1 numbers), `acceptance`, `notes`,
  `problems` (10 followed targets no object piece holds: synthesized import thunks and runtime pieces),
  `counts_by_origin`, `rules` (the two rule candidates) and `groups` (72 groups: 61 `bind-call-by-address`, 11
  `bind-offset-by-address`). One item per line, 34.6 MB; regenerated by the command above in about a minute.

## Corrections against docs/link.md and the spec

**The universe of listed functions.** `build/units.json` lists 68,667 function entries in 2,988 units, at 68,657
addresses (10 are listed by two units). An entry is placed when the edited object's symbol at the listed symbol's
index appears in the map: 65,794 entries, at 65,794 addresses. Not in the map: 2,873 entries, of which 10 are the
second entry of an address placed through the other unit, so **2,863 listed addresses have no storage in the relink**
(F). Nothing else is excluded: functions the link gave to the runtime (`__c_exit`'s copy) count as placed when their
name is in the map, ICF-folded functions count as placed at the folded address. The four counts differ by definition:
docs/link.md's 2,881 is 68,655 listed minus 65,774 reached (link.py's own counting); W1's 2,852 and W8's 2,860 are
their own.

One row per number where this measurement differs from docs/link.md or the spec:

| where | it says | measured here | why |
|---|---|---|---|
| spec, acceptance 2 | 8 missing imports (D) | **9** missing, 271 imports against 280 | kernel32 `CreateFileW`, `GlobalMemoryStatus`; user32 6 hook and window-text functions; wsock32 #12. The snapshot's own link.json agrees |
| docs/link.md, "Checks" and "Hazards": imports | 272 against 280, `GetFullPathNameW` added | 271 against 280, nothing added | the snapshot's link no longer imports `GetFullPathNameW` |
| spec, acceptance 1; docs/link.md, launch 63 | 244 vftable slots the original's code points at | **73**, all reaching the same slot of their vftable's copy | counted as absolute fields of the original's code strictly inside a run of code pointers and not at a vftable start; inside runs 14 relocation targets and 88 names were kept from cutting an item. link.py counts with its own definition |
| spec, acceptance 2 | the 146 vftables with no RTTI locator at slot -1 are D | **not D**: the original has no locator there either (93 have no pointer at slot -1 in the relink, 53 one) | D is a slot the original fills and the relink leaves empty: that is the next row |
| docs/link.md, option A: "the 2,182 placed vftables whose original has a locator" get it | every placed class has the original's hierarchy | **206** vftables whose original has a locator have 0 (205) or a number (1) at slot -1 in the relink; 205 are stored or pointed at | they are vftables the decomp declares as plain data, which option A does not count as placed vftables |
| spec, acceptance 2; docs/link.md, "Traps" | every `_fnv_unreachable` trap where the original has code is D; 146 slots and 2 entries point at it | **0** D: 110 relink fields hold the trap, none inside an item's original extent | 74 where the original holds no pointer, 34 in a placement's range past the item it stands for, 2 outside every placement |
| docs/link.md, "Hazards" and "Reached" | 2,881 listed functions not reached; 65,774 of 68,655 in the image | **2,863** addresses (2,873 entries) with no storage; 65,794 placed | the universe above |
| docs/link.md, "TLS" | every access goes to one copy of the TLS block: harmless | **30** original TLS offsets reached at **219** relink offsets, 21 at two or more (.tls+0x268 at 104) | SECREL fields are bound by name (link.json: 1,980 "TLS bound by name"), and the decomp names one TLS variable differently in each function |
| docs/link.md, "RTTI hierarchies", check 2 | each of the 1,970 descriptor addresses the references reach has exactly one storage | **17** descriptor addresses reached at two storages by compared fields (14 with other bytes, 3 equal copies), e.g. `TESFaction` (0x01184704): 9 fields at globals.obj's copy, 5 at the decomp object's `??_R0?AVTESFaction@@@8` | the invariant follows references that name a descriptor; references through A1.4's `?DAT_...@@3Vtype_info@@B` names reach globals.obj's copy |
| docs/link.md, launch 57 | the 5 vftables the decomp declares as plain data are the original's | `_g_vtblAgent` (4 slots of 14) is still stored by `hkpBvTreeStreamAgent::FUN_00d2eae0`, and slot -1 of the 14-slot copy is 0 | the reference is a static of the defining object, which the by-name rule does not reach |
| docs/link.md, "a vftable every object emits shorter than the original's is replaced" | short vftables replaced | `??_7SpawnedBase@@6B@` (1 slot of 10, its slot 0 an empty function) is still stored by `FUN_00dd52a0_cls::InitFromSource` | as above: the object's own symbol |
| docs/link.md, "a literal is kept only where its bytes are what the original points at" (200.0 for 256.0 rebound) | the decomp's 200.0 no longer stands for 256.0 | one `__real@4069000000000000` (200.0) still stands for 0x010231d8 (256.0) and is pointed at (B) | another unit's reference, by name |
| spec, acceptance 3 | 0 differences over all listed functions | 0 bytes differ; **286** C fields: 239 calls to other functions (all but one behave the same) and 47 references bound past an island's end | the calibration proves the reading; the 286 are findings (the manager's review) |
