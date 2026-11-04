# Static check W5 "bytes": the relink against the original, item by item, from the objects the link consumed

(Worker W5 of eight, 2026-11-03; the common spec is `docs/image_diff/spec.md`. Tool: `tools/image_diff/bytes.py`;
output: `tools/out/image_diff_bytes.json`, gitignored, 34.5 MB, 173,139 items, names, addresses and sizes only.)

```
python tools/image_diff/bytes.py              # stages 1 and 2, about 1 minute, Python 3.8, standard library
python tools/image_diff/bytes.py --stage 1    # the calibration only (30 s)
```

## What this method looks at, and why it is a different view

The other workers start from the executable (its relocations, its symbols, Ghidra, the link's records, a running
game). W5 starts from the **input side of the link**: the COFF objects link.exe was handed. An object says, for
every relocated field of every piece, *where* the field is and *what kind* it is (an absolute address, a
call-relative displacement, a TLS offset), and it says how long each piece is. That is exactly what the byte
matcher masks and never checks: it compares a function's bytes with the relocated fields masked, and checks each
field only through the unit's own name for it. So this check compares, for every item the relink places:

- **every byte outside the object's fields directly** (class B when one differs);
- **every field through T**: the original's target X is read from the original's bytes at the field, the relink's
  target Y from the relink's bytes at the same offset (DIR32: the dword; REL32: site + 4 + displacement; SECREL: the
  offset into .tls), and Y must be T(X), the storage the relink places for X (class C when Y is another storage, D
  when Y is 0 or the trap `_fnv_unreachable`);
- **both images' base relocations as a second opinion** on every absolute field: an address on one side and a
  number on the other is B (the matcher cannot see that either: the field is masked);
- **the relink's storage against the original's extent**: a storage that ends before the original's item does (the
  next placed symbol, or the object section's next symbol, comes first) is A, with both lengths.

**Inputs (a choice with repo-wide consequences).** The snapshot holds the exe, the map and the three generated
objects, but not the 2,280 objects link.py edited. W5 takes every object from the path the response file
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

Two details of the islands cost the most time and are worth knowing for any tool that reads globals.obj: an island
section's name carries the original address of its **first item**, but the section starts with padding that keeps
the original address modulo the section's alignment (offset 8 of `.bss$G011c3208` is 0x011c3208), and it can end in
padding too. The names inside an island say where offset 0 is; an island with no names inside (1 in 3) has only the
section alignment to say it, and the island's own end comes from `link_globals_map.json`. Getting this wrong by 4 to
12 bytes produced 96,829 false C fields in the first run and about 1,300 false data findings later; both are fixed.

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
fields, until nothing new turns up (29,836 pieces, 686 KB, 43,794 fields). A string's extent is its terminator, a
type descriptor's ends after its name, a `__real@`/`__xmm@` constant has its size in its name, code ends before its
INT3 padding, and a runtime member's piece is the member's own size.

## Stage 1, the calibration: code

| what | items | bytes | fields |
|---|---:|---:|---:|
| placed listed functions | 65,794 | 10,798,622 | 475,607 |
| code.obj islands | 1,384 | 87,977 | 7,411 |
| code they reach that no placement names (EH handlers, funclets, unlisted code) | 4,535 | 130,674 | 14,052 |
| listed functions not in the map (pruned; W8's F class) | 2,873 | | |

**0 bytes differ outside the fields.** Fields: 481,423 reach T(X); 15,408 reach data no placement names (followed in
stage 2); 0 B; 0 D; **239 C in 124 functions**. The 239 are real bindings, not reading errors (each checked by name
and in both images' bytes), so the calibration's "0 differences" holds for the tool and not for the relink:

| fields | the original calls | the relink calls | severity |
|---:|---|---|---|
| 119 | 0x00406d00, the game's own `_vsprintf_s` wrapper (the recipe names it `_sprintf_s`) | libcmt `_sprintf_s` | note (same function by name) |
| 71 | 0x00ec61c0, libcmt `_memset` | the decomp's unlisted `_FUN_00ec61c0`, a byte loop (blk_00d80000_o2.cpp) | stop (other code) |
| 15 | 0x004e4470, the original's float cos (an island) | a decomp `?cos@@YAMM@Z` COMDAT | note (same name) |
| 9 | 0x004564f0, game code the recipe calls `__mbsnicmp` | libcmt `__mbsnicmp` | note (same name) |
| 4 | 0x0043b9d0, a strchr copy (island) | the listed copy at 0x00cb1140 | note (same code) |
| 1 | 0x00ec67aa, libcmt `_tolower` (C `tolower`) | libcmt `__tolower` (C `_tolower`: no locale or range check, other behaviour) | stop |
| 1 + 1 | the game's stricmp copy; listed FUN_00ad0470 (`basic_ios<wchar_t>::init`, not placed) | libcmt `_stricmp`; libcpmt's own | note / stop |
| 18 | small inline constructors, destructors, closures, atexit destructors | another unit's COMDAT copy | note (same code) |

("Same function by name" uses the recipe's names for game code and only the A1.3 inventory's for runtime code: a
unit's map names 0x00ec67aa both `_tolower` and `__tolower`, two runtime functions that behave differently. 30
other fields reach the right `_tolower`.)

## Stage 2: data

globals.obj's 3,454 islands (1.85 MB, 104,942 fields) cut into the original's items at the known starts; 6,759 object
data placements and 57 runtime ones (167 KB); the 29,836 followed pieces; the 280 import slots; the 51,142 slots of
the C++ initialiser table against code.obj's `.CRT$XCT`/`.CRT$XCV` (17,725 fields); slot -1 of every vftable; the
identity of every address any compared field reaches; and every target of the original's base relocations that
nothing in the relink stands for.

## Results

`tools/out/image_diff_bytes.json`: 173,139 items, one per original address (the worst class of its rows; `copies`
says how many relink storages were compared for it).

| class | stop | debt | note | total |
|---|---:|---:|---:|---:|
| A extent or layout | 13 | | 1,106 | 1,119 |
| B content | 8 | | 1 | 9 |
| C identity | 159 | | 1,212 | 1,371 |
| D empty or trapped | 206 | 12 | 1 | 219 |
| F not in the relink | | | 6,885 | 6,885 |
| OK | | | | 163,536 |

A difference in a storage nothing reaches (no compared field, no address field of the relink) is a dead copy and
only a note: 5 such (4 object data, 1 vftable).

### The findings that matter (stop, 386 items), by kind, with a suggested link rule each

| group | items | worked example | suggested link rule |
|---|---:|---|---|
| **D: vftable without its locator** | 205 | `BaseFormComponent`'s vftable at 0x01011d68 is in a globals.obj island that starts at the vftable; slot -1 (0x01011d64, the pointer to the complete object locator) is outside it, so the relink holds 0 there. Something in the relink stores or points at each of the 205 (a 206th is a dead copy). They are vftables the decomp declares as plain data (`?DAT_01011d68@@3HA`, `?kVtbl_ExtraDataList@@3PAPAXA`, 18 `BSSimpleArray`, 7 `NiTMapBase`, ...), which option A does not see as vftables. `dynamic_cast` or `typeid` on such an object reads a null locator | an island that starts at a vftable the original gives a locator starts 4 bytes earlier (the locator pointer, bound to option A's copy): option A for every run the original has a locator for, not only for `??_7` names |
| **C: TLS variable reached at several storages** | 21 | the original's thread-local flag at .tls+0x268 (`bEcho`, the console echo of condition functions) is reached at **104** relink TLS offsets: every condition function in tesconditionfunctions.cpp names it its own way (`g_bDebugLogEnabled`, `g_tlsFlag`, `bVerboseMode`, ...), and each name became its own TLS variable; a write through one is not seen through the others. `_g_tlsMode` (.tls+0x2b4) is reached at 51 | bind every SECREL relocation by the original TLS offset, as DIR32 ones are bound by address: one storage per original TLS variable (link.json still counts 1,980 TLS fields "bound by name") |
| **C: a call reaches other code** | 43 | 71 calls in 40 functions to libcmt `memset` (0x00ec61c0) go to the decomp's unlisted byte loop `_FUN_00ec61c0`; one call to libcmt's `tolower` (0x00ec67aa) goes to `_tolower`'s fast variant `__tolower` | a call whose original target is a runtime function binds to the runtime function the inventory identifies there, never to a decomp definition named after the address or to another runtime name a unit gives it |
| **C: a runtime function where the original took the game's copy (no name evidence)** | 36 | `std::logic_error::what` (0x0044a380, game code): libcpmt's vftable of `logic_error` reaches libcpmt's own `what`; unwind funclets call libcpmt's `~basic_string` (15) where the original calls the game's copy at 0x0044a540 | equivalent source, other compile: decide once whether the relink keeps the runtime's or the game's copy for these 20-odd names (the original took the game's) |
| **C: descriptor, vftable, static or data reached at two storages** | 59 | `TESFaction`'s descriptor 0x01184704: 9 fields reach the original's copy, 5 the decomp object's `??_R0?AVTESFaction@@@8`. The 16-byte constant `hkVector4Util::magicQuad` (0x011b1bd0) is reached at 3 storages; `NiTObjectArray::Set`'s function-local `kNull` (0x012024f0) at 2. Launch 57's agent vftable is here too: the globals copy of `hkpBvTreeStreamAgent`'s vftable (0x010ce838, 14 slots) is right, but the listed `hkpBvTreeStreamAgent::FUN_00d2eae0` still stores the decomp's 4-slot static `_g_vtblAgent` (field +5, relink 0x00fba400), a static of the defining object that the by-name rule never reached | every reference to an original address goes to the one storage the link gives it, the references of the defining object to its own (static) symbols included |
| **A: a vftable or TLS variable cut short** | 4 | the listed `FUN_00dd52a0_cls::InitFromSource` (hkpmoppshapemediator.cpp) stores `??_7SpawnedBase@@6B@`, the decomp's **1-slot** vftable, where the original stores a 10-slot one (0x010d7bb8); `g_LowProcessState` (TLS 0x01272000) is 1 byte of the original's 4 | a short vftable the original's code stores is replaced by the original's for references by any symbol, its own object's included (launch 57 handled references by other names); a TLS variable gets the original's TLS layout |
| **A/B: a constant or table declared shorter or with another value** | 17 | `_kNegMax` (0x01015f5c) has 19 storages; the one blk_00680000_od.obj defines holds another value and is reached from 0x0069be0c. `__real@4069000000000000` (200.0) stands where the original reads 256.0 (0x010231d8). `_NI_INFINITY`, `_INVALID_FLOAT`, `_fnvNegMax` are 4 bytes where the original's item runs 8 to 16 (a double or a vector read as one); zlib's `inflate::order` is 38 bytes where the original's item runs 96 | read-only data keeps an object's definition only with the original's bytes over the original's extent (link.py's literal rule, extended to every object piece a verified field reaches) |
| **D: a pointer held as 0** | 1 | a string pointer at 0x011ac04a + 6 that the relink's copy holds as 0 | as the island rule: every pointer of copied data gets its relocation |

### Debt (recorded in docs/link.md) and notes

- **D debt, 12**: the 9 imports the relink lacks (kernel32 `CreateFileW`, `GlobalMemoryStatus`; user32
  `CallNextHookEx`, `EnumChildWindows`, `GetClassNameA`, `GetWindowTextA`, `SetWindowsHookExA`,
  `UnhookWindowsHookEx`; wsock32 #12: 280 against 271, none extra); the 3 initialiser slots of the libcpmt
  initialisers, which the relink runs from libcpmt's own `.CRT$XCU`.
- **C note, 1,212**: calls and pointers that reach another storage holding the original's code (1,041 addresses:
  ICF folds, inline copies, two copies of one funclet) or another copy of the same function by name (`_sprintf_s`
  50 functions, `cos` 8, `__mbsnicmp` 6); 51 unwind funclets call libcmt's empty `__fpclear` where the original
  calls an empty game function (both return at once). "By name" trusts the recipe's names for game code, and the
  recipe misnames things: whoever compiles the eight methods may want the `_sprintf_s` and `cos` callers as stops.
- **A note, 1,106**: read-only items whose relink storage is shorter than the gap to the next known start while the
  rest is zero in the original: alignment padding in all the cases looked at.
- **F note, 6,885** (W8's class, listed so that every relocation target has a row): 2,863 listed functions and
  1,313 other code targets, 1,528 data, 690 strings, 369 tables, 106 descriptors, 15 vftables and 1 TLS variable
  that nothing in the relink stands for: the relink places nothing that refers to them.

## Acceptance (spec, section "Acceptance"), measured

1. *The four fixed stops*: `s_TaskletManager` (0x011f8270) is OK at 0x878 bytes (globals island, relink 0x0118a690).
   `hkpBvTreeStreamAgent`'s vftable: the copy the references reach is OK at 14 slots (relink 0x0105d468), but one
   listed function still stores the 4-slot decomp array (above): C. Descriptor 0x01183fd0: one storage (relink
   0x011099c0), 29 fields reach it, OK. Vftable slots the original's code points at: **73** (absolute fields of the
   original's code strictly inside a run of code pointers, not at a vftable start), all 73 reach the same slot of
   their vftable's copy. The spec says 244; inside runs this tool kept 14 relocation targets and 88 names from
   cutting an item, so the definitions differ (link.py's count may include data references or other slots).
2. *The known debts*: the 9 missing imports are D (the spec says 8; the snapshot's own link.json agrees with 9).
   `_fnv_unreachable`: 110 relink fields hold it, none inside an item's original extent (74 where the original holds
   no pointer, 34 in a placement's range past the item it stands for, 2 outside every placement), so no D: every
   trap is past the original's item, as docs/link.md says. The 146 vftables the original compiled without RTTI have
   no locator in the original either (93 have no pointer at slot -1 in the relink, 53 have one): not D by the class
   definition. What is D is the other way round: 206 vftables whose original has a locator have none in the relink
   (205 of them reached).
3. *Calibration*: stage 1 above: 0 differences of the tool's making over all placed listed functions; the 239 C
   fields are real bindings.
4. *Everything new, classed and counted*: the tables above; one worked example per class:
   A `??_7SpawnedBase@@6B@` (1 slot of 10), B `__real@4069000000000000` (200.0 for 256.0), C the TLS flag at
   .tls+0x268 (104 storages), D `BaseFormComponent`'s missing locator, F listed `FUN_00504ff0` (pruned).

## What this method cannot see

- It trusts the names T is built from: the recipe's per-unit maps (only names every unit binds to one address), the
  A1.3 inventory for runtime code, and link.py's island tables. If link.py and this tool read the same wrong name,
  both agree.
- An item's extent is the gap to the next known start, so a decomp item shorter than the original's is caught, but a
  read past the end of an item into an unnamed neighbour with equal bytes is not a difference (counted:
  "read-only items continued by the original's following bytes"), and a zero rest in read-only data is only a note.
- It compares what placed items reach. Code that only names reach (decomp functions no unit lists) is compared only
  where a placed item's field leads to it; W1 (all relocations) and W8 (reachability) cover the rest.
- Severity is static: a stop is "the game would read or call another storage than the original's"; whether a given
  run ever does (a `dynamic_cast` on a class with a missing locator, a write to a split TLS flag) is W6's question.

## Files

- `tools/image_diff/bytes.py`: the check. `W5_ROWS=<path>` also writes the uncombined rows (several per address:
  one per storage compared), which is how every group above was inspected.
- `tools/out/image_diff_bytes.json`: the spec's format (`method`, `snapshot` with the commit and both SHA-256s,
  `counts`, `items`), with additive extras: `snapshot.objects` (the inputs' check, the rsp's and the inventory's
  SHA-256), `copies` on items compared at several storages, and `gate` (the stage 1 numbers), `acceptance`, `notes`,
  `problems` (19 followed targets no object piece holds: synthesized import thunks and runtime pieces) and
  `counts_by_origin`. One item per line, 34.5 MB; regenerated by the command above in about a minute.
