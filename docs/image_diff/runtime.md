# W6 "runtime": the two programs' writable data compared at the same moments, and their saves

(Worker W6 of the eight checks of `docs/image_diff/spec.md`, 2026-11-03/04. Tools: `tools/image_diff/runtime.py`,
`tools/image_diff/fos_diff.py`, Python 3.8.2 and its standard library only; output `tools/out/image_diff_runtime.json`,
gitignored. Every number below is from the snapshot of `SNAPSHOT.txt`: relink SHA-256 `b25039b4...`, original
`826949ea...`. The item list does not use the Ghidra export, so the re-analysis W3 started changes nothing here.)

## What this method sees that the other seven do not

The seven static checks compare what the two files hold. W6 runs both programs to the same moments and compares
what they did with it: every item of the original's `.data` section (initialised data and bss) against the relink's
storage for that item, field by field, and the saves both write. A table the code walks into padding, an array split
in two whose loop stops one element short, a runtime object built twice, a save that marks forms changed: in the files
each looks like "the original's bytes at the original's layout"; at run time each is a different value.

What it cannot see: anything read-only. Vftables, RTTI records, code, strings and constants never change at run time,
so the acceptance tests about vftable slots, locators and traps (spec, acceptance 1 and 2) are outside this universe
(below, "Acceptance"); what W6 adds for them is the loader-filled import table.

## How

**Runs.** `runtime.py run` calls `tools/launch_probe.py`'s `main()` in its own process with a command line, so every
run has the probe's protections unchanged: your INIs and `%LOCALAPPDATA%\FalloutNV` backed up and put back, the
saves redirected to a folder of the run's own (`sLocalSavePath`), the digest check of your Saves folder after the run,
programs the game started closed. Two of the probe's functions are wrapped from outside, not edited:

- `run` (to keep its table of trace points, so that a hit can arm the next point of a chain); and
- `snapshot`, which the probe calls at every trace record and stop: at one of our points it also reads the image's
  data sections page by page (`.rdata`, `.data`, `.tls`, the original's `CONST`), the process's committed memory map,
  its modules (by mapped file name), and, for three singletons, 256 bytes behind each of their heap pointers.

All threads are stopped while a debug event is pending, so a dump is one consistent moment. Dumps hold the game's
bytes: they live in `C:\fnv-toolchain\image_diff\runtime\<label>_<image>_<mode>\` only. The play scripts are written
there too, from `runtime.py`, since the spec lets a method keep files only under `tools/image_diff/runtime*.py`.

**The moments**, each named by original addresses so one definition serves both programs, with the times each run
hit them (seconds from the start):

| point | definition | original | relink |
|---|---|---|---|
| p1 | `InitStartMenu` (0x007cb7d0) entered: start-up done (all 17,725 C++ initialisers, the data files), the main menu about to be built; `--break`, debugger from the start, `_NO_DEBUG_HEAP=1`, the run ends there | 3.88, 3.67, 3.40, 3.25 | 3.70, 3.50, 3.45, 3.24 |
| p2 | the first frame after `coc Goodsprings` has loaded: `MainLoop`'s per-frame function (0x0086e650) entered first after the loading menu's destructor; a chain: `InitLoadingMenu` (0x007890e0) arms the destructor (0x007887a0), which arms the per-frame function | 71.60, 71.12, 71.02 | 71.30, 70.86 |
| p3 | right after `save fnvw6save` has written the file: the return of `SaveManager`'s save (0x008503b0); armed at its entry when the first argument is our save's name, counted only if the file then exists | 135.64, 135.78 | 135.83, 135.73 |
| p2 of your save | the same chain after loading a copy of your `autosave.fos` through the Load menu | 73.91, 73.97, 74.16 | 73.95, 74.08 |
| p3 of your save | the same return after saving it again at once | 119.48, 119.57, 119.61 | 119.61, 119.62 |

p2 needed a chain because the destructor alone is no marker: it runs 0.3 s after `coc`, when the main menu is torn
down, and again 2.4 s later for the loading menu (a trace-only run of the original measured `coc` at 67.80 s,
`InitLoadingMenu` at 68.23 s, the destructor at 68.13 s and 70.60 s, the first message box at 72.06 s). The plays
attach the debugger at 60 s (`--attach 60`, a double-click's start-up and heap, as launches 72-73), before `coc` at
64 s. The play is the milestone's: `coc Goodsprings` from the main menu, the eight boxes of the packs and DLCs, a pause
for the late Gun Runners' Arsenal box, `save fnvw6save`; no walking, so that both programs stand where they start. The
console's `save` can be refused (`CanSave`) while a message is pending: one of three plays of the original and one of
the snapshot-folder relink plays wrote no save at the first try, and those runs have no p3.

**The relink runs from `C:\fnv-toolchain\link\`, not from the snapshot folder.** The bytes are the same (exe, map and
`globals.obj` have the snapshot's SHA-256; `runtime.py run` checks before every run and refuses otherwise), but Windows
does not treat the two paths alike: `HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers` holds
`HIGHDPIAWARE` for `C:\fnv-toolchain\link\FalloutNV_relink.exe` and for the original's `_oep.exe`, not for the
snapshot's path. No registry setting was changed. The snapshot-folder runs are kept as an A/B ("The environment").

**The universe**: the original's `.data`, 977,564 bytes (0x01183000-0x01271a9c; bss from 0x011c3200). Item starts are
the addresses the units' symbol maps name, globals.obj's names and the targets of the original's own relocations
(31,707 in `.data`), plus the end of each type descriptor named `??_R0` (what follows a descriptor is another item). An
item ends at the next start: 31,792 items. `.tls` (the 709-byte template; each thread's copy lives on the heap) and
`CONST` (31 bytes) are left out.

**Where the relink has each item** (`Relink.locate`), in this order:

1. the C and C++ runtime's own storage, for the state the original keeps at addresses its game code also names:
   libcmt's `_locktable` (original 0x011c28a8, relink 0x011074f8), its preallocated critical sections (0x012705c0,
   relink 0x01153ce0) and `__crtheap` (0x012705bc, relink 0x0115398c), found by pairing the relocated references of
   `__mtinitlocks` in both images (the same library code; a reference to `_locktable` + 0x120 is the loop's end, not
   the next variable); libcpmt's `std::_Init_locks` lock array and count (0x0126fb30-0x0126fb94, relink 0x011541e8:
   the references of its constructor), locale0.obj's `_Clocptr`, `_Id_cnt` and facet ids (0x0126fb9c-0x0126fbc0,
   relink 0x01154020: the library's names in the map), cout.obj's `_Facetptr<ctype<char>>::_Psave` (0x011f6d90,
   relink 0x011540a8). globals.obj also has copies at the libcpmt addresses, which no relink instruction names. Two
   dwords of that region (0x0126fb94, 0x0126fb98) have no identified storage in the relink: "library-owned, no
   storage", reported OK with a note;
2. globals.obj's islands, which keep the original's bytes and layout from end to end and cover 948 KB of the 978 KB:
   an offset inside one is the same offset in the relink;
3. a name of the link map that stands for the original address, over the smaller of the original item's extent and
   the room to the next name of the map; where that room is shorter than the original's item, the item is class A
   (relink storage N bytes, original item M; reading past the end reaches the next name). No placed item is;
4. an unnamed gap: bytes no name and no relocation target covers, between two islands, are padding in the relink.
   Where the two islands keep the original's distance, an item is compared on across the gap (and one that starts in
   a gap is compared there), because code that walks the original's layout reads that padding at exactly that offset.

899 items have no relink storage at all and are counted, not compared.

**Fields.** A field is a dword at a 4-aligned address (where the compiler puts every pointer and int), the bytes
around them, and a dword wherever the original relocates an unaligned one. Each side's value is classed by what it is
in its own process: null; an address of the program's own image; an address inside a module (compared as module and
offset, since a DLL may load elsewhere); an address in other committed memory (heap, a stack, a mapping: compared as
non-null only, since heap layout moves with timing); else a number (compared exactly). Then:

- image addresses agree through the translation (`T(original) == relink` or `original == O(relink)`); failing that,
  two addresses that reach the same C string or the same 16 bytes agree (the relink places strings elsewhere);
- the same number in the image range on both sides is a number, unless the original relocates the field (then the
  relink holds the original's address, not its own). A value still equal to the file's bytes in an unrelocated field
  is a constant (the last bytes of a type name read as a dword look like an address);
- **masks, the union of both programs' own noise**: a field whose classed value differs between any two runs of the
  original is masked; one that differs between two runs of the relink is set aside. At p1 four runs of each program,
  at the plays three of the original and two of the relink. The counts are kept apart: masked by the original's first
  two runs, added by its third or fourth, varying in the relink only (a field noisy in the relink and steady in the
  original is itself worth a look);
- a pointer into the item itself that points elsewhere in it is "another order" (a list kept in another order);
- an item whose relink copy no instruction of the relink names, while the original's code names it, is noted as such.

**Severity**, by the manager's rule: a count, a state flag or a handle the code reads is a stop, anything else a note
unless argued; every E item carries its reason in its `detail` and in `w6.details.<orig>.severity_reason`. For an
unnamed gap the reason is decided by what reads it: every relocation of the original that points into the gap is
translated, and the relink's reference read from its file; a stop only where it reaches the padding (or, for the NVAPI
table, where its loader is shown to walk into it).

## Stage 1 (the gate): the noise mask

Two runs of the original to p1 (3.88 s and 3.71 s). Of 245,216 fields in 31,727 items (the item list before the
descriptor rule split 65 more), **706 fields in 54 items** differ as classed values: numbers 516, a DLL address in one
run and a number in the other 79, heap/number 76, DLL/heap 9, DLL addresses 9, heap/null 7, image/number 5, null/number
5. Another 427 heap pointers moved between the runs and are not masked (they compare as non-null). 622 of the 706 are
one item, the random generator's state (`generator` of `FUN_00aa5140::Get`, 2,508 bytes: random dwords that sometimes
look like addresses); then `s_TaskletManager`'s handles (10), the audio manager's state (10), the memory system's
buffer (6), lock owners, the C runtime's times and handles. 0.29 % of the fields: the read and the moment are sound
(the spec's calibration for a method that cannot compare code). The original's own masks over two runs each:

| point | items compared | fields | masked (original varies) | items with masked fields | heap pointers that moved |
|---|---:|---:|---:|---:|---:|
| p1 | 31,727 | 245,216 | 706 | 54 | 427 |
| p2 | 31,792 | 245,243 | 853 | 91 | 2,417 |
| p3 | 31,792 | 245,243 | 1,018 | 186 | 2,389 |

## Stage 2: original against relink

An item differs when a field is stable over every run of the original, stable over every run of the relink, and
different between them. The mask union and the third (at p1 also a fourth) original run were applied: a field is
masked when either program's runs vary there, and what only the extra original runs caught is counted apart below.

| point | runs (original, relink) | items compared | fields | masked by the original's runs | of them only by a 3rd/4th run | varying in the relink only | items differing | fields differing |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| p1 InitStartMenu | 4, 4 | 30,891 | 238,668 | 707 | 30 | 0 | 27 | 48 |
| p2 Goodsprings loaded | 3, 2 | 30,891 | 238,668 | 881 | 53 | 51 | 84 | 594 |
| p3 after `save` | 2, 2 | 30,891 | 238,668 | 990 | - | 151 | 68 | 857 |
| p2 your save loaded | 3, 2 | 30,891 | 238,668 | 828 | 18 | 28 | 66 | 232 |
| p3 your save saved again | 3, 2 | 30,891 | 238,668 | 924 | 15 | 41 | 55 | 215 |

(The masks here are slightly smaller than the gate's at p1: the same rule over fewer bytes, since an item is compared
only as far as the relink has storage for it.) By kind, the differing fields are at p1 44 of a kind mismatch (an
address or a number on one side, null on the other), 2 numbers, 2 pointers to other targets; at p2/p3 mostly numbers
(266, 455) and floats that happen to lie where a DLL is mapped (157, 154), then kind mismatches (169, 243).

Over all points, **100 items are class E (13 stop, 87 note)**, 21 save elements are class E (stage 3), **9 import
slots are class D**, no item is class A, and 31,064 items are OK (12 of them compared at the runtime library's own
storage, 2 library-owned with none):

| category | items | stop | what | suggested link rule |
|---|---:|---:|---|---|
| unnamed gap | 17 | 3 | bytes no name covers between islands: padding in the relink where the original has data; the stops are the NVAPI table's two zero pairs and an object at 0x011ac04a whose two code references reach the padding | globals.obj copies an island's whole extent, unnamed bytes included: merge two islands of one item across a gap no name covers |
| DLL pointer left at its stub | 5 | 5 | the NVAPI table's entries after the zero pair | the same rule (the table's zero pair goes); then the loader binds every entry |
| array split across two islands | 1 | 0 | `g_aQuadB`, the water shader's light array: its last element never written | islands adjacent in the original keep the original's distance in the relink (no alignment padding between them), or are one section |
| runtime library | 2 | 0 | a second `std::wcout` built at the original's address, with its argument block | no copied initialiser builds a runtime-library object at the original's address |
| library | 2 | 0 | at the library's own storage: the facet-id counter and `ctype<wchar_t>::id`, one more id handed out, for that second `wcout` | the same |
| play state | 73 | 5 | equal at p1, different once the game runs: counts (the stops), shader constants, caches, scratch buffers | none: follow a stop if a later failure leads there |

Every runtime-library item that has storage in the relink compares OK there: libcmt's `_locktable` (its 36 lock
pointers reach the relink's own critical sections), those critical sections (`lclcritsects`) and `__crtheap`;
libcpmt's `_Init_locks` lock array and count, `_Clocptr`, the other facet ids and `_Psave`. The relink's runtime has the
same state as the original's, apart from the second wide stream.

### The top 20, by severity and differing fields

| item | name | unit | declaration | points | fields | severity |
|---|---|---|---|---|---:|---|
| 0x011a6230 | (unnamed, NVAPI table) | | | all five | 10 | stop |
| 0x011a6248 | (unnamed, NVAPI table) | | | all five | 10 | stop |
| 0x011ac04a | (unnamed, after `_fnv_data_011ac044`) | | | all five | 10 | stop |
| 0x011a6238 | `?DAT_011a6238@@3P6AXXZA` | `src/staging/blk_009e0000_o2.cpp` | `extern void(__cdecl* DAT_011a6238)(void);` | all five | 5 | stop |
| 0x011a6240 | `_fnv_data_011a6240` | | | all five | 5 | stop |
| 0x011a6250 | `?DAT_011a6250@@3P6AXXZA` | `src/staging/blk_009e0000_o2.cpp` | `extern void(__cdecl* DAT_011a6250)(void);` | all five | 5 | stop |
| 0x011a6258 | `_fnv_data_011a6258` | | | all five | 5 | stop |
| 0x011a6398 | `_fnv_data_011a6398` | | | all five | 5 | stop |
| 0x011aa070 | `?DAT_011aa070@@3JA` | `src/bsshader/lighting30shaderproperty.cpp` | `extern long DAT_011aa070;` | p2, p3, owner p3 | 3 | stop |
| 0x01202da0 | `?DAT_01202da0@@3HA` | `src/fallout_shared/modelloader.cpp` | `extern int DAT_01202da0;` | owner p2 | 1 | stop |
| 0x01267e60 | `?DAT_01267e60@@3HA` | `src/staging/blk_00c80000_o2.cpp` | `extern int DAT_01267e60;` | p2 | 1 | stop |
| 0x01268188 | `?g_ctrA@@3HA` | `src/fallout/ai/actor_o2_variant.cpp` | | p2 | 1 | stop |
| 0x01268318 | `?g_iC88380WrapperCount@@3HA` | `src/havok/physics/dynamics/world/hkpworld.cpp` | | p2 | 1 | stop |
| 0x012077a0 | `?g_acStackBufferC68@@3PADA` | `src/gamebryo2.2/corelibs/nimain/nistream.cpp` | `extern char g_acStackBufferC68[0x60000];` | p2, p3, owner | 1,349 | note: scratch |
| 0x01201c9c | `DAT_01201c90` (`PositionAlphaEntry`) + 0xc | `src/bsshader/lighting30shader.cpp` | `extern PositionAlphaEntry DAT_01201c90[];` | p2, p3, owner | 71 | note: shader constants |
| 0x01204410 | `?g_acMemorySystemBufferC68@@3PADA` | `src/gamebryo2.2/corelibs/nimain/nistream.cpp` | `extern char g_acMemorySystemBufferC68[];` | p2, p3, owner p3 | 65 | note: scratch |
| 0x01202050 | `_fnv_data_01202050` | (`bsshadernolighting.cpp`'s constants) | | p3 | 55 | note: shader constants |
| 0x0126fbc0 | `?g_0126fc10_arg0@@3QBDB` | `src/generated/global_object_initializers_o2.cpp` | `GlobalObjectO2_00ec3a75 g_0126fc10(g_0126fc10_arg0, 0, 1);` | all five | 50 | note: runtime library |
| 0x01184c44 | (unnamed: `ExtraWorn`'s type descriptor) | | | all five | 25 | note: references reach the relink's own copy |
| 0x01189ed8 | (unnamed, after `BGSTerminal`'s descriptor) | | | all five | 15 | note: nothing points there |

The 5 play-state stops are counts the code reads, stable over each program's runs and different between them.
`DAT_011aa070` numbers every `Lighting30ShaderProperty` made (`InterlockedIncrement`): 695 in all three original runs
at p2, 688 in both relink runs; 697 against 699 at p3; 548 against 552 after your save. Three counters are each one
lower in the relink at p2 and equal again at p3: `DAT_01267e60` (a live count in the Havok code at 0x00c8....) 324
against 323, `g_ctrA` (`actor_o2_variant.cpp`) 320 against 319, `g_iC88380WrapperCount` (`hkpworld.cpp`) 71 against
70. `DAT_01202da0` (`modelloader.cpp`) is 23 against 22 after your save. So at the first frame after a load the relink
is one object behind, and the shader properties are made in other numbers; whether that is timing or work done
differently, these are the counts to watch first if a later failure is about a missing object. The other 68
play-state items are notes with reasons: shader constants and per-draw flags (decoded from the technique table
for the pass being set up, so the values of the last draw: 51), floats (3), a one-entry lookup cache (2,
`FindFormEnumIndex`'s last record type), scratch buffers (2), a pool's free list in another order (1,
`g_011d77f0`), a static first built later in the relink (`kBackpack` of `FUN_00c89050` and its guard, equal by p3).

### Worked example 1: the NVAPI table (unnamed gap and DLL pointers left at their stub, stop)

The original keeps NVIDIA's lazily bound NvAPI entry points as one table of {pointer, interface id} pairs from
0x011a6228 (nvapi.lib, linked into the game; `code_islands.json` lists its loader at 0x009fea2a and three 6-byte
`jmp [entry]` stubs). Every pointer starts at the stub `FUN_009fea24` (`return DAT_011a6224`, a status). The renderer's
set-up (`FUN_004da670`, at +0xcc1) calls the loader, which loads `nvapi.dll`, finds `nvapi_QueryInterface` and fills
the table pair by pair.

- The loader runs in both programs, once, on the main thread, from the same call site (`FUN_004da670+0xcc6`): at
  1.35 s in the original, 1.31 s in the relink (a trace on 0x009fea2a in a p1 run of each). So it is reached: no
  initialiser is missing, and the executable's name does not stop it (both load `nvapi_impl.dll`). The name can still
  matter to the driver, which keys its application profiles on the file name (`FalloutNV.exe`); that is outside what
  this check measures.
- A watchpoint names the writer of the table in the original: 0x011a6238 written at 1.56 s by the loader. In the
  relink nothing writes 0x011a6238's storage before `InitStartMenu`, though every absolute reference of the loader
  translates to the right island copy.
- Why: the first pair is filled in the relink too; the second pair, 0x011a6230, carries no name (only the stubs'
  relocations target it), so no island covers it, and the relink holds the padding's zeros there, which reads as the
  table's end. Of the table's 47 pairs the relink has 8 at the original's distances: the first (filled), five named
  entries that keep the stub, and two unnamed pairs that read zero; the other 39 have no storage there.
- Effect: every NvAPI call after the first goes to the stub and gets its status (0xfffffffd). The game asks NVAPI about
  SLI and stereo and has a path for "not available", so probably no crash, but it calls something else than the
  original calls.

The other 15 unnamed gaps: one more stop (0x011ac04a: `FUN_00a9bb60` names it twice, and in the relink both references
reach the padding after `_fnv_data_011ac044`, which reads zeros where the original's initialised data holds 0x00050000
and a pointer); 13 notes where nothing in the original points at the bytes (the dword after a type descriptor such as
`hkpConstraintListener`'s or `MagicCaster`'s, most of them pointers to the string "bad allocation"); and the
`ExtraWorn` type descriptor, which no name covers at the original's distance, but which the relink's RTTI records reach
by pointer in another copy (0x011047d8).

### Worked example 2: the water shader's light array (array split across islands)

At every point the last float of the 128-byte block at 0x011ff6e8 is 1.0 in the original and 0.0 in the relink. The
water shader reads its light colours there (`DAT_011ff658 + 36` floats in `watershader.cpp`). Watchpoints on both
sides:

- original: 0x011ff764 written with 0 at 0.06 s by the C++ initialiser `??__Eg_011ff498`, then with 1.0 at 1.79 s by
  `FUN_00b861d0+0x1bc`, called from `WaterShader::CreateShader`;
- relink: the same `FUN_00b861d0+0x1bc` writes the w of the element before it (the original's 0x011ff754) at 1.60 s.

`FUN_00b861d0` copies the constant quad (0,0,0,1) into `g_aQuadA[0..10]` and `g_aQuadB[0..30]`; `g_aQuadB` is
0x011ff578, 31 x 16 bytes ending at 0x011ff768. The decomp declares it a pointer (`?g_aQuadB@@3PAUVector4f@@A`, 8
bytes), nothing names 0x011ff584, and globals.obj made two islands, [0x011ff548, 0x011ff584) at 0x01191918 and
[0x011ff588, 0x012010fc) at 0x01191968: the relink placed the second 0x10 bytes further than the original's distance
(alignment padding, no names between 0x01191954 and 0x01191968). The matched loop writes 31 elements from the relink's
`g_aQuadB` in a row, so element 1 lands in the padding, element k+1 where the second island keeps the original's
element k, and the original's last element is never written. The instruction at `FUN_00b861d0+0x1b0` shows it: the
original's 0x011ff588 is `T(g_aQuadB) + 0x10` = 0x01191958 there, while 0x011ff588 itself lives at 0x01191968. Across
the whole image 565 island pairs are split at an unnamed gap of 1-16 bytes and placed at another distance (46 in
`.data`); most are the padding after an odd-length string between type descriptors, which nothing indexes across,
but each is a place where this can happen.

### Worked example 3: the runtime library, compared where it lives

0x0126fb30 holds, in the original, libcpmt's `std::_Init_locks` lock array (`CRITICAL_SECTION`s: DebugInfo -1,
LockCount -1, SpinCount 0x020007d0) and its count at 0x0126fb90. The first comparison read the relink's globals.obj
copy there: zeros, never named by a relink instruction. The relink's libcpmt keeps that array in its own `.data`:
pairing the relocated references of `_Init_locks`'s constructor in both images (original 0x00ec3289 from the A1.3
inventory, relink `??0_Init_locks@std@@QAE@XZ`) gives 0x0126fb30 → 0x011541e8 and 0x0126fb90 → 0x01154248; the
locale statics and the facet cache are named in the map. Compared there, the lock array, its count, `_Clocptr` and
`_Psave` are equal. What differs is the facet ids: the original's library has handed out one (`ctype<char>`), the
relink's two (`ctype<char>`, `ctype<wchar_t>`), and that is the second wide stream: `g_0126fc10` is `std::wcout` (its
initialiser 0x00ec3a75 lies in wcout.obj's range of the inventory), which the relink's libcpmt does not link, so the
copied initialiser builds the relink's only `wcout` at the original's address with the library's constructor
(the library's own vftable and vbtable, flags 0x201 where the original's has 0x203), and imbuing it hands out the wide
ctype facet's id. The game writes no wide stream: a note.

### One level deeper: three singletons' heap objects (p1, two runs of each program)

Each heap pointer `s_TaskletManager`, the memory system buffer (`g_acMemorySystemBufferC68`) and the audio manager's
`sInstance` hold in every run, followed once: 256 bytes at the target, compared like the static data (the normal heap
gives no allocation size from outside).

| singleton | heap pointers followed | fields | masked | relink only | differing |
|---|---:|---:|---:|---:|---:|
| `s_TaskletManager` | 5 | 320 | 0 | 0 | 0 |
| the audio manager | 8 | 512 | 3 | 0 | 0 |
| the memory system buffer | 328 | 20,992 | 1,339 | 73 | 3,616 |

The task manager's and the audio manager's heap objects are the original's, field for field (vftables through the
translation). The memory system buffer's 328 pointers lead to blocks whose contents differ widely: allocator
bookkeeping and the data last written there; the two programs allocate differently (the relink's TLS template alone is
106 KB against 709 bytes), so this level cannot single out a wrongly filled object there.

### The imports (class D, read at p1 as the loader filled them)

271 of the original's 280 import slots are bound to the same function in both programs (compared as module and
offset). 9 slots do not exist in the relink (`kernel32!CreateFileW`, `kernel32!GlobalMemoryStatus`, `user32`'s
`CallNextHookEx`, `EnumChildWindows`, `GetClassNameA`, `GetWindowTextA`, `SetWindowsHookExA`,
`UnhookWindowsHookEx`, `wsock32!#12`): class D, detail "slot absent; W8: callers dead in both", the debt
`docs/link.md` lists ("Imports"; spec acceptance 2 calls it 8), so that the compile step shows W8's reading (OK, dead in
both) next to this one.

## Stage 3: the saves (`fos_diff.py`)

`fos_diff.py` parses a save by the writer's own layout (read in the decomp: `BGSSaveLoadGame` 0x00847850, the header
0x0084d4b0, the buffers' '|' after every field, global data types 0-11 and 1000, change forms of 0x00865a30, two form
ID arrays, the history) and checks that every part ends where the next begins. All 34 of your saves that it was given
read to the last byte (up to 17 MB and 73,000 change forms), as do the ten saves of these runs. It compares the
header's fields, the plugin list, each global-data type by size, the change forms by type, bytes and change flag,
the form ID arrays and the file size; never bytes. A count is a finding when the relink's value lies outside the
original's runs' range widened by its own spread.

| | original | relink |
|---|---|---|
| Goodsprings (`coc`, the boxes, `save`, no walking) | 1,545,153 / 1,545,414 bytes; 3,575 / 3,573 change forms; form ID array 5,813 / 5,782 | 1,584,106 / 1,583,021 bytes; 5,642 / 5,642 change forms; 7,853 / 7,858 |
| your autosave (`autosave.fos`, the only one of your saves with exactly the ten installed plugins: level 1, Doc Mitchell's house) loaded and saved at once | 1,770,702 / 1,770,517 / 1,770,873 bytes; 3,893 change forms; 7,545 | 1,777,764 / 1,778,092 bytes; 4,283 change forms; 7,935 |

Header (version 48, form version 27, 512x288, level, location), the ten plugins and every global-data table agree.
What differs (21 class E items, keyed `fos:<run>:<element>`): **the relink records flag changes of placed references
that the original does not.** Matching the records by form ID (a record's 3-byte reference is a 1-based index into
the save's form ID array; matched against `FalloutNV.esm`, change-form type 0 holds placed objects, 1 placed NPCs, 2
placed creatures, 7 cells, 8 dialogue responses): the round trip of your autosave keeps all 3,893 of the original's
records and adds **390**, the same 390 in all four relink round trips and none of them in your autosave, every one a
placed reference (`REFR`) of `FalloutNV.esm`, type 0 with only change flag 0x1 (the form's flags) and a 5-byte payload
holding flags 0x9; the form ID array grows by the same 390. In the Goodsprings save type 0 grows from 205 to **2,271**
records: 2,071 new records, all of `FalloutNV.esm`, nearly all type 0 with only change flag 0x1 and form flags 0x9
(1,865 to 1,867) or 0x8009 (201), 6 of the original's records missing, and the form ID array grows by 2,040. (Matched
the same way, the original's two Goodsprings saves differ by 4 and 2 records.) Smaller: type 0 records with flag 28
(102 against 47), type 2 with flag 0 (3 against 7). Milestone 2 read the relink's 8,477 form IDs against the
original's 5,830 (launches 66 and 69) as two walks touching different parts of the town; with no walking at all the
gap stays, so it is this. The format stays the original's (the original loads the relink's saves, launch 71), but
every relink save carries them; where the two programs part is traced in the next section.

## Where the changed forms part (follow-up: eight runs, no fix)

Two questions: where the relink and the original part for the extra records, and whether `hkpBvTreeStreamAgent`'s
deleting destructor, which stores a 4-slot static vftable, runs at all.

**The extra change forms are rule 1's TLS split of the original's TLS +0x294 (the per-thread save-load flags),
proven on `0x00103e19`:** the original's `ShouldSaveForm` reads 1 there and refuses; the relink's setter writes 1 to
its copy at +0xc07c, its getter reads its own copy at +0x12074 (0), and the change is recorded.

One of the 390, `0x00103e19` (a placed reference of `FalloutNV.esm`), followed through the round trip of your
autosave in each program (runs F3): every `NotifyFormIDChanged` (0x0084a690) for it, the calling thread's save-load
flag word read where each program's code keeps it, the call chain, and `ShouldSaveForm`'s answer (`al` where
`NotifyFormIDChanged` resumes after the call, +0x18).

| | original | relink |
|---|---|---|
| the call | 71.78 s, the 142nd `NotifyFormIDChanged` of the run, flags 0x1, force 0 | 71.82 s, the 142nd, flags 0x1, force 0 |
| chain (the same addresses) | `TESForm::MarkAsModified`+0x26 < `MarkForDeletion`+0x3e < 0x00564930+0x79 < the reference loader 0x0055af90+0x890 < ... < `TESDataHandler::LoadForm`+0x20 < 0x00467bd0+0x994 | the same |
| the thread's word, bit 0 "changes disallowed" | TLS+0x294: 1 | where the setter writes (TLS+0xc07c): 1; where the getter reads (TLS+0x12074): 0 |
| `ShouldSaveForm` answers | 0: refused | 1: recorded |

It happens once, during the load, in both programs: the reference loader calls `MarkForDeletion` on the form (the
flags saved afterwards, 0x9, carry no deleted bit), which reports a flags change, inside a stretch that a caller
further up has bracketed with `SetThreadAllowChanges(false)` (0x004623f0) and its restore, so that loading records
nothing. The two programs part at one instruction: `GetThreadAllowChanges` (0x00462480; `ShouldSaveForm` asks it
through `GetAllowChanges` 0x00570f00, which also asks `BGSSaveLoadGame`+0x244) reads the word at +0x16, `mov
eax,[edx+0x294]` in the original, `mov eax,[edx+0x12074]` in the relink (0x00c5c956), while the relink's setter writes
`mov [edx+0xc07c],ecx` (0x00903dd4).
In the original all six users of the word reach TLS offset 0x294; in the relink each unit has its own copy of the
decomp's TLS block and the six users reach six offsets, so none of its readers reads what a writer wrote. The six are
exactly W1's six copies of the original's +0x294 (`reloc.md`, rule 1: written through one copy, read through another)
and W7's six storages of it (`image_diff_pe.json`, `extra.tls`), which name the copy each unit's compile got:

| bit | written by (original, relink; unit) | read by (original, relink; unit) | relink storage written / read |
|---|---|---|---|
| 0x1 changes disallowed | `SetThreadAllowChanges` 0x004623f0, 0x00903d90; `fallout_shared/tesdatahandler.cpp` | `GetThreadAllowChanges` 0x00462480, 0x00c5c940; `staging/blk_00460000_od.cpp` | +0xc07c `g_tls_004623f0`+0x294 / +0x12074 `g_tls462480`+0x294 |
| 0x2 (set around `FormReconstructionMap`'s rebuild) | 0x00849c00, 0x00764390; `bgssaveloadgame.cpp` | 0x00469570, 0x00c5c970; `staging/blk_00460000_od.cpp` | +0x1dfc `DAT_00843c10_tls`+0x29c / +0x1230c `TLS_PAD`+0x294 |
| 0x4 saving (set for the whole of `SaveGame`) | `SetFlag4` 0x00843c10, 0x0075ebb0; `bgsreconstructformsinallfilesmap.cpp` | 0x004121b0, 0x007c78f0; `fallout_shared/extradatalist.cpp` | +0x1b60 `DAT_00843c10_tls` / +0x2a1c `g_tls`(0x0040f900)+0x4f4 |

The finding it correlates with is **the TLS split** (stop): the 32 call sites of `SetThreadAllowChanges` (14
functions: cell loading 0x00550500 and 0x00542d40, `InitReference` 0x0055d760, `RemoveNonPersistentRefs`,
`DeleteObject`, `TESNPC` 0x006047c0, `ApplyUnloadedChanges` and others) all mean "record nothing here", and the relink
records it. Not the wrong-class casts, not a constant or a mask, not an island cut short: the code is the same bytes
and the call the same call; only the word the check reads is another. Bits 0x2 and 0x4 are hidden from their readers
the same way; what that changes was not traced.

The other runs of the follow-up: F1 (the same round trip in both programs, from the 60 s attach) and F2 (the relink
from launch to the main menu) followed `0x000d76a2`, which is not one of the 390: my first decoder read a record's
reference as a 0-based index, one entry off (the counts were not affected; the form names and the Goodsprings
matches were, corrected above). F2 still shows the start-up case: a reference load notifies with both of the relink's
words clear, and `ShouldSaveForm` refuses for another reason than the thread word.

**The destructor** of `hkpBvTreeStreamAgent` that stores the 4-slot vftable: the store is `mov dword ptr [esi],
vftable` at +0x3 of the function at 0x00d2eae0, original 0x00d2eae3, relink 0x00b67723. My first five runs (F1 in
both programs, the milestone's Goodsprings play in both, F2) **measured nothing**: their breakpoint went to +0x5
(0x00d2eae5, which the probe placed at relink 0x00b67725), the first byte of that instruction's immediate, where an
INT3 is never executed. One more relink run with the breakpoint at 0x00d2eae3 (the probe resolves it to exactly
0x00b67723), the milestone's Goodsprings play from the 60 s attach: **hit 73 times**, on two threads (52 and 21),
every time from Havok removing a collision agent:

| part of the play | hits |
|---|---:|
| the main menu (from 60 s) | 0 |
| the `coc` load (67.8 to 94.1 s; p2 comes after it) | 5 |
| the boxes (to 117.2 s) | 4 |
| walking (to 181.0 s) | 51 |
| the console and the save (to 188.6 s) | 0 |
| after the save, before `qqq` | 2 |
| the quit (`qqq` at 191.4 s; 191.55 to 191.57 s, then `__crtExitProcess`) | 11 |

Top frames, the same in all 73: `FUN_00d2dda0`+0x26 (it calls the agent's deleting destructor) < `FUN_00d4cca0`+0x7f
(the world's removal of a pair's agent) < the broadphase's pair callbacks (`FUN_00d02020`+0x2b, `addSecond`
0x00cf711d, `ProcessHandlePair` in 6, a phantom's 0x00d1f5a0 in 2). So each of these destructions stores the relink's
4-slot table (the instruction's immediate, 0x00fba400: `hkpbvtreeagent.obj`'s own static, 12 bytes after its
"LtBvTree" string) where the original stores its 14-slot one (0x010ce838, whose copy in the relink is at 0x0105d468);
the run reached the game's own quit without a fault. The original's counterpart was not run (the manager's call).

**The counts one lower at p2** (stage 2): the trace shows no object whose creation fails or is deferred in the relink
(its difference is a record in the change map), and the breakpoint shows agents destroyed, five of them during the
load before p2; whether one of those is extra in the relink, which would leave a live count one lower, would take the
original's count of the same run, not taken. So this follow-up does not account for them.

## The environment: the compatibility layer (A/B)

The same relink bytes from the snapshot folder (no layer) against the link folder (with it), each run twice: **the
`HIGHDPIAWARE` layer alone changes the client size (1934x1071 against 1920x1069) and shims two user32 imports
(`DestroyWindow`, `EnumDisplayDevicesA`) through `apphelp.dll`**. In `.data` it changes 6 items at p1 (17 fields: the
random generator, the audio manager, two function pointers at 0x0126f0dc), 14 at p2 (112 fields) and 17 at p3 (154
fields; against the snapshot-folder play whose save succeeded). A double-click user without the layer gets exactly
that; for milestone 4's kit, a test of a rebuilt executable must give it the same compatibility treatment as the
original (or none to both), or the comparison measures Windows.

**Your Saves folder is synced by two clients.** Documents is redirected into OneDrive, and Steam Auto-Cloud (app 22380,
rule `*.fos` under `My Games/FalloutNV/Saves`) syncs the same folder each time the game exits, whichever program it
was: Steam's `logs/cloud_log.txt` has an exit sync seconds after the end of every run of this check (00:18:23, 00:20:34,
00:23:55, 00:27:15, 00:29:57 for five of them), each reading the 34 saves, uploading and downloading none, and
repeating "over quota. Removing from cloud" for the same 14. Those 14 are Steam's quota at work on your own saves, not
these runs: the cloud held 20 of your saves when the game was installed (all downloaded on 2026-11-03 at 09:07), the
first exit sync after the install (09:37) already found the other 14 over the quota, and so **those 14 saves (among
them `autosave.fos`, `quicksave.fos`, `0xC0_Init_Save.fos` and Save 453 to 466) have no copy in Steam Cloud.** One
run's post-run check of the folder failed in the very second of that sync, `[2026-11-04 00:29:57] [AppID 22380]
Starting sync (up,AC Exit,)`: the probe's put-back had just found every file equal to its digest and a read-only
re-check afterwards found all 72 files equal (size, time, attributes, SHA-256), so the check saw a passing state, not a
changed save (the hard stop held all runs until the manager cleared it). For the kit: a user's Saves folder can sit
under OneDrive and Steam Cloud; a test must keep its own saves elsewhere (`sLocalSavePath`, as the probe does), and a
check of the folder must expect it to be read, and listed differently for a moment, by the sync clients at each exit.

## Acceptance (spec)

1. `s_TaskletManager` (0x011f8270): compared over its whole 0x878 bytes (2,168, an island), OK at all five points
   with its handles masked, and its heap objects equal one level down. The descriptor at 0x01183fd0: 28 bytes, OK at
   all five points (the `type_info` vftable through the translation, the spare field, the name). The 14-slot vftable
   of `hkpBvTreeStreamAgent` and the 244 slots inside vftables are read-only: outside this method's universe.
2. The 146 vftables without a locator and the `_fnv_unreachable` traps are read-only: outside. The missing imports:
   9 slots, class D (above).
3. Calibration: the stage 1 gate (0.29 % of the fields vary between two runs of the original; the descriptor and
   the image base read right in both dumps).
4. The classes, counts, a suggested rule per class and a worked example per class: above.

## What the static checks should look for

Two findings are layout faults a static check can see once it knows where to look: an unnamed stretch between two
islands of one table (zeros in the relink where the original has bytes and relocations), and two islands adjacent in
the original placed at another distance (an array the decomp declares as a pointer). Both come from globals.obj
covering only what is named. The changed-form marks in the saves have one too, the TLS split: a thread-local
variable's users reach one offset in the original and one per unit in the relink, which the displacement of the access
after each load of the thread's block (`mov reg,[__tls_index]`, `mov reg,fs:[0x2c]`, `mov reg,[reg+reg*4]`) shows
(six for the save-load flag word, traced above). The other
runtime-only findings (the second wide stream, the counts and the play-state values) have no static counterpart.

## Files and how to repeat it

```
python tools/image_diff/runtime.py run --image original --mode p1 --label o1      # o1-o4; --image relink L1-L4
python tools/image_diff/runtime.py run --image relink --mode p1 --label L3 --probe-arg "--trace 0x009fea2a"
python tools/image_diff/runtime.py run --image original --mode play --label o1    # o1-o3, L1, L2
python tools/image_diff/runtime.py run --image original --mode owner --label o1 --owner-save autosave.fos
python tools/image_diff/runtime.py mask --point p1 o1 o2                          # the gate's numbers
python tools/image_diff/runtime.py compare                                        # tools/out/image_diff_runtime.json
python tools/image_diff/runtime.py ab --point p2 --mode play                      # the compatibility layer's share
python tools/image_diff/fos_diff.py A.fos B.fos                                   # two saves by structure
python tools/image_diff/runtime.py run --image relink --mode owner --label F3 --owner-save autosave.fos --follow-form 0x00103e19
```

Each run takes 1 minute (p1) to 4 (a play), puts your files back and checks them; every run of this check reported
"your files: as they were" except one, a passing state during Steam's exit sync (the environment section). Since then
the probe's check waits for that sync (until its closing line, "remotecache.vdf saved", is in Steam's cloud log past
where the log ended when the run began, at most 5 s) and looks twice: on a mismatch it logs what the listing showed
and lists the folder again after 2 s, logging that one too if it still differs (`OwnerFiles.restore` and `put_back` in
`tools/launch_probe.py`, the one change this check made to the probe, allowed by the manager). Dumps, play scripts, saves and pictures stay in `C:\fnv-toolchain\image_diff\runtime\`,
`C:\fnv-toolchain\link\saves\` and `C:\fnv-toolchain\link\shots\`. `tools/out/image_diff_runtime.json` follows the
spec's format; `w6.details` has per E item its declaration in the unit, whether the relink's code names its copy, its
category, its severity's reason and the differing fields by offset and kind (no values); `w6.saves` the save elements,
`w6.points` the counts, `w6.hit_times` the moments, `w6.pointees` the heap objects. Save findings are items whose
`orig` is `fos:<run>:<element>`; D imports and save items have `relink_addr` null.

No library beyond Python's own was installed: a disassembler (capstone, which the owner allowed) was refused by this
session's permission settings, and the NVAPI loader's behaviour was settled by traces and watchpoints instead.

**Limits.** Five moments of one play and one save; state that differs at another moment is not seen. A heap pointer
compares as non-null only, so two objects swapped on the heap look equal. A number that happens to lie in a module's
range is classed as an address of it (floats such as 1.0 sit where some DLL is mapped); the classes are only used to
compare like with like. A name's room in the relink is measured to the next name of the map, an upper bound of an
object's storage, so a decomp variable declared shorter than the room is not seen as class A here. Items with no relink
storage (899) are counted, not compared.

## Corrections to other documents

What this check measured against what a document of the repository says (the owner of each document carries the
change; `docs/link.md` is the manager's).

| document | says | measured here |
|---|---|---|
| `docs/link.md`, "Compared with your original" (launches 66-71) | the relink's save has 8,477 form IDs against the original's 5,830, "from walks that touched different parts of the town" | the gap stays with no walking at all (7,853 against 5,813) and on a load/save round trip of your autosave (7,935 against 7,545): the relink records flag changes of placed references that the original refuses (change flag 0x1; 390 on the round trip, 2,071 in a Goodsprings save), because of the TLS split below (traced in "Where the changed forms part") |
| `docs/link.md`, "Hazards", TLS | each object's copy of the decomp's TLS block is "harmless, but each thread copies it" | not harmless: the users of one thread-local variable in different units reach different copies. The save-load flag word's six users read and write six offsets (0x2a1c, 0xc07c, 0x12074, 0x1230c, 0x1b60, 0x1dfc where the original has 0x294 everywhere), so "changes disallowed" set by one never reaches the check in another: measured on one reference's flags change during a load, refused by the original (its word 1), recorded by the relink (the setter's word 1, the getter's 0) |
| `docs/link.md`, "Checks of the executable", Imports | 272 functions against 280; kernel32 adds `GetFullPathNameW` | the snapshot's relink imports 271; nothing in addition; the 9 slots of the original it lacks are the whole difference |
| `docs/image_diff/spec.md`, acceptance 2 | "the 8 missing imports" | 9 import slots absent (2 kernel32, 6 user32, wsock32 #12), class D |
| `docs/link.md`, "Hazards", Copies of data | names at an address a unit's static owns are copies, "right for constants, wrong if written" | the C and C++ runtime's state at the original's addresses is such a copy, never written by the relink, while the libraries keep the live state in their own variables (equal to the original's); a copied initialiser even builds a second `std::wcout` at the original's address |
