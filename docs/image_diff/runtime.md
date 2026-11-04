# W6 "runtime": the two programs' writable data compared at the same moments, and their saves

(Worker W6 of the eight checks of `docs/image_diff/spec.md`, 2026-11-03. Tools: `tools/image_diff/runtime.py`,
`tools/image_diff/fos_diff.py`; output `tools/out/image_diff_runtime.json`, gitignored. Every number below is from the
snapshot of `SNAPSHOT.txt`: relink SHA-256 `b25039b4...`, original `826949ea...`.)

## What this method sees that the other seven do not

The seven static checks compare what the two files hold. W6 runs both programs to the same moments and compares
what they did with it: every item of the original's `.data` section (initialised data and bss) against the relink's
storage for that item, field by field, and the saves both write. A static of the right size that is written wrongly,
a pointer table nobody fills, an initialiser that stops one element short, a runtime object that exists twice: in the
files each is "the original's bytes at the original's layout"; at run time each is a different value.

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
  data sections page by page (`.rdata`, `.data`, `.tls`, the original's `CONST`), the process's committed memory map
  and its modules (by mapped file name).

All threads are stopped while a debug event is pending, so a dump is one consistent moment. Dumps hold the game's
bytes: they live in `C:\fnv-toolchain\image_diff\runtime\<label>_<image>_<mode>\` only. The play scripts are written
there too, from `runtime.py`, since the spec lets a method keep files only under `tools/image_diff/runtime*.py`.

**The three moments**, each named by original addresses so one definition serves both programs:

| point | definition | how it is caught |
|---|---|---|
| p1 | `InitStartMenu` (0x007cb7d0) entered: start-up done (all 17,725 C++ initialisers, the data files), the main menu about to be built | `--break`, debugger from the start, `_NO_DEBUG_HEAP=1`; the run ends there (3.3-3.9 s) |
| p2 | the first frame after `coc Goodsprings` has loaded: `MainLoop`'s per-frame function (0x0086e650) entered for the first time after the loading menu's destructor | a chain: `InitLoadingMenu` (0x007890e0) arms the destructor (0x007887a0), which arms the per-frame function, where the dump is taken |
| p3 | right after `save fnvw6save` has written the file: the return of `SaveManager`'s save (0x008503b0) | at its entry, if the first argument is our save's name, the return address is armed; the dump counts only if the file then exists |

p2 needed a chain because the destructor alone is no marker: it runs 0.3 s after `coc`, when the main menu is torn
down, and again 2.4 s later for the loading menu (a trace-only run of the original measured `coc` at 67.80 s,
`InitLoadingMenu` at 68.23 s, the destructor at 68.13 s and 70.60 s, the first message box at 72.06 s). The plays
attach the debugger at 60 s (`--attach 60`, a double-click's start-up and heap, as launches 72-73), before `coc` at
64 s. The play is the milestone's: `coc Goodsprings` from the main menu, the eight boxes of the packs and DLCs, a pause
for the late Gun Runners' Arsenal box, `save fnvw6save`; no walking, so that both programs stand where they start.

**The relink runs from `C:\fnv-toolchain\link\`, not from the snapshot folder.** The bytes are the same (exe, map and
`globals.obj` have the snapshot's SHA-256; `runtime.py run` checks before every run and refuses otherwise), but Windows
does not treat the two paths alike: `HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers` holds
`HIGHDPIAWARE` for `C:\fnv-toolchain\link\FalloutNV_relink.exe` and for the original's `_oep.exe`, not for the
snapshot's path. Run from the snapshot folder, the relink got DPI virtualisation (a client area of 1934x1071 where the
original has 1920x1069, the picture in one corner of the window) and two user32 imports (`DestroyWindow`,
`EnumDisplayDevicesA`) bound through `apphelp.dll`'s shims. Those runs are kept as an A/B (`--image relinkS`,
`runtime.py ab`): see "The environment" below. Nothing in the registry was changed.

**The universe**: the original's `.data`, 977,564 bytes (0x01183000-0x01271a9c; bss from 0x011c3200). Item starts are
the addresses the units' symbol maps name, globals.obj's names and the targets of the original's own relocations
(31,707 in `.data`), plus the end of each type descriptor (a descriptor ends after its name: what follows is another
item, often a variable only code reaches). An item ends at the next start: 31,792 items. `.tls` (the 709-byte
template; each thread's copy lives on the heap and is never compared) and `CONST` (31 bytes) are left out.

**Where the relink has each item** (`Relink.locate`): globals.obj's islands keep the original's bytes and layout from
end to end and cover 948 KB of the 978 KB, so an offset inside one is the same offset in the relink. Elsewhere a name
of the link map that stands for the original address places the item, over the smaller of the original item's extent
and the room to the next name of the map. 914 items have no relink storage at all (counted, not compared).

**Fields.** A field is a dword at a 4-aligned address (where the compiler puts every pointer and int), the bytes
around them, and a dword wherever the original relocates an unaligned one. Each side's value is classed by what it
is in its own process: null; an address of the program's own image; an address inside a module (compared as module
and offset, since a DLL may load elsewhere); an address in other committed memory (heap, a stack, a mapping: compared
as non-null only, since heap layout moves with timing); else a number (compared exactly). Then:

- image addresses agree through the translation (`T(original) == relink` or `original == O(relink)`); failing that,
  two addresses that reach the same C string or the same 16 bytes agree (the relink places strings elsewhere);
- the same number in the image range on both sides is a number, unless the original relocates the field (then the
  relink holds the original's address, not its own: "same value"). A value still equal to the file's bytes in an
  unrelocated field is a constant (the last bytes of a type name read as a dword look like an address);
- **noise**: a field whose classed value differs between two runs of the original is masked; a field that differs
  between two runs of the relink is set aside (counted as "varying in the relink only");
- **dead storage**: an item whose relink copy no instruction of the relink names (no relocation in `.text` points
  into it), while the original's code names the item itself, is reported with that note: the relink keeps that state
  somewhere else, and its copy only shows the file's initial bytes;
- **unnamed gaps**: globals.obj copies what something names. Bytes no name and no relocation target covers, between
  two islands, are padding in the relink. Where the two islands keep the original's distance, an item is compared on
  across the gap (and an item that starts in a gap is compared there), because code that walks the original's layout
  (a table, an array) reads the relink's padding at exactly that offset. This rule came out of the NVAPI table below:
  without it, the first comparison counted those bytes as "not placed" and missed the cause.

## Stage 1 (the gate): the noise mask

Two runs of the original to p1 (3.88 s and 3.71 s). Of 245,216 fields in 31,727 items (the item list before the
descriptor rule split 65 more), **706 fields in 54 items** differ as classed values: numbers 516, a DLL address in one
run and a number in the other 79, heap/number 76, DLL/heap 9, DLL addresses 9, heap/null 7, image/number 5, null/number
5. Another 427 heap pointers moved between the runs and are not masked (they compare as non-null). 622 of the 706 are
one item, the random generator's state (`generator` of `FUN_00aa5140::Get`, 2,508 bytes: random dwords that sometimes
look like addresses); then `s_TaskletManager`'s handles (10), the audio manager's state (10), the memory system's
buffer (6), lock owners, the C runtime's times and handles. 0.29 % of the fields: the read and the moment are sound
(the spec's calibration for a method that cannot compare code). The masks of the later points, from two runs each:

| point | items compared | fields | masked (original varies) | items with masked fields | heap pointers that moved |
|---|---:|---:|---:|---:|---:|
| p1 | 31,727 | 245,216 | 706 | 54 | 427 |
| p2 | 31,792 | 245,243 | 853 | 91 | 2,417 |
| p3 | 31,792 | 245,243 | 1,018 | 186 | 2,389 |

## Stage 2: original against relink

Two runs of each program per mode (p1: `o1 o2` against `L1 L2`; the plays and the owner-save runs likewise). An item
differs when a field is stable over the original's runs, stable over the relink's runs, and different between them.

| point | items compared | fields compared | masked | varying in the relink only | items differing | fields differing |
|---|---:|---:|---:|---:|---:|---:|
| p1 InitStartMenu | 30,889 | 238,513 | 677 | 30 | 34 | 66 |
| p2 first frame after the Goodsprings load | 30,889 | 238,513 | 828 | 91 | 92 | 624 |
| p3 after `save` (Goodsprings) | 30,889 | 238,513 | 990 | 151 | 75 | 875 |
| p2 after loading your autosave | 30,889 | 238,513 | 810 | 46 | 73 | 250 |
| p3 after saving it again | 30,889 | 238,513 | 909 | 52 | 62 | 233 |

(The masked counts here are smaller than the gate's, 677 against 706 at p1: the same rule over fewer bytes, since an
item is compared only as far as the relink has storage for it.) 903 items have no relink storage at all and are not
compared. Over all points, **108 items are class E** (22 stop,
86 note) and **9 import slots class D**; 31,052 items are OK. Grouped by what they are:

| category | items | severity | points | suggested link rule |
|---|---:|---|---|---|
| unnamed gap: padding in the relink where the original has a table's pointers | 17 | stop | all five | globals.obj copies an island's whole extent, unnamed bytes included: merge two islands of one item across a gap no name covers |
| DLL pointer left at its stub (the NVAPI table, a consequence of the first) | 5 | stop | all five | the same rule; then the NVAPI loader binds every entry |
| array split across two islands (`g_aQuadB`) | 1 | note | all five | islands adjacent in the original keep the original's distance in the relink (no alignment padding between them), or are one section |
| dead copy: C runtime and C++ library state the relink's runtime keeps in its own variables | 9 | note | all five | the original's addresses of runtime-library data bind to the library's own variables (as `__tls_index` already does); no globals.obj copy for them |
| runtime-library object built twice (a wide stream, its arguments) | 2 | note | all five | the same: no copied initialiser builds a library object at the original's address |
| play state | 74 | note | p2, p3 | none: render constants, counters, caches, scratch buffers, a pool's order (below) |

### Worked example 1: the NVAPI table (unnamed gap, stop)

The original keeps NVIDIA's lazily bound NvAPI entry points as one table of {pointer, interface id} pairs from
0x011a6228 (nvapi.lib, linked into the game; `tools/out/code_islands.json` lists its loader at 0x009fea2a and three
6-byte `jmp [entry]` stubs as code islands). Every pointer starts at the stub `FUN_009fea24` (`return DAT_011a6224`, a
status). The renderer's set-up (`FUN_004da670`, at +0xcc1) calls the loader, which loads `nvapi.dll`, finds
`nvapi_QueryInterface` and fills the table entry by entry until a pair of zeros.

- At p1 the original's table points into `nvapi_impl.dll`; a watchpoint names the writer: 0x011a6238 written at
  1.56 s by the loader (`FUN_009fea24+0x7c`, called from `FUN_004da670+0xcc6`).
- In the relink the loader is the same code (`_fnv_code_009fea2a`, every absolute reference translating to the
  island copy) and is called from the same place, but nothing writes the relink's 0x011a6238 (a watchpoint there:
  no write before `InitStartMenu`). The first entry is filled; the second pair, 0x011a6230, carries no name and no
  relocation target, so no island covers it and the relink has the padding's zeros there: the loader's end marker.
  Of the table's 47 pairs (to 0x011a63a0) the relink has 8 at the original's distances: the first (filled), five
  named entries that keep the stub, and two unnamed pairs (0x011a6230, 0x011a6248) that read zero; the other 39 have
  no storage there at all.
- Effect: every NvAPI call after the first goes to the stub and gets its status (0xfffffffd). Probably harmless (the
  game asks NVAPI about SLI and stereo and has a path for "not available"), but it is the game calling something
  else than the original calls, so stop.

The other 15 unnamed gaps are the same shape: a pointer the original's table holds in bytes no name covers (in
`_fnv_data_0119a8bc`, `_fnv_data_0119b12c`, `_fnv_data_011a0194`, `_fnv_data_011a126c`, ... at +0x14 to +0x24, and six
items that start in a gap), null in the relink. Where code reaches them by index they read null.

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
element k, and the original's last element is never written. The instruction at `FUN_00b861d0+0x1b0` shows it in the
code: the original's 0x011ff588 is `T(g_aQuadB) + 0x10` = 0x01191958 there, while the original's 0x011ff588 lives at
0x01191968. Readers through other names (the water shader's) see the shifted layout. Across the whole image 565
island pairs are split at an unnamed gap of 1-16 bytes and placed at another distance (46 in `.data`); most are the
padding after an odd-length string between type descriptors, which nothing indexes across, but each is a place where
this can happen.

### Worked example 3: the C runtime's lock table (dead copy)

0x0126fb30 (inside globals.obj's `?DAT_0126fae4@@3HA`) holds, in the original, an array of `CRITICAL_SECTION`s
(DebugInfo -1, LockCount -1, SpinCount 0x020007d0: the runtime's lock table, initialised at start-up); in the relink
its copy is zeros at every point, and no instruction of the relink names it. The relink's libcmt keeps its lock table
in its own `.data` and works from there; the copy at the original's address is dead weight that only looks like the
original's. The same holds for libcpmt's locale ids (`?_Id_cnt@id@locale@std@@0HA`, the facet ids around 0x0126fba4),
the facet cache `_Psave` at 0x011f6d90 and an object of the library's initialiser 0x00ec3289 at 0x0126fb90. Two items
of that region are live in the relink: `?g_0126fc10@@3VGlobalObjectO2_00ec3a75@@A` is a `std::basic_ostream<wchar_t>`
the relink builds at the original's address with the library's own vftable and vbtable (the copied initialiser calls
the library's constructor), flags 0x201 where the original's has 0x203, and its argument block 0x0126fbc0 holds
pointers in the original and nulls in the relink: two wide streams where the original has one.

### Play state (74 items, p2 and p3 only)

Equal at p1 and stable over each program's runs, different once the game runs: the lighting shaders' constant maps and
packets (`lighting30shader.cpp`, about 40 items; `shadowlightshader.cpp`, `bsshadernolighting.cpp`,
`bsshaderlightingproperty.cpp`: the values of the last draw), counters (`DAT_011aa070`, the number of
`Lighting30ShaderProperty` objects made: 695 in the original at p2, 688 in the relink; `g_liveObjectCount`,
`g_iC88380WrapperCount`, the model loader's), one-entry caches (`DAT_011c54f0/f4`, the last record type
`FindFormEnumIndex` looked up), NiStream's scratch buffers (`g_acStackBufferC68`, `g_acMemorySystemBufferC68`: what the
last stream left), positions (`DAT_011e05d0`), a node pool whose free list is in another order (`g_011d77f0`), a static
first built later in the relink (`kBackpack` of `FUN_00c89050` and its guard, at p2 only) and the audio manager's
state. None is a wrong address; each says the relink did the same work in another amount or order (695 against 688
shader properties at the same frame). They become interesting only if a later stop leads into one of them.

### The imports (class D, read at p1 as the loader filled them)

271 of the original's 280 import slots are bound to the same function in both programs (compared as module and
offset). 9 slots do not exist in the relink (`kernel32!CreateFileW`, `kernel32!GlobalMemoryStatus`, `user32`'s
`CallNextHookEx`, `EnumChildWindows`, `GetClassNameA`, `GetWindowTextA`, `SetWindowsHookExA`,
`UnhookWindowsHookEx`, `wsock32!#12`): the debt `docs/link.md` lists ("Imports"; spec acceptance 2 calls it 8). Run
from the snapshot folder, `DestroyWindow` and `EnumDisplayDevicesA` were bound into `apphelp.dll`: the compatibility
layer, below.

## Stage 3: the saves (`fos_diff.py`)

`fos_diff.py` parses a save by the writer's own layout (read in the decomp: `BGSSaveLoadGame` 0x00847850, the header
0x0084d4b0, the buffers' '|' after every field, global data types 0-11 and 1000, change forms of 0x00865a30, two form
ID arrays, the history) and checks that every part ends where the next begins. All 34 of your saves that it was given
read to the last byte (up to 17 MB and 73,000 change forms), as do the nine saves of these runs. It compares the
header's fields, the plugin list, each global-data type by size, the change forms by type, bytes and change flag,
the form ID arrays and the file size; never bytes. A count is a finding when the relink's value lies outside the
original's two runs' range widened by its own spread.

| | original | relink |
|---|---|---|
| Goodsprings (`coc`, the boxes, `save`, no walking) | 1,545,153 / 1,545,414 bytes; 3,575 / 3,573 change forms; form ID array 5,813 / 5,782 | 1,584,106 / 1,583,021 bytes; 5,642 / 5,642 change forms; 7,853 / 7,858 |
| your autosave (`autosave.fos`, the only one of your saves with exactly the ten installed plugins: level 1, Doc Mitchell's house) loaded and saved at once | 1,770,702 / 1,770,517 bytes; 3,893 change forms; 7,545 | 1,777,764 / 1,778,092 bytes; 4,283 change forms; 7,935 |

Header (version 48, form version 27, 512x288, level, location), the ten plugins and every global-data table agree.
What differs (21 class E items, keyed `fos:<run>:<element>`): **the relink marks base forms as changed that the
original does not.** Matching the records by form ID: the round trip of your autosave keeps all 3,893 of the
original's records and adds **390**, every one of change-form type 0 with only change flag 0x1 (the form's flags) and
a 5-byte payload holding flags 0x9, and the form ID array grows by the same 390. In the Goodsprings save type 0 grows
from 205 to **2,271** records: 2,047 new ones carry only change flag 0x1 with form flags 0x9 (1,870) or 0x8009 (195),
2,661 of the 2,966 new records name forms of `FalloutNV.esm`, and the form ID array grows by 2,040. (Matched the same
way, the original's two Goodsprings saves differ by about 300 references moved by physics, all type 1.) Smaller: type
0 records with flag 28 (102 against 47), type 2 with flag 0 (3 against 7). Milestone 2 read the relink's 8,477 form IDs against the
original's 5,830 (launches 66 and 69) as two walks touching different parts of the town; with no walking at all the
gap stays, so it is this. The format stays the original's (the original loads the relink's saves, launch 71), but
every relink save carries them, and some code of the relink marks a form's flags as changed where the original's
does not: the next thing to watch (a write watchpoint on the change flags of one such form, `Caps001` 0x0000000f is
among them, armed at its lookup).

## The environment: the compatibility layer (A/B)

The same relink bytes from the snapshot folder (no `HIGHDPIAWARE` layer) against the link folder (with it), each run
twice: at p1 6 items differ (17 fields: the random generator, the audio manager, two function pointers at 0x0126f0dc),
at p2 14 (112 fields), at p3 17 (154 fields; against the snapshot-folder play whose save succeeded, since the other's
p3 was taken after its failed save), plus the window size and the two `apphelp` imports. And one effect on a play:
from the snapshot folder one of two saves failed (`SaveManager` returned at once, most likely `CanSave` refusing while
a message was still pending; its picture shows the Gun Runners' Arsenal notice), which never happened from the link
folder. For milestone 4's kit: a test of a rebuilt executable must give it
the same compatibility treatment as the original (or none to both), or the comparison measures Windows.

## Acceptance (spec)

1. `s_TaskletManager` (0x011f8270): compared over its whole 0x878 bytes (2,168, an island), OK at all five points
   with its handles masked. The descriptor at 0x01183fd0: 28 bytes, OK at all five points (the `type_info` vftable
   through the translation, the spare field, the name). The 14-slot vftable of `hkpBvTreeStreamAgent` and the 244
   slots inside vftables are read-only: outside this method's universe.
2. The 146 vftables without a locator and the `_fnv_unreachable` traps are read-only: outside. The missing imports:
   9 slots, class D (above).
3. Calibration: the stage 1 gate (0.29 % of the fields vary between two runs of the original; the descriptor and
   the image base read right in both dumps).
4. The classes, counts, a suggested rule per class and a worked example per class: above.

## What the static checks should look for

Two of the findings are layout faults that a static check can see once it knows where to look: an unnamed stretch
between two islands of one table (zeros in the relink where the original has bytes and relocations), and two islands
adjacent in the original placed at another distance (an array the decomp declares as a pointer). Both come from
globals.obj covering only what is named. The other runtime-only findings (the changed-form marks in the saves, the
two wide streams, the play-state values) have no static counterpart.

## Files and how to repeat it

```
python tools/image_diff/runtime.py run --image original --mode p1 --label o1      # and o2; then --image relink L1, L2
python tools/image_diff/runtime.py run --image original --mode play --label o1    # and o2, L1, L2
python tools/image_diff/runtime.py run --image original --mode owner --label o1 --owner-save autosave.fos
python tools/image_diff/runtime.py mask --point p1 o1 o2                          # the gate's numbers
python tools/image_diff/runtime.py compare                                        # tools/out/image_diff_runtime.json
python tools/image_diff/runtime.py ab --point p2 --mode play                      # the compatibility layer's share
python tools/image_diff/fos_diff.py A.fos B.fos                                   # two saves by structure
```

Each run takes 1 minute (p1) to 4 (a play), puts your files back and checks them; every run of this check reported
"your files: as they were". Dumps, play scripts, saves and pictures stay in `C:\fnv-toolchain\image_diff\runtime\`,
`C:\fnv-toolchain\link\saves\` and `C:\fnv-toolchain\link\shots\`. `tools/out/image_diff_runtime.json` follows the
spec's format; `w6.details` has per item its declaration in the unit, whether the relink's code names its copy, its
category and the differing fields by offset and kind (no values), `w6.saves` the save elements, `w6.points` the
counts. Save findings are items whose `orig` is `fos:<run>:<element>`.

**Limits.** Five moments of one play and one save; state that differs at another moment is not seen. A heap pointer
compares as non-null only, so two objects swapped on the heap look equal. A number that happens to lie in a module's
range is classed as an address of it (floats such as 1.0 sit where some DLL is mapped); the classes are only used to
compare like with like. Items with no relink storage (903) are counted, not compared.
