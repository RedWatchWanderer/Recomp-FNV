# A3, change 1: the first modified build (Track A)

The first build of this engine that differs from the original on purpose: one harmless call added to one function,
linked, booted, played, and the call seen firing. This is plan item A3's first change (`docs/plan.md`, A3); the second,
the four-byte field appended to `TESObjectREFR`, is a later brief. Worker session of 2026-11-06, branch
`claude/a3-change1-9cf95d`.

The point of the change is what breaks around it. Milestone 3's relink is byte-identical, so every tool could take any
listed function for the original's bytes and every piece for its original address. A modified build is the first to
break both, and each place that relied on them is a hidden assumption. This one found four, all the same assumption,
before anything ran, and each became a rule of `tools/link.py`. At run time nothing broke: the boot, the play, the save
and its load ran as the plain relink's do, and the call is seen firing (launch 133: a debugger's trace of
`QueueUIMessage` and a picture of the HUD).

The finding of the stage is the placement policy: the rules let the changed function grow in place, which moves every
later function, and that is enough to stop NVSE's loader ("The placement policy", below).

## What was changed, and why

In `src/fallout/ai/actor_magic.cpp`, `OnActorValueStageChange` (`@fnv 0x008c5350`, 690 bytes in the original) is the
RadiationRads change callback, `Actor::HandleRadiationValueChange` in the recipe's names (`docs/findings.md`, sections 1
and 15). It runs for the player whenever a radiation stage changes, in either direction, and its player block queues two
HUD messages through `QueueUIMessage` (0x007052f0). One call was added at the start of that block, of the kind the block
already makes: the same function, the same icon path, a new string literal and a 4-second duration:

```cpp
QueueUIMessage("fnv-spellcraft A3 change 1: the modified build is running", 0,
               "Interface\\Icons\\Message Icons\\glow_message_vaultboy_very_happy.dds", 0, 4.0f, false);
```

Why this function: a stage change is easy to cause from the console (`player.modav radiationrads 250` crosses the first
stage), the effect is visible, and nothing else calls into the function's middle. Why this call: it adds code, a new
literal and a constant, the three things every later patch adds, and it changes no data layout.

The patch is `patches/a3/0001-A3-change-1-a-UI-message-in-the-radiation-stage-call.patch`. It was exported from a clone
of the decomp of the session's own (`C:\fnv-a3\fnv_decomp`, branch `fnv-spellcraft/a3-change-1`, commit 72ce19c on the
patch branch's 269ce01), and `git am` of it on 269ce01 gives the same tree, 343dd716. The plain rebuild
(`docs/rebuild.md`) does not apply it; section 7 there says how to make this build.

## The build

`tools/build_objs.py` ran twice from that clone (118 s each, 2,988 of 2,988 units compiled), into `C:\fnv-a3\obj` and
`obj2`. No object's raw bytes are equal across the two sets, since every compile writes its own time stamp and its
`.debug$S` holds the output path. So each object was compared by its canonical content: every section but `.debug$S`
(name, characteristics, bytes, relocations), and every symbol and aux record (a `.debug$S` section symbol's length and
checksum left out, an anonymous namespace's per-compile hash in `bsrandom.obj` normalised). 2,988 of 2,988 are equal.
Against the plain objects (`C:\fnv-toolchain\obj`) exactly one differs, `src/fallout/ai/actor_magic.obj`:

- the function: 724 bytes against 690, 44 relocations against 40. The four new are the call's, at +0x16b (4.0f),
  +0x175 (the icon path), +0x17c (the message) and +0x181 (`QueueUIMessage`); every relocation after them stands 0x22
  bytes later than in the plain function, and the first byte that differs is at +0x5a (a forward jump over the
  insertion);
- two new COMDATs: the message, `??_C@_0DK@CAHLICPA@fnv?9spellcraft?5A3?5change?51?3?5the?5@` (58 bytes, read-only,
  aligned 4), and `__real@40800000` (4.0f), which the plain object did not use;
- `.sxdata`, whose entries are symbol indices (the same six handlers by name);
- the 89 other sections are equal by bytes and by the names their relocations reach (9 of them differ in symbol indices
  only).

The decomp's matcher, which does not apply to a changed unit, says the same from the other side
(`build_and_match.py --only actor_magic`): 40 of 41 functions match, 15,166 of 15,856 bytes. Its one mismatch is
0x008c5350, "compiled function extent differs: 724 vs 690", with 323 differing bytes and "unresolved original symbol:
`__real@40800000`" (no map of the unit names 4.0f, which the original holds at 0x0101e570).

## What broke before anything ran: one assumption, four places

Each was found by reading `tools/link.py` against the change and then measured: the modified objects planned with
`--no-link` (link.py writes the edited and generated objects and runs no link.exe), the result compared with the
baseline's edited objects and `link.json`. Each is fixed by a rule in `tools/link.py`, in its own commit, and no rule
changes the plain build ("The link", below).

### 1. A listed function's bytes were taken as the original's (commit aee31a3)

`place_sections` placed every listed function as verified, its bytes the original's because the matcher said so,
without comparing them. Two passes then read the original at the function's offsets:
- `intended()` binds a relocation of a verified piece by the original's pointer or rel32 at the same offset;
- `plan_fields` gives every relocated dword of the original at an offset where the object has no relocation a
  relocation of its own, writing the original's field there, and takes back every object relocation at an offset where
  the original has a plain number, writing the number.

For the changed function, past its first changed byte, those offsets are other instructions. The unfixed plan
(`C:\fnv-a3\unfixed`) wrote into the function:
- 51 bytes in 18 runs;
- 10 of the original's relocations added into its instruction stream (`plan_fields`: 88 to 98), and 8 of its own
  deleted with the original's numbers written back (9 to 17);
- 14 targets at no address (`no owner`: 1 to 15), rel32 fields computed from the original's bytes at shifted offsets
  (0x0434859a, 0xfde03deb and others);
- its 4.0f bound to the 0.0 double at 0x01012060 (the plain function's `delta > 0.0` at the same offset), a 2.0f bound
  to a `Setting`, the "%s %s" literal bound to an icon path, and the call to `FUN_00408da0` bound to a dynamic
  initialiser, `??__Eg_011d0ccc@@YAXXZ`.

And outside it: the 0.0 double's two names (`?DAT_01012060@@3NB`, `?_DAT_01012060@@3NA`) swapped their roles as the
canonical one, which renamed references in 10 other objects (the same address, the same bytes), and an alias the
function's own namespace needed was dropped. The relink would have linked with 0 unresolved names and booted, and the
first radiation-stage change would have run the rewritten code.

**The rule**: a listed function whose bytes are not the original's over the recipe's extent (outside its relocated
fields, `piece_matches`), or whose section runs past the recipe's size with bytes that are not the original's fill
(`plan_keys`' test), is a changed function. It is placed at its original address but not verified: `plan_keys` keys it
there and it stays the owner of its address, its relocations bind by name (the unit's map, else the address every unit
agrees on), and no piece is placed by following its pointers. `link.json` lists it (`placement`, `changed functions`).
In the plain objects the test finds none: 68,667 of 68,667 listed functions are the original's.

### 2. The survey read a listed function's sites at the original's offsets (commit bdc06c0)

The A1.4 survey (`tools/undefined_symbols.py`, which `link.py` runs in memory) asks of every DIR32 reference a listed
function makes to an undefined name whether the original relocates that site, at the function's offset. A name that no
relocated site references is a constant, an absolute symbol. The four `Setting` objects only the changed function names
(`?DAT_011d3384@fnv_008c5350@@3USetting@1@A` and three more) stand 0x22 bytes past their original sites, so the survey
classified them as constants. `globals.obj` then defined them as absolute symbols (0x011d3384 ...) where the plain build
aliases them to their owners (`?g_011d3384@@3VGlobalObject_0040c150@@A`). At the fixed base the number is the right
address, but four references had no base relocation.

**The rule**: before the classification, `link.py` takes a changed function's references out of the survey's count, as
the survey made it (28 references); the survey itself is unchanged. With it `globals.obj` is the baseline's byte for
byte.

### 3. The alignment gate read SSE operands at the original's sites (commit daab14f)

The gate of launch 113 (`check_exe`, `alignment`, exit 3) read the relink's operand of every aligned packed SSE
instruction at the original's site: ".text is at the original addresses in both images". In this build every piece from
0x008c5610 on stands 32 bytes later, so the gate would have read other instructions' bytes and refused the image.

**The rule**: the site is the original's site in the relink, found through the code keys: its keyed piece's address in
the relink (the map's `.text$<address>` lines) plus its offset in the piece. A site inside a changed function is not the
original's instruction and is not checked (it is counted). On the baseline relink the gate gives its record exactly.

### 4. Rule 5 had no read-only branch (commit a3b833a)

`docs/milestone3_plan.md`'s rule 5 gives a new piece with no original address a key after every original piece of its
group, and `docs/link.md` step 8 names the read-only one, `.xdata$x~<n>`. `link.py` had it for code and writable data
only. The message literal reached the data census as "no verified item" and stayed in plain `.rdata`, which link.exe lays
before G, so it would have moved all of `.rdata`, every vftable and RTTI record with it.

**The rule**: a kept read-only section that `link.py` knows no original address for (`section_address`) takes
`.xdata$x~<n>`, aligned as its section. It sorts after every EH table and moves only the import directory, which follows
them.

## The link

**The baseline first.** The plain objects (`C:\fnv-toolchain\obj`) linked with `link.py` as main has it, into
`C:\fnv-a3\baseline`, give the whole-image checkpoint `8dcc6278...`, equal to the image's, five fields `23c1fa3b...`, and
`code_islands.json` `75e3d977...`. With the four rules (`link.py` at a3b833a) the plain objects give the same again
(`C:\fnv-a3\plain_fixed`): 8dcc6278, 23c1fa3b, every generated object byte for byte the baseline's, the map the
baseline's but for its time-stamp line, the executables 22 bytes apart (the link's own fields).

**The modified build** was linked three times with `link.py` at a3b833a: into `C:\fnv-a3\link1` and `link2` before gate
G1, and into the link folder under the game lock (the plain relink saved first in `C:\fnv-toolchain\link_plain`). All
three give the whole-image checkpoint `445dc114ceedd3cf7a4c213333c34fabc0f6d531520091b815b32c9e66841bf4` and five fields
`c781eb3cc9e4ffbed9f0751410e5912d01d917a61907ac402cb2820fb4a197c9`, in 245, 244 and 242 s. Their generated objects
(`globals.obj`, `code.obj`, `aliases.obj`, `imports.obj`, `rsrc.obj`, `stub.bin`) are byte for byte the baseline's, and
so is `code_islands.json`: the change's whole footprint is one edited object and where link.exe lays out what follows
it.

What moved, and why (`tools/layout_diff.py --label a3c1`, and the two maps compared by section line and by symbol):

| what | original | relink | why |
|---|---|---|---|
| the changed function, `.text$008c5350` | 0x008c5350, 690 bytes | 0x008c5350, 724 bytes | rule 4: a changed function keeps its key |
| 54,694 code keys, `.text$008c5610` to `.text$00fde581` (7,110,677 bytes) | 0x008c5610..0x00fde58b | + 32 | rule 2: the growth (34 bytes) less the original's fill after the function (14), rounded up to the next key's alignment (16) |
| the message, `.xdata$x~00001` (58 bytes) | none | 0x0118062c | rule 5: a new read-only piece after every EH table |
| the import directory: `.idata$2`, `$3`, `$4`, `$6` (5 contributions, 6,688 bytes) | 0x0118062c..0x0118204c | + 60 | it follows the EH tables: the message, rounded up to its alignment (4) |
| everything else: 37,447 contributions, every data key and data symbol, the IAT, `.data`, `.tls`, `CONST`, `.rsrc` | | in place | |

By symbol: 173,247 at their address, 108,107 at + 32 (every symbol from 0x008c5610 to 0x00fde581), 1 at + 60
(`__NULL_IMPORT_DESCRIPTOR`), 1 new (the message), none lost. By section: `.text` is 12,441,003 bytes [12,440,971] and
`.rdata` 1,716,360 [1,716,300], both within their raw sizes, so no section after them moves; `.reloc` is 745,162
[745,156], link.exe's estimate with three DIR32 fixups more. The entry point is 0x00ecc4fb [0x00ecc4db]. 24 of 151
header fields differ from the original's: the plain relink's 20, and four of this build (the IMPORT directory's RVA,
BASERELOC's size, and `.text`'s and `.rdata`'s VirtualSize).

Every byte is accounted for:
- in `.text` the keys stand in 2 runs with 1 break (the growth);
- outside relocated dwords, and rel32 fields from one run to the other, the only bytes that differ from the original at
  the original address plus the run's displacement are the changed function's own. layout_diff counts 237 there, and 29
  more that are rel32 fields of the runtime members' code to unmoved game functions, which it does not decode; checked
  separately, the shifted run has 0 bytes unexplained;
- the base relocations are the original's, moved: of its 351,931 sites, the 18 inside the changed function are its own.
  The other 351,913 all stand in the relink at their piece's displacement, and every one holds the original's target
  moved the same way. The relink's only other 21 sites are the changed function's;
- layout_diff's one "code pointer elsewhere" is right: 0x0066fc77 points at `UpdateStageChange`, which moved from
  0x008c5610 to 0x008c5630.

**The function as linked**: at 0x008c5350, no byte is written outside its relocated fields. Its 40 old relocations
reach, by name, the targets the plain relink's same instructions reach (the moved ones 32 later). The 4 new reach 4.0f
at 0x0101e570 (the original's copy), the block's icon path at 0x0103a830, the message at 0x0118062c (its text read back
from the executable) and `QueueUIMessage` at 0x007052f0.

**The checks** (`tools/out/link.json`, `checks`):
- they pass: 0 unresolved, 0 LNK2005, 4 LNK4078 (all `.fnvrm`), 0 members from your libraries, the RVA-0 gate, the
  placeholder gate (0 of 0), the alignment gate (1,502 SSE operands, 1,498 of them found through the keys, 0
  misaligned; 16,230 keyed data pieces at their address), the TLS template (708 bytes, 596 names at their offsets), the
  stub (e_lfanew 0x120), 280 imports from 17 DLLs with the original's hints, 0 removed code in the image, every listed
  function in the map under its own object's name, and `check_inittab.py` (8 entries; 17,728 in 51,142 slots; 0 that
  are not a function's start);
- they stop by design: the checkpoint; the "at its original address" counts (listed functions 21,146 of 68,657, code
  islands 41 of 1,986, the EH of listed functions 0 of 4,189, the runtime's sections 0 of 702: the rest stand after the
  change, at + 32); and the header fields above.

## The runs

Launches 130 to 133 of `docs/link.md`, on the link folder's relink (checkpoint `445dc114...`), all through
`tools/launch_probe.py` with the game windowed. Before each, read only: Steam running, no game process, no
`prefs_backup\pending.json`, no dialog in front.

- **130, the boot** (`--no-debugger --seconds 120 --shot 90`): the main menu in the picture at 90 s (Continue, New,
  Load, Settings, Credits, Downloadable Content, Quit); alive at the time limit, its window (3840x2139) in front; 0
  exceptions; no game program started; Steam's exit sync done; your files as they were.
- **131, the play that fires the change** (`--no-debugger --seconds 330 --play tools/play/a3_radiation.txt --shot 137`):
  the menu at 64 s, Goodsprings at 93 s, the DLC boxes, the first walk, and at about 127 s the console took `player.modav
  radiationrads 250`. The radiation stage changed: as the console closed, the game raised its own modal tutorial box,
  "Radiation: You now have radiation poisoning. Visit a doctor or take RadAway...". The box stood in front of the HUD in
  all four pictures at scale 2 (133, 135, 137 and 139 s) and in the probe's own picture at 137 s. The HUD's queue played
  only after the script's next Down and Enter took the box, at about 148 s, between pictures. So no picture of 131
  shows the message. The rest passed: the walk, the save `fnva3c1.fos` (1,542,368 bytes), the game's own exit with code
  0 at 208.6 s, 0 exceptions, no game program started, your files as they were. 131 stands as a run that passed with
  the message not pictured (the manager's decision), the box the cause.
- **132, the load** (`--no-debugger --seconds 330 --play tools/play/load_save.txt --place-save` 131's save): the Load
  menu with "#0001 fnva3c1" (level 1, Drifter, play time 000.03.19) and "Load this game?" at 71 s; loaded at 102 s into
  131's view (Dead Money's "Sierra Madre Grand Opening!" box over it); play pictures to 141 s, with the HUD's RAD
  indicator beside HP (the save carries the rads); the game's own exit with code 0 at 144.9 s; 0 exceptions; the placed
  save unchanged (SHA-256 `b2f78ac2...` before and after); your files as they were.
- **133, the play again, the box taken and the call traced** (the manager's, for a new stop, the tutorial box:
  `--seconds 330 --play tools/play/a3_radiation.txt` at 770e0d3, which takes the box, `--attach 120 --trace 0x007052f0
  --hits 16 --shot 137`): the debugger attached at 120.1 s, before the command; the box was pictured at 133 s and taken.
  - The trace has 3 records, all at 129.7 s on the main thread, each a `QueueUIMessage` call from the changed function.
    The first comes from `OnActorValueStageChange+0x185` (0x008c54d5, the return of the added call), with its first
    argument pointing at "fnv-spellcraft A3 change 1: the modified build is running" and its third at the very-happy
    icon path. Then the original's two: from +0x1d3, "Your radiation level has increased", and from +0x26f, "You are now
    sick with Minor Rad Poison.", both with the in-pain icon. Under all three the caller is the actor-value change code
    (`FUN_005accb0+0x11b0`). So the added call runs first and the original's follow, in one stage change.
  - The picture: `shots\20261106-063325_178s_walk5.png` shows the HUD's top-left message with the smiling Vault Boy
    icon, "fnv-spellcraft A3 change 1: the modified build is running". The queue reached it only 48 s after the call:
    it still held the pre-order packs' and Gun Runners' Arsenal's "items added" messages ("Vault 13 Canteen added" at
    136 s, "50 10mm Round(s) added" at 141 s, Gun Runners' Arsenal's box at 149 s, "Binoculars added" at 166 s), so the
    four scale-2 pictures at 136 to 141 s fell before it.
  - The save `fnva3c1.fos` (1,562,381 bytes) was written, and the game's own `qqq` exit reached `___crtExitProcess` at
    210.4 s, where the probe stops every runtime exit under a debugger (as in launches 72 and 73), so no exit code is
    observed. The 2 "exceptions" of the record are the attach and the loader breakpoint it raises, no exception of the
    game's; no game program started; Steam's exit sync done; your files as they were.

An observation to compare later, with no launch of its own: after `player.modav radiationrads 250` the console printed
"Perk Rank >> 0". The command did change the actor value (the stage changed, and the save carries the rads). Whether the
plain relink or the original prints the same echo was not measured; a control run of the same script on the plain
relink is a candidate for a later brief.

## The placement policy: the finding of this stage

The rules gave the changed function its original address and let it grow in place. The plan's rule 5 has a second
policy, for new pieces, which a changed function could take too. Which one a modified build uses decides what can run on
it.

**Grow in place** (what this build does; `docs/milestone3_plan.md`, "The rule for a modified build", rules 2 and 4):
the changed function keeps its key and its address. Everything after it in its section moves by its new end, rounded
up to the next piece's alignment, less the original distance to that piece (34 bytes of growth, 14 of fill, 16: + 32).
- Keeps: every piece up to the change at its address (21,187 code keys, the changed function's among them), all data
  (every data key and data symbol), the order and alignment of every piece, the function's own address (its callback
  entry), no extra jump.
- Moves: the 54,694 code pieces after it, 7,110,677 bytes to the end of `.text`: the Hardcore siblings, the C runtime
  (the entry point 0x00ecc4db to 0x00ecc4fb, the `call WinMain` at 0x00ecc46b to 0x00ecc48b), every EH funclet, the
  import thunks. The new literal moves the import directory (+ 60), which the loader finds through the header.
- Breaks: everything that addresses moved code by number. xNVSE's steam loader rewrites the rel32 of the CRT's `call
  WinMain` at 0x00ecc46b without checking the opcode (`docs/findings.md`, section 15). In this build that address holds
  `06 08 00 00 59`, 32 bytes before the call, so the loader would corrupt the build at start, before any plugin loads.
  Every plugin hook at a code address after the change misses (JohnnyGuitar alone names 3,129 function entries and
  1,584 sites inside functions), and the changed function's own interior sites move (JohnnyGuitar's four duration
  writes land on shifted bytes). The more changes at low addresses, the more moves.

**Append and hold** (rule 5's policy for new pieces, applied to changed code; `modbuild_end` measured it in milestone
3's plan, Part 2: "Keyed after every other piece of its group (`.text$~0001`), nothing moves at all"): the changed
function's code takes
`.text$~<n>`, after every original piece, and its original extent stays held at the original address (690 bytes and the
fill to 0x008c5610): a jump to the new code at its first byte, INT3 for the rest.
- Keeps: every original piece at its address, all 75,881 code keys, the entry point and the runtime. NVSE's loader finds
  its call where the original has it, and so does every plugin hook outside the changed function. A write inside the
  changed function's original extent lands in held fill that never runs: JohnnyGuitar's four duration writes would be
  dead writes, harmless, and the new code would not get its fix. A new literal still moves the import directory unless a
  later rule places new read-only data after it.
- Costs: one jump per call of a changed function. The new code needs `.text`'s slack, 2,677 bytes before `.rdata`'s page
  in the original's layout; past it `.rdata` moves by whole pages, and every data address with it. A changed function's
  EH pieces and every pointer into its interior need the same treatment (none here).
- Breaks: nothing that addresses the original by number, except a hook inside a changed function.

**Recommendation** (the decision is the manager's and the owner's): append and hold for every build meant to run under
NVSE or with plugins (Track B), since NVSE's loader alone cannot load a build that moved its startup code; grow in place
for a build that leaves the plugin ecosystem behind (a source-level rewrite), where it is simpler and needs no jumps.
`link.py` today implements grow in place for changed functions only; append and hold is a rule for a later brief.

## The rules this change proved, for the rewrite

- **A listed function is the original's only by its bytes.** Verified means compared, not listed: every tool that reads
  the original at a function's offsets (the bindings, the fields, the survey's sites, the alignment gate) must first know
  that the function is the original's. A changed function is placed by its address and bound by its names.
- **A changed function binds by name, so its names must be right.** Its 40 relocations bound by name reach what the
  original's pointers reach at the same instructions, because this unit's names are right. A unit whose names the
  matcher masked (a string for a vftable, a stub for an object) would bind wrong the moment its function changes: the
  link rules that fix such names by address then have to be met by the source.
- **A grown function moves what follows it by its new end, rounded up to the next piece's alignment, less the original
  distance to that piece.** The original's fill absorbs the first bytes of growth (here 14 of 34), and nothing before it
  moves. Within a page of slack the next section stays.
- **A new literal is a new piece after every original piece of its group**, `.xdata$x~` for read-only data: it moves only
  what follows the group (the import directory, + 60 here), never the data before it.
- **A constant the change uses that the original has is no new piece**: the reference binds, by the name every unit
  agrees on, to the original's copy (4.0f at 0x0101e570), and the object's own copy leaves as a copy.
- **A gate that compares at an address must find the piece first**: a check that assumes "everything at its original
  address" is a check of the unmodified build only.
- **A play that pictures the HUD must take the game's boxes first and wait for its queue**: a first radiation poisoning
  raises a modal tutorial box (131), and the HUD's queue may hold older messages for a minute (133).

## What the second change inherits

The four-byte field (`docs/plan.md`, A3; 2,232 edits in 248 files) recompiles 256 units, so it is this build many
times over: hundreds of changed functions, many with EH, and changed data. It inherits the four rules above and the
placement decision. What `link.py` and its tools still lack, one line each with the symptom to expect:
- **Rule 4, a changed function with EH pieces** (funclets, unwind map, FuncInfo): nothing is followed from a changed
  function, so its EH pieces get no verified place; expect them under "no original address" in `link.json`, keyed
  `.text$~<n>` and `.xdata$x~<n>`, with the original's funclets left to islands for identity (untested: this function
  has no EH).
- **Rule 4 for data, a changed data piece** (an address `link.py` knows, bytes that are not the original's): it still
  falls to "no verified item" and stays unkeyed; expect that census line above 0, plain `.rdata` longer than its 28 bytes
  and every `.rdata` key off its address (writable ones in plain `.data` and `.bss`).
- **`tools/undefined_symbols.py` run on its own** still reads a changed function's sites at the original's offsets
  (`link.py`'s copy is corrected, rule 2 above); expect the changed functions' names classified `absolute` in
  `tools/out/undefined.json`, which `layout_diff.py` and `link_check.py` read.
- **`tools/layout_diff.py`** counts `.xdata$x~` as an unkeyed contribution and measures "at the original address"
  without displacements; expect its unkeyed line to name every new read-only piece and its in-place counts to fall by
  every piece after a change (a measure, not a failure).

And from this build: the more code grows in place below an address, the more moves; past `.text`'s slack before
`.rdata`'s page (2,677 bytes in the original's layout, 2,645 left in this build), `.rdata` and every data address move by
whole pages.

## Files

- In the repository: `patches/a3/0001-...patch`, `tools/play/a3_radiation.txt` (2b682a1, and 770e0d3 for launch 133),
  the four rules in `tools/link.py`, this document, `docs/link.md` step 13, and `docs/rebuild.md` section 7's paragraph.
- Outside it (`C:\fnv-a3\`): the clone (`fnv_decomp\`), the two object builds (`obj\`, `obj2\`), the links (`baseline\`,
  `plain_fixed\`, `link1\`, `link2\`, each with its `tools_out\`), the planning runs without link.exe (`unfixed\`,
  `fix1\`, `fix24\`), `link_a3c1\` (the modified relink's exe, map and PDB as booted), `records\` (the launches' logs and
  records, the object comparisons, the matcher's record) and `logs\`. The pictures and saves of launches 130 to 133 are
  under `C:\fnv-toolchain\link\shots\` and `saves\` (stamps 20261106-061905, -062137, -062811, -063325).
