# A3, the linker's second pass: append and hold (Track A)

The second placement policy for a modified build, and the rules the second change of plan item A3 (the four-byte field
appended to `TESObjectREFR`) still lacked. Worker session of 2026-11-06, branch `claude/a3-linker-pass2-7be074`, on
main's 81f36e0 (change 1 merged). Part A is the policy and its proof on change 1; Part B, the four rules, follows below.

Why it matters. Change 1's build (`docs/a3_modified_build.md`) let the changed function grow in place, which moved the
54,694 code pieces after it by 32 bytes, among them the C runtime's `call WinMain` at 0x00ecc46b. xNVSE's loader rewrites
the rel32 of that call without looking at the opcode (`docs/findings.md`, section 15), so no build placed that way can
run under NVSE, and every plugin hook at a moved address misses. The manager and the owner chose the other policy for
every build meant to run with plugins: changed code goes after every original piece, and every original piece keeps
its address and its bytes. This document is that mechanism and its proof.

## Part A. The policy: append and hold

### What it promises

A modified build linked with `--placement append` (the default) has every original piece of `.text`, `.rdata`,
`.data`, `.tls` and `CONST` at its original address with its original bytes, but for a listed set of changed extents,
and all new code and data after every original piece. The section table's addresses, the entry point, the TLS
directory, the IAT and the import directory, every vftable, every global and every function the original has keep
their addresses. Whatever addresses the original by number keeps working unless it addresses the inside of a changed
extent. What the build cannot keep in that promise, it refuses, with the numbers; it never moves an original piece
silently.

`--placement grow` is change 1's policy, kept for a build that leaves the plugins behind (a source-level rewrite). Both
policies govern changed and new pieces only, so the unmodified build is the same under both: the plain objects give
the plain relink, `8dcc6278...`, under either.

### A changed function

A changed function is what `tools/link.py` already recognised (`changed_function`: a listed function whose bytes are
not the original's outside its relocated fields, or whose section runs past the recipe's size with other bytes than
the original's fill). Under append:

- **Its code** is keyed `.text$~<n>`, which sorts after every original piece of `.text` (after `.text$yd`: measured
  below), aligned 16, the compiler's own alignment for code.
- **Its original extent is held** by a generated piece in `code.obj` (`tools/gen_code.py`, `holds`): keyed
  `.text$<its address>` with the alignment the plain build gives that key (`code_alignment`), the recipe's size (at
  least 5 bytes), `E9` and a rel32 to the new copy at its first byte (a REL32 relocation), and INT3 for the rest. So the
  next piece, keyed at its own address with its own alignment, and everything after it, stand where the original has
  them. The original's fill after the function (14 bytes for change 1, to 0x008c5610) is link.exe's own INT3 padding to
  the next key's alignment, as the plain build reproduces every fill of the original. A hold holds none of your
  image's bytes: an address, a size, a jump.
- **The names.** The hold defines the function's name; the unit's own definition is renamed `<name>$fnvnew`. Every
  relocation that names the function then binds to the hold: every caller's bytes stay the original's (a REL32 to
  0x008c5350 is still a REL32 to 0x008c5350), and so does every pointer slot (a DIR32) that names it. In the unit's own
  object, a relocation of another section to the function's symbol is redirected to an external of the old name; the
  function's own section and its EH sections keep reaching the new copy (its own code, a catch funclet's continuation
  address), and its debug records describe the new copy. A static function is first promoted to a unique external name,
  as for any static another object reaches; second public names on the function (a runtime name the game defines, an
  import thunk's name) move to the hold.
- **When.** The keys and the hold's alignment are decided in `plan_keys` (the hold's span replaces the function's in the
  alignment rule); the renaming last (`plan_holds`), right before the objects are written, after every binding, the
  kept set, the runtime members and the data keys, because every pass names an owner by `obj.name_of()` and would
  otherwise bind a late reference straight to the new copy. `code.obj` is written once more then, with the holds,
  before the renaming, so that an island's call into a changed function names the hold.
- **Refusals.** A kept relocation, outside the changed function's own sections, bound to its name plus an offset
  other than 0 would land in the hold's INT3: the objects, the runtime members and the generated objects are scanned,
  and any such reference refuses the link (none in change 1). A function shorter than the jmp, with too little fill
  after it before the next original piece, is refused (none in change 1).

The cost is one jump per call of a changed function. A plugin's hook at the function's start lands in the hold: dead if
it writes past the jmp, and a detour that copies the hold's first bytes copies a jmp rel32 it must relocate. That is the
documented limit of any changed function, and the reason to keep changes few and small. One plugin behaviour the new
copy escapes: JIP LN's duration patch inside `QueueUIMessage` acts only for callers returning at or below 0x0096a262
(`docs/findings.md`, section 15), and the new copy's calls return from past 0x00fde590, so a changed function's messages
keep the duration the code gives them.

### New pieces

A new piece has no original address. Under append each group's new pieces go after every original piece of the group:

| group | key | where link.exe puts it | moves |
|---|---|---|---|
| code | `.text$~<n>` | after `.text$yd`, the last original group of `.text` | nothing while `.text` stays inside its last page |
| read-only data | **`.idata$~<n>`, characteristics 0xc0000040** | in the `.idata` group, which link.exe merges into `.rdata`, after the import names (`.idata$6`), at `.rdata`'s end | nothing while `.rdata` stays inside its last page; `.rdata` stays read-only (0x40000040) |
| uninitialised data | `.bss$G~<n>` | after the last `.bss$G` key, at `.data`'s end | nothing while `.data` stays inside its last page |
| initialised writable data | none: **a refusal** | (`.data$G~<n>` would come before the `.bss` part) | all of `.bss`, which plugins address by number |

The read-only key is new in this pass (the manager's G1). Under grow, a new read-only piece keeps `.xdata$x~<n>`, after
the last EH table and before the import directory, which it moves (+ 60 in change 1). With the import sections' own
attributes (`imports.obj` and every import library write 0xc0000040) the piece joins the `.idata` group and sorts after
its last name, so nothing moves; with the read-only attributes (0x40000040) link.exe warns (LNK4078) and makes a
separate `.idata` image section. The writable refusal: link.exe lays every initialised contribution of an image section
before its uninitialised ones, so no key puts a new initialised piece after `.bss` inside `.data`; the mechanism that
keeps every original address (a new image section, below) is a rule for a later brief.

### The refusal: the slack

Measured on the plain relink (the section table, `tools/pe_info.py`; your image's agrees for these sections):

| section | VA | VirtualSize | end of the original's layout | the next section's page | slack |
|---|---|---:|---|---|---:|
| `.text` | 0x00401000 | 12,440,971 | 0x00fde58b | `.rdata` 0x00fdf000 | 2,677 |
| `.rdata` | 0x00fdf000 | 1,716,300 | 0x0118204c | `.data` 0x01183000 | 4,020 |
| `.data` | 0x01183000 | 977,564 (raw 262,656) | 0x01271a9c | `.tls` 0x01272000 | 1,380 |

Before link.exe runs, each group's appended pieces are laid out in key order, each at its alignment, from the end of
the original's layout of its section (`appended_layout`, from your image's own section table: no constant in the code).
Where the last one ends past the next section's page, the link stops with the bytes needed, the bytes free, and what
would move: every later section by whole pages, every data address with it. The first `.text$~` piece starts at
0x00fde590, so 2,672 bytes of code fit. Change 1 needs 729 (5 of alignment, 724 of code) and 58 of read-only data.

### The section-ordering experiment: the characteristics decide, not the name

To know where an overflow could go, SP1 link.exe was given a base object with the real image's groups (`.text$<key>`,
`.text$x`, `.text$yd`; `.rdata$G<key>`, `.xdata$x<key>`; `.data$G<key>`, `.bss$G<key>`; `.tls`; `CONST`; `.rsrc$01`;
one kernel32 import, so that `.idata$2..6` exist) and one probe section of 16 bytes per link, `/OPT:NOREF /OPT:NOICF`,
the probe's object after the base on the line. Synthetic objects only, no byte of the game, 22 links of a second each.
The base alone gives the real order: `.text, .rdata, .data, .tls, CONST, .rsrc, .reloc`.

| probe section | characteristics | where link.exe puts it | moves |
|---|---|---|---|
| `.acode`, `.zcode`, `ZCODE` | CODE\|EXECUTE\|READ 0x60000020 | its own image section right after `.text`, before `.rdata` | `.rdata` and every later section, by a page |
| `.acode`, `.zcode` | CODE\|EXECUTE\|READ\|WRITE 0xe0000020 | the same | the same |
| `.acode`, `.zcode` | INIT_DATA\|READ 0x40000040 | its own image section after `CONST`, before `.rsrc` | `.rsrc`, `.reloc` |
| `.acode`, `.zcode`, `ZDATA` | INIT_DATA\|READ\|WRITE 0xc0000040 | after `CONST`, before `.rsrc` | `.rsrc`, `.reloc` |
| `.acode`, `.zcode` | INIT_DATA\|EXECUTE\|READ 0x60000040, and with WRITE 0xe0000040 | after `CONST`, before `.rsrc`: an executable section | `.rsrc`, `.reloc` |
| `.text$~00001` | code | in `.text`, after `.text$yd` | nothing |
| `.xdata$x~00001` | 0x40000040 | in `.rdata`, after the last `.xdata$x` key, before `.idata$2` | the import directory |
| `.idata$~00001` | 0x40000040 | LNK4078; a separate `.idata` image section after `CONST` | `.rsrc`, `.reloc` |
| `.idata$~00001` | 0xc0000040, the import sections' own | merged into `.rdata` after `.idata$6`, before the empty `.edata` | nothing |
| `.data$G~00001` | 0xc0000040 | in `.data`, after the `.data$G` keys, before the `.bss$G` keys | `.bss` |
| `.bss$G~00001`, initialised | 0xc0000040 | LNK4078; a separate `.bss` image section after `CONST` | `.rsrc`, `.reloc` |
| `.bss$G~00001` | UNINITIALIZED 0xc0000080 | in `.data`'s `.bss` part, after the last `.bss$G` key | nothing |

**The reading, a rule for the rewrite.** The characteristics decide where an image section goes, not its name:
link.exe lays every CNT_CODE image section right after `.text` (so any new code section moves `.rdata` and every data
address by a page), every other new image section after the last data section the inputs name (`CONST`), and `.rsrc`
and `.reloc` last. Inside an image section it sorts the contributions by the name after `$`, and lays the initialised
ones before the uninitialised ones. The experiment varied names and characteristics, not the input order: whether a new
data section's place among the data sections follows the input order or a rule for the known names was not measured.
It matters only for the rule below.

### The designed rule for a later brief: a new image section after `CONST`

Two cases need a place after every original section anyone addresses: new initialised writable data (refused today),
and appended code that does not fit `.text`'s 2,677 bytes (refused today). The experiment shows the place: a new image
section with data characteristics lands after `CONST` and before `.rsrc`, and with EXECUTE added (0x60000040,
INIT_DATA\|EXECUTE\|READ) it is executable. It would move only `.rsrc` and `.reloc`, which nobody addresses by number:
the loader and NVSE's identification find them through the header's directories. What it changes: the section table
(one section more), NumberOfSections, SizeOfImage, and for the code case SizeOfCode, which counts CNT_CODE sections only
(the overflow section would not be counted). NVSE's identification is verified for section names only (`.bind` for
Steam, `UPX0` refused: `docs/findings.md`, section 15), not for the count of sections. No post-link move of `.reloc` is
needed.

### Change 1 under append and hold

Linked from change 1's objects (`C:\fnv-a3\obj`, the last worker's, 2,988 of 2,988 equal to `obj2` by canonical
content) into `C:\fnv-a3\a3c1h` and `a3c1h2`: the whole-image checkpoint
`b72b534c62da33b9336f30645a189bec0289cfaeec3b08dc9ca9de79eec90b6d`, five fields
`2551e4e56500e88617aeecc7217547da5f291ae493b757344f76132acbf05390`, the same from both links (258 s each), as the
memory-fault rules ask of a build that is booted. Its generated objects are the plain baseline's but `code.obj`, which
holds the hold (`globals.obj` b1f7c4b8, `aliases.obj` 2ac00749, `imports.obj` ca3b6854, `rsrc.obj` 39a35dc8, `stub.bin`
19c6d7c0), and the two links' seven generated files are byte for byte equal.

**The hold report** (`tools/layout_diff.py`, its `holds` measure; `link.json`'s `placement` names the policy):

| | |
|---|---|
| original pieces at their address | code keys 75,880 of 75,880 (the hold apart), all 75,880 with their bytes raw; data keys 16,230 of 16,230, the 16,173 that have bytes all equal raw, the 57 `.bss` keys at their address; listed functions 68,656 of 68,657 (the changed one is its new copy); data symbols `.data` 28,220, `.rdata` 28,530, `.tls` 28, `CONST` 2, all at their address |
| changed extents | 0x008c5350, 690 bytes, `?OnActorValueStageChange@fnv_008c5350@@YAXPAUStandActorValueOwner@1@HMM@Z`, held by a stub: `E9 3B 92 71 00`, a jmp to 0x00fde590 (`...$fnvnew`), then 685 of 685 bytes INT3 |
| appended pieces | `.text$~00001` at 0x00fde590, 724 bytes, in `.text`: the new copy; `.idata$~00001` at 0x0118204c, 58 bytes, in `.rdata`: the message |
| moved | nothing: 0 code keys, 0 data keys, 0 listed functions but the changed one, 0 data symbols. Directories that differ from the original's: the security entry (the original's signature, a known difference) and BASERELOC's size (734,892 [734,888]) |
| section table | `.text` VirtualSize 12,441,700 [12,440,971], `.rdata` 1,716,358 [1,716,300], `.data` 977,564 [977,564]; every VA and every characteristics field the original's, `.rdata` 0x40000040 |
| the file layout | `.text`'s raw size 12,442,112 [12,441,088]: the new copy passes the raw end, so the raw pointers of `.rdata`, `.data`, `.tls`, `CONST`, `.rsrc` and `.reloc` move by 0x400 in the file (no address moves) |
| entry point | 0x00ecc4db, `_WinMainCRTStartup`, the original's CRT entry |
| the call NVSE's loader rewrites | 0x00ecc46b: `E8 E0 E3 99 FF`, the original's (change 1's grow build has `06 08 00 00 59` there) |

And besides it:
- **the import data**: the import directory, its lookup tables and names at 0x0118062c, 6,688 of 6,688 bytes equal; the
  IAT 1,188 of 1,188; the IMPORT (0x0118062c, 360) and IAT (0x00fdf000, 1,188) directories the original's; the 280
  imports at their slots with all 256 hints;
- **the base relocations**: 351,913 at the original's sites; the 18 inside the held function are gone with it, and the
  relink's only other 21 are the new copy's;
- **the map by symbol** against the plain relink's: 281,314 symbols at the same address and none moved. The function's
  name and its alias `?HandleRadiationValueChange@Actor@@...` stand at 0x008c5350 under `code.obj` (the hold), where
  the plain map lists them under `actor_magic.obj`; `...$fnvnew` is new at 0x00fde590, the message at 0x0118204c;
- **the function as linked**: at 0x00fde590 no byte is written outside its relocated fields; 43 of its 44 relocations
  reach the plain relink's address of their names (`QueueUIMessage` 0x007052f0, 4.0f at 0x0101e570 among them) and the
  44th the message at 0x0118204c;
- **the header fields**: 31 of 151 differ, the plain relink's 20 and 11 of this build (SizeOfCode, BASERELOC's size,
  `.text`'s VirtualSize and raw size, `.rdata`'s VirtualSize, the six raw pointers); grow's 24 were the plain's 20 and
  the IMPORT directory's RVA, BASERELOC's size and two VirtualSizes.

**The checks** (`link.json`, `checks`): 0 unresolved, 0 LNK2005, 4 LNK4078 (all `.fnvrm`), 0 members from your
libraries; the RVA-0 and placeholder gates; the alignment gate: 1,502 SSE operands, 1,502 found through a key (the new
field), 0 off their original address (grow's record had 1,498 there), 0 in a changed function, 0 misaligned, 16,230
keyed data pieces at their address; the TLS template (708 bytes, 596 names at their offsets); the stub (e_lfanew
0x120, 7 records); 280 imports from 17 DLLs; 0 removed code in the image; 68,655 listed functions in the image from
their own objects (the renamed copy counts); `check_inittab.py` 8 and 17,728 of 51,142 slots, 0 not a function's start.

**The other policy and the plain build.** The plain objects linked under `--placement append` (`C:\fnv-a3\plain_append`)
and under `--placement grow` (`plain_grow`) give 8dcc6278 and 23c1fa3b, every generated object and `code_islands.json`
(75e3d977) byte for byte the baseline's, which `link.py` at main gave before this pass (`plain_pass2`). The hold report of
the plain build reads: every code key and data key at its address with its bytes, no changed extent, no appended piece,
only the security entry different. Change 1 under `--placement grow` (`a3c1_grow2`) gives 445dc114 again, every generated
object step 13's; its hold report reads what grow moves: 54,694 code keys, the IMPORT directory (0x01180668 for
0x0118062c), the entry point (0x00ecc4fb) and the `call WinMain` (0x00ecc46b holds `06 08 00 00 59`).

### The runs: launches 134 to 136

On the link folder's relink: the a3c1h build's exe, map and PDB copied in (each verified against the link's record),
its checkpoint b72b534c read again there, after the plain relink was verified in the link folder and in
`C:\fnv-toolchain\link_plain` (21bb127e, 673f3c59, cfd4a02e). Before each launch, read only: Steam running, no game
process, no `prefs_backup\pending.json`, the foreground the Claude app (the owner's "Windows Memory Diagnostic" result
window stood open behind it, not topmost, before every launch; the game took the foreground each time). All through
`tools/launch_probe.py`, the game windowed; the probe's output and record are `C:\fnv-a3\records\launch134..136`.

- **134, the boot** (`--no-debugger --seconds 120 --shot 90`): the main menu in the picture at 90 s (Continue, New, Load,
  Settings, Credits, Downloadable Content, Quit); alive at the time limit, its window (3840x2139) in front; 0
  exceptions; no game program started; Steam's exit sync done; your files as they were.
- **135, the play that fires the change, traced** (`--seconds 330 --play tools/play/a3_radiation.txt --attach 120 --trace
  0x007052f0 --hits 16 --shot 137 --shot 178`): the debugger attached at 120.1 s. The trace has 3 records, all at 129.85 s
  on the main thread, each a call of `QueueUIMessage` (the probe names 0x007052f0 so) **from the new copy**:
  - from `?OnActorValueStageChange@fnv_008c5350@@...$fnvnew+0x185`, return address 0x00fde715, past 0x00fde590: the first
    argument 0x0118204c, "fnv-spellcraft A3 change 1: the modified build is running" (the message at its `.idata$~`
    address), the third the very-happy icon path (0x0103a830), the duration 4.0f;
  - then the original's two, from `+0x1d3` ("Your radiation level has increased") and `+0x26f` ("You are now sick with
    Minor Rad Poison."), with the in-pain icon.

  Under all three the caller is the actor-value change code (`FUN_005accb0+0x11b0`) with no frame of the hold: the
  callback slot still holds 0x008c5350, the hold's jmp pushes nothing, and the new copy returns straight to the caller.
  That caller's address is the proof that the hold routed the call. The new copy has no original address, so the probe
  names it by the map alone. The picture at 179 s (`shots\20261106-094646_179s_walk5.png`) shows the message on the HUD
  with the smiling Vault Boy; the queue had shown "4 Weapon Repair Kit(s) added" at 167 s and a radio signal at 178 s (the
  probe's own picture at 178 s), so its order differed from launch 133's. The save `fnva3c1.fos` (1,558,796 bytes) at
  204.9 s; the game's own `qqq` exit reached `___crtExitProcess` at 211.05 s, where the probe stops every runtime exit under
  a debugger, so no exit code is observed; the 2 "exceptions" are the attach and its loader breakpoint; your files as
  they were.
- **136, the load** (`--no-debugger --seconds 330 --play tools/play/load_save.txt --place-save` 135's save): the Load menu
  at 68 s; "#0001 fnva3c1" (level 1, Drifter, play time 000.03.21) and "Load this game?" at 71 s; loaded at 102 s into
  135's view, the RAD indicator beside HP; play pictures to 142 s; the game's own exit with code 0 at 145.1 s; 0
  exceptions; the placed save unchanged (97ac5bb8... before and after); your files as they were.

The link folder holds the plain relink again (copied from `link_plain`, the three hashes verified, its checkpoint
8dcc6278 the image's).

## What breaks under each policy (rules for the rewrite)

- **Grow in place** moves everything after the first change in its section by the change's growth, rounded up to the
  next piece's alignment, less the original's fill after it. It breaks everything that addresses moved code by number:
  NVSE's loader (the `call WinMain` at 0x00ecc46b), every plugin hook past the change, every interior write of a changed
  function. It needs no jump and keeps the function's own address.
- **Append and hold** moves no original piece. It breaks only what addresses the inside of a changed extent, in three
  ways a plugin can see: a hook or a write inside a changed function lands in the hold (JohnnyGuitar's four duration
  writes inside 0x008c5350 would be dead writes); a plugin that patches a changed function's start must cope with the
  hold's jmp; and a plugin that reads a changed function's code (a pattern scan, a check of the bytes before patching)
  reads `E9` and INT3. A caller-address test inside an unchanged function (JIP LN's `QueueUIMessage`) sees the new
  copy's addresses. It costs one jump per call and `.text`'s slack; past the slack it refuses, until the new image
  section after `CONST` is built.
- **Both**: the file layout after `.text` may move by whole file-alignment units when `.text`'s raw end is passed; no
  address depends on it, but a comparison at the same file offset does (the checkpoint reads its offsets from the
  headers, and a modified build differs by design).

## Part B. The four rules the second change needs

`docs/a3_modified_build.md`, "What the second change inherits", listed four things `link.py` and its tools lacked. Each
is now a rule, in its own commit, a no-op on the plain build, and proved on the synthetic build 1b.

### The synthetic build 1b

Two more edits on top of change 1, in the clone `C:\fnv-a3\fnv_decomp` (branch `fnv-spellcraft/a3-pass2`, 2502248 and
5ce034e on 72ce19c), exported as `patches/a3/0002-...` and `0003-...`; `git am` of 0001 to 0003 on 269ce01 gives the
branch's tree, 57784cad. The plain rebuild applies none of them.

- **0002, a function with EH pieces of its own**: `SaveCompiledFileList` (0x00847590, 207 bytes, `bgssaveloadgame.cpp`),
  which writes the plugin list into a save and is called once per save, by `SaveGame` (0x00847915). Its own EH: the
  unwind funclet and handler stub of its `BGSSaveGameBuffer` (35 bytes at 0x00f12b50, the stub at 0x00f12b58, which its
  prologue pushes), its unwind map and FuncInfo (44 bytes at 0x0115fbd0, the FuncInfo at 0x0115fbd8), not the folded
  shared EH. The edit adds, after the buffer is constructed, one call of change 1's kind with a message of its own:
  `QueueUIMessage` by the recipe's own name for it, `DispatchMessageToSink`, which binds to 0x007052f0 (this unit
  names the function nowhere else, and a name of its own would bind to no address). Why this function: of the radiation
  callback's callees with EH of their own, `QueueUIMessage` and `MessageHUD::AddMessage` would recurse with an added
  message, and `UpdateRadiationHUD` takes radiation rates and runs every frame; the save path runs once, after the
  probe's attach. Names bind right: the matcher's record of the unit, 59 of 59 functions before the edit, and after the
  link the new copy's relocations reaching the plain relink's targets by name (below).
- **0003, a changed data item**: `DAT_010718b0` (0x010718b0), a const double of the Caravan menu, 265.0 to 266.0, read
  only by `CaravanGame::FUN_00741500` (0x00741e05, 0x00741e4f), which the Goodsprings play never runs. In the plain build
  it is a piece of `caravanmenu.obj`'s split `.rdata` section #3, key `.rdata$G010718b0`.

The edit renumbers the unit's `$SG` literals (finding 1 below): 51 of the unit's 59 functions match after it, the
changed function aside and 7 others that differ by the literals' names only.

The objects were built twice (`C:\fnv-a3\obj_1b`, `obj_1b2`: 2,988 of 2,988 compiled, 141 and 139 s) and are equal by
canonical content, 2,988 of 2,988 (the comparison reproduces the last worker's on `obj`/`obj2`); against change 1's
objects exactly the two units' differ, `caravanmenu.obj` and `bgssaveloadgame.obj`.

**Today's behaviour, measured first** (`--no-link`, `link.py` at 3851ab0, `C:\fnv-a3\a3_1b_today`): the changed EH
function's original funclet and stub became two code islands kept for identity, its original unwind map and FuncInfo a
`globals.obj` hole island, all your image's bytes; and the changed double became a dead piece of its section, while
`globals.obj`'s hole-holding put the original's 265.0 back at 0x010718b0 in an island: the patch's change was lost
without a word.

### Rule a: a changed function's EH pieces are changed with it

`plan_changed_eh` (after `place_sections`) finds each changed function's original EH from the original's own code,
since the recipe lists no EH tails for many units: the handler stub its prologue pushes (a relocated dword of the
function naming the start of an EH item of the inventory), the FuncInfo the stub loads (its relocated dword into the
EH tables' group x), and from the FuncInfo the unwind map, the try map, each try block's handler array and the IP map
(`eh_tables`), and the funclets they name (each the inventory's EH item there). A stub or FuncInfo that another
relocated dword names too is the original's folded EH (one funclet and stub at 0x00eeb0f0 and one FuncInfo at
0x0113f3b0 serve 209 functions): not the function's own, left as it is. Then:
- the original extents are never islands, under either policy (`identity_islands` and `Globals.hole_starts` skip them):
  no byte of your image is copied for a changed function's EH;
- the function's associative EH code section is a new piece keyed whole, `.text$~<n>` (no split), and its EH tables
  take rule 5's read-only key, `.idata$~<n>` under append, `.xdata$x~<n>` under grow;
- the original extents are held by fill under the plain build's keys and alignments, written by `code.obj` (`fills`):
  the funclets and stub by INT3 under append (`plan_keys`), the tables by zeros under both policies (`plan_data_keys`,
  in the data alignment rule's own pass).

**The rule for grow: grow moves code only, never data** (commit 5709549, made the rule by the manager at G4). A changed
function's EH tables are held by zeros under both policies; only its funclets and stub go unheld under grow, where the
code after them moves anyway. The brief had grow hold none of the extents ("what follows moves"). The proof that the
tables cannot follow is that build's failure (`C:\fnv-a3\a3_1b_grow`, 1b under grow without the fill): the original
tables' 44 bytes at 0x0115fbd0 left group x, the gap closed, every later table moved down by 44 (the next,
`.xdata$x0115fbfc`, landed at 0x0115fbd0), and the alignment gate refused the image: 651 keyed pieces off their original
address modulo 16, exit 3. With the tables held (`a3_1b_grow2`) the gate passes: 1,502 SSE operands, 1,498 of them
displaced by the grown functions, all found through a key, 0 misaligned, and 16,230 keyed data pieces at their original
address. Every keyed data piece stays at its address under grow. What still moves besides code is the import region
after the last EH table, when a new read-only piece goes before it (Part A, "New pieces").

The choice for the pieces that may still match (an EH piece of a changed function that is the original's byte for byte
at its address may keep its place): all follow, one rule, no partly held parent; a catch funclet's continuation address
names the parent's interior, so a matching funclet is the exception, and a write into any original piece of a changed
function then lands in fill, as for the function itself.

### Rule b: a changed data item is placed at its address

In `place_sections`' name loop (its work items now carry their symbol), a variable the recipe places by its name, in an
initialised section, not an RTTI record, a vftable or a literal, whose bytes are not the original's and whose extent is
the original item's (to its next item, or short of it by alignment) is placed at its address, not verified, under both
policies, and nothing is followed from it (`changed_data`); `same_structure` and `structure_prefix` skip its bytes, so its
section keeps the shape it has in the plain build. Every reference, ours and a plugin's, agrees on where it is, and no
island takes the address back with the original's bytes. Proved on a read-only item (1b's double); the rule's code
covers an initialised writable item too, unmeasured: `plan_layout`'s layout of writable variables also reads
`same_structure`, which now skips a changed item's bytes, so the first changed `.data` variable is to be checked on its
link.

Why the criterion needs no reference for the same size: a census of the plain build (`C:\fnv-a3\records\
data_census_plain.txt`, `link.py`'s own steps to `place_sections`): of the data symbols placed by name, the variables of
the original's size are all the original's (981 verified, 0 that differ). The plain build's 26,853 "pieces that differ"
are copies of code, RTTI records (16,371, which option A replaces with the original's) and one variable of another size,
`gNiPoint3StartupSrc` (68 bytes for 72). A changed item of another size therefore cannot be told apart from the decomp's
own differences without the plain objects as a reference. Its rule stays designed, not built (finding 3 below).

### Rule c: `tools/undefined_symbols.py` on its own (6c424c9)

The changed-function test (`changed_function`, `piece_matches`) and the survey's exclusion now live in
`tools/undefined_symbols.py`, where `Survey._objects` leaves a changed function's references out of its count;
`link.py` calls them. On change 1's objects the standalone survey equals `link.py`'s in-memory one row for row (174,379
rows): the four Settings only the changed function names are `alias`, not `absolute`. On the plain objects its
`undefined.json` is byte for byte what it was.

### Rule d: `tools/layout_diff.py`'s tilde keys and displacements (591ad32)

The modified-build keys (`.text$~`, `.text$~r`, `.xdata$x~`, `.idata$~`, `.data$G~`, `.bss$G~`) are appended pieces,
never unkeyed contributions, and every measure that counts pieces at their original address also counts them by
displacement: change 1's grow build reads keys `{+32: 54,694, 0: 21,187}`, its message an appended piece; the plain build
reads `{0: N}` everywhere and nothing else changes. The hold report (Part A) is its third part.

### 1b under append and hold

Linked twice (`C:\fnv-a3\a3_1b`, `a3_1b2`, 244 and 243 s): the whole-image checkpoint
`58f61d2322af36135d5e0e185f77e7cd9aa1ab4c302e0e146aec39a7bf7c2166`, five fields
`c3baf71a73beb424207c76a85082bcb11f3d30525982df758fa977918b347f49`, equal; generated objects the plain baseline's but
`code.obj` (the holds and the fills), the two links' seven equal. The checks pass as for change 1 (0 unresolved, 0
LNK2005, the gates, 1,502 SSE operands found through a key, `check_inittab.py`); interior references 0; appended code
1,032 of 2,677 bytes, read-only data 252 of 4,020. Both links came before the last `link.py` commit: `a3_1b` from the
working tree three minutes before rule b's commit (53b5859), `a3_1b2` at 53b5859. Linked a third time with the final
`link.py` (5709549, `a3_1b_final`), 1b gives 58f61d23 / c3baf71a again, every generated object and
`code_islands.json` byte for byte the two links': the committed `link.py` reproduces the booted build, and 5709549
changes nothing under append.

| | the hold report of 1b |
|---|---|
| original pieces at their address | code keys 75,878 of 75,878, all with their bytes raw; data keys 16,228 of 16,228, the 16,171 with bytes all equal raw, the 57 `.bss` keys at their address; listed functions 68,655 of 68,657 (2 changed); every data symbol |
| changed extents | 0x008c5350, 690 bytes, stub (change 1); **0x00847590, 207 bytes, stub `E9 DB 72 79 00` = jmp 0x00fde870 (`...$fnvnew`), 202 of 202 INT3**; **0x00f12b50, 35 bytes, fill (INT3), `.text$00f12b50`**; **0x0115fbd0, 44 bytes, fill (zeros), `.xdata$x0115fbd0`**; **0x010718b0, 8 bytes, `?DAT_010718b0@@3NB`, the changed item at its address, 1 byte different from the original's** |
| appended | `.text$~00001` 0x00fde590 (724, change 1's copy), `.text$~00002` 0x00fde870 (241, `SaveCompiledFileList`'s copy), `.text$~00003` 0x00fde970 (35, its funclet and stub), `.idata$~00001` 0x0118204c (58, change 1's message), `.idata$~00002` 0x01182088 (78, 1b's message), `.idata$~00003` 0x011820d8 (67, the icon path), `.idata$~00004` 0x0118211c (44, the new unwind map and FuncInfo) |
| moved | nothing (the directories that differ: the security entry and BASERELOC's size); the import region 6,688 of 6,688 bytes at 0x0118062c |
| section table, entry, 0x00ecc46b | `.text` 12,442,003, `.rdata` 1,716,552, `.data` 977,564, every VA and characteristics field the original's; 0x00ecc4db; `E8 E0 E3 99 FF` |

**The static proof of the EH pieces**, read from the linked bytes and named from the map: the hold at 0x00847590 jumps
to the new copy at 0x00fde870 (`.text$~00002`); the new copy's prologue pushes 0x00fde978, `__ehhandler$` of the new
copy in `.text$~00003`; that stub loads the FuncInfo at 0x01182124 in `.idata$~00004` (magic 0x19930522, 1 state, no
try block), whose unwind map at 0x0118211c (the same piece) names, for state 0, the action 0x00fde970, the new
`__unwindfunclet$...$0` in `.text$~00003`. The original extents hold fill: 35 of 35 bytes INT3 at 0x00f12b50 and 44 of
44 bytes zero at 0x0115fbd0. The new copy's 16 relocations: no byte written outside them; 13 reach the plain relink's
address of their names (`DispatchMessageToSink` 0x007052f0, 4.0f 0x0101e570, the buffer's constructor, `g_dataHandler`
and the rest), 1 the new handler stub by design (the plain map has 0x00f12b58), 2 the new arrays.

**The static proof of the data item**: 266.0 at 0x010718b0 in 1b, 265.0 in your image and in the plain relink; its two
readers point at 0x010718b0 in all three, with their base relocations; the next item (0x010718b8) your image's bytes.

**The plain build under both policies, with rules a to d**: `plain_append2` and `plain_grow2` give 8dcc6278 and
23c1fa3b, every generated object and `code_islands.json` byte for byte the baseline's. 1b under grow (`a3_1b_grow2`;
not booted, so linked once): checkpoint c48b6a47, five fields 2d6dc5b8, the gate passing (rule a, "The rule for
grow"), the tables' fill at 0x0115fbd0, no island of the changed function's EH, the double at its address.

**With the final `link.py`** (5709549, committed after the links above): change 1 gives b72b534c / 2551e4e5 under
append and 445dc114 / c781eb3c under grow (`a3c1_final_append`, `a3c1_final_grow`), Part A's numbers, every generated
object and `code_islands.json` byte for byte Part A's links' (rules a and b take nothing in change 1: no EH of its own
to move, no changed data item); 1b gives 58f61d23 / c3baf71a (`a3_1b_final`, above); the plain build gives 8dcc6278 /
23c1fa3b under both policies (`plain_append_final`, `plain_grow_final`), every generated object the baseline's
(`plain_pass2`).

### The runs: launches 137 to 139

On the link folder's relink: the a3_1b build's exe, map and PDB copied in by a script that reads the expected hashes
from the link's own `hashes.txt` (no hash typed), each verified after the copy, and its checkpoints 58f61d23 and
c3baf71a read again there, after the link folder was found to hold `link_plain`'s three files. Before each launch, read
only: Steam running, no game process, no `prefs_backup\pending.json`, the Claude app in front (the owner's "Windows
Memory Diagnostic" window visible behind it, never in front). All through `tools/launch_probe.py`, the game windowed;
the probe's output and record are `C:\fnv-a3\records\launch137..139`.

- **137, the boot** (`--no-debugger --seconds 120 --shot 90`): the main menu in the picture at 90 s (Continue, New, Load,
  Settings, Credits, Downloadable Content, Quit); alive at the time limit, its window in front; 0 exceptions; no game
  program started; your files as they were.
- **138, the play that fires both changes, traced** (`--seconds 330 --play tools/play/a3_radiation.txt --attach 120
  --trace 0x007052f0 --hits 24 --dump ?DAT_010718b0@@3NB:8 --shot 179 --shot 207`): the debugger attached at 120.02 s.
  The trace has 4 records, all on the main thread, each a call of `QueueUIMessage` from a new copy:
  - #1 to #3 at 129.63 to 129.64 s, as in 135: change 1's message from `OnActorValueStageChange...$fnvnew+0x185`
    (return address 0x00fde715), then the original's two from `+0x1d3` and `+0x26f`, the actor-value code under them;
  - **#4 at 202.57 s, in the save, from `?SaveCompiledFileList@FUN_00847590_shell@@QAEXPAX@Z$fnvnew+0x56`**, return
    address 0x00fde8c6, past 0x00fde870: the first argument 0x01182088, "fnv-spellcraft A3 change 1b: a function with
    EH pieces runs from its new copy" (`.idata$~00002`), the third 0x011820d8, the very-happy icon path
    (`.idata$~00003`), the duration 4.0f. Higher on the same stack: at esp+0x50 the dword 0x00fde978, the new copy's
    `__ehhandler$`, which the new copy's prologue pushed as the frame's EH registration (an exception in the frame
    would dispatch through the FuncInfo at 0x01182124 and its funclet at 0x00fde970); at esp+0x5c the dword 0x0084791a,
    the return address into `SaveGame` (0x00847850 + 0xca): `SaveGame` called 0x00847590, the hold jumped, and the
    hold left no frame.

  The dump of `?DAT_010718b0@@3NB` at 0x010718b0 read `00 00 00 00 00 a0 70 40`, 266.0, at every record and at the exit
  (your image holds `00 00 00 00 00 90 70 40`, 265.0). The picture at 207 s (`shots\20261106-111659_207s.png`) shows the
  1b message on the HUD with the very-happy Vault Boy, just after the save. The save `fnva3c1.fos` (1,554,333 bytes) at
  204.21 s; the game's own exit reached `___crtExitProcess` at 210.26 s; the 2 "exceptions" are the attach and its
  loader breakpoint; your files as they were.
- **139, the load** (`--no-debugger --seconds 330 --play tools/play/load_save.txt --place-save` 138's save): the Load
  menu at 68 s; "#0001 fnva3c1" (level 1, Drifter, play time 000.03.21) and "Load this game?" at 71 s; loaded at 102 s
  into 138's view; play pictures to 141 s; the game's own exit with code 0 at 144.82 s; 0 exceptions; the placed save
  unchanged (85ee28b7... before and after); your files as they were.

What the runs leave to the static proofs: the double's readers (`CaravanGame::FUN_00741500`) never run in the
Goodsprings play, so its use rests on its readers' bytes; and no exception passed through the new EH, so the record
shows the frame registered with the new tables, not an unwind through them.

The link folder holds the plain relink again (copied from `link_plain`, the three hashes verified and equal to the
folder's before 137, its checkpoints 8dcc6278 and 23c1fa3b).

### Three findings: rules for the second change

1. **A changed function binds its string literals by their bytes, never by the map's names** (not built). A unit
   compiled without string pooling, as `bgssaveloadgame.cpp` is, has its literals as `$SG<n>` statics, numbered by one
   counter of the file that labels and new symbols advance too, and the unit's map names them by those numbers. 1b's
   edit renumbered every later `$SG` by 11, though the message and icon were written as `__declspec(selectany)` arrays
   to add no literal, and the matcher's record of the unit fell from 59 of 59 functions to 51: the changed function
   aside, 7 differ by the literals' names only. Unchanged functions are safe: their bytes are the original's, so
   `link.py` verifies them and binds them by the original's pointers, and a static the map names wrongly fails byte
   verification. A changed function binds a `$SG` reference by name through the unit's map, so a renumbered literal
   reaches another string and the function reads the wrong text, without a word. `SaveCompiledFileList` references no
   literal, so 1b does not exercise it; the second change recompiles 256 units and will. The rule: bind each `$SG`
   reference of a changed function to the original's literal with the same bytes (a literal no original has is a new
   read-only piece), never by the map's name. Not counted: how many of the 256 units are compiled without string
   pooling.
2. **A changed data item must appear in the hold report; one that does not was lost** (measured; rule b covers the
   same size). Before rule b, 1b's changed double was lost without a word: `--no-link` with `link.py` at 3851ab0
   (`C:\fnv-a3\a3_1b_today`) made it a dead piece of its section, and `globals.obj`'s hole-holding put the original's
   265.0 back at 0x010718b0 in an island, every check passing. With rule b it is placed at its address, the hold report
   lists it among the changed extents ("the changed item at its address, 1 byte different from the original's"), and
   launch 138 read 266.0 there. For the second change: every data item it changes must be listed among the hold
   report's changed extents. A changed item rule b does not take (another size, finding 3) goes by the code the way the
   double went before rule b (`place_sections` counts it among the pieces that differ and places nothing there, so the
   hole is held with your image's bytes), not measured.
3. **Rule b's other cases: a changed item of another size is designed, not built; a changed writable item is built, not
   measured.** The census (rule b above) is why the size case needs a reference: every variable of the original's size
   is the original's (981 verified, 0 that differ), but a variable of another size is already among the decomp's own
   differences (`gNiPoint3StartupSrc`, 68 bytes for 72), so a changed item of another size cannot be told apart from
   them without the plain objects to compare. The design follows the grow rule (data never moves) under both policies:
   an item that shrinks is placed at its address with zeros to the original's extent; an item that grows is a new piece
   of its group (Part A, "New pieces": appended if read-only, refused under append if initialised writable), its
   original extent held by zeros, every reference of ours bound to the new piece by name, and the hold report lists it
   as a change a plugin sees (a plugin reading the old address reads zeros). Under grow, step 13's key for a new
   initialised writable piece (`.data$G~<n>`) comes before the `.bss` keys and would move them, against the rule:
   unmeasured, like every new writable piece. The writable case of rule b: its code covers an initialised writable item
   of the original's size, but 1b changed a read-only one, and `plan_layout`'s layout of writable variables also reads
   `same_structure`, which now skips a changed item's bytes; the first changed `.data` variable's link is to be checked
   (its row in the hold report, the gate).

## What the second change inherits now

The second change (`docs/plan.md`, A3: 2,232 edits in 248 files, 256 units recompiled) inherits `link.py` at 5709549 and
its tools. The four lines of `docs/a3_modified_build.md`'s list ("What the second change inherits") are rules a to d.
Exactly what stands:

**Built and measured**
- **Append and hold** (`--placement append`, the default): every changed function runs from its copy `.text$~<n>`
  behind a hold at its address; callers, pointer slots and callback slots keep the original's bytes; no original piece
  moves. Measured on two changed functions (change 1, 1b), booted six times (launches 134 to 139).
- **Rule a**: a changed function's own EH moves with it, its original extents hold fill, folded EH stays. Measured on
  one function with one unwind state and no try block (`SaveCompiledFileList`; launch 138's record shows its frame
  registered with the new stub).
- **Rule b**: a changed initialised data item of the original's size is placed at its address under both policies.
  Measured on one read-only item (1b's double; launch 138's dump).
- **Rule c**: `tools/undefined_symbols.py` on its own leaves a changed function's references out, as `link.py` does.
- **Rule d and the hold report**: `tools/layout_diff.py` reads the tilde keys as appended pieces and counts in place by
  displacement; its hold report lists the changed extents (holds, fills, changed data items), the appended pieces, what
  moved, the section table, the entry point and the bytes at 0x00ecc46b. It is every modified build's check (finding 2).
- **Grow** (`--placement grow`): code moves, never a keyed data piece (the rule above; the import region moves after a
  new read-only piece). NVSE cannot load such a build (Part A).

**Built, not measured**
- Rule a on a function with try blocks and catch funclets: `eh_tables` reads the try map, the handler arrays and the IP
  map, and every piece follows the function, but no such function was changed.
- Rule b on an initialised writable item (finding 3).

**Refused, with the numbers**
- Appended pieces past their section's slack: code 2,677 bytes (1b uses 1,032), read-only data 4,020 (1b uses 252),
  uninitialised data 1,380 (unused). One changed function's copy took 724 bytes (change 1), so the hundreds of changed
  functions `docs/a3_modified_build.md` expects will not fit: expect this refusal until the new image section after
  `CONST` (designed in Part A) is built.
- A new initialised writable piece under append (no key puts it after `.bss`).
- A reference to a changed function's name plus an offset other than 0 (it would land in the hold's INT3), and a changed
  function too short for the jmp.

**Not built**
- Finding 1: a changed function's `$SG` literals bound by their bytes.
- Finding 3: a changed data item of another size.
- The new image section after `CONST`, for code past the slack and for new initialised writable data (Part A).

**What a plugin sees, by design** (Part A, rule a): a hook or a write inside a changed function lands in its hold; a
detour at its start copies a jmp rel32; a pattern scan reads `E9` and INT3, and a changed function's original EH reads
INT3 and zeros; a caller-address test sees the new copy's addresses (past 0x00fde590); a changed data item reads its new
value at its address.

**And the memory-fault rules**, for every modified build: its objects built twice and compared, every booted relink
linked twice, every copy into the link folder verified by its link's own hashes, a failure counted only when it
reproduces.

## Files (Part A)

- In the repository: `tools/link.py` (`--placement`, `plan_keys`' hold, `hold_rows`, `plan_holds`,
  `interior_references`, `appended_layout`, the `.idata$~` branch and the writable refusal in `plan_data_keys`, the
  alignment gate's new field), `tools/gen_code.py` (`holds`), `tools/layout_diff.py` (the hold report, and rule d's
  appended pieces and displacements), `tools/undefined_symbols.py` (rule c), this document, `docs/link.md` step 14, and
  `docs/rebuild.md` section 7's paragraph on `--placement`.
- Outside it (`C:\fnv-a3\`, nothing of it in a repository): `plain_pass2`, `a3c1_grow` (the two baselines),
  `plain_append`, `plain_grow`, `a3c1_grow2`, `a3c1h`, `a3c1h2` (the links of the policy, each with its `tools_out\`,
  `hashes.txt`, `checkpoint.txt` and, for the hold reports, `layout_diff.txt`), `sectexp\` and `sectexp2\` (the
  section-ordering experiment's synthetic objects and links), `rulec\` and `ruled\` (rules c and d, before and after),
  `records\` (the launches' output and records). The pictures and saves of launches 134 to 136 are under
  `C:\fnv-toolchain\link\shots\` and `saves\` (stamps 20261106-094353, -094646, -095151).

## Files (Part B)

- In the repository: `tools/gen_code.py` (`fills`), `tools/link.py` (rule a: `plan_changed_eh`, `eh_tables`, the fills
  in `plan_keys` and `plan_data_keys`, the grow rule; rule b: `changed_data`, the skips in `same_structure` and
  `structure_prefix`), `tools/layout_diff.py` (the hold report's fills and changed data items), `patches/a3/0002-...` and
  `0003-...` (the synthetic build 1b), this document's Part B, and `docs/link.md` step 14's last paragraph.
- Outside it (`C:\fnv-a3\`, nothing of it in a repository): the clone's branch `fnv-spellcraft/a3-pass2` (2502248,
  5ce034e), `obj_1b\` and `obj_1b2\` (1b's objects, built twice), `a3_1b_today\` (today's behaviour, `--no-link`),
  `a3_1b_rulea\` (rule a before rule b, `--no-link`), `a3_1b\` and `a3_1b2\` (1b linked twice, with `layout_diff.txt`,
  the hold report), `plain_append2\` and `plain_grow2\` (the plain build with rules a to d), `a3_1b_grow\` (the gate's
  refusal) and `a3_1b_grow2\`, `a3c1_final_append\` and `a3c1_final_grow\` (change 1 with the final `link.py`),
  `records\` (launches 137 to 139, the census `data_census_plain.txt`, the candidates, the object comparisons). The
  pictures and saves of launches 137 to 139 are under `C:\fnv-toolchain\link\shots\` and `saves\` (stamps
  20261106-111359, -111659, -112146).
