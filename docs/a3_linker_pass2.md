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

(In progress: rules c and d are committed, 6c424c9 and 591ad32; rules a and b, the synthetic build 1b and its launches
137 and 138 follow, and this part is written after them.)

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
