# A3, the linker's third pass: new image sections, literals by bytes, size-changed data (Track A)

This pass builds the three rules the linker's second pass left unbuilt (`docs/a3_linker_pass2.md`, "What the second
change inherits now"):

- a place for appended code past `.text`'s slack, and for new initialised writable data;
- a changed function's string literals bound by their bytes;
- a changed data item of another size.

Worker session of 2026-11-06, branch `claude/a3-linker-pass3-51bc6a`, on main's b4c228a. The document has these
parts:

- **Part A** is the new image sections.
- **Part B** is the literal and data rules, with the two cases pass 2 built without measuring.
- Then the test build 1c and its runs (launches 140 to 150).
- And one **finding**: 1c's exit after a load faulted in 3 of 16 runs, inside the game's own Ogg Vorbis decoder
  (`libvorbis.dll`), with no code of ours on the path. The plain relink faulted in 0 of 13.

**Why it matters.** The second change of plan item A3 recompiles 256 units (`docs/plan.md`, A3). Pass 2's append and
hold kept every original piece at its address, but it refused two things:

- appended code past `.text`'s 2,677 bytes of slack (change 1's one function took 724);
- every new initialised writable item.

So a build with hundreds of changed functions could not be linked at all. Pass 2 also found two silent failures
waiting for that build (its findings 1 and 3). This pass gives appended code and new writable data a place that moves
nothing anyone addresses by number, and replaces both silent failures with rules. It measures each failure first, and
shows each rule's result in the linked bytes and in the game.

## Part A. The new image sections after `CONST`

### What it promises

A modified build linked with `--placement append` keeps pass 2's promise: every original piece of `.text`, `.rdata`,
`.data`, `.tls` and `CONST` stays at its original address with its original bytes, apart from a listed set of changed
extents.

What is new is that the build no longer stops where `.text`'s slack ends, or at its first new initialised writable
item:

- When the appended code does not fit the slack, all of it goes to **`.fnvx`**, a new image section after `CONST`.
- New initialised writable data goes to **`.fnvd`**, after `.fnvx`.

What moves, and nothing else does:

- `.rsrc` and `.reloc`, by whole pages. The loader, NVSE's identification and every tool find them through the header's
  RESOURCE and BASERELOC directories, which move with them; nobody addresses them by number.
- In the header: NumberOfSections (one or two more), SizeOfImage, SizeOfInitializedData, and those two directories.
- SizeOfCode stays the plain relink's, because it counts CNT_CODE sections only and `.fnvx` is not one.

### The order experiment: the line decides, first encounter

Pass 2's experiment varied section names and characteristics, not the input order. It left open whether a new data
section's place among the data sections follows the line or a rule for known names ("The section-ordering experiment",
its last paragraph). This pass measured it.

The setup used synthetic objects only (`C:\fnv-pass3\sectexp3`, `sectexp4`; `sect_order3.py`, `sect_order4.py`), with
the real link's options:

- a base B1 (`.text$<key>`, `.text$x`, `.text$yd`, `.rdata$G`, `.xdata$x`, `.data$G`, `.bss$G`, one kernel32 import);
- a base B2 (`.tls`, `CONST`, `.rsrc$01`);
- a probe X (`.fnvx$~00001`, 0x60000040: code with a REL32 into `.text` and two DIR32 fields);
- a probe D (`.fnvd$~00001`, 0xC0000040, two pointers);
- T, a hold's `jmp` from `.text` into X.

| case | the line | image sections after `.data` |
|---|---|---|
| 1 | B1 B2 X D T | `.tls CONST .fnvx .fnvd .rsrc .reloc` |
| 2 | B1 B2 D X T | `.tls CONST .fnvd .fnvx .rsrc .reloc` |
| 3 | B1 **X D** B2 T | **`.fnvx .fnvd .tls CONST`**: `.tls` 0x404000 -> 0x406000, `CONST` 0x405000 -> 0x407000 |
| 4, 5 | X D B1 B2 T / D X B1 B2 T | `.text .rdata .data` first anyway, then `.fnvx .fnvd .tls CONST` / `.fnvd .fnvx .tls CONST` |
| 6 to 8 | X and D in one object | in their order in that object, and before `.tls` when that object comes before B2 |
| 9 | the control, no new section | `.tls CONST .rsrc .reloc` |

**The reading, completing pass 2's.**

- link.exe creates `.text`, `.rdata` and `.data` first whatever the input order.
- Then it creates every other image section in the order the line first names it, with `.rsrc` and `.reloc` last.
- There is no rule for known names: **a new section named before `.tls` and `CONST` lands before them, and moves them
  by pages.**
- In the real link, `CONST` is first named by `globals.obj`, after every decomp object on the line. So a changed decomp
  object's `.fnvx` piece would move `CONST`, and `.tls` too unless an earlier object names it.

Together with pass 2's result (the characteristics decide which kind of place, after `.text` for CNT_CODE, after the
data sections for the rest), the rule is this: **the characteristics choose the region, and the line's first mention
chooses the order within it.**

### The order object

`link.py` writes **`order.obj`** in the out-dir and puts it first on the line, **only when the build keys a
contribution into `.fnvx` or `.fnvd`**. So the plain link's line is unchanged.

- It names `.tls` (0xC0000040), `CONST` (its own characteristics), `.fnvx` (0x60000040) and `.fnvd` (0xC0000040), each
  with an empty contribution aligned 1.
- With it, the order is `.text .rdata .data .tls CONST .fnvx .fnvd .rsrc .reloc` whatever the order of the other
  objects (cases 10, 11, 12 and 16).
- `.tls` and `CONST` stay at the control's addresses with the control's VirtualSizes: the empty contributions change
  nothing.
- An empty contribution alone creates no image section: case 13 had neither, and case 14b had `.fnvx` without `.fnvd`.
  So a build that needs only one of the two sections gets only that one.
- It has no `@comp.id`. It is counted in the (0,0) Rich record that `code.obj` and `globals.obj` already have, and
  `plan_stub` recomputes the stub.

In every case of the experiment:

- the DIR32 fields inside `.fnvx` and `.fnvd` got base relocations as in `.text` (two each);
- REL32 resolved across the sections both ways;
- the map listed the groups (`.fnvx$~00001 ... DATA`);
- SizeOfCode counted `.text` alone.

### The two sections

| section | characteristics | holds | why |
|---|---|---|---|
| `.fnvx` | INITIALIZED_DATA \| EXECUTE \| READ, **0x60000040** | appended code: changed functions' copies, their EH code, new code, split pieces' live code | executable but not CNT_CODE: link.exe lays every CNT_CODE section right after `.text`, which would move `.rdata` and every data address by a page (pass 2's experiment); never writable |
| `.fnvd` | INITIALIZED_DATA \| READ \| WRITE, **0xC0000040** | new initialised writable data | inside `.data` it would come before `.bss` and move all of it (pass 2's refusal) |

**The names.** They carry our prefix and are five characters long. No section of the original shares their prefix
(`.text`, `.rdata`, `.data`, `.tls`, `CONST`, `.rsrc`, `.reloc`, `.bind`), so neither an exact nor a prefix comparison
mistakes one for an original section. They are not `.bind` and not `UPX0`, the two names NVSE's identification knows
(`docs/findings.md`, section 15). Your image's `.bind` has exactly 0x60000040, and the loader runs the Steam stub's
entry point from it in this very executable.

**How the code gets there.** After `plan_keys` and `plan_runtime_members`, when every `.text$~` key is known
(`plan_appended_section`):

- every key `.text$~<n>` becomes `.fnvx$~<n>`, and `.text$~r<n>` becomes `.fnvx$~r<n>`, with the same numbers in the same
  order;
- each such section's characteristics in the object become CNT_CODE off, CNT_INITIALIZED_DATA on, MEM_EXECUTE and
  MEM_READ kept (`key_flags`; a split piece's in `Obj.write`'s split);
- the holds stay in `.text` at the original keys, and their `jmp` is a REL32 into `.fnvx`.

`tools/gen_code.py`'s holds are unchanged.

### The option: `--appended-section auto|always|never`

| value | appended code (under append) | new initialised writable data (either placement) |
|---|---|---|
| `auto`, the default | `.text`'s slack while **all** of it fits (the section table stays the plain relink's), else **all** of it in `.fnvx`: one place per build, never half and half | `.fnvd` |
| `always` | `.fnvx` whenever there is any | `.fnvd` |
| `never` | `.text`'s slack, and pass 2's refusal past it | refused |

- **The code half applies under append only.** Under grow the changed code grows in place and its appended EH code
  stays in `.text`, since grow moves code anyway.
- **New initialised writable data goes to `.fnvd` under both placements.** This corrects rule 5 of the modified build
  (`docs/milestone3_plan.md`): pass 2's grow key `.data$G~<n>` is retired. With `link.py` at main, 1c under grow put
  its counter at 0x011c3200, at the head of `.bss`, and moved the 57 `.bss` keys by 16, against the grow rule (code
  moves, never a keyed data piece).
- **Read-only data keeps `.idata$~<n>`** in `.rdata`'s 4,020 bytes of slack. 1c uses 564. A third section past them,
  `.fnvr` (INITIALIZED_DATA | READ, named by the order object after `.fnvd`), is designed, not built.
- **Uninitialised data keeps `.bss$G~<n>`**, with `.data`'s 1,380 bytes and the refusal past them.

The plain build has no appended piece, so the option cannot touch it. The plain objects give the plain relink
`8dcc62789d44e1014036fbd1f08278e1e8977df0a395fd89c87c606512c29490` (five fields `23c1fa3b...`) under `auto`, `always`
and `never` and under `--placement grow`. There is no order object on any of those lines, and every generated object is
the baseline's (globals b1f7c4b8, code 3436716f, aliases 2ac00749, imports ca3b6854, rsrc 39a35dc8, stub 19c6d7c0).

**The refusal under `never`.** 1c (Part B), linked as `c1_never`, exited 1 at 186 s with one message carrying both
refusals:

> link.py: --placement append, --appended-section never: refused. 1 new initialised writable pieces have no place
> under --appended-section never: link.exe lays every initialised contribution of .data before its .bss part, so each
> would move all of .bss (714908 bytes, 0x011c3200..0x01271a9c), which plugins address by number
> (src/staging/blk_00aa0000_od_ob1_variant.obj #6 .data: 4 bytes of new initialised writable data); auto or always
> put them in .fnvd, after CONST And the appended pieces do not fit: code (7 pieces) needs 4467 bytes after .text's
> last original piece at 0x00fde58b, 2677 are free before 0x00fdf000. Past a section's page every later section moves
> by whole pages, every data address with it; code past .text's slack goes to .fnvx under --appended-section auto or
> always

### 1c's section table: what moved

1c (Part B) under append and `auto`, against the plain relink:

| section | VA | VirtualSize | characteristics | against the plain relink |
|---|---|---:|---|---|
| `.text` | 0x00401000 | 12,440,971 | 0x60000020 | the same: no appended code in it |
| `.rdata` | 0x00fdf000 | 1,716,864 | 0x40000040 | +564: the appended read-only pieces, in its slack |
| `.data` | 0x01183000 | 977,564 | 0xC0000040 | the same |
| `.tls` | 0x01272000 | 709 | 0xC0000040 | the same |
| `CONST` | 0x01273000 | 31 | 0xC0000040 | the same |
| **`.fnvx`** | **0x01274000** | **4,462** | **0x60000040** | new: the appended code, 4,467 bytes laid out |
| **`.fnvd`** | **0x01276000** | **4** | **0xC0000040** | new: the counter |
| `.rsrc` | 0x01277000 | 834,184 | 0x40000040 | +3 pages (+12,288), with RESOURCE |
| `.reloc` | 0x01343000 | 745,208 | 0x42000040 | +3 pages, with BASERELOC |

- NumberOfSections is 9 (your image has 8, with `.bind`).
- SizeOfCode is 12,441,088, the plain relink's.
- IMPORT 0x0118062c, IAT 0x00fdf000, TLS 0x0110147c and DEBUG 0x01011410 are the original's.
- The entry point is 0x00ecc4db, with `E8 E0 E3 99 FF` at 0x00ecc46b.
- Raw size covers virtual size in every section (`.fnvx`: raw 0x1200 for 0x116e).
- **The base relocations**: 351,942, against your image's 351,931. 351,881 are at the same sites; the four held
  functions' interiors' are gone, and the copies' are new.

Under grow (`c1_grow`, linked once, not booted: whole image `0b513870...`, five fields `197606a7...`):

- the counter is in `.fnvd` at 0x01274000, the order object first on the line, and `.rsrc` and `.reloc` one page on;
- `.bss$G011c3200` is at its plain offset (with `link.py` at main it was 16 bytes on);
- the alignment gate passed: 16,233 keyed data pieces, all at their original address (`.data` 551 of 551), and 1,502
  SSE operands with 0 misaligned;
- grow's 147 bytes of appended code (the EH code pieces) stayed in `.text`.

### The checkpoint covers the new sections

`tools/layout_diff.py --checkpoint` hashes the file from offset 0 to the end of the base relocation directory, with the
14 known differences zeroed (offsets from the file's own headers). It never compares sections by name: that is the
section comparison, which leaves out `.bind`. The new sections' raw data lie before `.reloc`'s, inside the cut, and
their headers are hashed (only the slot after `.reloc`'s header is zeroed). The five fields hash the whole file.

**The proof** (`flip_proof.py`, `records\flip_c1.txt`) flipped one bit in a copy of c1's exe each time:

- in `.fnvx`'s raw bytes (file offset 0xdc1eb7): the whole-image value became `2aa35096...`, the five fields
  `bc37d3d1...`;
- in `.fnvd`'s (0xdc2802): they became `e40f5dbc...` and `84b06363...`.

Both offsets lie inside the cut (0xf41cdc), and neither is a known difference. So two links that differ only in their
appended code or new data cannot give equal checkpoints, and no extension of the checkpoint was needed.

### The hold report

`tools/layout_diff.py` (1fe2244, cb5f297) reads the new sections:

- `APPENDED_KEY` gains `.fnvx$~` and `.fnvd$~`, and `link.py`'s `appended_layout` lays out their groups. They have no
  slack, so no refusal; the pages they take are reported.
- A new row lists:
  - the sections the original lacks (name, characteristics, VA, VirtualSize, raw size and pointer);
  - `.rsrc` and `.reloc` moved by whole pages, which is allowed, and said;
  - NumberOfSections and SizeOfCode against the image;
  - where the appended code went, from link.json's `appended_section` record: "past .text's slack (4467 bytes needed,
    2677 free); --appended-section auto", or "within .text's slack".
- Rule 3's rows: a changed item moved, with its new place, and its fill.

## Part B. Literals by bytes, size-changed data, and the two unmeasured cases

### The synthetic build 1c

1c lives on my clone's branch `fnv-spellcraft/a3-pass3`, on top of 1b's 0003, as `patches/a3/0004-...` to `0007-...`
(ed31af3). `git am` of 0001 to 0007 on 269ce01 gives the tree 4a2bcede. The objects were built twice (`obj_1c` 119 s,
`obj_1c2` 121 s) and are 2,988 of 2,988 equal by canonical content (`canon_cmp.py`). Against `obj_1b`, exactly the four
edited units differ.

| patch | what | where | unit (string pooling) | the edit |
|---|---|---|---|---|
| 0004, (a) try blocks, and new writable data | 0x00abca90 `Vector3Storage::FUN_00abca90`, VC9's `vector<Vec3>::_Insert_n`: 2,119 -> 2,134 bytes, 2 try blocks (`catch(...)` each), 4 states, its own EH (stub 0x00f1fee0, FuncInfo 0x0116b288, tables 140 bytes at 0x0116b248, EH code 30) | `src/staging/blk_00aa0000_od_ob1_variant.cpp` | /Od /Ob1, none | `++g_fnvA3Change1cVec3Inserts`, a `selectany` int = 0x00100000: new initialised writable data |
| 0005, (b) `$SG` | 0x00847850 SaveGame (`W20Save::FUN_00847850`): 1,144 -> 1,178 bytes, its own EH (EH code 51, tables 44) | `src/fallout/misc/saveload/bgssaveloadgame.cpp` | none | a `QueueUIMessage` (the recipe's `DispatchMessageToSink`) with a new literal, "fnv-spellcraft A3 change 1c: SaveGame runs from its new copy", before the function's three literals, which it renumbers |
| 0006, (c) size | `kStr_Speaker` 0x0107de34 "Speaker" (8 bytes) -> 64 bytes, larger; `kStr_Remapped` 0x0107dedc "Remapped" (12 bytes to the next item) -> "Remap" (8 in the object), smaller: statics of one split `.rdata` section | `src/fallout/misc/saveload/bgschangeflags.cpp` | none | read only by `GetChangeFlagName` (0x0083fef0, sites 0x00840e7a and 0x00840d6d), by address, in the same object |
| 0007, (d) writable | `s_iLastState` 0x011a081c, 4 -> 5, a 4-byte `.data` section | `src/fallout/interface/menus/roulettemenu.cpp` | none | read and written only by `RouletteMenu::Update` (0x007bd2a0), never opened in the play |

**(e) the slack.** Estimated from the objects, the appended code comes to **4,456 bytes**, laid out at 16 from
0x00fde58b: change 1 724; 1b 241 + 35; (a) 2,134 + 30; (b) 1,178 + 51. That is 1,779 bytes past the 2,677, so no
further edit was needed. The link measured 4,467.

**Why (a) runs in the play.** FaceGen's TRI loader (0x00ab5ec0, "FRTRI003") resizes its vertex vector on every `.tri`
load: `vertices.resize` -> 0x00aba7b0 -> 0x00abca90, three levels under `BSFaceGenModel::LoadModelMesh`. The player's
and Goodsprings' NPCs' heads load at the cell load. The counter proves it: launch 141 read 151 calls, launch 144 read 222.

### Today's behaviour, measured before the rules (`link.py` at main)

- **Under append** (`c1_today_append`): refused, "1 new initialised writable pieces ... would move all of .bss (714,908
  bytes)", for the counter. The code slack check is never reached.
- **Under grow, linked** (`c1_today_grow`, exit 3): **the RVA-0 gate refused the image, with 4 fixups into the headers,
  all SaveGame's** (0x008478b7, 0x00847911, 0x00847c0f, 0x00847c88 -> 0x00400000, `___ImageBase`).
  - A changed function's `$SG` literals that only it references lose their pieces (dead in the unit's split section),
    and the references resolve to RVA 0.
  - **That is not pass 2's predicted "the wrong string by the map's name": no string at all**, and the gate catches it.
- **(c) both size-changed items were lost silently.** The readers pointed at `globals.obj`'s `_kStr_Speaker` and
  `_kStr_Remapped`, which held your image's "Speaker" and "Remapped". `plan_layout`'s rule 7 makes a read-only static
  with other bytes `globals.obj`'s.
- **(d) the writable item was lost silently: rule b's writable case is disproved.** `_s_iLastState` was `globals.obj`'s,
  with the value 4. There were two causes:
  - rule b's size test read the original's extent from your image's next known item, 12 bytes on (0x011a0828; nothing
    marks 0x011a0820), so a 4-byte item never qualified;
  - `plan_layout`'s debt rule (writable variables at a known address become `globals.obj`'s storage, with your image's
    bytes) would have taken it anyway.
- Rule a handled (a)'s and (b)'s EH as built (the table above).

### Rule 1: a changed function's `$SG` literals bound by their bytes (ae83a3c)

A unit compiled without string pooling names each literal `$SG<n>` from one counter per file, so an edit renumbers
every later literal. Unchanged functions are safe, because they bind by the original's pointers at verified sites. A
changed function's reference to a `$SG` static of its own object is bound by `bind_literal`'s hook
(`bind_changed_literals`, after every other binding):

- its bytes, to the terminator, are compared with the unit's original literals, which are the addresses the unit's map
  gives its `$SG` names, read in your image (read-only, not a pointer: `literal_bytes_at`'s test);
- **the lowest original address with the same bytes** gets it: the object's own piece is kept and keyed at that
  address;
- a literal no original matches is a new read-only piece split out of the unit's section (`.idata$~<n>` under append,
  `.xdata$x~<n>` under grow);
- units with string pooling (`??_C@` names from the content) need nothing;
- link.json records `changed literals (rule 1)` and link_keys `changed_literals`.

**The proof.** SaveGame's copy (0x01274410) reaches "***Saving game: %s (%s)" at 0x0107ef98, the SAVELOAD error at
0x0107ef38 and "---Finished saving game: %s" at 0x0107ef18. Those are your image's addresses of those bytes, and the
original SaveGame reaches the same three. The new message is at 0x011820c8 (`.idata$~00003`). Before the rule, the four
references were 0x00400000.

In launch 141 the history logger (0x0084dff0) was called from SaveGame's copy with "***Saving game: %s (%s)" and
"---Finished saving game: %s", and `QueueUIMessage` with the new message.

### Rule b rebuilt: the plain object as the reference (c5f6a02)

**The assumption, stated.** The reference objects are the same recipe without the patches: the kit's plain object
folder (`--plain-objs`, default `C:\fnv-toolchain\obj`, read-only).

**The test** (`changed_item`). A named initialised data item (not an RTTI record, a vftable or a literal) is a change of
the build when its signature differs from the same symbol's in the plain object of the same unit. The signature
(`item_signature`) is its extent, its bytes and its relocations. Symbols are keyed by (name with anonymous-namespace
hashes normalised, occurrence).

- An item equal to the plain object's is not a change, even where it differs from your image (the decomp's own
  differences, `gNiPoint3StartupSrc`'s 68 bytes for 72, stay as the plain build has them).
- `--objs` equal to `--plain-objs` skips the comparison, so the plain build is a no-op by construction.
- This replaces pass 2's test of the extent against your image's next known item, the test that missed `s_iLastState`.
  1b's double gives the same result as before.
- **`plan_layout`'s debt rule and rule 7 leave every changed item the object's** (`changed_item_syms`).

**The bartermenu bug, found and fixed before the commit.** A unit can define two statics of one name:
`bartermenu.cpp` has two `s_szNumBartered`. Keyed by name alone, the first test link (`t_c1`) flagged the second as
changed and moved `.rdata` from 0x01070844 on by 16 bytes, the TLS and IMPORT directories with it. The hold report
showed the move. Keyed by (name, occurrence), nothing moves.

**The proof, (d).** 0x011a081c holds `05 00 00 00` (your image: 04), and both readers (0x007bd393, 0x007bd5c3) reach
0x011a081c. The hold report lists `_s_iLastState` "held by the changed item itself, at its address (same size) (1 bytes
differ from the original)". Launches 141 and 144 read 05 there at run time. 1b's double still reads 266.0 at 0x010718b0.

### Rule 3: a changed data item of another size (6eaf56f; fills by kind 87169a9; the report cb5f297)

The extent comes from the plain object (rule b's test). `orig`, the original's extent at the address, is the plain
extent cut at your image's next known item.

- **Smaller**: placed at its address, not verified, under both policies. The rest of the original extent is held by
  zeros (`data_fills`), so that no island puts your image's tail back.
- **Larger**: a new piece of its kind, split out of its section with its own key: read-only `.idata$~<n>`
  (`.xdata$x~<n>` under grow), writable `.fnvd$~<n>`, uninitialised `.bss$G~<n>`.
  - Its original extent is held by fill under the plain key, **under both policies**, since grow moves code only,
    never a keyed data piece.
  - Every reference to its original extent binds to its new place plus the offset (`moved_item_at`, for other objects
    and the generated data; its own object's readers reach it by its symbol).
  - A static gets a public name (`owner_name`) so that the map names its new place.
- `tools/gen_code.py`'s fills come by kind: code (INT3), read-only (zeros), writable (zeros, 0xC0000040), uninitialised
  (0xC0000080).

**The proof, (c).**

- `kStr_Speaker`'s 64 bytes are at 0x01182088. Its reader 0x00840e7a is bound there, through a relocation. The 8 bytes
  at 0x0107de34 are zero, and the next item (0x0107de3c) is your image's.
- `kStr_Remapped` "Remap" is at 0x0107dedc, 0x0107dee4..e8 are zero, and its reader 0x00840d6d reaches 0x0107dedc.
- Launches 141 and 144 dumped the 64 bytes at the new place and the zeros at the old one.

**What a plugin sees.** A plugin reading 0x0107de34 now reads zeros: a plugin-visible change, listed in the hold report.

### Rule a with try blocks, the unmeasured case of pass 2

**Static** (`verify_1c.py`, `records\verify_c1.txt`):

- the copy of 0x00abca90 at 0x012748f0 (`.fnvx`) pushes 0x01275150, its `__ehhandler$` in `.fnvx`;
- that handler loads the FuncInfo at 0x01182234 (`.rdata`'s appended data): magic 0x19930522, 4 states, 2 try blocks
  (try map 0x01182258), each catch's handler code in the copy (0x01274c56 and 0x01274f3a, the `__catch$...` funclets);
- the original's FuncInfo 0x0116b288 has the same shape, with its handlers at 0x00abcde7 and 0x00abd0cb, and its 140
  bytes are fill.

**At run time**, the copy ran 151 times by launch 141's records and 222 times by launch 144's, at the cell load. No
exception passed through its try blocks, so the records show the frame registered with the new tables, not an unwind
through them.

### 1c, linked twice (`C:\fnv-pass3\c1`, `c1b`; link.py 8dbedb76 from the snapshot `snapD1` and `snapD2`)

| link | whole image | five fields | generated objects |
|---|---|---|---|
| `c1` (303 s) | **ff6c58735cbd61d2e53cf69d1417ce6b130098820ce86686a5bc96890c68d0c9** | **fb6178d366239490e7eab10505c824187be510b5d0316aeb1caaada500fa9017** | globals 49d77c71, code b73b0f4f; aliases, imports, rsrc and stub the plain relink's |
| `c1b` (303 s) | equal | equal | all equal to c1's |

c1 as booted is exe bf9ab512..., map d8b7327c..., pdb a0eea294.... The test link `t_c1b` (the same link.py) gave the
same two values. Exit 0; no gate failed (RVA 0, placeholders, alignment).

**The hold report of c1** (`c1\layout_diff.txt`):

| | |
|---|---|
| original pieces at their address | code keys 75,874 of 75,874, 75,873 with their bytes raw (the other is `GetChangeFlagName`'s key: 3 bytes at 0x00840e7a, its operand bound to the moved `kStr_Speaker`, 0x01182088 for 0x0107de34, by design); data keys 16,225 of 16,225, 16,168 with their bytes raw (+57 `.bss`); listed functions 68,653 of 68,657 (4 changed); data symbols `.data` 28,220, `.rdata` 28,530 of 28,531 (the other: `kStr_Speaker`, moved by design), `.tls` 28, `CONST` 2 |
| changed extents (16) | 4 holds, each `E9` to its copy in `.fnvx` (0x008c5350 -> 0x01274000, 0x00847590 -> 0x012742e0, 0x00847850 -> 0x01274410, 0x00abca90 -> 0x012748f0), the rest INT3; 3 EH code fills (0x00f12b50 35, 0x00f12bb0 51, 0x00f1fee0 30, INT3); 3 EH table fills (0x0115fbd0 44, 0x0115fc28 44, 0x0116b248 140, zeros); 2 rule-3 fills (0x0107de34 8, 0x0107dee4 4, zeros); 1b's double and `s_iLastState` at their addresses (same size); `kStr_Speaker` moved to 0x01182088 (64 bytes, 8 in the plain object); `kStr_Remapped` at its address (8 of the original's 12, the rest fill) |
| appended | `.idata$~00001..8` (0x0118204c on: change 1's message 58, `kStr_Speaker` 64, SaveGame's new literal 61, 1b's message 78 and icon 67, three EH tables 44 + 44 + 140); `.fnvx$~00001..7` (0x01274000 on: the four copies and three EH code pieces, 4,467 bytes laid out); `.fnvd$~00001` (the counter, 4 bytes at 0x01276000) |
| moved | nothing but `.rsrc` and `.reloc`, 3 pages each, with RESOURCE and BASERELOC |
| new sections | `.fnvx` and `.fnvd`; NumberOfSections 9 [8]; SizeOfCode 12,441,088 [the same]; the appended code in `.fnvx`, "past .text's slack (4,467 bytes needed, 2,677 free)" |
| entry point, 0x00ecc46b | 0x00ecc4db; `E8 E0 E3 99 FF`, the original's |

**The four copies call what the plain functions call, in order** (`copy_targets.py`: every relocation target of each
copy against the plain relink's function). The only differences are each copy's own EH handler and catch-block
addresses, and the edits' inserted references.

### The reproduction of 1b from its patches

In my clone, `git am` of 0001, 0002 and 0003 on the patch branch gave pass 2's tree 57784cad. The objects were built
twice (`obj_1b` 131 s, `obj_1b2` 126 s) and are 2,988 of 2,988 equal by canonical content. The link (`b1b`, link.py at
main) gave pass 2's whole image `58f61d2322af36135d5e0e185f77e7cd9aa1ab4c302e0e146aec39a7bf7c2166` and five fields
`c3baf71a...`, with code.obj 4a201643, pass 2's. This is the first reproduction of a modified build from its patches by
another session.

## The runs: launches 140 to 150

Every run went through `tools/launch_probe.py`, launched directly. Before each: a read-only check of the conditions,
the build installed by its own hashes with both checkpoints read back, and the plain relink copied aside and verified.
After each block, the plain relink was put back and verified. Pictures and saves are under
`C:\fnv-toolchain\link\shots\` and `saves\`, by stamp. Number 148 was set aside for a confirming run that was not
needed.

- **140, the boot** (c1, `--no-debugger --windowed --seconds 120 --shot 90`; stamp 20261106-145255): the main menu at
  90 s, alive at the time limit, 0 exceptions.
- **141, the play, traced** (c1, `--play tools/play/a3_radiation.txt --attach 120 --trace 0x007052f0 --trace 0x0084dff0
  --trace 0x00abca90 --hits 32` and four `--dump`s; stamp 20261106-145533). Seven records, all on the main thread, every
  return address in `.fnvx`:

  | # | t | point | caller | return | arguments |
  |---|---|---|---|---|---|
  | 1 | 129.64 | QueueUIMessage | `OnActorValueStageChange...$fnvnew+0x185` | 0x01274185 | change 1's message |
  | 2, 3 | 129.64 | QueueUIMessage | the same copy, +0x1d3 and +0x26f | | the original's two radiation messages |
  | 4 | 202.13 | QueueUIMessage | SaveGame's copy +0x50 | 0x01274460 | "fnv-spellcraft A3 change 1c: SaveGame runs from its new copy" (rule 1's new piece) |
  | 5 | 202.13 | history logger 0x0084dff0 | SaveGame's copy +0xb4 | 0x012744c4 | "***Saving game: %s (%s)" (rule 1, by its bytes), "fnva3c1.fos" |
  | 6 | 202.13 | QueueUIMessage | `SaveCompiledFileList...$fnvnew+0x56` | 0x01274336 | 1b's message |
  | 7 | 202.14 | history logger | SaveGame's copy +0x42b | 0x0127483b | "---Finished saving game: %s" |

  - The dumps at every record: the `.fnvd` counter 0x00100097 (151 calls), 05 at 0x011a081c, `kStr_Speaker` at its new
    place, zeros at its old one.
  - The hold of 0x00abca90 had no hit after the attach (the head loads come at the cell load, before 120 s).
  - Change 1's message is on the HUD at 179 s, and the save was written (1,550,451 bytes, `bdd80546...`).
  - The game's own exit reached `___crtExitProcess` (where the probe stops every runtime exit under a debugger).
- **142 and 143, the load** (c1, `--no-debugger --windowed --seconds 330 --play tools/play/load_save.txt --place-save`
  141's save; stamps 20261106-150008 and -150332): loaded on the first Enter, played to 141 s, then **exit code
  0xC0000005, 0.16 s and 0.17 s after the console's `qqq` Enter**. That is the finding below.
- **144** (c1, the same load, debugger attached at 120 s; stamp 20261106-151536): **the load took on the script's
  second Enter** (the 101 s picture still shows "Load this game?"). No exception on any thread. The exit reached
  `___crtExitProcess` 0.87 s after the Enter, and the dumps there read 222 calls, 05, the new string and the zeros.
- **145** (the plain relink, the same load, no debugger; stamp 20261106-154031): the load took on the second Enter,
  **exit code 0**, 0.94 s.
- **146** (B1) and **147** (B2), the split below (stamps 20261106-160157 and -160521): the load took on the first Enter,
  **exit code 0**, 0.95 s and 0.93 s.
- **149** and **150** (c1 again; stamps 20261106-161958 and -162305): the load took on the first Enter, **exit code 0**,
  0.96 s and 0.90 s.
- **151 to 176**, the crash hunt with `--wer` on 2026-11-08: in the finding below.

In every load run the placed save was unchanged afterwards and the probe's check said "your files: as they were".

**The probe** (ef8d68f): its call chain now accepts a stack word inside any executable section of the image's section
table, not `.text` alone, so a frame in `.fnvx` is named. A record keeps 32 stack dwords instead of 12.

- For the plain relink, whose only executable section is `.text`, the chains are unchanged.
- Your plain image also marks `.bind` executable, the Steam stub's section, which never runs under the probe.
- A run without a debugger never reaches that code.

### The split, B1 and B2 (for launches 146 and 147)

The four 1c units are disjoint, so each half was built from objects at hand, swapped per unit. 0005 shares
`bgssaveloadgame` with 1b's 0002, which both halves contain.

- **`obj_B1`** is obj_1b with 1c's `blk_00aa0000_od_ob1_variant.obj`: edit (a) and the counter, so both new sections.
- **`obj_B2`** is obj_1b with 1c's `bgssaveloadgame.obj`, `bgschangeflags.obj` and `roulettemenu.obj`: edits (b), (c)
  and (d).

The canonical comparisons (obj_1b against obj_1c: 2,984 equal, exactly those four different) make each swapped object
the one that build needs. Each half was linked twice at once from snapshot roots `snapE1` and `snapE2` (link.py
8dbedb76), under `auto`:

| build | whole image | five fields | sections | appended code |
|---|---|---|---|---|
| B1 (`split_b1`, `split_b1_2`) | `a7259060fff04627cea4c25a85027a9521419c32cb29d9dbddc7506e0abde142` (equal) | `d80548150fcf7a1a2a7ae51bc58c499d606b88a72e275c40bf30e85113af1417` (equal) | 9: `.fnvx` 0x01274000 3,214 bytes, `.fnvd` 0x01275000; `.rsrc` and `.reloc` +2 pages; order object on the line | "past .text's slack (3219 bytes needed, 2677 free)" |
| B2 (`split_b2`, `split_b2_2`) | `c721b0bb389c303ad4b6d400bf1c320d4a8dcff0eec20e04777917d441c23ba1` (equal) | `210f2dc80de1d17557a40acb84eb980e9b9f7217d172e7e968c3b094f3a5cf0a` (equal) | 7, the plain relink's set at its addresses; no order object | "within .text's slack": 2,280 bytes |

**c1's 16 changed extents are exactly B1's 8 and B2's 13 together.** The five they share are 1b's. All generated
objects are equal within each pair. B1's globals.obj is the plain relink's (b1f7c4b8), and B2's is c1's (49d77c71).

## Finding: the exit after a load faults in the game's Ogg Vorbis decoder

**The fault was located on 2026-11-08 by the crash hunt (launches 151 to 176).** It is an access violation inside the
game folder's **`libvorbis.dll` 1.2.0.0, at offset 0x251f8**, during the game's exit after a load. **No code of ours is
on that path**: our image imports nothing of `libvorbis.dll`, and no edit or section of ours is at or near the faulting
instruction.

The fault is intermittent:

- 1c faulted in 3 of 16 loads.
- The plain relink faulted in none of 13.
- The difference weighs, but it does not prove.

### The address

Windows' record of launch 164 (Application Error, event 1000):

| field | value |
|---|---|
| process | `FalloutNV_relink.exe` 1.4.0.525 (c1) |
| faulting module | `libvorbis.dll` 1.2.0.0 (time stamp 481a29c9, the game folder's) |
| exception | 0xc0000005 |
| fault offset | **0x000251f8** |

Event 1001 (APPCRASH) repeats these. WER's report folder needs administrator rights and was not read.

The code at the offset, read from the DLL file with capstone (`scripts\dll_disasm.py`; nothing of the DLL kept but
these instructions):

- **The function** starts at 0x24ed0, unexported, between the exports `vorbis_block_clear` (0x24e50) and
  `vorbis_synthesis_init` (0x253b0). It is libvorbis 1.2.0's **`static int _vds_shared_init(vorbis_dsp_state *v,
  vorbis_info *vi, int encp)`** of `lib/block.c`, which `vorbis_synthesis_init` calls. libvorbis's own layout matches:
  - `ci = vi->codec_setup` at `vi+0x1c`, with `return 1` when it is NULL;
  - `halfrate_flag` at `ci+0xe48`;
  - `memset(v, 0, 0x70)`, the size of `vorbis_dsp_state`;
  - the decode branch's `if (!ci->fullbooks)` at `ci+0xb20`;
  - `calloc(ci->books, 0x2c)`, the size of `codebook`;
  - `&ci->book_param[0]` at `ci+0x720`.
- **The faulting instruction** is in the decode branch's loop that finishes the codebooks:

  ```
  000251ec  8b0e      mov ecx, dword ptr [esi]   ; ci->book_param[i]   (read without fault)
  000251f2  51        push ecx
  000251f3  e8...     call 0x15680               ; vorbis_book_init_decode(ci->fullbooks+i, ci->book_param[i])
  000251f8  8b06      mov eax, dword ptr [esi]   ; ci->book_param[i] again, for vorbis_staticbook_destroy  <== fault
  ```

  `esi` is `&ci->book_param[i]`, inside the codec setup of the stream whose decoder is being initialised. **The same
  slot was read without fault four instructions earlier, just before the call.** So that memory became unreadable while
  `vorbis_book_init_decode` ran.
- **The path**: our image imports none of `libvorbis.dll`'s 46 exports. It imports six of `libvorbisfile.dll`'s
  (`ov_clear`, `ov_info`, `ov_open_callbacks`, `ov_pcm_total`, `ov_read`, `ov_seekable`), so the game reaches the
  decoder only through `libvorbisfile`, from its own sound code. A stream was being opened, or made ready after a seek,
  during the exit.
- **Inference, not shown: another thread freed that stream's data, and released its page, during the exit.** There is
  no stack: no debugger was attached, and WER's report is admin-only. The game's `ov_*` call site and the freeing
  thread are not known.

### The counts, every build

Undebugged loads of a save, unless the row says otherwise. Clean exits took 0.90 to 0.99 s from the `qqq` Enter, in
every build.

| build | all runs | faulted | 2026-11-06 | 2026-11-08 |
|---|---|---|---|---|
| **1c**, loads (142, 143, 149, 150; 151 to 158, 160, 161, 163, 164) | 16 | **3** | 4, faulted 2 (142, 143) | 12, faulted 1 (164) |
| **the plain relink**, loads (145; 165 to 176) | 13 | **0** | 1 (a late load) | 12 |
| B1, a load (146) | 1 | 0 | 1 | |
| B2, a load (147) | 1 | 0 | 1 | |
| 1c under the debugger, a load (144, a late load) | 1 | 0 | 1 | |
| 1c, play, save and quit (159, 162) | 2 | 0 | | 2 |

**The comparison.**

- If the plain relink's rate were 1c's 3 in 16, twelve clean loads in a row would have about an 8 percent chance
  (0.8125^12 = 0.083).
- Fisher's exact test on 3 of 16 against 0 of 13 gives a one-sided p of about 0.15.
- On 2026-11-08 alone, 1 of 12 against 0 of 12 separates nothing.
- **It weighs, it does not prove.** The plain relink has not been seen to fault at exit. It has not been shown that it
  cannot.

**Not shown**:

- the offset of 142's and 143's faults (they ran before `--wer`; their 0.16 and 0.17 s after the Enter fit the same
  teardown);
- whether 1c's higher count is the build's or chance;
- which thread freed the setup.

**The fresh-save trigger is disproved.** 142 and 143 were the first two loads after 141 wrote its save, so the hunt
repeated that sequence twice with `--wer`:

- Cycle 1: 159 played and saved, then 160 and 161 loaded the save at once. All three were clean.
- Cycle 2: 162 played and saved, 163 loaded the save cleanly, and **164, the second load, faulted**.

So the first load after a save is written is not the trigger. Load timing is not either: every 1c load, faulted or clean,
took on the first Enter.

### The method

- The probe's `--wer` (425e43e) leaves `SEM_NOGPFAULTERRORBOX` out of the error mode the game inherits, so an
  unhandled exception without a debugger reaches Windows Error Reporting. The default is unchanged: without the option,
  a fault ends the game silently with its code, as in 142 and 143.
- After a `--wer` run the probe reads event 1000 (and 1001) for the game's process from the Application log, which
  needs no administrator (`wevtutil`). It names the fault through the map when the module is ours, and gives the
  module, version and offset when it is a DLL.
- The owner consented on 2026-11-08: WER may send a report to Microsoft, and the upload setting is theirs.
- **Under `--wer` a fault's interval includes WER's handling.** 164's event was logged 0.61 s after the Enter, and the
  process ended 3.82 s after it.
- The runs: 151 to 158, eight loads of 141's save (all clean); the two fresh-save cycles, 159 to 164; and twelve loads
  of cycle 2's save on the plain relink, 165 to 176. Nothing else ran on the machine between runs.
- One slip, harmless: 167's conditions check was piped into `tail`, so its launch gate read `tail`'s status. Its logged
  check shows every condition held, and 168 on gate on the check's own status.

### Ruled out by reading, and the machine

**Ruled out by reading**, with no launch:

- The four copies bind as the plain functions do (`copy_targets.py`).
- Neither image has a load config, so there is no SafeSEH table.
- The heap is the same with and without `--attach`.
- The decomp installs no exception filter: its only `IsDebuggerPresent` is in `FUN_0086a530`, off the quit path.
- `s_iLastState` is the roulette menu's fade state, not touched at exit.
- Raw size covers virtual size in every section.

**The machine.**

- The owner's Windows Memory Diagnostic found hardware memory errors on 2026-11-05.
- **No bluescreen and no unexpected restart falls on 2026-11-05 or 2026-11-06.** The System log, which reaches back to
  2026-05-09, holds three bug checks (event 1001), the same three WER filed as BlueScreen reports:

  | date | bug-check code |
  |---|---|
  | 2026-05-14 | 0x3b |
  | 2026-05-18 | 0xa |
  | 2026-09-07 | 0x139 |

- In the last 30 days it holds four Kernel-Power 41 events, all with bug-check code 0. The unexpected shutdowns behind
  them were 10-05 09:58, 10-17 15:04, and 11-07 at 14:29 and 14:42.
- 164's fault is one instruction reading memory that was valid four instructions before: a code path, not a random
  location.

### The rule for every modified build

- **Every load test runs at least twice with `--wer`**, so that a fault leaves its address and one run is never the
  evidence.
- **A plain load now and then grows the baseline column**, so that a build's count is read against the plain
  relink's.
- Two faults back to back share the machine's state, and count less than a fault after other work or on another day.

## Rules this pass proved or disproved (for the rewrite)

- **Proved: link.exe orders image sections by their characteristics, then by first mention.** CNT_CODE sections go
  after `.text`. The others go after `.data`, in the order the line first names them. `.rsrc` and `.reloc` come last.
  An object of empty contributions, first on the line, fixes the order and creates no section of its own.
- **Proved: code runs from an INITIALIZED_DATA | EXECUTE | READ section after `CONST`**, with base relocations for its
  DIR32 fields, holds jumping into it, and EH (a FuncInfo with try blocks) pointing into it. It moves only `.rsrc` and
  `.reloc`, and SizeOfCode does not count it.
- **Disproved: pass 2's prediction for finding 1.** A changed function's renumbered `$SG` reference did not bind to the
  wrong string by the map's name. Its literal lost its piece and the reference resolved to RVA 0 (`___ImageBase`), which
  the RVA-0 gate catches. Still a rule to have, built.
- **Disproved: rule b's writable case as pass 2 built it.** A 4-byte item never qualified (the extent read from your
  image's next known item), and `plan_layout`'s debt rule took writable items anyway. Rebuilt on the plain object, with
  `plan_layout` leaving changed items the object's.
- **Measured: a size-changed item was lost silently** before rule 3, both larger and smaller (`globals.obj`'s copy with
  your image's bytes).
- **Measured: grow's `.data$G~` key moved `.bss`** (the 57 keys by 16). Retired: new writable data goes to `.fnvd` under
  both placements.
- **A unit can define two statics of one name.** Any per-unit index of symbols needs (name, occurrence).

## What the second change inherits now

The second change (`docs/plan.md`, A3: 2,232 edits in 248 files, 256 units recompiled) inherits `link.py` at 6eaf56f
(8dbedb76), `layout_diff.py` at cb5f297, `gen_code.py` at 87169a9 and `launch_probe.py` at 425e43e. Exactly what
stands:

**Built and measured**

- **The new image sections** (`--appended-section`, `auto` the default): appended code past `.text`'s slack runs from
  `.fnvx`, and new initialised writable data lives in `.fnvd`. Only `.rsrc` and `.reloc` move, by whole pages. The
  order object fixes their place. Measured on 1c (4,467 bytes of code, one 4-byte counter) and B1 (3,214 bytes); booted
  in launches 140, 141, 142, 143, 144, 146, 149 and 150.
- **The plain build is untouched:** 8dcc6278 under `auto`, `always`, `never` and grow.
- **Rule 1**: a changed function's `$SG` literals are bound by their bytes, and a new literal is a new read-only piece.
  Measured on SaveGame (three original literals, one new); launch 141's history-logger records.
- **Rule b on the plain object**, a writable item of the original's size included: measured on `s_iLastState`, with
  launches 141 and 144's dumps.
- **Rule 3**: a larger read-only item is appended, with readers bound to the new place and fill; a smaller one is held
  in place with fill. Measured on `kStr_Speaker` and `kStr_Remapped`, with launches 141 and 144's dumps.
- **Rule a with try blocks**: a FuncInfo, try map and catch funclets follow the copy into `.fnvx`, and the copy ran
  hundreds of times.
- **The hold report** reads the new sections, rule 3's moves and fills, and where the appended code went.
- **The checkpoint** covers the new sections (the flipped-bit proof).
- **The probe's chains** name frames in any executable section, `.fnvx` included (ef8d68f).
- **The probe's `--wer`** (425e43e): an undebugged fault reaches Windows Error Reporting, and the record holds its module
  and offset. Measured on launch 164's fault.

**Built, not measured**

- Rule 3 for a larger **writable** item (into `.fnvd$~`) and a larger **uninitialised** one (into `.bss$G~`), and a
  smaller one of either: 1c changed read-only items only.
- `--appended-section always` on a build whose code fits the slack (linked once on 1b as `p3_1b_always`, `c7e02596...`,
  not booted).
- An exception unwinding through a copy's try blocks in `.fnvx`: the frames were registered, no exception passed.

**Refused, with the numbers**

- Under `never`: appended code past `.text`'s 2,677 bytes, and every new initialised writable item, under either
  placement.
- Read-only appended data past `.rdata`'s 4,020 bytes (1c uses 564) and uninitialised past `.data`'s 1,380 (unused).
- Pass 2's hold refusals: a reference to a changed function's name plus an offset other than 0, and a changed function
  too short for the jmp.

**Not built**

- `.fnvr`, a read-only section after `.fnvd` for read-only data past `.rdata`'s slack (designed in Part A).

**The finding, as a risk.**

- **A known intermittent fault of the game's audio shutdown, not a fault of the build.** It is an access violation in
  `libvorbis.dll`'s `_vds_shared_init` during the exit after a load.
  - So far it measures 3 of 16 loads for 1c and 0 of 13 for the plain relink: it weighs, it does not prove.
  - No code of ours is on the path.
  - A modified build will meet it in its load tests.
- **Every load test of a modified build runs at least twice with `--wer`**, so that a fault leaves its address. A plain
  load now and then grows the baseline column. A fault at another address is a new finding, not this one.

**What a plugin sees, by design**

- Pass 2's list holds.
- A caller-address test now sees the new copies at `.fnvx`'s addresses (past 0x01274000) when the code is past the
  slack.
- A larger changed item's old address reads zeros.
- The section table has one or two more sections, after `CONST`.

**The memory-fault rules**, for every modified build, as this pass applied them:

- its objects are built twice and compared;
- every booted relink is linked twice;
- every copy into the link folder is verified by its link's own hashes;
- a failure counts only when it reproduces, preferably after other work or on another day.

Relaxed on 2026-11-09, the owner's decision: the Windows Memory Diagnostic found hardware errors on 2026-11-05 with
the XMP profile on and none on 2026-11-09 with it off, so the double build and the double link are no longer
required. The plain build's pieces are verified against the image in every link; a changed unit's are not, so a
longer memory test is still worth running. The hash verification of every copy and the reproduction rule stay.

## Files

In the repository:

| commit | file | what |
|---|---|---|
| 3b12485 | `tools/link.py` | `--appended-section`, `.fnvx` and `.fnvd`, the order object, new writable data to `.fnvd` under both placements (grow's `.data$G~` retired), one refusal message under `never` |
| 1fe2244 | `tools/layout_diff.py` | the hold report reads the new sections |
| ae83a3c | `tools/link.py` | rule 1 |
| c5f6a02 | `tools/link.py` | rule b rebuilt on the plain object; `plan_layout` and rule 7 leave changed items the object's |
| 87169a9 | `tools/gen_code.py` | fills by kind (code, read-only, writable, uninitialised) |
| 6eaf56f | `tools/link.py` | rule 3 |
| cb5f297 | `tools/layout_diff.py` | the hold report lists rule 3's items and fills |
| ed31af3 | `patches/a3/0004..0007` | 1c |
| ef8d68f | `tools/launch_probe.py` | the call chain in any executable section, 32 stack dwords |
| 425e43e | `tools/launch_probe.py` | `--wer`: WER sees an undebugged fault, and the record holds events 1000 and 1001 and the placed fault (the crash hunt) |

Plus this document, `docs/link.md` step 15, and `docs/rebuild.md` section 7's paragraph on `--appended-section`.

Outside it (`C:\fnv-pass3\`, nothing of it in a repository):

- My decomp clone `fnv_decomp` (branch `fnv-spellcraft/a3-pass3`) and `clone_269ce01`.
- `obj_1b`, `obj_1b2`, `obj_1c`, `obj_1c2`, `obj_B1`, `obj_B2`.
- The links: `plain0` and `b1b` (the baselines), `plain_auto`, `plain_always`, `plain_never`, `plain_grow`,
  `c1_today_append`, `c1_today_grow`, `t_c1`, `t_c1b`, `c1`, `c1b`, `c1_never`, `c1_grow`, `p3_1b_always`, `split_b1`,
  `split_b1_2`, `split_b2`, `split_b2_2`. Each has its `tools_out\`, `hashes.txt`, `checkpoint.txt` and, where read,
  `layout_diff.txt`.
- `sectexp3` and `sectexp4` (the order experiment), the snapshot roots `snapA` to `snapE2`, and `link_plain` (the plain
  relink copied aside).
- `records\` (every launch's log and json, the installs, the restores, the canonical comparisons), and `scripts\`.
- `hunt_saves\cycle1` and `cycle2`: the crash hunt's fresh saves (274b10f5..., 5cc3163a...).
