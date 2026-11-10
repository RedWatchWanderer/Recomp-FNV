# A3, the linker's fourth pass: new read-only and uninitialised data, changes in place, a build at scale (Track A)

The third pass (`docs/a3_linker_pass3.md`) gave a modified build two image sections after `CONST` and the rules for
literals and data items of another size. A3's second change (four bytes appended to `TESObjectREFR`, the manager's
decision) edits hundreds of functions across more than a hundred units, and most of its edits change a size or an
offset: an immediate or a displacement, the instruction itself the same. This pass makes `tools/link.py` ready for it:

- **Part A**: new read-only data past `.rdata`'s slack goes to a third section, `.fnvr`; new uninitialised data past
  `.data`'s slack goes to `.fnvu`, merged at `.fnvd`'s tail.
- **Part B**: a changed function of the original's shape stays at its address (`--in-place auto|never`).
- **The rules the builds asked for**: K1 (rule a learns the recipe's EH tails), the binding rule and its gate, K4 (the
  copies of a listed function), rule 3 on shared `.bss`, K6 (the EH gate), and three refinements found by the builds.
- **Part C**: the synthetic builds 1d (`patches/a3/0008..0011`) and 1e (`0012..0013`).
- **Part D**: the scale build S1, 360 changed functions in 156 objects, linked, proved statically, booted, played,
  saved and loaded.

Everything was measured on the project's own clone (`C:\fnv-pass4\fnv_decomp`, the patch branch plus the patches) and
the user's own image; no byte of the game is in the repository. The runs are launches 177 to 187.

## The commits

| commit | what |
|---|---|
| 22b55ae | `tools/a3_scale_edit.py` + `tools/a3_scale_list.txt`: S1's set |
| c4a884b | `patches/a3/0008..0011`: the synthetic build 1d |
| 98d3216 | K1: rule a learns the recipe's EH tails |
| cb4fffa | the binding rule and its gate |
| 72fecae | K4: the copies of a listed function |
| 67abf79 | `tools/coff_edit.py`: `split_section` splits a section without raw data (rule 3 on shared `.bss`) |
| f11caf6 | K6: the EH gate |
| fe93776 | rule a holds the original EH code by its proved pieces |
| 099a156 | the binding rule keeps a changed piece's own literals |
| 261dba0 | the binding rule trusts only bindings it is sure of; the gate finds every piece |
| 152fa75 | `.fnvr` |
| 405efe8 | `.fnvu` |
| 86e79db | `tools/x86_len.py`: `decode_fields` |
| a215f6b | the in-place rule (`--in-place auto|never`) |
| 6b44272 | the reports (`link.py`, `layout_diff.py`: the in-place proof) |
| 83d62eb | `tools/install_build.py` |
| 3fae231 | `tools/play/a3_pass4_1d.txt` |
| ce071ca | `docs/scout/a3_k6_debt_2026-11-10.md` |
| fe29ebc | `patches/a3/0012..0013`: the static build 1e |
| 24fe743 | the in-place EH branches: measured, or declined |

After every commit that touched `link.py`, the plain objects gave the plain relink's checkpoint under every option
(below, "The plain checkpoint").

## Part A. `.fnvr` and `.fnvu`

### Measured with synthetic objects

Pass 3's base objects B1 and B2 with the real link's options:

| case | what | result |
|---|---|---|
| 1 | the order object names `.tls CONST .fnvx .fnvd .fnvr`, nothing keyed into them | no new section |
| 2 | pieces in `.fnvx`, `.fnvd` and `.fnvr` | `... CONST .fnvx .fnvd .fnvr .rsrc .reloc`; `.fnvr` 0x40000040; its DIR32 fields have base relocations |
| 3 | `.fnvr` alone | `... CONST .fnvr .rsrc .reloc` |
| 5 to 7 | uninitialised contributions keyed `.fnvd$~`, with or without initialised ones | LNK4078, and a second `.fnvd` (0xC0000080) right after `.text`, before `.rdata`: `.rdata` and every later section one page on |
| 8 to 10 | a separate `.fnvb` (0xC0000080) the order object names after `.fnvd` | right after `.text`, before `.rdata`, whatever the order object says |
| 20 to 23 | `/MERGE:.fnvb=.fnvd` | merged (one LNK4254), but `.fnvb` sorts before `.fnvd`'s initialised contributions |
| 20 to 23 again | **`/MERGE:.fnvu=.fnvd`** | merged (one LNK4254); the uninitialised group after `.fnvd`'s initialised data (groups sort by name, `.fnvd` < `.fnvu`); VirtualSize past RawSize, no file bytes; nothing else moves |
| 24, 25 | the uninitialised piece rewritten as zeros of initialised data | works, no warning, but the zeros are in the file and the object's section is rewritten |

**The reading** completes pass 3's rule: link.exe places an image section by the region its characteristics choose
(code, uninitialised data, initialised data), and only then by the line's first mention. A section of uninitialised
data only is laid right after `.text`, so the order object cannot put it after `.fnvd`; it takes a merge into `.fnvd`
under a name that sorts after it.

### The rules

- **`.fnvr`** (INITIALIZED_DATA | READ, 0x40000040), under append. Once every data key is known (`plan_appended_data`,
  after `plan_data_keys`), `--appended-section` decides as it does for code: `auto` keeps all new read-only pieces in
  `.rdata`'s slack (4,020 bytes) while all of them fit and moves all of them when they do not; `always` moves them
  whenever there is one; `never` keeps the slack's refusal. Moving renames every `.idata$~<n>` to `.fnvr$~<n>` (the same
  numbers) and drops the WRITE that `key_flags` gives the import group. Under grow, `.xdata$x~` stays.
- **`.fnvu`**, under both placements, the same choice for every `.bss$G~<n>` (1,380 bytes of slack), renamed
  `.fnvu$~<n>`, with `/MERGE:.fnvu=.fnvd` on the line only when a `.fnvu` key exists. The merge costs one warning,
  `LNK4254: section '.fnvu' (C0000080) merged into '.fnvd' (C0000040) with different attributes`, accepted by that exact
  text and only when the merge is on the line; any other LNK4254 fails the link's gate (`link.json`, `LNK4254`).
- **The order object** names `.fnvr` after `.fnvd` only when a build uses it, so a build without it keeps its order
  object byte for byte (1c's c0146c4a, its checkpoint ff6c5873).
- **EH tables in `.fnvr`.** The handler stub is code (`mov eax, offset FuncInfo; jmp ___CxxFrameHandler3`); the
  runtime reads the FuncInfo, its maps and handler arrays as data, and the system's handler validation looks only at
  the registered handler. Measured at run time (launch 178): 1d's throw and unwind used `__TI1H` at 0x012791fc and the
  two copies' FuncInfos at 0x0127927c and 0x01279238, all in `.fnvr`.
- The hold report, `APPENDED_KEY`, `NEW_SECTIONS` and `appended_layout` learn the two groups (`.fnvu`'s pages counted
  with `.fnvd`'s).

**Measured.** 1d under `always`: 13 read-only pieces (888 bytes, one page) in `.fnvr`; 3 uninitialised pieces (16 bytes)
at `.fnvd`'s tail, VirtualSize 52 over 32 bytes of raw data; one LNK4254, accepted. The section table: `.text .rdata
.data .tls CONST .fnvx .fnvd .fnvr .rsrc .reloc`, `.rsrc` and `.reloc` six pages on. Under `auto` both groups fit their
slack. S1c under `auto`: 127 read-only pieces (7,316 bytes, past the slack) in `.fnvr`.

## Part B. Changed in place, the original's shape

A3's second change moves fields: most of its edits change an immediate (a size) or a displacement (an offset), not the
instruction. Appended and held, each such function would cost a copy in `.fnvx` and a jump at its address; TickPlayer
alone is 23,042 bytes. Kept at its address, nothing moves.

### The shape test

`tools/x86_len.py` gives lengths and branch fields. One additive function, `decode_fields(code, i)`, gives an
instruction's length, its head (prefixes, opcode bytes, ModRM, SIB) and its fields after the head in order (`disp`,
`imm`, `rel`, `moffs`, `far`), each with its offset and size; two instructions with the same head have the same length
and fields. **Its self-check** over every instruction of every listed function of the plain image (both lengths, head
plus the fields' sizes, and each relative branch against `decode_one`): 68,657 functions, 3,476,767 instructions,
2,534,477 fields, 0 disagreements; 835 decodes stopped at a jump table, 1 at an instruction `decode_one` does not know.

A changed function has the original's shape (`shape_test`) when its piece has the recipe's size, the original's bytes
and the new bytes decode to the same instruction boundaries with the same heads, and every byte that differs (relocated
fields of either side set aside) lies in a field. A jump table in the code stops the decode at the first relocated
dword on an instruction boundary (as `gen_code`'s decode stops), and the rest must be the original's bytes but for
relocated fields.

### The rule

Such a function is still placed not verified (its relocations bind by the binding rule and rule 1, so an edit of a
relocation's target keeps working) and keyed `.text$<address>` with the plain alignment: no copy, no hold, no rename.
`--in-place auto|never`, `auto` the default.

**Its EH**, branch by branch (the manager's G2 answer (a): no branch no build measured):

| the function's EH | what the rule does | measured by |
|---|---|---|
| none of its own | nothing | 1d's 0x008c5610 |
| its own, every piece verified at its address | the pieces stay, verified | 1d's 0x0094fd30 (7 pieces), TickPlayer (18 pieces) |
| its own, a code piece of the original's shape (a funclet's immediate or displacement) | that piece placed at its address by the shape test, its code owning the address | 1e's 0x00b60640 |
| the original's folded EH (a shared stub), its edited EH the original's (`prove_eh` on the edited object, as K6 proves the plain one) | the push binds as its plain site; its own EH sections die as in the plain build | 1e's 0x00978ae0 |
| the folded EH, its edited EH not the original's | **declined**: placed as any changed function (appended, held, its EH by rule a) | (the decline is the measured path) |
| a table not verified but of its plain piece's size | **declined** | |
| a piece neither verified nor of the original's shape | **declined** | |

Before 24fe743 the folded branch kept the original's folded EH without comparing the edited one: an edit that moved a
member a funclet destroys would have kept the original's funclet. A declined function is named in `link.json`
(`placement["in place declined (Part B)"]`).

### The static proof

The hold report (`tools/layout_diff.py`) has a third kind of changed extent, "changed in place, the original's shape",
with its proof (`in_place_proof`): the image's and the relink's bytes at the function's address decode to the same
boundaries and heads, and every byte that differs lies in a displacement, immediate or branch field or in a relocated
dword of either image.

**Measured**: 1d's three, **3 proved** (0x008c5610 640 bytes, 1 immediate byte; 0x0094fd30 730 bytes, 4; TickPlayer
23,042 bytes, a jump table at +22,976, 1). 1d appends 12 code pieces (12,467 bytes) and 13 read-only (888 bytes); with
`--in-place never`, 17 (37,171 bytes) and 15 (1,116 bytes). 1e: those three and its two, **5 proved**. At run time (launch 178) every message of
1d's edited pushes came from its original return address with the edited type, and TickPlayer's interior 0x0093e878 ran
every frame.

## The rules the builds asked for

Each was measured before it was built (G1, on S1 before any rule) or found by a build of this pass.

- **K1, rule a learns the recipe's EH tails** (98d3216). A changed function's EH code that the recipe lists as an EH
  tail (`eh_tails`), not as an inventory EH item, was neither moved nor held: `gen_code.py` crashed (`KeyError`, S1's
  0x00ef16b0; 1d's 0x00f0b1c0, the hacking screen's tail). Rule a now finds the stub among the function's own tails.
- **The binding rule and its gate** (cb4fffa). A verified piece of the plain build ends with every relocated field the
  image's, whatever the decomp's name there stands for; a changed piece is not verified and bound by name, so where the
  name is the decomp's stand-in its copy reached another entity. Measured on S1 with the rule off: the link failed on
  29 unresolved names, and the plan held 174 references that would rebind (118 `__real@` constants, 53 code targets, 2
  atexit pieces, 1 RTTI descriptor: a catch's `std::exception` named in a unit's namespace, which the runtime's name
  comparison would no longer match). **The rule**: a changed piece (a changed function, its funclets and handler stub,
  its EH tables) binds a reference as its plain piece binds it in the image, wherever the plain object's same piece has
  a reference to the same name with the same addend (`plain_sites`, from the plain function at its original address
  through its own EH, each piece checked byte for byte); a reference the plain piece lacks binds by name. Not where the
  target is the piece's own code or tables, a data item the build changed (rules b and 3), another changed function, or
  a `$SG` literal (rule 1); by name, reported, where one name and addend reach two targets. **The gate**
  (`check_binding_drift`, append only): after the link, every reference the rule recorded must reach in the relink the
  target its plain site reaches in the image; anything else is binding drift, a refusal as the RVA-0 gate is.
- **K4, the copies of a listed function** (72fecae). The image has one function per address, owned by the unit that
  lists it. A copy changed while its owner is not (its edit would be dropped by `plan_duplicates` without a word), or
  changed otherwise than its owner, is refused, naming both units; a copy of another compile (compiler or `/O` flags)
  is a row, not compared; an owner changed while copies stay the original's is a row. Measured on S1: exactly the two
  non-owner edits refused (0x0087d4a0 in `tesdatahandler.obj`, 0x0055d520 in `tesconditionfunctions.obj`); on S1c, 965
  listed functions with copies, 15 copies changed as their owner, 18 of another compile, 6 owners with 7 copies left as
  the original's.
- **Rule 3 on shared `.bss`** (67abf79): `coff_edit.split_section` splits a section without raw data, so a changed
  uninitialised item that shares its object's `.bss` with others becomes a piece of its own (1d's roulette items).
- **K6, the EH gate** (f11caf6). A changed function's EH is used (moved by rule a, kept in place, or shared through a
  folded stub) only where the plain build proves the object's EH for it the original's (`prove_eh`: from the plain
  function, verified at its original address, each relocation into its own EH sections at a site the image relocates
  gives the piece's original address; the piece must be the original's bytes there outside its relocated fields).
  Otherwise the function is refused, naming the piece: the source's EH is not the original's, fix the source first.
  Measured on S1: a decomp funclet calls a one-argument stand-in delete where the original's pushes the allocation's
  size (0x14) and calls 0x00aa1460; moved with its function, the copy would have run the wrong funclet. **The tree's
  K6 debt: 510 of 6,404** listed functions with EH of their own (769 pieces: 762 differ outside their relocated fields,
  7 reached from nothing); the pre-flight scan's 29 functions with copied EH tails are all among them; the list is
  `docs/scout/a3_k6_debt_2026-11-10.md`. On S1b the gate refused 13 functions (S1c drops them); it refuses none of 1c,
  change 1, 1d, 1e or S1c.
- **Rule a holds the original EH code by its proved pieces** (fe93776, found by S1c). The recipe's EH tail of 0x005d8bf0
  (0x00ef98d0, 83 bytes) covers the next function's funclets (0x00ef9900); 62 recipe tails overlap the next tail. Held
  whole, it pushed 27,088 code keys by 0x30. Rule a now holds a changed function's original EH code by the extents of
  its plain object's EH code pieces at their proved addresses.
- **The binding rule keeps a changed piece's own literals** (099a156, found by the full 1d). RouletteMenu::Update's
  seven float and double constants, bound by name, had no place: their pieces stayed in plain `.rdata` before every key
  and moved all of `.rdata` by 0x30 (the alignment gate: 554 of 16,228 data keys at their address). A changed piece's
  own pooled literal (`__real@`, `__xmm@`, `??_C@`) now stays at its plain site's address when the bytes there are the
  literal's.
- **"Bound already" only when sure; the gate finds every piece** (261dba0, found by S1c). The rule counted a reference
  bound when the units' maps gave its name the plain site's target. MapMenu's changed 0x00796fd0 calls `_sprintf_s`,
  which the maps give the game's wrapper at 0x00406d00 (compiled into `effectitemlist.obj` under nine names); the link
  bound it to the runtime's (`libcmt` `sprintf.obj`, pulled in and appended to `.fnvx`), and **the gate refused the
  build**: expected 0x00406d00, found 0x012ac9f0. That refusal is the gate's measured positive. Now only a definition
  of the object placed at the target, or a name `link.py` generates there, counts as bound; anything else is rebound to
  the owner's name there. The gate also found one reference it could not place: a catch entry's type descriptor
  (`??_R0?AVexception@std@fnv_00b071f0@@@8`) in an EH table whose labels (`__catchsym$`, `__tryblocktable$`) the map
  never names; it now finds such a section through a pointer to it from a piece the map names, checked by the section's
  bytes there.
- **K5** (code a changed function's EH or atexit reaches that the plain build placed by following the original's
  pointers): 26 sections, 843 bytes, appended, before the binding rule; **0 after it** in S1c (the binding rule binds
  them as the plain site). 1d's one unkeyed piece is its new function `_fnvA3Change1dMaybeThrow` (48 bytes, in `.fnvx`).

**The binding rule's counts.** By the gate, every reference the rule binds as the plain site is checked after the link:

| | S1c (360 changed) | 1d | 1c | change 1 |
|---|---:|---:|---:|---:|
| as the plain site, bound already | 2,047 | 306 | 23 | 6 |
| as the plain site, rebound where the units' maps gave the name that address | 7,584 | 1,401 | 99 | 24 |
| as the plain site, rebound where they did not | 46 | 0 | 0 | 0 |
| as the plain site, a literal of its own kept at its address | 397 | 114 | 12 | 12 |
| by name (the plain piece has no such reference) | 388 | 24 | 11 | 2 |
| a `$SG` literal (rule 1, by its bytes) | 66 | 22 | 4 | 0 |
| own piece | 1,087 | 99 | 18 | 0 |
| a changed data item (rules b and 3) | 0 | 11 | 0 | 0 |
| a changed function (its name at its address) | 149 | 2 | 1 | 0 |
| **the gate: checked / drift / not found** | **10,074 / 0 / 0** | **1,821 / 0 / 0** | **134 / 0 / 0** | **42 / 0 / 0** |

S1c's 388 by name are the 360 hit-map stores (one per changed function) and 28 references to `__tls_array` in 24
functions that read a thread-local: an absolute symbol (0x2C, the TLS array's offset in the thread block), which has no
base relocation in the image, so the plain piece's walk (relocated sites only) never lists it; by name it binds to the
same value.

## Part C. The synthetic builds 1d and 1e

### 1d (`patches/a3/0008..0011`, on 1c; tree 41d4a518)

| patch | case | where | the edit |
|---|---|---|---|
| 0008 | (a) a throw and catch in a copy | SaveGame 0x00847850 (`bgssaveloadgame.cpp`) | `try { throw 1; } catch (...) { ++g_fnvA3Change1dCaught; }` at its start; the counter a new `extern "C"` selectany int = 0x00200000 (`.fnvd`); the throw brings `_TI1H` and the int's catchable type |
| 0009 | (b) an unwind through a copy with unwind states only | SaveCompiledFileList 0x00847590 | a new function `fnvA3Change1dMaybeThrow()` throws an int when armed, called right after the `BGSSaveGameBuffer` is constructed; SaveGame arms it (a zero-initialised flag: new uninitialised data), calls SaveCompiledFileList in a try block and counts the catch (`g_fnvA3Change1dUnwound` = 0x00300000) |
| 0010 | (c) rule 3, other kinds | `roulettemenu.cpp`, `hackingmenu.cpp` | `s_iLastState` 4 -> 8 bytes (writable), `s_fSpinTime` 4 -> 8 (uninitialised), the hacking screen's function static `s_iTypeTime` 4 -> 2 |
| 0011 | (d) the original's shape | `actor_magic.cpp`, `playercharacter.cpp`, `blk_00920000_od.cpp` | 0x008c5610 (a Hardcore need's stage callback, no EH): its first message's type 0 -> 1; 0x0094fd30 (the karma change, EH): its four messages' type 0 -> 1; TickPlayer 0x0093e860 (23,042 bytes, EH, a vftable slot): its first message's type 0 -> 1 |

`s_iTypeTime`'s decorated name carries its type (`@4HA` -> `@4FA`), so the plain piece has no such reference: the copy
binds it by name and it is a new 2-byte piece, rule 3 never seeing it (no map name). Its original 4 bytes stay,
unreferenced. A type change of a function static is a by-name case, not rule 3's.

**Linked** (`link.py` at 6b44272, objects `obj_1d`): defaults **aa100f5e**135e68a9 / a81f2dd8, 529 s; `--appended-section
always` (the one booted) **da7befab**0a760ef6 / 298f32d5, 523 s; `--in-place never` c6a98a74 / 9240431f, 541 s. Every
gate passed. The hold report (both): code keys 75,867 of 75,867 at their address (75,866 with their bytes raw: the
other, 0x0083fef0, points to 1c's `_kStr_Speaker`, which rule 3 moved); data keys 16,224 of 16,224; listed functions
68,651 at their address and 6 changed, each held by a jmp reaching its copy, INT3 after it whole; 14 EH fills; the
changed items' original extents held (an uninitialised one now reads "fill (uninitialised: no file bytes, its key at its
address with its size)"); the entry point 0x00ecc4db and the bytes at 0x00ecc46b the original's. The 6 copies' base
relocations are site for site their objects' DIR32 fields (263); none past a hold's jmp or in an EH fill; the image's
201,052 other `.text` sites kept.

### 1e (`patches/a3/0012..0013`, on 1d; tree 7ee7853a): a static build

For the two in-place EH branches no build had reached; linked and proved, not booted.

- **0012, the folded EH**: FUN_00978ae0 (117 bytes, `blk_00960000_od.cpp`) calls `FUN_006b3eb0(0, 1)` instead of
  `(0, 0)`: its first push `6A 00` becomes `6A 01`. It pushes the handler stub 0x00f1a588, which three functions share.
- **0013, an EH code piece of the original's shape**: FUN_00b60640's padding before its `BSStream` member grows from
  0x2c to 0x30 bytes (`queuedfiles_o2_variant.cpp`, a class of that unit alone): the constructor's `lea edi,[esi+0x30]`
  and its own unwind funclet's `add ecx,0x30` both become 0x34; its stub is its own.

**Its first link found a defect.** 0x00b60640's funclet, placed by the shape test (not verified), was a "live" piece
with no place for `split_plan`, which took verified places only: it was appended to `.fnvx`, the handler stub after it
was keyed 11 bytes early, and 24,065 code keys moved by 0x10. **The binding gate refused that build**: an atexit piece
1d's roulette copy reaches was expected at 0x00fd80d0 and found at 0x00fd80c0. Such a piece is now recorded and
`split_plan` takes its place (24fe743): the section is keyed whole at its base, as the plain build keys it.

**Linked** (objects `obj_1d` with the two units rebuilt, the defaults): **eed9e811**c3b73f75 / 56eadcde, 542 s, every
gate passed; the binding gate 1,839 references, 0 drift, 0 not found; K6 refuses none; nothing declined. The hold
report: code keys **75,865 of 75,865** at their address (75,863 with their bytes raw: 0x0083fef0, as in 1d, and the EH
key 0x00f27ad0, whose funclet at 0x00f27ad8 reads `8b4df0 83c134 e9...` where the image has `83c130`: the edit, at
its address); data keys 16,224 of 16,224; the 6 holds of 1d, each jmp reaching its copy; **5 functions in place, 5
proved**: 0x00b60640 (146 bytes, 1 displacement byte; its EH 4 pieces verified and the funclet of the original's
shape), 0x00978ae0 (117 bytes, 1 immediate byte; on the folded EH at 0x00f1a588, its edited EH the original's, 4
pieces) and 1d's three. Base relocations site for site (263 fields in the 6 copies), none stale, the image's 201,045
other `.text` sites kept.

## Part D. The scale build S1

### The set (`tools/a3_scale_edit.py`, `tools/a3_scale_list.txt`)

From the units whose source is one of the pre-flight scan's 248 files: 377 functions in 162 units, each with one store
into a hit map (`g_fnvScaleHits[16 + n] = 1` after its body's `{`; the map defined once in `middlehighprocess.cpp`,
400 bytes, a marker in its first 16):

| taken for | count | of them in S1c |
|---|---:|---:|
| EH with try blocks | 8 | 8 |
| EH, unwind states only | 45 | 39 |
| folded EH | 40 | 38 |
| shorter than the jmp (1 to 4 bytes) | 10 | 10 |
| switch tables | 25 | 25 |
| virtual (a vftable slot) | 60 | 59 |
| address held in other data | 25 | 25 |
| inline copies, the owner changes | 10 | 9 |
| inline copies, the tag in a shared header | 2 | 2 |
| a non-owner copy only (K4 refuses it) | 2 | 0 |
| the rest | 150 | 145 |

No function is below the hold's limit: the smallest room in the recipe is 14 bytes. **S1b** drops the two non-owner
edits (K4); **S1c** drops the 13 functions K6 refuses (`C:\fnv-pass4\records\s1c_drop.txt`): 362 chosen, **360
changed** in 156 objects (two tags stand above a function that is not the listed one's own definition: 0x004459e0, a
compiler-made deleting destructor, and 0x0073b730, an inline stand-in).

### Linked and proved (S1c, `link.py` at 6b44272, the defaults)

Exit 0, 540 s; whole image **5e41403b**e008aa58, five fields **a6e35417**7566135e. Appended code 487 pieces, 231,913
bytes, in `.fnvx`; read-only data 127 pieces, 7,316 bytes, in `.fnvr` (under `auto`: past `.rdata`'s slack); no
uninitialised data. K4: 0 refused; K6: 0 refused; K5: 0.

- **The hold report** (66 s): code keys **75,444 of 75,444** at their address with their bytes; data keys 16,155 of
  16,155 (16,098 with their bytes, 57 `.bss`); listed functions 68,297 at their address and 360 changed; every data
  symbol at its address (`.data` 28,220, `.rdata` 28,543, `.tls` 28, `CONST` 2); **360 holds, each jmp reaching its
  copy, INT3 after it whole; 154 EH fills**; the section table `.text .rdata .data .tls CONST .fnvx(231,908)
  .fnvd(400) .fnvr(7,316) .rsrc .reloc`; only `.rsrc` and `.reloc` moved, 60 pages each; the entry point and the bytes
  at 0x00ecc46b the original's.
- **Every copy binds as the plain function, but for the edit** (9 s): all **360 of 360**, 10,296 references in order
  (537 into the function's own pieces, by label; 9,759 by the address they reach, read in each link's bytes), the hit
  map's store set aside. Pass 3's `copy_targets.py` compared names; the binding rule names a target by its owner's name,
  so this pass compares addresses (the name version shows 164 "differences", every one another name of the same address).
- **Base relocations** (5 s): the 360 copies' relocations site for site their objects' DIR32 fields (3,772;
  `__tls_array` is absolute and has none, as in the original); none past a hold's jmp or in an EH fill; the image's
  198,236 other `.text` sites all kept, 0 lost.
- **The gate's positive side**: 10,074 references of the 360 copies and their EH checked against the image, 0 drift.

### Run (launches 182 to 186)

It boots; it plays (the radiation step and a save) under the debugger with the hit map dumped at each record and at
the exit; it saves; two undebugged loads with `--wer` exit with code 0. **360 copies proved statically; 143 of them ran
in this play, 217 were not reached by it**:

| taken for | ran by the first record (129.94 s) | ran by the exit (211.20 s) | in S1c |
|---|---:|---:|---:|
| EH with try blocks | 6 | 6 | 8 |
| EH, unwind states only | 14 | 15 | 39 |
| folded EH | 12 | 18 | 38 |
| shorter than the jmp | 2 | 3 | 10 |
| switch tables | 12 | 13 | 25 |
| virtual | 19 | 22 | 59 |
| address held in other data | 5 | 5 | 25 |
| inline copies, the owner changes | 4 | 6 | 9 |
| inline copies, a shared header | 2 | 2 | 2 |
| the rest | 47 | 53 | 145 |
| **all** | **123** | **143** | **360** |

By every category they have, at the exit: virtual 38, folded EH 19, unwind 19, switch 19, copies 7, address in data 7,
try 6, shorter 3, header 2. No byte was set for an entry that is no chosen copy (the K6 drops, the non-owner edits, the
script's two), none past the last entry.

## The plain checkpoint under every option

The plain objects (`C:/fnv-toolchain/obj`) give **8dcc6278** (five fields **23c1fa3b**) after every commit, each link
from a snapshot of that commit's `link.py`:

| `link.py` at | defaults | `--placement grow` | `--appended-section always` | `--appended-section never` | `--in-place never` |
|---|---|---|---|---|---|
| 98d3216, cb4fffa, 72fecae, 67abf79 | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | |
| f11caf6 K6 | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | |
| fe93776 K1's extents | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | |
| 099a156 literals | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | |
| 261dba0 bound only when sure | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | |
| 152fa75 `.fnvr` | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | |
| 405efe8 `.fnvu` (and 86e79db's `x86_len.py`) | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | |
| a215f6b in place | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 |
| 6b44272 reports | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 |
| 24fe743 in-place EH (with 1e: eed9e811) | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 | 8dcc6278 |

And the modified builds on the last `link.py`: 1c **ff6c5873** (the defaults), change 1 under `always` **b9d0a96f**,
1d aa100f5e / da7befab, S1c 5e41403b.

## Launches 177 to 187

Every launch through `tools/launch_probe.py`, launched directly from the worktree after a read-only conditions check
(Steam running, no game, launcher, WerFault or link process, no `prefs_backup\pending.json`). Each build went into the
link folder with `tools/install_build.py` (its three files verified against the link's hashes, both checkpoints read
back) and its `tools_out` JSONs into the worktree's `tools\out`; after each block the plain relink came back from a
verified copy (21bb127e / 673f3c59 / cfd4a02e, 8dcc6278). Your files were as they were after every run; no WER event,
no fault.

| launch | link | outcome | cause | fix |
|---|---|---|---|---|
| 177 | 1d under `--appended-section always` (da7befab), `--no-debugger --windowed --seconds 120 --shot 90` | the main menu at 90 s; alive at the limit, its window in front; 0 exceptions; your files as they were | | the boot |
| 178 | same, `--windowed --seconds 330 --play tools/play/a3_pass4_1d.txt --attach 120 --trace 0x007052f0 --trace 0x0093e878 --trace '__unwindfunclet$?SaveCompiledFileList@FUN_00847590_shell@@QAEXPAX@Z$0' --hits 32` and dumps of the counters and items | played and saved `fnva3d1` (1,555,966 bytes, a3c3a7df...); the game's own exit reached `___crtExitProcess` at 245.17 s; 43 records; two first-chance C++ throws of an int at 237.33 s | | (d): 0x008c5610 fires in a game without Hardcore, its first message's type 1 from 0x008c578f, its second and its sibling 0x008c5890's 0; the karma message type 1 from 0x0094ff14; TickPlayer's interior hit every frame. (a) the catch counter 0x00200000 -> 0x00200001. (b) the copy's unwind funclet ran from the runtime's unwinder, the unwind counter 0x00300000 -> 0x00300001, the tables in `.fnvr`. (c) `s_iLastState` 05 00 00 00 1d 00 00 00 |
| 179 | same, `--no-debugger --windowed --seconds 330 --play tools/play/load_save.txt --place-save` 178's save `--wer` | loaded; **exit code 0**, 1.09 s after the `qqq` Enter; no WER event | | 1d's load, 1 of 2 |
| 180 | same | loaded; **exit code 0**, 1.01 s; no WER event | | 1d's load, 2 of 2 |
| 181 | change 1 under `always` (b9d0a96f), 177's command | the main menu at 90 s; alive at the limit; 0 exceptions | | (e): `always` on a build that fits |
| 182 | S1c (5e41403b), 177's command | the main menu at 90 s; alive at the limit; 0 exceptions | | S1's boot |
| 183 | same, `--windowed --seconds 330 --play tools/play/a3_radiation.txt --attach 120 --trace 0x007052f0 --hits 32 --dump _g_fnvScaleHits:400` | **the play stopped at 155.55 s**: the probe's foreground guard ("the game lost the front while a key was held", line 76); the game alive, no fault, no key sent elsewhere | another window took the front (an AnyDesk process started on the machine 31 s before) | retried as 184; not counted against the build |
| 184 | same | played and saved `fnva3c1` (1,558,166 bytes, 119c3056...); the game's own exit at 211.20 s | | the hit map: 143 of the 360 copies ran |
| 185 | same, 179's command with 184's save | loaded; **exit code 0**, 1.10 s; no WER event | | S1c's load, 1 of 2 |
| 186 | same | loaded; **exit code 0**, 1.08 s; no WER event | | S1c's load, 2 of 2 |
| 187 | the plain relink (21bb127e), 179's command with 184's save | loaded; **exit code 0**, 1.01 s; no WER event | | the baseline |

**The finding's terms** (`docs/a3_linker_pass3.md`, "Finding": the exit after a load may fault in the game's own
`libvorbis.dll`): undebugged loads that faulted at exit, **1d 0 of 2, S1c 0 of 2, the plain relink 0 of 14** (187 one
more clean exit). Clean exits took 1.01 to 1.10 s from the Enter.

## What the second change inherits

**It can rely on**, each measured by the build named:

- append and hold, with `.fnvx`, `.fnvd`, `.fnvr` and `.fnvu`: every original piece at its address with its bytes,
  only `.rsrc` and `.reloc` moving by whole pages (1c, 1d, S1c: hold reports; 1d and S1c booted, played, saved, loaded);
- changes in place of the original's shape, with no EH, EH verified in place, a funclet of the original's shape, or the
  original's folded EH unchanged (1d, 1e: the static proof; 1d at run time);
- the binding rule and its gate (S1c: 10,074 references, 0 drift; the gate's positive: `_sprintf_s`, refused);
- K1, K4, K6, rule 3 on shared `.bss`, rule a by proved extents, literals kept (1d, S1c);
- EH at run time: a throw and catch in a copy, an unwind through a copy, folded and own EH of 18 and 15 copies run
  in S1c's play, 6 of 8 try-block copies run.

**It must do first**: fix the sources of the **9 K6 functions it edits by function** (0x0080feb0, 0x00812220,
0x00813f30, 0x008c4e10, 0x0095f930, 0x009614b0, 0x00962de0, 0x009ae280, 0x00bb3f10) or K6 refuses the build; the 112
it touches by file are refused only if its edit changes them (`docs/scout/a3_k6_debt_2026-11-10.md`). A type change of
a function static binds by name and makes a new piece (1d's `s_iTypeTime`), which is right only if no other code reads
the old one.

**Unmeasured after this pass**:

- in place with an EH table not verified but of its plain piece's size, in place with a piece of another shape, and
  on the folded EH with an edited EH that is not the original's: declined (appended instead). The path they take is
  the ordinary one, measured by S1c; the decline itself (the function taken out of the in-place set) no build has hit
  yet;
- `.fnvu` and the in-place rule under `--placement grow` (every build here was append);
- the 217 S1c copies the play did not reach (statically proved, not run), among them 2 try-block copies;
- the exit fault of the finding: its cause is still open; the counts above are its only new evidence.

## Files

- `tools/link.py` (the rules above), `tools/layout_diff.py` (the reports, the in-place proof), `tools/x86_len.py`
  (`decode_fields`), `tools/coff_edit.py` (a split without raw data), `tools/install_build.py`, `tools/a3_scale_edit.py`
  and `tools/a3_scale_list.txt`, `tools/play/a3_pass4_1d.txt`, `patches/a3/0008..0013`,
  `docs/scout/a3_k6_debt_2026-11-10.md`.
- Outside the repository (the worker's): `C:\fnv-pass4\` (the clone, the S1 tree, the object sets, the links under
  `q\`, the scripts, the records of every measurement and launch).
