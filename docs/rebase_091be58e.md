# Rebase onto upstream `091be58e` (2026-12-20)

Track A's relink was built on `momusdigital/fnv_decomp` at `87eb937` (2026-11-02). By 2026-12-10 upstream `main` was 53
commits further on, at `091be58e`: one shared class definition per class (2,009 headers in `include/`), about 23,000
functions named (PR #32, part of them from the Xbox 360 development build's symbols), symbols instead of fixed image
addresses with one owner per global (#33), corrected literal values (#35), the Xbox PDB comments (`// pdb:` lines), a
CC0 licence for the contributors' own work, and clang header work. This page records how the relink was brought onto
that tree and what it took. The result: **the relink from `091be58e` is byte-identical again**, whole-image checkpoint
`8dcc62789d44e1014036fbd1f08278e1e8977df0a395fd89c87c606512c29490`, equal to the plain image and to milestone 3's
value.

## Where the work is

| What | Where |
|---|---|
| the decomp branch | `fnv-spellcraft/rebase-091be58e` in the `fnv_decomp` clone: upstream `091be58e` + `83962616` (patch 0001, ported) |
| this project's branch | `claude/rebase-upstream-091be58e`: `tools/link.py`, `tools/port_import_names.py`, `patches/0001-...`, these docs |
| the toolchain root of the rebase | `E:\fnv-rebase\toolchain` (C: had 1.8 GB free): objects, link folder, results; the compilers and the plain image through junctions to `C:\fnv-toolchain` |
| the old base | untouched: `fnv-spellcraft/a2.1-import-names` at `269ce01` on top of `87eb937`, its objects in `C:\fnv-toolchain\obj` |

## The steps and what each gave

1. **Upstream as it is.** `build_and_match.py` on unmodified `091be58e`, Python 3.10 (upstream needs it now; the
   project's machine has it at `E:\Python310`, its default `python` is 3.8.2): 2,989 units ok, functions 68,667 of
   68,667, bytes 11,458,254 of 11,458,254, EH tails 1,954 of 1,954 (418 through 686 names bound, 0 conflicting).
2. **Patch 0001, still needed.** Upstream had fixed none of the 15 bindings that call an import under another API's
   name (the IAT slots `0x00fdf454` `GetModuleHandleA` for `CoInitialize`, `0x00fdf0e0` `CoCreateGuid` for
   `GetSystemTime`, and the others: `patches/0001`). The code around each had changed, so `git am` failed on 14 of 15
   files. `tools/port_import_names.py` re-applies it: every edit names its exact text and how often it must occur,
   and nothing is written unless all do; a source compiled as two units (`startmenu.cpp`) is renamed in each unit whose
   map holds the key. The 15 compiled units still match one by one. Upstream's Xbox PDB comment on `0x00c42f00`
   (`BSTaskThread::~BSTaskThread`) agrees with the patch's reading there: the destructor closes thread handles
   (`CloseHandle`, not `DeleteObject`).
3. **Objects and inventories** (`build_objs.py`, `out_of_scope.py`, `eh_check.py`, `out_of_scope.py`,
   `undefined_symbols.py`; Ghidra's function list depends on the image only and was reused). New checkpoints:
   `out_of_scope.json` `78472b1c...`, `eh_check.json` `3f3d30c7...`. Against the old tree: import mismatches 0 and 0,
   duplicate strong definitions 5,128 to 553 (#33), misbound names 26 to 85, function names bound to more than one
   address 335 to 1,008.
4. **Eight links.** Six assumptions of `link.py` no longer held. Each failure, its cause and the rule now in `link.py`:

| Link | What failed | Cause in the new tree | Rule |
|---|---|---|---|
| 1 | `__c_exit` defined twice (LNK2005), `_doexit` unresolved | #32 named `0x00eccf00`'s copy `_c_exit`, the runtime's own name; libcmt's reference to that name made the unit's copy a kept-set root next to `crt0dat.obj`'s | a library twin's copy is no root (`plan_kept_set`) |
| 1-3 | `??3NavMesh@@SAXPAXI@Z`, `??1hkpGunProjectile@@UAE@XZ` unresolved (LNK2019) | the adjustor thunks jump through `??_E...`, a weak external whose default is the object's own `??_G`; the units' maps now place `??_E...`, so the reference was "bound by alias", and no `/ALTERNATENAME` reaches a weak external | a weak external is bound to the owner of its address (`plan_bindings`; 2,965 references) |
| 1 | six function-local statics unresolved, from `FalloutNV_relink.exp` (LNK2001) | some functions are `__declspec(dllexport) inline` so that the compiler emits them (18 `/EXPORT` options in 11 objects); exported inline functions export their statics (`,DATA`), which the link moves to `globals.obj` | the edited objects blank every `/EXPORT` option (the original has no export table) |
| 3 | `.text` 0x20 short, everything after `0x00431b10` 16 bytes early (13.3 MB differ) | #32 swapped the names of the identical `0x00431a70` and `0x00431b10`: the original's `ExtraGlobal` vftable slot holds `0x00431a70`, upstream lists `ExtraGlobal::Compare` at `0x00431b10`. Following the vftable placed that section at `0x00431a70` first (the work list pops data before listed functions), and its own place was skipped as seen | a pointer of the original that leads to a listed function at another address is not followed (`place_sections`; 72 pointers) |
| 4 | `.rdata` 0x50 long, all of it after the CRT tables moved (1.46 MB differ) | `0x00603370` reads `0x0104a600` as `&DAT_0104a600`; only the unit's unlisted `TESNPC::InitItem` names the literal itself. On `87eb937` that copy was the original's bytes (611 bytes, 0 differences) and placed the literal through its own site; upstream changed it (595 bytes, 180 differences), which its check does not see, as it compares listed functions only | `bind_literal_by_map`: a verified site's name that the unit's map places on one of the object's literals, where nothing else owns the address, binds to that literal by name (1,763 sites) |
| 5, 6 | 1,817 pointers held the image base; a runtime member kept no named section | the first form of that rule bound by symbol, and also where the runtime or another object owns the address | by name, and only where nothing else owns it |
| 8 | equal | | |

The report's WinMain fallback also knows upstream's name (`?WinMain_0086a850@@YGHIIII@Z`); every other step finds
WinMain by its address.

## The result

Link 8: 0 unresolved, 0 duplicate definitions, the four LNK4078 warnings, every section at the original's size.
`layout_diff.py --checkpoint` gives `8dcc6278...` for the relink and for the plain image. Against milestone 3's relink
from the old tree, the new one differs in 6 runs, 115 bytes: the link's own fields (time stamps, checksum, the PDB
GUID), `.reloc`'s size estimate and the Rich header of the DOS stub (it counts objects and compilers: 2,989 objects now),
all among the masked differences; so the five-field checkpoint, which hashes the relink alone, is new
(`f290c757...`). New `code_islands.json`: `003f4344...`.

**The old tree, as a regression check.** The same `link.py` on the old base (`87eb937` + `269ce01`, the objects in
`C:\fnv-toolchain\obj`, the old inventories, a worktree of its own with its out-dir on E:) gives `8dcc6278...` too, and
`code_islands.json` `75e3d977...`, milestone 3's, byte for byte. The new rules act there as well (35 pointers not
followed, 2,485 weak externals bound to the owner, 1,799 literal sites bound by the map) and change no byte: on the old
names each led to the target the old rules reached.

**Not yet done on the rebased tree:** a launch (the relink is the original's bytes but for the masked fields, so it
should boot as milestone 3's did, but nothing has run it), a kit trial from a fresh clone, and the A3 patches
(`patches/a3`), which are still against `87eb937`.

## What upstream could take

Four findings change no byte of the matched code and are upstream's kind of pull request: the 12 import names
(`patches/0001`), the swapped names at `0x00431a70` / `0x00431b10` (and the other 71 pointers the new rule counts,
not yet listed one by one), `TESNPC::InitItem`, an unlisted copy of `0x00603370` that no longer matches, and the
`dllexport inline` statics. Upstream's check cannot see any of them, since it compares listed functions with relocated
fields masked: a link can.
