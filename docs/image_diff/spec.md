# Static check of the relink against the original: the common spec for eight independent checks

(Manager, 2026-11-04. Committed as `docs/image_diff/spec.md` before the workers start. Every worker reads this first.)

## Why
The owner asked (2026-11-03) for a check of anything the relink lays out shorter than, or different from, the
original, because the relink may have cut important parts. Milestone 2's last four stops were exactly that, each
found by launches and a debugger: a type descriptor split in two (the worldspace `dynamic_cast` returned NULL); a
function-local static declared 0x44 bytes where the original's object takes 0x878 (its job semaphore overwritten, a
cell load hung); a vftable declared as a four-pointer array where the original has 14 slots (slot 4 = 0 was called);
a vftable copy cut at a slot the original's code calls directly (a reference written as vftable + 0x94 landed in the
next island). One whole-image comparison finds every remaining place of these kinds at once.

The owner wants this done by several workers independently (eight: W1 reloc, W2 symbols, W3 ghidra, W4 linkrecords,
W5 bytes, W6 runtime, W7 pe, W8 reach), each by a different method, with the results compiled
and compared: a place that one method flags and another passes is either a bug in a check or a class only one
method can see, and both are worth knowing. So: same universe, same output format, same acceptance tests, different
primary source of truth per worker. Nobody applies a fix; the findings become link rules later.

## The universe
Every item the relink places for an original address (functions, code islands, data items, globals.obj islands,
copies, aliases: `tools/out/link.json` and the map list them), plus every address the original's own relocations
point at. An item's original extent is the gap to the next known original symbol or relocation target.

## Inputs: one snapshot, read-only, the same for all eight
`C:/fnv-toolchain/image_diff/snapshot/` holds: `FalloutNV_relink.exe`, `FalloutNV_relink.map`, `code.obj`, `globals.obj` and `aliases.obj` (copied from
`C:/fnv-toolchain/link/` by the manager), `tools_out/` (link.json, link_globals_map.json, code_islands.json,
rtti_worklist.json), and `SNAPSHOT.txt` (the main checkout's commit, the exe's size, mtime and SHA-256). The original
is `C:/fnv-toolchain/image/FalloutNV_1.4.0.525_plain.exe`. The decomp clone is reached through the junction
(`fnv_decomp/build/units.json` symbols maps, the built objects under the clone); the original's Ghidra export is at
`C:/fnv-toolchain/ghidra` (project `fnv`; see `tools/ghidra/`). Never copy any of the original into the repo.

## Classes
- A  extent or layout: the relink's storage for the item is shorter than the original's item, or laid out
     differently (statics, COMDAT variables, vftables, tables, strings, constants).
- B  content: bytes differ outside address fields (read-only data; numbers where the original has an address or
     the reverse).
- C  identity: an address field points at a different storage than the one the original's target maps to
     (descriptors, vftables, aliases, neighbours).
- D  empty or trapped: a slot the original fills is 0, `_fnv_unreachable`, a trap or missing in the relink
     (vftable slots, RTTI locators at slot -1, IAT entries, initialiser entries).
- E  runtime: the item's value differs between the two programs at the same moment, or the two programs' saves
     differ in structure (W6 only).
- F  reach: the original reaches the item (a call, a slot, a table, a root) and the relink has it pruned, trapped
     or missing (W8 mainly).
- OK the item matches through the translation.

## Output format (exact; the compile step merges on `orig`)
`tools/out/image_diff_<method>.json` (gitignored):
{"method": "<name>", "snapshot": {"commit": "...", "relink_sha256": "...", "image_sha256": "..."},
 "counts": {"A": n, "B": n, "C": n, "D": n, "E": n, "F": n, "OK": n},
 "items": [{"orig": "0x01183fd0", "name": "??_R0?AVTESWorldSpace@@@8", "kind": "descriptor",
            "unit": "fallout/tes/tesworldspace.cpp", "orig_size": 2184, "relink_addr": "0x...", "relink_size": 68,
            "class": "A", "detail": "one sentence, no byte dumps", "severity": "stop|debt|note"}]}
`kind` is one of function, island, vftable, descriptor, rtti, static, data, table, string, iat, inittab, tls.
The keys above are required; extra keys are allowed and the compile step preserves them (for example
`declared_size`, or `relink_storage` with one of relaid, declared, copy for an item the link lays out).
Severity: stop = the game would call or read the wrong thing; debt = known, recorded in docs/link.md The debt;
note = everything else. Addresses as hex strings, sizes in bytes, nothing copied from the original beyond names.

## Acceptance, the same for every method (on the snapshot)
1. The four fixed stops report OK at the right extents: `s_TaskletManager` 0x878 bytes; hkpBvTreeStreamAgent's
   vftable 14 slots; one storage at 0x01183fd0 that every descriptor reference reaches; the vftable slots the
   original's code points at lie inside their vftables, an interior slot being a distinct address of a relocated
   field of the original's code strictly inside a vftable run (one that a locator or a `??_7` name starts and that a
   store of another vftable does not end), with sites counted apart: 16 on the cbecb92 snapshot (`compiled.md`;
   the earlier "244" was link.py's count of its own boundaries).
2. The known remaining debts are flagged, which proves the granularity: the 146 vftables with no RTTI locator at
   slot -1 (D), every `_fnv_unreachable` trap where the original has code (D), the 8 missing imports (D).
3. A calibration that proves the method reads both images right: for a method that can compare code, 0
   differences over all listed functions through the address fields; for the others, the stage 1 gate of its brief.
4. Everything new, classed and counted, with a suggested link rule per class and one worked example per class,
   in `docs/image_diff/<method>.md`.

## Rules for every worker
- Own worktree and branch; first step the junction from CLAUDE.md ("Working in a git worktree"). Files only under
  `tools/image_diff/<method>*.py` and `docs/image_diff/<method>.md`; never edit `tools/link.py`,
  `tools/launch_probe.py`, `docs/link.md`, `docs/plan.md` or another method's files.
- Never run `tools/link.py`. Never run `tools/launch_probe.py`, the game or Steam, except W6 runtime, which alone
  owns the game folder and the probe once the milestone 2b worker is done. Analyse the snapshot only, so that all
  eight compare the same relink.
- Python 3.8, standard library (Ghidra's own scripting where the method is Ghidra). Small tool output.
- CLAUDE.md hard rules. Before each commit `git ls-files | grep -iE '\.(exe|obj|pdb|esm|esp|bsa|fos|png|jpg|bmp|ini)$'`
  prints nothing; stage files by name, never `git add -A` or `commit -a`; one commit per stage.
- Explain design decisions in the docs: the owner is learning engine internals and security engineering here.

## Advisor clause
Advisor = manager session local_f0bf2dbd-97fd-48c2-8deb-d56a4d760012 ("API credits setup"). Message it (SendMessage,
`to` = that id) at each stage gate with the numbers, for any design choice with repo-wide consequences, when the
calibration does not reach its expected value within two attempts, and before declaring done. Keep working on
what does not depend on the answer.

## The compile step (after all eight)
`tools/image_diff/compile.py` merges the eight JSONs on `orig`: a matrix item x method with each method's class,
the agreements, and the disagreements sorted by severity, into `docs/image_diff/compiled.md`. Not a worker's job.
