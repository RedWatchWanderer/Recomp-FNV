# The compile step: the eight static checks side by side

(The compile step of `docs/image_diff/spec.md`, 2026-11-04. Snapshot `cbecb92`: relink SHA-256 `b25039b4…f339`, original
`826949ea…e672`, the same for all eight. Tool: `tools/image_diff/compile.py`, Python 3.8, standard library only.)

```
python tools/image_diff/compile.py extract   # once, about 2 minutes: what three tools count but do not write
python tools/image_diff/compile.py           # the merge, about 20 s: tools/out/image_diff_compiled.json + the tables here
```

The tables between `<!-- compile:… -->` markers are written by the merge from the eight JSONs and nothing else; the
prose around them is read from the eight reports, and every number in it names its report. Run the merge again and
the tables change with the JSONs while the prose stays.

## The inputs

Every JSON was regenerated from main in this worktree with each method's own command (its report's "Running it"),
except W6's, which needs the game: it is the W6 worktree's `tools/out/image_diff_runtime.json` (9,583,780 bytes,
SHA-256 `3848636837c6d7cd79e3db10e71374d345929e75c285914b323bc7ffec11931f`, written 2026-11-04 00:08, before W6's
follow-up runs; the follow-up's results, the 73 destructor hits and the +0x294 trace, are in `runtime.md` only). W3's `ghidra_compare.py compare` ran on the published exports; no Ghidra analysis was rerun.

<!-- compile:inputs -->
|  | method | SHA-256 | items | addresses | A | B | C | D | E | F | OK | how |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| W1 | reloc | `b59b40620b7f…` | 148,580 | 148,580 | 1 | 1 | 1,304 | 485 | 0 | 8,350 | 138,439 | regenerated |
| W2 | symbols | `451e5b8923a7…` | 18,234 | 18,234 | 40 | 2 | 828 | 117 | 0 | 335 | 16,912 | regenerated |
| W3 | ghidra | `0996008ba6b3…` | 143,304 | 130,338 | 17 | 16 | 158 | 600 | 0 | 4,331 | 138,182 | regenerated |
| W4 | linkrecords | `bb5bc5a58076…` | 176,014 | 176,014 | 10 | 23 | 120 | 209 | 0 | 9 | 175,643 | regenerated |
| W5 | bytes | `cc44c43dbedf…` | 173,131 | 172,925 | 1,119 | 7 | 1,396 | 218 | 0 | 6,885 | 163,506 | regenerated |
| W6 | runtime | `3848636837c6…` | 31,194 | 31,194 | 0 | 0 | 0 | 9 | 121 | 0 | 31,064 | copied from the W6 worktree |
| W7 | pe | `5073af605742…` | 48,698 | 48,698 | 234 | 335 | 98 | 11 | 0 | 134 | 47,886 | regenerated |
| W8 | reach | `84ec8de4b1ce…` | 85,684 | 85,684 | 29 | 0 | 242 | 147 | 0 | 122 | 85,144 | regenerated |
|  | extract | `2f3b76e4a58e…` |  |  |  |  |  |  |  |  |  | `compile.py extract` |
|  | W8 records | `1fbc96930966…` |  |  |  |  |  |  |  |  |  | `reach_records.py` |
<!-- /compile:inputs -->

**Regeneration check.** Each JSON's counts are its report's: W1 A 1, B 1, C 1,304, D 485, F 8,350 (`reloc.md`,
"Findings"); W2 A 40, B 2, C 828, D 117, and F 335 = 326 + the 9 interior slots, OK 16,912 = 16,839 + 73
(`symbols.md`, stage 2); W3 A 17, B 16, C 158, D 600, F 4,331 (`ghidra.md`, stage 2); W4 A 10, B 23, C 120, D 209,
F 9 (`linkrecords.md`, "Results"); W5 A 1,119, B 7, C 1,396, D 218, F 6,885 (`bytes.md`, "Results"); W6 E 121 =
100 + 21 save elements, D 9 (`runtime.md`); W7 A 234, B 335, C 98, D 11, F 134 (`pe.md`, "Results"); W8 A 29,
C 242, D 147, F 122 (`reach.md`, stage 2). The tools are deterministic on the snapshot, so the matrix below is the
reports' own data.

## How the merge works, and why

- **One row per original address, one verdict per method.** The spec's output format makes `orig` the key. A
  method with several rows at one address gets its most severe row as its verdict there, and the others are kept
  with it (`also` in the JSON). W3 writes one row per item and kind, and the slot -1 move below adds to that:
  143,304 rows at 130,338 addresses. W5's 206 moved rows land on its own vftable rows. Missing severities (W5's OK
  rows) count as notes.
- **Slot -1 moves to the vftable.** W3 and W5 key a vftable's locator pointer (slot -1) as an item of its own at
  vftable − 4; W1, W2, W4 and W8 key the same finding on the vftable. So W3's 3,400 and W5's 206 rows whose
  detail is about slot -1 are moved to the vftable's address; without that the methods would never meet on the 208
  locators.
- **W6's E has no static counterpart.** No static method uses class E, so an E row is compared by whether the
  static methods flag the same address at all (the run-time table below), not by class.
- **Liveness is W8's walk, re-run.** W8 writes `live` and `root` on its 122 F rows only. `compile.py extract`
  imports `reach.py` unchanged, builds the original's graph and walks it, and keeps for every one of its 164,956
  items whether the strict walk (entry point, initialiser tables) reaches it (`strict`), only a vftable or table
  slot does (`slot`), or nothing does (`dead`). Addresses in the `.tls` template (0x01272000–0x012722c4) are not
  seen by the walk: code reaches them through SECREL offsets, which are not the references W8's walk follows. The
  TLS rule's stops there count as live at run time instead (`runtime`), because W6 proved the split live: its
  +0x294 copies decided a loaded form's save record (d. below; the manager's decision).
- **The interior slots are each tool's own.** W1, W5 and W8 count their interior slots in their acceptance code
  and write the count only. `extract` runs each of the three unchanged into a scratch folder, with the tool's own
  counting lines re-executed over the tool's own objects (`compile.py`, `extract_reloc`, `extract_bytes`,
  `extract_reach`): the counts come out as the reports state them (14 at 33 fields, 73, 33 sites), so the
  address sets are the ones the reports counted. W3's come from its export: every reference Ghidra records from an
  instruction into a vftable W3 compares (67 among the placed vftables, as `ghidra.md` states).

## a. Agreement

How many methods judged each address, and what they said where two or more did:

<!-- compile:histogram -->
| methods judging an address | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | all |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| addresses | 15,784 | 23,336 | 14,588 | 56,822 | 84,312 | 9,105 | 279 | 2 | 204,228 |
<!-- /compile:histogram -->

<!-- compile:agreement -->
| verdicts | worst: stop | debt | note | OK | items |
|---|---:|---:|---:|---:|---:|
| agree: all OK |  |  |  | 172,863 | 172,863 |
| agree: the same finding | 4 |  | 1,612 |  | 1,616 |
| agree: the same class, another severity |  |  |  |  | 0 |
| all flag it, in other classes | 11 | 3 | 49 |  | 63 |
| one or more flag it, one or more pass it | 1,222 | 330 | 12,350 |  | 13,902 |
| all | 1,237 | 333 | 14,011 | 172,863 | 188,444 |
<!-- /compile:agreement -->

Of the 188,444 addresses two or more methods judged, 174,479 have one verdict (172,863 all OK, 1,616 the same
finding), 63 are flagged by every method that judged them but in other classes, and 13,902 are flagged by one or
more methods and passed by others. That last row is the one the spec asked about ("a place that one method flags
and another passes is either a bug in a check or a class only one method can see"). Read by reason, it mostly says
neither:

- **One finding, keyed on two items** (definition). The same fault is filed under the item each method compares.
  The TLS split is 818 functions in W1 (the users of a split offset) and 21-24 TLS variables in W5 and W7; the
  SpeedTree catches are 29 FuncInfos in W4, 27 + 2 handler arrays in W1 and W7, and one descriptor (0x01185d14)
  in W3, W5 and W7. A short vftable store is the storing function in W1 and W8 and the vftable in W2-W5. So most
  stop-level disagreements are agreements once the items are linked.
- **Outside a method's universe** (universe). W3 does not judge `fs:`-relative accesses, W4 compares only
  base-relocated fields, W2 only addresses an object declares, W6 only `.data` at run time, W7 only the PE
  structure, start-up and EH tables.
- **A real miss** (miss): a method that should have seen it by its own definition. Three kinds, all stated blind
  spots: W1's inverse translation runs to the next map name, so a reference past a short island into padding
  reads as translated (`reloc.md`, "What this method cannot see"); W4 matches name + offset by content, and zeros
  match zeros (`linkrecords.md`, P4); W3 compares a function's EH by its counts and funclets, not each clause's
  caught type.

The disagreements, every group with its reason; at stop and debt severity every group is listed, at note severity the
40 largest (the rest are in the JSON, `groups`, each item with its `why`):

**Stop.**

<!-- compile:disagree-stop -->
| items | rule | flagged by | passed by | why | line | live (W8) | e.g. |
|---:|---|---|---|---|---|---|---|
| 815 | R1 | W1 C | W3 W4 W5 W8 | definition | W3 does not judge fs:-relative accesses (19,745 TEB references not judged); W4 compares base-relocated fields only; SECREL offsets are outside it; W5 keys the split on the TLS variables (.tls+offset), not on the functions; W8 follows calls and pointers, not TLS offsets | slot 46 strict 769 | `0x00404f30` ?FUN_00404f30@fnv_00404f30@@YAXH@Z, `0x00404f50` ?GetTlsField@@YAHXZ |
| 201 | R5 | W1 D W3 D W5 D | W4 W8 | definition | W4 checks slot -1 of the 2,324 vftables the link places as vftables; these it copies as plain data; W8 compares a vftable's code-pointer slots, not its slot -1 | slot 5 strict 196 | `0x01011d68` ?DAT_01011d68@@3HA, `0x010143e8` ?kVtbl_ExtraDataList@@3PAPAXA |
| 29 | R2 | W4 C | W1 W3 W5 W7 | miss | W1 keys a wrong-class reference on the function or handler array that holds it; W3 compares each function's EH by states, try blocks, handlers and funclets, not each clause's caught type (it caught one: the .?AUExcQ@@ record); W5 keys the SpeedTree catches on the descriptor 0x01185d14 it sees at two storages; W7 keys the SpeedTree catches on the 29 catch clauses (handler arrays) | strict 29 | `0x0116f688` EH function info, `0x0116f768` EH function info |
| 27 | R2 | W1 C W7 C | W3 W5 | miss | W3 compares each function's EH by states, try blocks, handlers and funclets, not each clause's caught type (it caught one: the .?AUExcQ@@ record); W5 keys the SpeedTree catches on the descriptor 0x01185d14 it sees at two storages | strict 27 | `0x0116f668` EH handler array, `0x0116f728` EH handler array |
| 16 | R3 | W5 C W8 A | W1 W3 W4 | miss | W1 its stated blind spot: T's inverse runs to the next map name, so a reference past a short island into padding reads as translated; W3 judges a reference by T over the original item's extent; past the island it reaches a piece T also places; W4 judges name + offset by content; zero bytes (.bss) match by accident (its P4 caveat: 6,398 fields not judged) | strict 16 | `0x00a9bb60` ?FUN_00a9bb60@@YAXXZ, `0x00b70820` ?UpdateWaterTint@@YAXIPAUWaterStub@@M@Z |
| 9 | R1 | W5 C W7 C | W2 W4 | universe | W2 measures declarations; TLS fields are SECREL offsets it does not follow; W4 compares base-relocated fields only; SECREL offsets are outside it |  | `0x0127225c` ?_tls_var_00441290@@3_NA, `0x0127225d` ?g_tlsValue@@3_NA |
| 7 | R2 | W1 C | W3 W4 W5 W8 | definition | W1 keys a wrong-class cast on the casting function (rule 2: 8 casts); W2/W3/W4/W5 key it on the descriptor; W8 reports only TESTopicInfo::InitItem's, a miss: the bytes show all eight | strict 7 | `0x00479b00` ?InitItem@BGSIdleCollection@@QAEXPAVTESForm@@@Z, `0x004abfe0` ?QueueBipedObjectLoads@BipedAnim@@QAEXIW4IO_TAS… |
| 6 | R5 | W5 C | W1 W3 W4 | definition | records behind a wrong slot -1: W5 follows the relink's fields from it into a decomp object's own records (a byte or a name differs); W1 flags some of them, W3 has no storage for the others, W4 judges option A's copies, which nothing on that path reaches | strict 6 | `0x01132e34` class hierarchy descriptor, `0x01132e44` base class array |
| 5 | R1 | W4 C W5 C W7 C | W2 | universe | W2 measures declarations; TLS fields are SECREL offsets it does not follow |  | `0x01272008` ?tls_pList@fnv_anon_extradatalist@@3PAVBaseExtr…, `0x0127200c` ?tls_counter@@3HA |
| 5 | R3 | W6 E | W1 W4 W5 W8 | definition | an NVAPI entry left at its stub: the static methods see the original's load-time bytes; the cause they do see is the unnamed pair at 0x011a6230 (W1, W5: F, no storage) | strict 5 | `0x011a6238` ?DAT_011a6238@@3P6AXXZA, `0x011a6240` _fnv_data_011a6240 |
| 4 | - | W6 E | W1 W4 W5 | definition | a count the code reads, one apart at run time: no static counterpart (runtime.md, play state) | strict 4 | `0x011aa070` ?DAT_011aa070@@3JA, `0x01202da0` ?DAT_01202da0@@3HA |
| 4 | R2,R7 | W3 C W5 C W7 C | W1 W4 W6 | definition | W1 keys a wrong-class reference on the function or handler array that holds it; W4 keys the SpeedTree catches on the 29 FuncInfos (P9) and casts on the descriptor; W6 compares a descriptor's run-time bytes; which descriptor code passes is not data | strict 4 | `0x01185cd4` .?AVlength_error@std@@, `0x01185cf4` .?AVlogic_error@std@@ |
| 3 | R5 | W1 F W3 F W5 C | - | definition | the original's locator of a vftable whose relink slot -1 holds another item's pointer: W1 and W3 find no storage for it (F), W5 keys the vftable's finding here (the pointer reaches a function's storage) | slot 1 strict 2 | `0x01125414` complete-object locator, `0x01133524` complete-object locator |
| 3 | R3 | W1 C W5 C W8 A | W3 W4 | miss | W3 judges a reference by T over the original item's extent; past the island it reaches a piece T also places; W4 judges name + offset by content; zero bytes (.bss) match by accident (its P4 caveat: 6,398 fields not judged) | strict 3 | `0x00b824b0` ??1FUN_00b824b0@@UAE@XZ, `0x00bbc9c0` ??1FUN_00bbc9c0@@UAE@XZ |
| 3 | R3 | W5 C | W1 W3 W4 W8 | miss | W1 its stated blind spot: T's inverse runs to the next map name, so a reference past a short island into padding reads as translated; W3 judges a reference by T over the original item's extent; past the island it reaches a piece T also places; W4 judges name + offset by content; zero bytes (.bss) match by accident (its P4 caveat: 6,398 fields not judged); W8 keys it on the functions that reach past the island | strict 3 | `0x00c9e400` ?FUN_00c9e400@hkpShapeBase@@QBE?AUVector4Compar…, `0x00d54610` ?FUN_00d54610@hkpMoppBvTreeShapeD546@@QBE?AUhkV… |
| 3 | R4 | W2 A W3 C W4 B W5 C W8 A | W1 | definition | W1 keys a short vftable store on the storing function (rule 4) | strict 3 | `0x01030b0c` _DAT_01030b0c, `0x01030bf4` _g_vtblShape |
| 3 | R5 | W1 C W3 D | W4 W5 W8 | definition | W4 checks slot -1 of the 2,324 vftables the link places as vftables; these it copies as plain data; W5 keys it on the original's locator record the relink's slot -1 misses (its C stop there); W8 compares a vftable's code-pointer slots, not its slot -1 | slot 1 strict 2 | `0x0109bd90` ?DAT_0109bd90@@3HA, `0x010cf060` _DAT_010cf060 |
| 3 | R5 | W1 C W3 F | W5 | definition | the record a vftable's slot -1 should reach: W1 classes it by the references that reach it (slot -1 reaches another class's record, rule 2), W3 finds no storage of its own, W5 compares option A's copy, which has the original's bytes but which slot -1 does not reach | strict 3 | `0x01132fe4` complete-object locator, `0x0113d4dc` complete-object locator |
| 2 | R5 | W1 C W3 F W5 C | - | definition | records behind a wrong slot -1: W5 follows the relink's fields from it into a decomp object's own records (a byte or a name differs); W1 flags some of them, W3 has no storage for the others, W4 judges option A's copies, which nothing on that path reaches | strict 2 | `0x0113d4f0` class hierarchy descriptor, `0x0113d514` base class descriptor |
| 2 | - | W3 B | W1 W4 W5 W8 | miss | W3 alone, and wrong: its T gives the 10-byte code.obj island .text$fnv00fc791c (0x16 bytes in the map, at 0x00e8f450) the original function's extent, so it compares the original's 0x00fc7926.. with the next island in the relink (.text$fnv00fc8090 at 0x00e8f470); `??__Eg_0126fc94` itself is at 0x00f0b1f0. W1, W5 and W7 compare the code equal | strict 2 | `0x00fc791c` _fnv_code_00fc791c, `0x00fc7926` ??__Eg_0126fc94@@YAXXZ |
| 2 | R1 | W1 C | W4 W5 W8 | definition | W4 compares base-relocated fields only; SECREL offsets are outside it; W5 keys the split on the TLS variables (.tls+offset), not on the functions; W8 follows calls and pointers, not TLS offsets | strict 2 | `0x00b64020` ?ProcessCommands@@YA_NPAURSSettings@@PAX1PAURSP…, `0x00b644b0` ?AddEntriesToAccumulator@@YA_NPAUB644B0Shape@@P… |
| 2 | R1 | W5 C W7 C | W4 | universe | W4 compares base-relocated fields only; SECREL offsets are outside it |  | `0x01272260` ?DAT_00441780_260@@3PAXA, `0x012722bc` ?DAT_012722bc@@3HA |
| 2 | R2 | W1 C | W3 W5 W7 | miss | W3 compares each function's EH by states, try blocks, handlers and funclets, not each clause's caught type (it caught one: the .?AUExcQ@@ record); W5 keys the SpeedTree catches on the descriptor 0x01185d14 it sees at two storages; W7 keys the SpeedTree catches on the 29 catch clauses (handler arrays) | strict 2 | `0x0117030c` EH try-block map, `0x0117065c` EH try-block map |
| 2 | R2 | W2 C W3 C W4 B W5 C | W1 W6 | definition | W1 keys a wrong-class reference on the function or handler array that holds it; W6 compares a descriptor's run-time bytes; which descriptor code passes is not data | strict 2 | `0x01183a1c` _DAT_01183a1c, `0x01186a18` ?DAT_01186a18@@3PADA |
| 2 | R2,R6 | W1 C W5 B W7 C | W3 | miss | W3 compares each function's EH by states, try blocks, handlers and funclets, not each clause's caught type (it caught one: the .?AUExcQ@@ record) | strict 2 | `0x01170320` EH handler array, `0x01170670` EH handler array |
| 2 | R3,R9 | W2 A W3 C W5 C | W1 W4 W6 | definition | W1 counts a second storage nothing writes as a note; W4 counts a second storage nothing points at as a note; W6 compares the original's layout copy at five moments | strict 2 | `0x011b2e90` _DAT_011b2e90, `0x011b3770` _sweepBias |
| 2 | R4 | W1 C W8 A | W3 W4 W5 | definition | W3 keys it on the vftable item; W4 keys it on the vftable item (P1-P3, P7); W5 keys it on the vftable item | strict 2 | `0x00d2eae0` ?FUN_00d2eae0@hkpBvTreeStreamAgent@fnv_00d2eae0…, `0x00dd52a0` ?InitFromSource@FUN_00dd52a0_cls@@QAEPAV1@PAUSp… |
| 2 | R4 | W5 B | W1 W3 W4 | definition | SpawnedBase's own RTTI (1 base class where the original has 5) and hkpMoppShapeMediator's descriptor: W5 follows the 1-slot `??_7SpawnedBase@@6B@` into them; the others key the store on the vftable 0x010d7bb8 (R4) | strict 2 | `0x011373e4` class hierarchy descriptor, `0x01137408` base class descriptor |
| 2 | R5 | W1 D W2 D W3 D W5 D | W4 W8 | definition | W4 checks slot -1 of the 2,324 vftables the link places as vftables; these it copies as plain data; W8 compares a vftable's code-pointer slots, not its slot -1 | strict 2 | `0x010664c4` $SG6086, `0x010c771c` ?DAT_010c771c@@3HA |
| 2 | R5 | W3 C | W1 W4 W5 W8 | definition | W1 keys it on the locator record slot -1 reaches (rule 2: another class's record); W4 checks slot -1 of the 2,324 vftables the link places as vftables; these it copies as plain data; W5 keys it on the original's locator record the relink's slot -1 misses (its C stop there); W8 compares a vftable's code-pointer slots, not its slot -1 | strict 2 | `0x010cebf0` ?DAT_010cebf0@@3PADA, `0x010f0c80` ?DAT_010f0c80@@3PAXA |
| 2 | R5 | W5 C | W1 W3 W4 W6 | definition | records behind a wrong slot -1: W5 follows the relink's fields from it into a decomp object's own records (a byte or a name differs); W1 flags some of them, W3 has no storage for the others, W4 judges option A's copies, which nothing on that path reaches | strict 2 | `0x011b43c0` .?AVhkpPredGskfAgent@@, `0x011b44a4` .?AVhkpConvexListAgent@@ |
| 1 | R4 | W1 F W3 B W5 F W8 F | - | definition | every method that judged it flags it; the classes name what each compares (A a shorter storage, B other bytes, C another storage, D an empty slot, F none) | strict 1 | `0x0062c5a0` ?FUN_0062c5a0@EventCollection_62c5a0@@QAEXXZ |
| 1 | R4,R5 | W1 D W2 A W3 C W4 B W5 D W8 D | - | definition | every method that judged it flags it; the classes name what each compares (A a shorter storage, B other bytes, C another storage, D an empty slot, F none) | strict 1 | `0x010ce838` _g_vtblAgent |
| 1 | R4,R5 | W1 D W3 A W4 A W5 D W8 A | - | definition | every method that judged it flags it; the classes name what each compares (A a shorter storage, B other bytes, C another storage, D an empty slot, F none) | strict 1 | `0x0104e3e8` ?DAT_0104e3e8@@3PAXA |
| 1 | R5 | W1 D W3 F W5 C | - | definition | records behind a wrong slot -1: W5 follows the relink's fields from it into a decomp object's own records (a byte or a name differs); W1 flags some of them, W3 has no storage for the others, W4 judges option A's copies, which nothing on that path reaches | strict 1 | `0x0113d500` base class array |
| 1 | R6 | W1 C W2 B W4 C W5 B | - | definition | every method that judged it flags it; the classes name what each compares (A a shorter storage, B other bytes, C another storage, D an empty slot, F none) | strict 1 | `0x010231d8` ?DAT_010231d8@@3NA |
| 1 | R7 | W3 B W5 F | - | definition | W3 compares libcmt's memset (0x00ec61c0) with the decomp's `_FUN_00ec61c0` T places there by name: two different bodies; the finding is W5's memset group (R7: 71 calls) | strict 1 | `0x01270a6c` corr@01270a6c |
| 1 | - | W1 C | W3 W4 W5 W8 | definition | resolved for W8: the source reads `DAT_011a11fc[index - 1000]` only when index >= 1000 (bgssaveloadstructs.cpp:116-123), a base biased by 4,000 bytes into the table the unit's map places at 0x011a219c; W1/W3/W4/W5 compare the base field alone. Not a stop | strict 1 | `0x00853de0` ?FUN_00853de0@@YAHI@Z |
| 1 | - | W3 B | W1 W2 W4 W5 | miss | W3 alone: its T gives the 4-byte literal `__real@4e6e6b28` the original item's extent by Ghidra's boundaries, and past the literal the relink holds other data (the same kind of stretch as at 0x00fc791c) | strict 1 | `0x010a3dcc` __real@4e6e6b28 |
| 1 | - | W3 B | W1 W4 W5 W7 W8 | miss | W3 alone, and wrong: its T gives the 10-byte code.obj island .text$fnv00fc791c (0x16 bytes in the map, at 0x00e8f450) the original function's extent, so it compares the original's 0x00fc7926.. with the next island in the relink (.text$fnv00fc8090 at 0x00e8f470); `??__Eg_0126fc94` itself is at 0x00f0b1f0. W1, W5 and W7 compare the code equal | strict 1 | `0x00fde577` ??__Fg_0126fc94@@YAXXZ |
| 1 | - | W3 B W5 F | W7 W8 | miss | W3 alone, and wrong: its T gives the 10-byte code.obj island .text$fnv00fc791c (0x16 bytes in the map, at 0x00e8f450) the original function's extent, so it compares the original's 0x00fc7926.. with the next island in the relink (.text$fnv00fc8090 at 0x00e8f470); `??__Eg_0126fc94` itself is at 0x00f0b1f0. W1, W5 and W7 compare the code equal | strict 1 | `0x00fde581` ??__Finit_atexit@@YAXXZ |
| 1 | - | W3 C W4 C W5 C | W1 W6 | definition | the same biased base (FUN_00853de0, index >= 1000): W8 passes it with that reading; W3/W4/W5 compare the base field, which points 0xfa0 below the table. Not a stop | strict 1 | `0x011a11fc` .?AVMagicBoltProjectile@@ |
| 1 | - | W6 E | W1 W3 W4 W5 | definition | a count the code reads, one apart at run time: no static counterpart (runtime.md, play state) | strict 1 | `0x01268188` ?g_ctrA@@3HA |
| 1 | R1 | W1 C W2 C W4 C W5 C | W3 W6 W7 | definition | W3 does not judge fs:-relative accesses (19,745 TEB references not judged); W6 compares .data; the .tls template is outside its universe; W7 keys the split on the TLS variables (.tls+offset), not on the functions | strict 1 | `0x0126fd98` __tls_index |
| 1 | R1 | W4 A W5 A | W2 W7 | definition | W2 measures declarations; TLS fields are SECREL offsets it does not follow; W7 keys the split on the TLS variables (.tls+offset), not on the functions |  | `0x01272298` ?g_tls_0298@@3_NA |
| 1 | R1 | W5 A | W2 W4 W7 | definition | W2 measures declarations; TLS fields are SECREL offsets it does not follow; W4 compares base-relocated fields only; SECREL offsets are outside it; W7 keys the split on the TLS variables (.tls+offset), not on the functions |  | `0x0127228c` ?_tls_uActivateDepth@@3IA |
| 1 | R1 | W5 C W7 D | W2 W4 | universe | W2 measures declarations; TLS fields are SECREL offsets it does not follow; W4 compares base-relocated fields only; SECREL offsets are outside it |  | `0x01272288` ?g_tlsSlot@@3PAXA |
| 1 | R1,R7 | W1 C W5 C W8 C | W3 W4 | universe | W3 does not judge fs:-relative accesses (19,745 TEB references not judged); W4 compares base-relocated fields only; SECREL offsets are outside it | strict 1 | `0x00ba1ac0` ?FUN_00ba1ac0@FFTBuffers@@QAEXHH@Z |
| 1 | R2 | W1 C W2 C W3 C W5 C | W4 W6 | definition | W4 keys the SpeedTree catches on the 29 FuncInfos (P9) and casts on the descriptor; W6 compares a descriptor's run-time bytes; which descriptor code passes is not data | strict 1 | `0x01184704` ??_R0?AUTESFaction@@@8 |
| 1 | R2 | W1 C W8 C | W3 W4 W5 | definition | W1 and W8 key the cast on TESTopicInfo::InitItem; W2/W3/W4/W5 on BGSPerk's descriptor 0x011861dc | strict 1 | `0x0061d290` ?InitItem@TESTopicInfo@@UAEXXZ |
| 1 | R2 | W2 C W3 C W4 C W5 C | W1 W6 | definition | W1 keys a wrong-class reference on the function or handler array that holds it; W6 compares a descriptor's run-time bytes; which descriptor code passes is not data | strict 1 | `0x011861dc` ??_R0?AVBGSPerk@@@8 |
| 1 | R2 | W3 C W5 C W7 C | W1 W4 W6 | definition | W1 keys a wrong-class reference on the function or handler array that holds it; W4 keys the SpeedTree catches on the 29 FuncInfos (P9) and casts on the descriptor; W6 compares a descriptor's run-time bytes; which descriptor code passes is not data | strict 1 | `0x01185d14` .?AVexception@std@@ |
| 1 | R2 | W4 B W7 C | W1 W2 W5 W8 | miss | W1 keys a wrong-class reference on the function or handler array that holds it; W2 judges only addresses an object declares; EH tables and compiler records are W1/W3/W4/W5's; W5 keys the SpeedTree catches on the descriptor 0x01185d14 it sees at two storages; W8 reports one wrong-class cast (TESTopicInfo::InitItem); the bytes show all eight, in functions on its own strict walk (compiled.md, the corrections) | strict 1 | `0x0116f904` __TI1?AVexception@std@fnv_00b05420@@ |
| 1 | R2 | W4 B W7 C | W1 W5 | definition | W1 keys a wrong-class reference on the function or handler array that holds it; W5 keys the SpeedTree catches on the descriptor 0x01185d14 it sees at two storages | strict 1 | `0x0116f9a4` __CTA1?AVexception@std@fnv_00b05420@@ |
| 1 | R2 | W7 C | W1 W4 W5 W8 | miss | W1 keys a wrong-class reference on the function or handler array that holds it; W4 keys the SpeedTree catches on the 29 FuncInfos (P9) and casts on the descriptor; W5 keys the SpeedTree catches on the descriptor 0x01185d14 it sees at two storages; W8 reports one wrong-class cast (TESTopicInfo::InitItem); the bytes show all eight, in functions on its own strict walk (compiled.md, the corrections) | strict 1 | `0x01140d08` CatchableType .?AVexception@std@@ |
| 1 | R3 | W1 C W5 C | W3 W4 W8 | miss | W3 judges a reference by T over the original item's extent; past the island it reaches a piece T also places; W4 judges name + offset by content; zero bytes (.bss) match by accident (its P4 caveat: 6,398 fields not judged); W8 keys it on the functions that reach past the island | strict 1 | `0x00cd7850` ?FUN_00cd7850@@YAHABUS_00cd7850_Vec@@PBU1@ABUS_… |
| 1 | R3 | W1 C W5 C W8 A | W4 | miss | W4 judges name + offset by content; zero bytes (.bss) match by accident (its P4 caveat: 6,398 fields not judged) | strict 1 | `0x00b861d0` ?FUN_00b861d0@Owner@@QAE_NXZ |
| 1 | R3 | W1 D W4 B W6 E | W3 | miss | W3 judges a reference by T over the original item's extent; past the island it reaches a piece T also places | strict 1 | `0x011ac04a` corr@011ac04a |
| 1 | R3 | W1 F W5 F W6 E | W8 | universe | as 0x011a6230: the NVAPI table's second unnamed pair | dead 1 | `0x011a6248` relocation target |
| 1 | R3 | W1 F W5 F W6 E | W8 | universe | the NVAPI table's unnamed pair: no relink storage (W1, W5: F), zeros at run time (W6: E); W8's walk finds it dead: the loader fills the table through an index, which no relocation shows | dead 1 | `0x011a6230` relocation target |
| 1 | R3 | W2 C W3 C W4 B | W1 W5 | miss | W1 its stated blind spot: T's inverse runs to the next map name, so a reference past a short island into padding reads as translated; W5 keys it on the functions whose fields run past the island | strict 1 | `0x010cb448` __real@3ff0041893780000 |
| 1 | R3 | W2 C W3 C W5 A | W1 W4 | miss | W1 its stated blind spot: T's inverse runs to the next map name, so a reference past a short island into padding reads as translated; W4 judges name + offset by content; zero bytes (.bss) match by accident (its P4 caveat: 6,398 fields not judged) | strict 1 | `0x01011584` $SG2794 |
| 1 | R3 | W3 C W4 B | W1 W5 | miss | W1 its stated blind spot: T's inverse runs to the next map name, so a reference past a short island into padding reads as translated; W5 keys it on the functions whose fields run past the island | strict 1 | `0x010c92f0` ?DAT_010c92f0@@3NA |
| 1 | R3 | W4 C | W3 | miss | W3 judges a reference by T over the original item's extent; past the island it reaches a piece T also places | strict 1 | `0x01201100` corr@01201100 |
| 1 | R3 | W5 C W8 A | W1 W4 | miss | W1 its stated blind spot: T's inverse runs to the next map name, so a reference past a short island into padding reads as translated; W4 judges name + offset by content; zero bytes (.bss) match by accident (its P4 caveat: 6,398 fields not judged) | strict 1 | `0x00bbe020` ?SetLighting@FUN_00bbe020_cls@fnv_00bbe020@@QAE… |
| 1 | R3,R9 | W1 C W2 C W3 C W4 C W5 C | W6 | definition | W6 compares the original's layout copy at five moments | strict 1 | `0x011b1bd0` _V4C |
| 1 | R3,R9 | W3 C W5 C | W1 W4 W6 | miss | W1 its stated blind spot: T's inverse runs to the next map name, so a reference past a short island into padding reads as translated; W4 judges name + offset by content; zero bytes (.bss) match by accident (its P4 caveat: 6,398 fields not judged); W6 compares values at five moments; equal values hide a split storage | strict 1 | `0x011ff588` ?DAT_011ff588@@3PAMA |
| 1 | R4 | W1 A W8 A | W3 W4 W5 | definition | W3 keys it on the vftable item; W4 keys it on the vftable item (P1-P3, P7); W5 keys it on the vftable item | strict 1 | `0x00cb7920` ?FUN_00cb7920@@YAPAUNode@@XZ |
| 1 | R4 | W1 C W2 A W3 C W4 C W5 C | W8 | definition | W8 keys it on the vftable copy and its storing function | strict 1 | `0x0102f13c` $SG5957 |
| 1 | R4 | W1 C W2 C W3 C W4 C W5 C | W8 | definition | W8 keys it on the vftable copy and its storing function | strict 1 | `0x0102e46c` $SG6448 |
| 1 | R4 | W2 A W3 C W4 B W5 A W8 A | W1 | definition | W1 keys a short vftable store on the storing function (rule 4) | strict 1 | `0x010d7bb8` ??_7SpawnedBase@@6B@ |
| 1 | R4 | W3 B | W1 W4 W5 W8 | definition | W3 keys QuantityMenu's `int` stand-in (0x010701c4) on the function its bytes spell; the others key it on the vftable (R4) | strict 1 | `0x00720a40` ?FUN_00720a40@QuantityMenu@fnv_00720a40@@QAEPAX… |
| 1 | R4 | W3 B | W1 W4 W5 W8 | definition | W3 keys the literal `"@\nT"` (0x0102e46c's stand-in) on the function its bytes spell; the others key it on the vftable 0x0102e46c (R4) | strict 1 | `0x00540a40` ?FUN_00540a40@FUN_00540a40_Class@@QAEPAXI@Z |
| 1 | R4 | W3 C | W1 W4 W5 W8 | definition | W1/W4/W5/W8 accept a slot that reaches code with the same bytes at another place (W1: code no name places, equal through T); W3 judges the slot by the function T places there (Camera code + 0x37 for the original's 0x00444d57) | strict 1 | `0x010c1c5c` ?DAT_010c1c5c@@3HA |
| 1 | R4 | W4 C | W1 W3 W5 W8 | definition | W1 keys a short vftable store on the storing function (rule 4); W3 keys it on the vftable item; W5 keys it on the vftable item; W8 keys it on the vftable copy and its storing function | strict 1 | `0x004534f0` ?FUN_004534f0@FUN_004534f0_shell@@QAEXI@Z |
| 1 | R4 | W5 A | W1 W3 W4 | definition | SpawnedBase's own RTTI (1 base class where the original has 5) and hkpMoppShapeMediator's descriptor: W5 follows the 1-slot `??_7SpawnedBase@@6B@` into them; the others key the store on the vftable 0x010d7bb8 (R4) | strict 1 | `0x011373f4` base class array |
| 1 | R4 | W5 C | W1 W3 W4 W6 | definition | SpawnedBase's own RTTI (1 base class where the original has 5) and hkpMoppShapeMediator's descriptor: W5 follows the 1-slot `??_7SpawnedBase@@6B@` into them; the others key the store on the vftable 0x010d7bb8 (R4) | strict 1 | `0x011b8224` .?AVhkpMoppShapeMediator@@ |
| 1 | R4 | W5 C | W1 W3 W4 W8 | definition | SpawnedBase's slot 0 (R4): W5 keys the empty function the 1-slot copy reaches on CpuObject's deleting destructor; the others key it on the vftable 0x010d7bb8 | strict 1 | `0x00dd55a0` ?FUN_00dd55a0@CpuObject@@QAEPAU1@I@Z |
| 1 | R4,R5 | W1 C W2 A W3 C W4 C W5 D | W8 | definition | W8 keys it on the vftable copy and its storing function | strict 1 | `0x010701c4` ?DAT_010701c4@@3HA |
| 1 | R5 | W3 F W5 C | W1 | definition | records behind a wrong slot -1: W5 follows the relink's fields from it into a decomp object's own records (a byte or a name differs); W1 flags some of them, W3 has no storage for the others, W4 judges option A's copies, which nothing on that path reaches | strict 1 | `0x011c0860` .?AV?$NiTStringPointerMap@PAVNiShader@@@@ |
| 1 | R6 | W1 C | W3 W4 W5 W8 | definition | W3 judges read-only data by content at the reference; W4 keys it on the item the reference reaches; W5 keys it on the item the reference reaches; W8 reads pointers and calls, not data bytes | strict 1 | `0x0069be00` ?FUN_0069be00@PathBounds69B@@QAEXXZ |
| 1 | R6 | W1 C W2 B W4 C W5 C | W3 W6 | definition | W3 judges read-only data by content at the reference; W6 compares the original's layout copy, which holds the right bytes | strict 1 | `0x011872b4` ?DAT_011872b4@@3HA |
| 1 | R6 | W2 C W3 C W4 B W5 B | W1 | definition | W1 keys it on the reading function (rule 6) | strict 1 | `0x01015f5c` _kNegMax |
| 1 | R7 | W1 C W4 C W5 C | W3 W8 | definition | W5 stops on the behaviour; W1 and W4 note two storages / a runtime name bound to other code | strict 1 | `0x00ec67aa` _tolower |
| 1 | R7 | W1 C W4 C W5 C | W3 W8 | definition | another instance of the NiPointer destructor template (W4 P8: probably the same behaviour, not the same code): W4 stop, W1/W5 notes | strict 1 | `0x0045cec0` ??1GO@@QAE@XZ |
| 1 | R7 | W3 C | W1 W4 W5 W8 | definition | the funclet of `??1FUN_009fabb0` calls a decomp-only destructor: W3 keys it on the target it misses, W7 on the funclet (0x00f1c688); W1/W5/W8 do not compare that funclet's call | strict 1 | `0x0044fb00` ?FUN_0044fb00@FUN_0044fb00_Shim@@QAEXXZ |
| 1 | R7 | W3 C | W1 W4 W5 W8 | universe | relink-only code calls 16 bytes into the original's function; only W3 reads the relink's own code (W1/W4/W5/W8 start from the original's items) | strict 1 | `0x00aa13e0` ?FUN_00aa13e0@@YAXH@Z |
| 1 | R7 | W5 C W8 C | W1 W3 W4 | definition | HashString's call reaches libcmt's `__tolower` (C `_tolower`) where the original calls `tolower`: W5 alone decoded the behaviour (stop); W8 notes the name binding; W1/W3/W4 judge the call by name and T | strict 1 | `0x00ec1d50` ?HashString@FUN_00ec1d50_class@@QAEIPBD@Z |
| 1 | R7 | W7 C | W3 W5 W8 | universe | W7 alone compares that funclet's call; W8 passes an EH piece of a function the relink has, W5 follows no field to it | strict 1 | `0x00f1c688` corr@00f1c688 |
| 1 | R8 | W1 C W2 C W4 C W5 C | W3 W6 | definition | W3 judges references by T, which stands both storages for the address; W6 compares the library's own storage, which is equal | strict 1 | `0x011c33e0` ?id@?$codecvt@DDH@std@@2V0locale@2@A |
| 1 | R9 | W1 C W2 C W4 C W5 C | W3 W6 | definition | W3 judges references by T, which stands both storages for the address; W6 compares the original's layout copy at five moments | strict 1 | `0x011b1f3c` ?str_011b1f3c@@3QBDB |
| 1 | R9 | W1 C W4 C W5 C | W2 W3 W6 | definition | W2 counts a second storage nothing writes as a note; W3 judges references by T, which stands both storages for the address; W6 compares the original's layout copy at five moments | strict 1 | `0x012024f0` ?kNull@?1??Set@?$NiTObjectArrayC1D@V?$NiPointer… |
<!-- /compile:disagree-stop -->

**Debt.**

<!-- compile:disagree-debt -->
| items | rule | flagged by | passed by | why | line | live (W8) | e.g. |
|---:|---|---|---|---|---|---|---|
| 115 | - | W1 D W2 D W3 D W4 D W8 D | W5 | definition | the original has no locator either (a class compiled without RTTI): W5's D is a slot the original fills, so it passes all 146; W2 passes the ones an object's own copy reaches (its 115 are the rest) | strict 115 | `0x010a8f90` ??_7FUN_00b4e150@@6B@, `0x010adbac` ??_7FUN_00b580a0@@6B@ |
| 88 | - | W1 D | W3 W4 W5 W8 | definition | W1 counts every run a code store or `??_7` name starts as a vftable: 268 without a locator, 122 more than the 146 classes the link places, which the others count | strict 88 | `0x010affa0` ?DAT_010affa0@@3HA, `0x010b0174` ?DAT_010b0174@@3HA |
| 49 | - | W3 D W4 D | W1 W2 W5 W8 | definition | W3 and W4 class a vftable whose copy holds `_fnv_unreachable` past the original's end as D debt; W1, W5 and W8 count the same 110 trap fields in their acceptance without classing the item | strict 49 | `0x01015968` ?DAT_01015968@@3PAXA, `0x01015f54` ??_7FUN_00437750@fnv_00437750@@6B@ |
| 32 | - | W1 D | W2 W3 W4 W8 | definition | W1 counts every run a code store or `??_7` name starts as a vftable: 268 without a locator, 122 more than the 146 classes the link places, which the others count | strict 32 | `0x010affc0` ?DAT_010affc0@@3HA, `0x010b06c0` ?DAT_010b06c0@@3HA |
| 27 | - | W1 D W3 C W4 D W8 D | W2 W5 | definition | the original has no locator either (a class compiled without RTTI): W5's D is a slot the original fills, so it passes all 146; W2 passes the ones an object's own copy reaches (its 115 are the rest) | strict 27 | `0x010adbc8` ??_7Resource@@6B@, `0x010ade9c` ??_7FUN_00b60b10@@6B@ |
| 9 | - | W1 D W3 D W4 D W5 D W6 D W7 D | W8 | definition | W8 passes the 9 missing imports as OK: every caller is dead in the original too; the others class the absent slot D debt | dead 9 | `0x00fdf144` kernel32.dll!GlobalMemoryStatus, `0x00fdf214` kernel32.dll!CreateFileW |
| 4 | - | W1 D W3 D W4 D W8 D | W2 W5 | definition | the original has no locator either (a class compiled without RTTI): W5's D is a slot the original fills, so it passes all 146; W2 passes the ones an object's own copy reaches (its 115 are the rest) | strict 4 | `0x010adad0` ??_7BlobObj@@6B@, `0x010b8004` ??_7?$PrimArray@PAX@@6B@ |
| 2 | R10 | W4 D W5 D W7 A | - | definition | every method that judged it flags it; the classes name what each compares (A a shorter storage, B other bytes, C another storage, D an empty slot, F none) | strict 2 | `0x00fdf4c0` slot 7 of __xc_a, `0x01011398` slot 51133 of __xc_a |
| 2 | - | W1 D | W2 W3 W4 | definition | W1 counts every run a code store or `??_7` name starts as a vftable: 268 without a locator, 122 more than the 146 classes the link places, which the others count | strict 2 | `0x010b0338` ?DAT_010b0338@fnv_00b8c070@@3HA, `0x010bab28` ?DAT_010bab28@@3HA |
| 1 | R8 | W4 D W5 D W7 C | - | definition | every method that judged it flags it; the classes name what each compares (A a shorter storage, B other bytes, C another storage, D an empty slot, F none) | strict 1 | `0x00fdf4b0` slot 3 of __xc_a |
| 1 | - | W1 B W5 F | W7 W8 | definition | the runtime initialisers the relink leaves to libcpmt's own table: D (an entry the relink does not run there) for W4/W5, A or C (order, the wide stream) for W7 | strict 1 | `0x010113c4` C initializer |
| 1 | - | W2 C W3 D W4 D W5 C | W1 W8 | definition | a vftable copy holding `_fnv_unreachable` past the original's end (W3, W4: D debt) with two storages of equal slots (W2, W5: C notes); W1 and W8 count the traps in their acceptance | strict 1 | `0x0102e388` ??_7P@@6B@ |
| 1 | - | W3 D W4 D | W1 W2 W5 | definition | W3 and W4 class a vftable whose copy holds `_fnv_unreachable` past the original's end as D debt; W1, W5 and W8 count the same 110 trap fields in their acceptance without classing the item | strict 1 | `0x010cea04` ?str_010cea04@@3PADA |
| 1 | R10 | W1 D W5 F W7 A | W8 | definition | the runtime initialisers the relink leaves to libcpmt's own table: D (an entry the relink does not run there) for W4/W5, A or C (order, the wide stream) for W7 | strict 1 | `0x00fdf4a4` C++ dynamic initializer |
<!-- /compile:disagree-debt -->

**Note.**

<!-- compile:disagree-note -->
| items | rule | flagged by | passed by | why | line | live (W8) | e.g. |
|---:|---|---|---|---|---|---|---|
| 1,925 | - | W1 F | W3 W5 W7 | definition | W1 places an EH or code-pointer table only through a name or the relink's own references to it (its 5,498 unplaced data items); W3/W4/W5/W7 pair EH tables by structure, from the function's handler stub | slot 25 strict 1900 | `0x0113ec64` EH unwind map, `0x0113eca4` EH unwind map |
| 1,764 | - | W1 F W3 F W5 F | W8 | definition | W8 passes an item dead in both programs as OK; the others class what the relink lacks F | dead 1764 | `0x0057c960` ??0FUN_0057c960@@QAE@H@Z, `0x00658500` ?FUN_00658500@FgMatrixVT@@QBE?AU1@ABU1@@Z |
| 1,747 | - | W1 F | W3 W4 W5 W7 | definition | W1 places an EH or code-pointer table only through a name or the relink's own references to it (its 5,498 unplaced data items); W3/W4/W5/W7 pair EH tables by structure, from the function's handler stub | slot 25 strict 1722 | `0x0113ec40` EH function info, `0x0113ecac` EH function info |
| 1,387 | - | W1 F W5 F | W8 | definition | W8 passes an item dead in both programs as OK; the others class what the relink lacks F | dead 1387 | `0x00c90420` ?FUN_00c90420@@YAXH@Z, `0x00c90480` ?FUN_00c90480@@YAHXZ |
| 1,074 | - | W5 A | W1 W3 W4 | definition | W5 measures a read-only item to the next known start; the rest is zero (padding) in the original (its 1,106 A notes); the others end the item at its structure | dead 7 slot 11 strict 1056 | `0x01101564` base class array, `0x0110159c` base class array |
| 444 | R7 | W5 C | W3 W7 W8 | definition | W5 notes code reached at a second storage with the original's code (ICF folds, inline copies: 1,059) or a call to another copy of equal behaviour; the others judge it equal through T | strict 444 | `0x00eea770` corr@00eea770, `0x00eea7f0` corr@00eea7f0 |
| 373 | - | W2 C | W1 W3 W4 W5 | definition | W2 counts a second read-only storage of the same bytes as a C note (824); W1/W3/W4/W5 judge read-only data by content | strict 373 | `0x01012058` $SG4171, `0x01012cb0` $SG2967 |
| 373 | - | W3 F | W1 W4 W5 W8 | definition | W3 classes as F a placed function its relink analysis made no function of (380: 255 reached only by pointer, 248 of them slots of the locator-less vftables); the others place it by name | dead 13 slot 14 strict 346 | `0x004012d0` ??1FUN_004012d0_shell@@UAE@XZ, `0x00401ac0` ??1FUN_00401ac0@@UAE@XZ |
| 308 | R7 | W5 C | W3 W7 | definition | W5 notes code reached at a second storage with the original's code (ICF folds, inline copies: 1,059) or a call to another copy of equal behaviour; the others judge it equal through T | strict 308 | `0x00eea778` corr@00eea778, `0x00eea783` corr@00eea783 |
| 301 | - | W3 F W5 F | W8 | definition | W8 passes an item dead in both programs as OK; the others class what the relink lacks F | dead 301 | `0x00eff2a0` EH tail of 0x00658500, `0x00f1d1d8` unwind funclet |
| 243 | - | W2 C | W3 W4 W5 | definition | W2 counts a second read-only storage of the same bytes as a C note (824); W1/W3/W4/W5 judge read-only data by content | strict 243 | `0x01012600` $SG3667, `0x01014380` $SG35796 |
| 217 | R7 | W1 C W5 C | W4 W7 | definition | W1 and W5 note an EH handler stub placed twice or folded by ICF; W4/W7/W8 judge it equal | strict 217 | `0x00eea7d1` __ehhandler$??0FUN_00402820@@QAE@XZ, `0x00eea7fb` __ehhandler$??1FUN_00403d50@@QAE@XZ |
| 196 | R10 | W7 A | W1 W3 W4 W5 W6 W8 | definition | W7 alone compares the IAT's slot order (A notes); the others pair slots by DLL and name | strict 196 | `0x00fdf000` advapi32.dll!RegCreateKeyExA, `0x00fdf014` advapi32.dll!GetUserNameA |
| 189 | - | W5 F | W3 | definition | W5 classes as F every relocation target nothing in the relink stands for; W3 serves it by an equal constant or the same table | strict 189 | `0x010f1e18` corr@010f1e18, `0x010f1e28` corr@010f1e28 |
| 163 | - | W1 F W7 B | W3 W4 W5 | definition | W1 does not place the FuncInfo (as above); W7 notes the second compile's own FuncInfo next to it | strict 163 | `0x0113ee48` EH function info, `0x0113eeec` EH function info |
| 129 | - | W2 C | W1 W4 W5 | definition | W2 counts a second read-only storage of the same bytes as a C note (824); W1/W3/W4/W5 judge read-only data by content | strict 129 | `0x01011f30` $SG5305, `0x01012320` $SG3711 |
| 119 | R7 | W1 C W5 C | W4 W7 W8 | definition | W1 and W5 note an EH handler stub placed twice or folded by ICF; W4/W7/W8 judge it equal | strict 119 | `0x00f0ece7` __ehhandler$?ConstructBounds@PlacementRange@@QA…, `0x00f0edc8` __ehhandler$?FUN_007dc0e0@C0E0Menu@@QAE_NHH@Z |
| 116 | - | W5 F | W8 | definition | W8 passes an item dead in both programs as OK; the others class what the relink lacks F | dead 116 | `0x00f1d1e0` __ehhandler$?FUN_00a0b420@TileV@@QAEXPAVTileVal…, `0x00f1d646` __ehhandler$?FUN_00a0f730@MgrQ@@QAEHPBDH@Z |
| 93 | R7 | W5 C W8 C | W1 W3 W4 | definition | W1 judges a call by T: another copy of equal code (ICF, the same code) matches; W3 judges a call by T and the same body; W4 judges a call by identity or the same content through ICF folding | slot 2 strict 91 | `0x0046ec10` ?ValidateFormIcons@FUN_0046ec10_cls@@QAEXXZ, `0x0046feb0` ?GetDLCIndex@TESDataHandler@@QAEHPBD@Z |
| 90 | - | W7 B | W1 W3 W4 W5 | definition | W7 notes the 254 functions with a second compile's FuncInfo (B notes) | strict 90 | `0x0115c638` EH function info, `0x0115c6f8` EH function info |
| 89 | - | W3 D | W5 | definition | W3 classes a placed data item with no reference in the relink's analysis as a D note (214) | dead 85 strict 4 | `0x01029578` .rdata$G01029528, `0x01029588` .rdata$G01029528 |
| 82 | R7 | W8 C | W1 W3 W4 W5 | definition | W1 judges a call by T: another copy of equal code (ICF, the same code) matches; W3 judges a call by T and the same body; W4 judges a call by identity or the same content through ICF folding; W5 notes a call to another copy only where it reaches the item | strict 82 | `0x0042fa60` ?FUN_0042fa60@B42FA60Allocator@@QAEXPAUB42FA60E…, `0x00430000` ?FUN_00430000@BSSimpleArrayShell_FUN_00430000@@… |
| 68 | - | W1 F W5 F | W7 | definition | W1 and W5 do not place the runtime's SEH4 tables and filters; W7 pairs them by walking the start-up code | strict 68 | `0x0117fc68` SEH4 scope table of _xRTDynamicCast+0x3 (rtti.o…, `0x0117fc88` SEH4 scope table of ?__ArrayUnwind@@YGXPAXIHP6E… |
| 59 | - | W3 F | W8 | definition | the original reaches it and W8 maps it in the relink (by name, as a twin of the same bytes, or as a runtime section); the F methods' translation does not place it | strict 59 | `0x00ec3246` ??0_Mutex@std@@QAE@XZ, `0x00ec3685` ??_G_Locimp@locale@std@@MAEPAXI@Z |
| 51 | - | W7 B | W1 W3 W4 W5 W6 W8 | definition | W7 alone compares the import hints (B notes) | strict 51 | `0x00fdf3a0` binkw32.dll!_BinkSetSoundSystem@8, `0x00fdf3a4` binkw32.dll!_BinkClose@4 |
| 44 | - | W6 E | W1 W4 W5 | definition | W6 alone measures run time; the static methods see the layout, not the values | strict 44 | `0x011f4400` _DAT_011f4400, `0x011fa2d0` ?DAT_011fa2d0@@3IA |
| 33 | - | W3 D | W1 W5 W6 | definition | W3 classes a placed data item with no reference in the relink's analysis as a D note (214) | dead 4 slot 1 strict 28 | `0x01183f98` .?AVExtraDataList@@, `0x01189508` .?AVBSCustomSplatterExtraData@@ |
| 29 | - | W3 D | W5 W6 | definition | W3 classes a placed data item with no reference in the relink's analysis as a D note (214) | dead 24 strict 5 | `0x011f3630` .bss$G011c3208, `0x011f6230` .bss$G011c3208 |
| 27 | - | W2 C | W4 W5 | definition | W2 counts a second read-only storage of the same bytes as a C note (824); W1/W3/W4/W5 judge read-only data by content | strict 27 | `0x0101c42c` $SG4970, `0x0101c664` $SG3804 |
| 27 | - | W3 F | W7 W8 | definition | the original reaches it and W8 maps it in the relink (by name, as a twin of the same bytes, or as a runtime section); the F methods' translation does not place it | strict 27 | `0x00ec7af9` __initp_misc_invarg, `0x00ecc334` _fast_error_exit |
| 26 | R7 | W1 F W3 C W5 F | - | definition | every method that judged it flags it; the classes name what each compares (A a shorter storage, B other bytes, C another storage, D an empty slot, F none) | strict 26 | `0x011c19d4`, `0x011c19d8` |
| 22 | - | W2 A | W1 W4 W5 | definition | W2's A notes: a constant whose original item runs on to the next boundary; every reference reads only the declared bytes (bytes.md decodes every read: none reads past) | strict 22 | `0x01023934` ?g_f1@@3MA, `0x01023b88` ?DAT_01023b88@@3NA |
| 22 | - | W3 F | W8 | definition | W8 passes an item dead in both programs as OK; the others class what the relink lacks F | dead 22 | `0x00ec3241` ?uncaught_exception@std@@YA_NXZ, `0x00ec3277` ?_Lock@_Mutex@std@@QAEXXZ |
| 21 | - | W1 C W2 C W4 C | W5 | definition | read-only constants several units define, both copies pointed at (W1 41, W4 39 notes); W5 counts read-only copies of equal bytes as OK (1,508) | strict 21 | `0x01011588` _DAT_01011588, `0x01012060` ?g_dZero@@3NA |
| 20 | - | W6 E | W1 W3 W4 W5 | definition | W6 alone measures run time; the static methods see the layout, not the values | strict 20 | `0x011c54f0` ?DAT_011c54f0@@3HA, `0x011c54f4` ?DAT_011c54f4@@3IA |
| 19 | R7 | W5 C W8 C | W1 W4 | definition | W1 judges a call by T: another copy of equal code (ICF, the same code) matches; W4 judges a call by identity or the same content through ICF folding | strict 19 | `0x00b74210` ?FUN_00b74210@ShaderCompiler@@QAEXXZ, `0x00b8bdb0` ?InitScanBlendPass@FUN_00b8bdb0_cls@@QAEXXZ |
| 17 | - | W5 F | W7 | definition | F where the relink places nothing; W7 place or serve it (another storage, a twin, an equal constant) | dead 1 strict 16 | `0x00ecc488` __try filter 1 of ___tmainCRTStartup+0x3 (wincr…, `0x00ecc49c` __try handler 1 of ___tmainCRTStartup+0x3 (winc… |
| 16 | R2 | W3 C | W1 W4 W5 W6 | definition | W1 keys a wrong-class reference on the function or handler array that holds it; W4 keys the SpeedTree catches on the 29 FuncInfos (P9) and casts on the descriptor; W5 keys the SpeedTree catches on the descriptor 0x01185d14 it sees at two storages; W6 compares a descriptor's run-time bytes; which descriptor code passes is not data | slot 1 strict 15 | `0x011ab728` .?AVNiShader@@, `0x011ac5e0` .?AV?$basic_ios@DU?$char_traits@D@std@@@std@@ |
| 16 | R7 | W8 C | W3 W4 | definition | W3 judges a call by T and the same body; W4 judges a call by identity or the same content through ICF folding | strict 16 | `0x00ec30b0` __Xlen, `0x00ec30e8` ?StrXran@@YAXXZ |
| 15 | R7 | W5 C W7 C | W3 W8 | definition | W3 judges a call by T and the same body; W8 counts the same reference by item | strict 15 | `0x00f1cfc6` corr@00f1cfc6, `0x00f1cfdf` corr@00f1cfdf |
| 445 |  | 166 smaller groups |  |  | in the JSON |  |  |
<!-- /compile:disagree-note -->

**W6's run-time stops against the static methods** at the same address. The NVAPI table's two unnamed pairs
(0x011a6230, 0x011a6248) are the static methods' F (no relink storage): the loader stops at the first zero pair,
so the five named entries after it keep their stubs, which statically are the original's bytes. 0x011ac04a is
W1's D stop and W4's B note (and W5's and W8's past-the-island finding in `FUN_00a9bb60`). The five counts are
play state with no static counterpart, as `runtime.md` says:

<!-- compile:runtime -->
| address | name | W6 category | the static methods there |
|---|---|---|---|
| `0x011a6230` | relocation target | unnamed gap | W1 F/note W5 F/note W8 OK |
| `0x011a6238` | ?DAT_011a6238@@3P6AXXZA | DLL pointer left at its stub | W1 OK W4 OK W5 OK W8 OK |
| `0x011a6240` | _fnv_data_011a6240 | DLL pointer left at its stub | W1 OK W4 OK W5 OK W8 OK |
| `0x011a6248` | relocation target | unnamed gap | W1 F/note W5 F/note W8 OK |
| `0x011a6250` | ?DAT_011a6250@@3P6AXXZA | DLL pointer left at its stub | W1 OK W4 OK W5 OK W8 OK |
| `0x011a6258` | _fnv_data_011a6258 | DLL pointer left at its stub | W1 OK W4 OK W5 OK W8 OK |
| `0x011a6398` | _fnv_data_011a6398 | DLL pointer left at its stub | W1 OK W4 OK W5 OK W8 OK |
| `0x011aa070` | ?DAT_011aa070@@3JA | play state | W1 OK W4 OK W5 OK |
| `0x011ac04a` | corr@011ac04a | unnamed gap | W1 D/stop W3 OK W4 B/note |
| `0x01202da0` | ?DAT_01202da0@@3HA | play state | W1 OK W4 OK W5 OK |
| `0x01267e60` | ?DAT_01267e60@@3HA | play state | W1 OK W4 OK W5 OK |
| `0x01268188` | ?g_ctrA@@3HA | play state | W1 OK W3 OK W4 OK W5 OK |
| `0x01268318` | ?DAT_01268318@@3HA | play state | W1 OK W4 OK W5 OK |
<!-- /compile:runtime -->

**What the compile corrects in the reports** (each checked here, outside every tool). These are corrections to the
merged reports: the reports stay as merged, and this section is the record. The manager accepted the first three on
2026-11-04.

- *W3's address-fields stops at 0x00fc791c, 0x00fc7926, 0x00fde577, 0x00fde581 and 0x010a3dcc are not findings*
  (corrects `ghidra.md`, "Findings by rule", `address-fields`).
  W3's T gives a code.obj island the extent of Ghidra's function there. `.text$fnv00fc791c` is 10 bytes (the map:
  `0001:00a8e450 00000016H`, 12 bytes of alignment padding, then the island at 0x00e8f45c). So W3 compares the
  original's 0x00fc7926.. (the listed initialiser `??__Eg_0126fc94`, whose relink copy is at 0x00f0b1f0) with the
  next island in the relink, `.text$fnv00fc8090` at 0x00e8f470: "an address on one side, a number on the other",
  in both directions. The literal at 0x010a3dcc is the same stretch over a 4-byte constant. W1, W5 and W7 compare
  those bytes equal. `ghidra.md`'s "code.obj's copies of two atexit stubs holding stale original addresses" is
  this. W3's other 4 address-fields stops are real (the `"@\nT"` literal, QuantityMenu's `int`, TrapEntry's slot
  1; and 0x01270a6c, where T places the decomp's `_FUN_00ec61c0` at libcmt memset's address, which is W5's memset
  group).
- *FUN_00853de0 (and 0x011a11fc) is not a stop* (corrects `reloc.md` "Other stops", `ghidra.md` `bind-by-address`,
  `linkrecords.md` P5 and `bytes.md`; `reach.md` is right). W1 (other), W3 (`bind-by-address`), W4 (P5) and W5 flag the base
  field `DAT_011a11fc - 4000`. W8 calls it a biased base, and the source agrees: `FUN_00853de0` reads
  `DAT_011a11fc[index - 1000]` only when `index >= 1000` (fnv_decomp `src/fallout/misc/saveload/bgssaveloadstructs.cpp`
  lines 116-123). The unit's map binds that name to the table at 0x011a219c = 0x011a11fc + 0xfa0, which globals.obj
  keeps whole, so every address the code forms is right in the relink.
- *`??_R0?AVTESObjectANIO@@@8` is bound to TESIdleForm's descriptor by five units, not three* (corrects `reloc.md`,
  rule 2's table): highprocess, bgsidlecollection, packageeventaction, tesidleform and tesobjectanio, in units.json
  (W8's count). `reloc.md`'s rule 2 table names the first three, though its cast list has all five units' casts.
- *All eight wrong-class casts reach the wrong class in reached code, not only `TESTopicInfo::InitItem`'s*
  (corrects `reach.md`, "C: verified code reaching another storage", "Only InitItem's reaches the wrong class in the
  relink's reached code"). The bytes of both images show all eight (b., "The wrong-class casts"), and all eight
  casting functions are on W8's own strict walk.

## b. The reconciliations

### The interior slots: 244, 82, 73, 67, 33, 14, 10

An interior slot is an address inside a vftable that the original's code points at directly (`call [0x010c4660]`,
slot 37 of `bhkCharacterProxy`'s 49). It matters because the link once cut a vftable copy there (launch 63). Seven
counts exist because each method defines the set otherwise:

| count | whose | definition | unit |
|---|---|---|---|
| 244 | `tools/link.py`'s log | every fine bound of its own generator that falls inside its runs: relocation targets from code and data, A1.4 names, placement ends it did not judge bogus, over runs from RTTI-propagated vftables to the next placement (`symbols.md`) | boundaries of link.py's model; no list is written (`linkrecords.md`) |
| 82 | W2 | addresses inside any run of relocated code pointers that the original's code points at or a unit names without defining, minus run starts, defined slots and `??_7` names | addresses |
| 73 | W5 | targets of the original's DIR32 code fields strictly inside any run of code pointers, not a vftable start | addresses |
| 67 | W3 | slots of the vftables W3 compares that any reference Ghidra records from an instruction points at (computed ones included) | addresses |
| 33 | W8 | relocated pointers of the original's code to a slot past the first of a W8 vftable (work list, `??_7` names, locator scan) | sites, at 15 addresses |
| 14 | W1 | relocated fields of the original's code strictly inside a vftable run (code stores, `??_7` names, the work list) | addresses, at 33 sites |
| 10 | W4 | the same, over the 2,324 vftables the link places | addresses |

The address sets, pairwise (row ∩ column):

<!-- compile:interior-pairs -->
|  | addresses | W1 | W2 | W3 | W4 | W5 | W8 |
|---|---:|---:|---:|---:|---:|---:|---:|
| W1 | 14 | 14 | 14 | 13 | 8 | 14 | 13 |
| W2 | 82 | 14 | 82 | 13 | 10 | 73 | 15 |
| W3 | 67 | 13 | 13 | 67 | 8 | 13 | 13 |
| W4 | 10 | 8 | 10 | 8 | 10 | 10 | 10 |
| W5 | 73 | 14 | 73 | 13 | 10 | 73 | 15 |
| W8 | 15 | 13 | 15 | 13 | 10 | 15 | 15 |
<!-- /compile:interior-pairs -->

The narrow sets (W1, W4, W8) together, slot by slot:

<!-- compile:interior-list -->
| slot | counted by | where (W4, else W1) | W1 fields | W3 | W8 sites |
|---|---|---|---|---|---|
| `0x0101a8f0` | W1 W2 W3 W4 W5 W8 | slot 2 of the vftable at 0x0101a8e8 | run 0x0101a8e8, 1 fields | slot 2 of 0x0101a8e8, 1 refs | vftable 0x0101a8e8, 1 sites |
| `0x0104e198` | W1 W2 W3 W5 W8 | run 0x0104e190, 1 fields | run 0x0104e190, 1 fields | slot 2 of 0x0104e190, 1 refs | vftable 0x0104e190, 1 sites |
| `0x01071af4` | W1 W2 W3 W4 W5 W8 | slot 2 of the vftable at 0x01071aec | run 0x01071aec, 2 fields | slot 2 of 0x01071aec, 2 refs | vftable 0x01071aec, 2 sites |
| `0x010b0338` | W2 W4 W5 W8 | slot 8 of the vftable at 0x010b0318 |  |  | vftable 0x010b0318, 1 sites |
| `0x010b7eb0` | W1 W2 W3 W4 W5 W8 | slot 2 of the vftable at 0x010b7ea8 | run 0x010b7ea8, 4 fields | slot 2 of 0x010b7ea8, 4 refs | vftable 0x010b7ea8, 4 sites |
| `0x010b7f08` | W1 W2 W5 | run 0x010b7f00, 3 fields | run 0x010b7f00, 3 fields |  |  |
| `0x010bab28` | W2 W4 W5 W8 | slot 60 of the vftable at 0x010baa38 |  |  | vftable 0x010baa38, 2 sites |
| `0x010c4660` | W1 W2 W3 W4 W5 W8 | slot 37 of the vftable at 0x010c45cc | run 0x010c45cc, 1 fields | slot 37 of 0x010c45cc, 1 refs | vftable 0x010c45cc, 1 sites |
| `0x010c4cec` | W1 W2 W3 W4 W5 W8 | slot 2 of the vftable at 0x010c4ce4 | run 0x010c4ce4, 3 fields | slot 2 of 0x010c4ce4, 3 refs | vftable 0x010c4ce4, 3 sites |
| `0x010c4dc0` | W1 W2 W3 W5 W8 | run 0x010c4db8, 3 fields | run 0x010c4db8, 3 fields | slot 2 of 0x010c4db8, 3 refs | vftable 0x010c4db8, 3 sites |
| `0x010c53b8` | W1 W2 W3 W5 W8 | run 0x010c53b4, 1 fields | run 0x010c53b4, 1 fields | slot 1 of 0x010c53b4, 1 refs | vftable 0x010c53b4, 1 sites |
| `0x010c53bc` | W1 W2 W3 W5 W8 | run 0x010c53b4, 3 fields | run 0x010c53b4, 3 fields | slot 2 of 0x010c53b4, 3 refs | vftable 0x010c53b4, 3 sites |
| `0x010c7318` | W1 W2 W3 W4 W5 W8 | slot 2 of the vftable at 0x010c7310 | run 0x010c7310, 4 fields | slot 2 of 0x010c7310, 5 refs | vftable 0x010c7310, 4 sites |
| `0x010c8d08` | W1 W2 W3 W4 W5 W8 | slot 2 of the vftable at 0x010c8d00 | run 0x010c8d00, 3 fields | slot 2 of 0x010c8d00, 3 refs | vftable 0x010c8d00, 3 sites |
| `0x010c8d1c` | W1 W2 W3 W4 W5 W8 | slot 2 of the vftable at 0x010c8d14 | run 0x010c8d14, 3 fields | slot 2 of 0x010c8d14, 3 refs | vftable 0x010c8d14, 3 sites |
| `0x010cf9d4` | W1 W2 W3 W5 W8 | run 0x010cf9c8, 1 fields | run 0x010cf9c8, 1 fields | slot 3 of 0x010cf9c8, 1 refs | vftable 0x010cf9c8, 1 sites |
<!-- /compile:interior-list -->

<!-- compile:interior-broad -->
| counted by (outside W1, W4 and W8) | slots |
|---|---:|
| W2 W5 | 57 |
| W3 | 54 |
| W2 | 9 |
<!-- /compile:interior-broad -->

What the sets say:

- **W1 and W8 measure the same thing over two vftable sets**: relocated pointers of the original's code into a
  vftable run. W1 reports 14 addresses (33 fields), W8 33 sites (15 addresses). W8 has 0x010b0338 and 0x010bab28
  (3 sites), slots of the no-RTTI vftables 0x010b0318 and 0x010baa38 that W4 has too. W1 has 0x010b7f08 (3
  fields), in a run at 0x010b7f00 that neither W4 nor W8 takes as a vftable. The two 33s are equal by that balance,
  not by definition.
- **W4's 10 are W1's definition over the vftables the link places**: all 10 are in W8's set, 8 in W1's.
- **W5's 73 and W2's 82 count any run of code pointers** (tables of function pointers included). W5's 73 ⊂ W2's
  82; W2's 9 more are its F slots, which only names reach (`symbols.md`: 9 with no relink reference).
- **W3's 67** share 13 with W1. Its 54 others are slots that only references Ghidra computes reach (refs.tsv
  rows of kind `i` without a relocation): numbers Ghidra took for addresses, or addresses an instruction computes.
- **244 cannot be intersected.** It is a log line of link.py's own generator (no list in `link.json`), and two
  workers could not reproduce it (`symbols.md`, `linkrecords.md`).

Every method that checks them finds every interior slot inside its copy in the relink (W2: 73 reach their slot,
9 nothing; W4: 10 of 10; W5: 73 of 73; W8: 33 of 33; W1: 14 of 14 translated). No interior slot cuts a vftable on
this snapshot, which is launch 63's rule holding.

**For the spec** (proposed to the manager): count interior slots as distinct addresses of relocated fields of the
original's code strictly inside a vftable run, a run being one that a locator or a `??_7` name starts and that a
store of another vftable does not end. Count sites apart. That is W1's and W4's definition over W8's vftable set
and W1's runs together: 16 addresses on this snapshot (the table above). And retire "244" from docs/link.md: it
measures link.py, not the image.

### The listed functions the relink does not place: 2,881, 2,873, 2,863, 2,860, 2,852

units.json lists 68,667 function entries at 68,657 addresses (10 addresses are listed by two units). Each method
asks "is this listed function in the relink?" a little differently:

<!-- compile:unplaced -->
| listed addresses not placed | count |
|---|---:|
| units.json | 68,667 entries at 68,657 addresses (10 listed by two units) |
| W1 | 2,852 |
| W4 | 2,853 |
| W5 | 2,863 |
| W8 dead in both | 2,799 |
| W8 F | 36 |
| W8 twin | 27 |
| W8 | 2,862 |
<!-- /compile:unplaced -->

<!-- compile:unplaced-diff -->
| against W5's set |  | address | name |
|---|---|---|---|
| W1 | only W5 | `0x0052baf0` | ?ConstructFloatInterpolator@@YIXPAVNiFloatInterpolator@@@Z |
| W1 | only W5 | `0x00a9bdf0` | ?Reset@Pair@@QAEPAU1@XZ |
| W1 | only W5 | `0x00b4ab70` | _tr_static_init |
| W1 | only W5 | `0x00c31e50` | ??0FUN_00c31e50_cls@@QAE@XZ |
| W1 | only W5 | `0x00ee6e0a` | ?FUN_00ee6e0a@@YGJPBDIPBUD3DXMACRO@@PAUID3DXInclude@@00KPAP… |
| W1 | only W5 | `0x00ee6e46` | ?FUN_00ee6e46@@YGJPBDPBUD3DXMACRO@@PAUID3DXInclude@@00KPAPA… |
| W1 | only W5 | `0x00ee6e4c` | ?FUN_00ee6e4c@@YGJPBDPBXPAXIPAPAX3@Z |
| W1 | only W5 | `0x00ee81ec` | ?FUN_00ee81ec@@YA_JPAXH@Z |
| W1 | only W5 | `0x00ee81f2` | ?FUN_00ee81f2@@YAHPAX@Z |
| W1 | only W5 | `0x00ee81f8` | ?FUN_00ee81f8@@YAPAXPAXH@Z |
| W1 | only W5 | `0x00ee81fe` | ?FUN_00ee81fe@@YAXXZ |
| W4 | only W5 | `0x0052baf0` | ?ConstructFloatInterpolator@@YIXPAVNiFloatInterpolator@@@Z |
| W4 | only W5 | `0x00a9bdf0` | ?Reset@Pair@@QAEPAU1@XZ |
| W4 | only W5 | `0x00c31e50` | ??0FUN_00c31e50_cls@@QAE@XZ |
| W4 | only W5 | `0x00ee6e0a` | ?FUN_00ee6e0a@@YGJPBDIPBUD3DXMACRO@@PAUID3DXInclude@@00KPAP… |
| W4 | only W5 | `0x00ee6e46` | ?FUN_00ee6e46@@YGJPBDPBUD3DXMACRO@@PAUID3DXInclude@@00KPAPA… |
| W4 | only W5 | `0x00ee6e4c` | ?FUN_00ee6e4c@@YGJPBDPBXPAXIPAPAX3@Z |
| W4 | only W5 | `0x00ee81ec` | ?FUN_00ee81ec@@YA_JPAXH@Z |
| W4 | only W5 | `0x00ee81f2` | ?FUN_00ee81f2@@YAHPAX@Z |
| W4 | only W5 | `0x00ee81f8` | ?FUN_00ee81f8@@YAPAXPAXH@Z |
| W4 | only W5 | `0x00ee81fe` | ?FUN_00ee81fe@@YAXXZ |
| W8 | only W5 | `0x00b4ab70` | _tr_static_init |
<!-- /compile:unplaced-diff -->

- **2,863 (W5, and W4's own count 65,794 placed)**: the listed function's own symbol, found through the edited
  object, is in the map. W5's 2,873 are entries; 10 of them are a second unit's entry for an address placed
  through the other (`bytes.md`).
- **2,852 (W1)** places 11 more at their address under another name (`reloc.md`: 4,743 "under another name for
  the address"). Seven are six-byte import thunks the recipe lists as `FUN_` (0x00ee6e0a..0x00ee81fe). Three are
  functions another unit's copy stands for. The last is zlib's `_tr_static_init` (0x00b4ab70), which matches a
  static of that name in another unit's object. W4's JSON also gives the 10 a relink storage through another
  record, though its count stays 65,794. W4 explains why `_tr_static_init` is not placed: "this check matches a
  static by its object".
- **2,860 (W8)** is link.json's count over 68,655 addresses: link.py gives two listed addresses to libcmt
  (`__c_exit`'s copy 0x00eccf00, 0x00ece2f0), and its 65,795 includes `_tr_static_init`. By W8's own rows those
  2,860 are 2,799 functions dead in the original too, 36 F and 25 twins (the same bytes under another name). The
  table's 27 twins and 2,862 include the two libcmt addresses, and W8's set is W5's 2,863 minus `_tr_static_init`
  exactly. The two programs' reach differs on 61 listed functions only.
- **2,881 (docs/link.md)** is 68,655 − 65,774 from a link before launches 57-66.

So the statement for link.md: of 68,657 listed addresses, 65,794 are placed by their own object's symbol and
2,863 are not. link.py's own count is 65,795, because it takes `_tr_static_init` from another unit's static.
2,799 of the 2,860 link.py misses are dead in the original as well.

### The vftables without a locator at slot -1: 146, and 205 / 206 / 208 / 210

Two different sets hide in these numbers. **146 vftables have no locator in the original either**: classes the
original compiled without RTTI. That is a debt, not a fault. And **about 210 vftables have a locator in the
original that the relink's copy lacks**: vftables the decomp declares as plain data (`?DAT_01011d68@@3HA`,
`?kVtbl_ExtraDataList@@3PAPAXA`), which globals.obj copies as an island starting at the vftable itself, so slot -1
is whatever precedes the island.

<!-- compile:locators -->
| R5: slot -1 without the original's locator | vftables | W1 | W2 | W3 | W4 | W5 | W8 |
|---|---:|---:|---:|---:|---:|---:|---:|
| W1 | 208 | 208 | 2 | 208 | 1 | 205 | 0 |
| W2 | 2 | 2 | 2 | 2 | 0 | 2 | 0 |
| W3 | 210 | 208 | 2 | 210 | 1 | 205 | 0 |
| W4 | 1 | 1 | 0 | 1 | 1 | 1 | 0 |
| W5 | 206 | 205 | 2 | 205 | 1 | 206 | 0 |
| W8 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
<!-- /compile:locators -->

- **205 are in W1, W3 and W5 alike.**
- **W1's 208** = 205 + 3 whose relink slot -1 holds another item's pointer (0x0109bd90, 0x010cf060, 0x010eb000;
  W1's "other target"). W5 keys those 3 on the original's locator records (0x01125414, 0x01133524, 0x0113aeec),
  which it finds reached at a function's storage.
- **W3's 210** = W1's 208 + 2 whose slot -1 holds another class's locator: hkpConvexListAgent 0x010cebf0 reads
  hkpSimpleClosestContactCollector's, and 0x010f0c80 reads a NiTMapBase's for NiTStringPointerMap. W1 keys those
  2 on the RTTI records (rule 2: "3 RTTI records of 2 classes"); W5 keys them on the hierarchy records and
  descriptors behind them (the 0x01132e34.. and 0x0113d4f0.. rows above).
- **W5's 206** = 205 + QuantityMenu (0x010701c4), whose relink storage is a decomp `int` holding the first slot's
  address as a number. The others class that `int` under vftable identity (R4).
- **W2's 2** (0x010664c4, 0x010c771c) are the vftables a unit names as a vftable; W2 measures the others as data.
- **W4's 1** (0x010ce838) is the only one among the 2,324 vftables it treats as vftables. Of those, 2,182 slots -1
  hold the copy of the original's locator, and 6 runtime-library vftables (std exceptions, `ios_base`) hold the
  library's own locator of the same class (`linkrecords.md`). The other 210 are outside its universe, not missed.
- **W8's 0**: W8 compares a vftable's code-pointer slots, not slot -1.

So the union is 211 vftables, and every method's number is accounted for. Of the 211, 205 are on the strict walk
(W8's walk, re-run).

<!-- compile:no-rtti -->
| no locator in the original either (debt) | vftables | W1 | W2 | W3 | W3 decomp locator | W4 | W5 | W8 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| W1 | 268 | 268 | 115 | 117 | 29 | 146 | 0 | 146 |
| W2 | 115 | 115 | 115 | 115 | 0 | 115 | 0 | 115 |
| W3 | 117 | 117 | 115 | 117 | 0 | 117 | 0 | 117 |
| W3 decomp locator | 29 | 29 | 0 | 0 | 29 | 29 | 0 | 29 |
| W4 | 146 | 146 | 115 | 117 | 29 | 146 | 0 | 146 |
| W5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| W8 | 146 | 146 | 115 | 117 | 29 | 146 | 0 | 146 |
<!-- /compile:no-rtti -->

The 146 classes compiled without RTTI: W4 = W8 = 146 = W3's 117 (no locator in either image) + 29 (the relink
carries a decomp locator where the original has none, a C note in W3). W2's 115 ⊂ W3's 117: W2 passes the ones an
object's own copy reaches. W1's 268 = the same 146 + 122 runs W1 takes as vftables (a code store or a `??_7` name
starts them) that the others do not count. W5 classes none of them D: by its definition D is a slot the original
fills (its notes: 93 with no pointer at slot -1 in the relink, 53 with one).

### The wrong-class casts: one mechanism

**The mechanism.** `dynamic_cast<T*>` and `catch (T&)` push the address of T's type descriptor (`??_R0?AVT@@@8`).
The matcher checks that address through the unit's symbols map, never the name, so a unit may compile
`dynamic_cast<TESFaction*>` where the original casts to TESNPC and match byte for byte: its map binds
`??_R0?AVTESFaction@@@8` to 0x01183a1c, TESNPC's descriptor. The link then resolves names, not addresses. Most
units bind the same name to TESFaction's own descriptor (0x01184704), so the name stands for two addresses.
`redirect_descriptors` (launch 47) leaves a name bound at several addresses alone, by design ("there are none",
`docs/link.md`). link.exe resolves the name to one COMDAT, so the cast tests the wrong class. The records
(fnv_decomp `build/units.json`, the units' `symbols` maps; W8's `image_diff_reach_records.json` has the full list):

| name | bound to (the original's descriptor there) | by | elsewhere bound to |
|---|---|---|---|
| `??_R0?AVTESFaction@@@8` | 0x01183a1c (`.?AVTESNPC@@`) | lowprocess.cpp, bipedanim.cpp | 0x01184704 by 4 units |
| `??_R0?AVTESObjectANIO@@@8` | 0x01186a18 (`.?AVTESIdleForm@@`) | highprocess.cpp, bgsidlecollection.cpp, packageeventaction.cpp, tesidleform.cpp, tesobjectanio.cpp | 0x01186244 by tesobjectanio_iso_variant.cpp |
| `??_R0?AVActorValueInfo@@@8` | 0x011861dc (`.?AVBGSPerk@@`) | testopicinfo.cpp | 0x0119a554 by actorvalue.cpp |
| `??_R0?AVBGSPerk@@@8` | 0x0119a554 (`.?AVActorValueInfo@@`) | testopicinfo.cpp | 0x011861dc by 4 units |
| `??_R0?AVTESFaction@TESDataHandlerTypes@@@8` | 0x01184704 (`.?AVTESFaction@@`) | tesdatahandler.cpp | (a namespace the decomp invented; the right class) |

W8 counts 10 bindings of 5 names by 9 units naming another class, against 1,197 that name the original's class and
253 that differ by `struct`/`class` only.

**The casts it reaches, site by site.** W1 lists them (rule 2). Each was checked here in both images' bytes: the
descriptor the original's field holds, against the class name at the relink's target. The source line says whether
the cast stands alone or is one of a tried pair, and that decides whether the swap has an effect:

| site | source (fnv_decomp `src/`) | the cast | original / relink | effect |
|---|---|---|---|---|
| `BipedAnim::QueueBipedObjectLoads` +0x27 | `fallout_shared/bipedanim.cpp:558` | alone: `(TESNPC*)dynamic_cast<TESFaction*>(…)`, then `if (npc)` | TESNPC / TESFaction | NULL for every NPC: the NPC's biped parts and body-texture models are never queued (what loads them instead was not traced; the plays show the town's NPCs). Stop |
| `LowProcess::ResolvePackageTarget` +0x612 | `fallout/ai/lowprocess.cpp:1021` | alone: `TESFaction* faction = dynamic_cast<TESFaction*>(…->GetOwner()); if (faction) …` | TESNPC / TESFaction | an NPC owner gives no target where the original finds one; a faction owner passes where the original's cast rejects it. Stop |
| `BGSIdleCollection::InitItem` +0x5b | `fallout_shared/bgsidlecollection.cpp:26` | alone, its result used as a TESIdleForm | TESIdleForm / TESObjectANIO | NULL for every idle: the collection's slots are not resolved. Stop |
| `TESObjectANIO::InitItem` +0x55 | `fallout_shared/tesobjectanio.cpp:15` | alone | TESIdleForm / TESObjectANIO | `pObject` NULL where the original resolves the idle. Stop |
| `TESIdleForm::BuildIdleParentPath` +0x7b | `fallout_shared/tesidleform.cpp:132` | alone, `TESIdleForm* idle = dynamic_cast<TESObjectANIO*>(…)` | TESIdleForm / TESObjectANIO | every element NULL: the parent path is not built. Stop |
| `PackageEventActionData::InitItem` +0x2b | `fallout_shared/packageeventaction.cpp:16` | alone | TESIdleForm / TESObjectANIO | the idle not resolved, and the "Unable to find Idle" warning instead. Stop |
| `HighProcess::LoadGame` +0x718 | `fallout/ai/highprocess.cpp:338` | alone, stored as `(TESIdleForm*)` | TESIdleForm / TESObjectANIO | the saved idle restored as NULL on every load. Stop |
| `TESTopicInfo::InitItem` +0x374 and +0x3b1 | `fallout_shared/testopicinfo.cpp:472, 477` | a tried pair into one base pointer: the first cast, else the second, into `m_pPerkSkillStat` | +0x374: BGSPerk / ActorValueInfo; +0x3b1: ActorValueInfo / ActorValueInfo | **not harmless**: a pair would be if the relink only swapped the order, but it tests ActorValueInfo twice and BGSPerk never. A topic info linked to a perk gets NULL; one linked to an actor value works. Stop |

The bytes give the outcome at TESTopicInfo's two sites: both reach 0x01104158, actorvalue.obj's ActorValueInfo
descriptor, which that unit also names `?typeinfo_BGSPerk@@3HB` (its own misleading name, bound to 0x0119a554).
How link.py's binder arrives there is a reading, not traced in link.py. The second site would be rebound by its
original pointer (0x0119a554) to that pointer's owner, ActorValueInfo's descriptor, which is right. The first
stays on `??_R0?AVActorValueInfo@@@8`, a name two addresses share, which resolves by name to the same descriptor,
which is wrong.

**The three views agree once linked.** W1 keys the eight casts on the casting functions. W2, W3, W4 and W5 key the
same faults on the descriptors 0x01183a1c, 0x01186a18 and 0x011861dc. W3's "name-based redirect" is the same
`redirect_descriptors` behaviour seen from the image. W8 reports only TESTopicInfo's, which is a miss: the bytes
show all eight (the corrections in a.). The SpeedTree catches (29 clauses catching a decomp-invented class instead of
`std::exception`, `pe.md`) are this mechanism in EH tables. Those units' own descriptors are placed nowhere, so not
even the by-address rule would reach them (`linkrecords.md`, P9).

## c. The rules

One consolidated list of link rules from the eight reports. For each rule: its items in each method's JSON,
mapped by the method's own labels (W1 and W3 `rule`, W4's checks and patterns, the others' wording); the stop-grade
items in brackets; then the stop addresses across all methods, by liveness. A stop is "live" when the original's
strict walk (its entry point and initialiser tables) reaches the address, which is W8's walk re-run.

<!-- compile:rules -->
| rule | W1 | W2 | W3 | W4 | W5 | W6 | W7 | W8 | stop addresses | live (walk) | live (run time) | slot only | dead | no liveness | W6 evidence |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **R1** | 819 (819) | 1 (0) |  | 9 (1) | 25 (24) | 21 (0) | 22 (21) |  | 842 | 773 | 23 | 46 | 0 | 0 | 7 |
| **R2** | 41 (39) | 3 (3) | 35 (4) | 32 (32) | 9 (9) |  | 33 (33) | 1 (1) | 80 | 80 | 0 | 0 | 0 | 0 | 0 |
| **R3** | 6 (6) | 1 (1) | 7 (7) | 4 (3) | 25 (25) | 22 (8) |  | 21 (21) | 41 | 39 | 0 | 0 | 2 | 0 | 8 |
| **R4** | 3 (3) | 7 (7) | 23 (13) | 10 (10) | 11 (11) |  |  | 9 (9) | 22 | 22 | 0 | 0 | 0 | 0 | 2 |
| **R5** | 214 (214) | 2 (2) | 208 (208) |  | 221 (220) |  |  |  | 229 | 222 | 0 | 7 | 0 | 0 | 1 |
| **R6** | 3 (2) | 3 (2) | 1 (1) | 3 (3) | 5 (5) |  |  |  | 6 | 6 | 0 | 0 | 0 | 0 | 0 |
| **R7** | 2 (0) |  | 63 (3) | 2 (1) | 1,270 (2) |  | 44 (1) | 241 (0) | 7 | 7 | 0 | 0 | 0 | 0 | 0 |
| **R8** | 1 (1) | 1 (0) |  | 1 (1) | 1 (1) | 4 (0) | 1 (0) |  | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| **R9** | 3 (3) | 2 (2) |  | 3 (3) | 7 (7) |  |  |  | 7 | 6 | 0 | 1 | 0 | 0 | 0 |
| **R10** |  |  |  |  |  |  | 232 (0) |  | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
<!-- /compile:rules -->

**R1, TLS: one storage per original TLS offset.** Give `.tls` the original's 708-byte template with its initial
bytes, and bind every SECREL field of verified code by the original's offset. Keep `__tls_index` the runtime's.
- Whole image: W1 has 1,994 TLS fields in 831 functions, reaching 32 original offsets through 221 relink offsets.
  21 offsets have 2 to 104 copies; 13 are written through one copy and read through another; 7 copies start with
  other initial values (+0x2b4: 44 of its 51 copies start at 0 where the original has 0x3b); one copy, +0x288's
  for `FUN_005aa350`, lies past the 0x1a040-byte template. W7 has 1,998 accesses to 30 offsets in 844 functions.
  The difference is two fields W1 reads a byte late; capstone confirms all 1,998 (`pe.md`, "W1 against W7"). W5
  has 30 offsets at 219 relink offsets, 21 at two or more. W4 has the template (106,560 bytes against 708) and 7
  TLS duplicates as notes. link.json: 1,980 "TLS bound by name", 22 "rebound (image, TLS)". `__tls_index` has two
  storages: libcmt's (1,060 fields, the loader writes it) and the decomp's `?DAT_0126fd98@@3IA` (11 fields, never
  written, right by luck since the index is 0) (W5, W1, W4 P6).
- Stops: 819 functions (W1), 773 of them live by the walk; and 23 TLS variables (W5, W7), live at run time by W6's
  proof of the rule (the walk cannot see `.tls`).
- Worked example (W6): the per-thread save-load flags at the original's TLS+0x294. `SetThreadAllowChanges`
  (FUN_004623f0, fallout_shared/tesdatahandler.cpp) writes its copy at +0xc07c; `GetThreadAllowChanges`
  (FUN_00462480, staging/blk_00460000_od.cpp) reads its own at +0x12074. Loading records 390 placed references of
  FalloutNV.esm as changed in every relink save (d. below).

**R2, descriptor identity by the site's original pointer.** A reference from verified code or a verified EH table
or RTTI record whose original target is a type descriptor binds to the descriptor at that address (the image's
pointer at the spot). This holds also when the name it carries is bound to several addresses, and for the caught
type of a catch clause.
- Whole image: W1 has 381 unit bindings of `??_R0` names, 5 of them naming another class, and 33 relink fields
  reaching another class's descriptor: 8 casts, 29 catch clauses, 3 RTTI records (with 3 more as their
  consequence). W8 has 1,460 bindings: 10 another class, 253 `struct`/`class` only. W7 has 29 catch clauses, 1
  descriptor and 3 throw items. W5 has 17 descriptor addresses reached at two storages (14 with other bytes). W3
  has 4 stops, 24 second storages of the same name and 7 locators of the same class at another storage (notes).
- Stops: 80 addresses (29 FuncInfos, 27 + 2 handler arrays, 2 try-block maps, the casting functions, the
  descriptors, the throw records), all live.
- Worked example: `TESTopicInfo::InitItem` at 0x0061d604 pushes ActorValueInfo's descriptor where the original
  pushes BGSPerk's: testopicinfo.cpp's map has the two names swapped (W8, W1, W2-W5). Its second cast tests
  ActorValueInfo too, so a topic info linked to a perk gets NULL. Every one of the eight casts changes what its
  code gets (b., "The wrong-class casts", site by site).

**R3, islands: whole extent, and name + offset by address.** globals.obj covers an original item's whole extent:
unnamed bytes between two islands of one item, and arrays the decomp declares as a pointer. A reference written as
a name plus an offset that runs past that name's storage binds by the original address it stands for.
- Whole image: W5 has 47 fields in 25 functions reaching 11 original addresses (9 writable). W8 has 41 places in 21
  functions over 5 gaps. W1 has 3 fields in 5 functions. W3 has 10 stops (one is the biased base above, so 9). W4
  has 3 (P4). W6 has 17 unnamed gaps (3 stops: NVAPI's two zero pairs, 0x011ac04a), 5 NVAPI entries left at their
  stub, and `g_aQuadB`'s last element never written; across the image 565 island pairs sit at an unnamed gap of
  1-16 bytes and are placed at another distance (46 in `.data`). W8 withdrew its first reading, "a lost addend":
  all 5,358 nonzero addends of listed functions' DIR32 relocations are kept (`reach.md`), so "keep the original
  addends" is not a rule.
- Stops: 41 addresses, 39 live.
- Worked example: `??1FUN_00bbc9c0` at +0x17f writes `shaderConstants + 16` (the original's 0x01201100) with
  `rep movsd`. The name's island ends at the original's 0x012010fc, so the relink writes the storage of
  0x01201170 (W8's record: lighting30shader.obj, the function's COMDAT, offset 0x17f, DIR32, addend 16 kept).

**R4, vftable identity.** Every reference to a vftable address reaches the one copy with the original's extent,
whatever stands for it in the unit: its own static (`_g_vtblAgent`), a 1-slot `??_7` another unit defines, a
globals.obj 4-byte stub (`?DAT_0104e3e8@@3PAXA`), an `int` holding the first slot's address, or an `$SG` literal
whose bytes spell it.
- Whole image: W1 has 18 references at 9 vftables reaching a shorter storage. W2 has 7 stops (0x0102f13c,
  0x01030b0c, 0x01030bf4, 0x01066c5c, 0x010701c4, 0x010ce838, 0x010d7bb8). W3 has 5 `vftable-reference`, 2
  `one-vftable-storage` stops (and 9 identical copies as notes), 1 literal, 1 island extent (TrapEntry) and 1 slot.
  W4 has P1-P3 and P7. W8 has 6 vftables, 3 storing functions and TrapEntry's missing slot 1 (F stop).
- Stops: 22 addresses, all live.
- Worked example: `hkpBvTreeStreamAgent`'s deleting destructor (FUN_00d2eae0, +0x3) stores the object's own
  `_g_vtblAgent` (relink 0x00fba400: 4 slots, then another class's function, 0, the trap) where the original stores
  its 14-slot vftable (0x010ce838; the relink's copy is 0x0105d468). W6 measured 73 such stores in one play (d.).

**R5, a vftable copy starts at slot -1.** An island that begins at a vftable whose original has a locator pointer
at slot -1 begins 4 bytes earlier, and the locator (with its hierarchy, option A's copy) comes with it.
- Whole image: 211 vftables (b. above), 205 stored or pointed at by the relink's code (W5; W3: 207).
- Stops: 229 addresses = the 211 vftables + 18 RTTI records behind a wrong slot -1. 222 are live.
- Worked example: `BaseFormComponent`'s vftable 0x01011d68 (alchemyitem.cpp's `?DAT_01011d68@@3HA`). The original's
  slot -1 points at the locator 0x01101f38; the relink's copy at 0x00fd8488 has 0 there, so `typeid` or
  `dynamic_cast` on such an object reads a null locator (W1, W5).

**R6, literals, statics and aliases keep the original's read-only bytes.** At an address of the original's
read-only data, a definition stays only when its bytes are the original's over what the code reads. That covers
statics and every named constant, not only `$SG`/`??_C@`/`__real@` names and externals. An alias
(`/ALTERNATENAME`) whose target is a literal names the original's copy unless the literal holds the original's
bytes. A literal never stands for writable data. And a static that an object registers in `.CRT$XCU` with an
initialiser no unit lists was initialised at compile time in the original. The link runs the original's
initialiser table and drops the objects' own registrations, so such a static must take the original's bytes.
- Whole image: W1 has 1 (PathBounds). W2 has 2 B stops (0x010231d8: 256.0 read as 200.0 by 11 of 24
  references; 0x011872b4: a writable 88-byte buffer read at the literal `"CELL:"` by 8 of 9). W4 has P1 and P2.
  W5 has kNegMax and the 200.0.
- Stops: 6, all live.
- Worked example: kNegMax (0x01015f5c, −FLT_MAX in the original). blk_00680000_od.cpp declares
  `static const float NEG_INFINITY_69B = -NI_INFINITY_69B;` (line 3132), which VC9 initialises at run time:
  the object registers `??__ENEG_INFINITY_69B@@YAXXZ` in `.CRT$XCU` (checked in
  `C:/fnv-toolchain/obj/src/staging/blk_00680000_od.obj`). The link runs the original's initialiser table and drops
  the objects' own registrations (docs/link.md step 3), so the static stays 0.0, and `PathBounds69B::FUN_0069be00`
  reads 0.0 where the original reads −FLT_MAX.
- The reach of the `.CRT$XCU` clause, counted over the built objects (`compile.py`, `crt_registrations`: every
  `.CRT$XCU` relocation of every object in `C:/fnv-toolchain/obj`, against every symbol units.json lists):

<!-- compile:crt -->
7 of the objects' 10,526 `.CRT$XCU` registrations name an initialiser no unit lists:

| object | initialiser | the static in the original | what it means |
|---|---|---|---|
| `src/fallout_shared/tempeffects/bstempeffectsimpledecal.obj` | `??__E?ms_pPreloadDecalDataFile@BSTempEffectSimpleDecal@@1V?…` | `0x011d6c40` (.bss) | zero in the original's file; not R6 |
| `src/fallout_shared/tempeffects/bstempeffectsimpledecal_ob1_variant.obj` | `??__E?ms_pPreloadDecalDataFile@BSTempEffectSimpleDecal@@1V?…` | - | no original address (a decomp-only static); not R6 |
| `src/gamebryo2.2/corelibs/nimain/nitrishapedata_h_unit.obj` | `??__Es_SNAMemBlocks@@YAXXZ` | - | no original address (a decomp-only static); not R6 |
| `src/havok/physics/utilities/visualdebugger/viewer/dynamics/hkprigidbodycentreofmassviewer.obj` | `??__Eforce_vtable@fnv_00d6a1f0@@YAXXZ` | - | no original address (a decomp-only static); not R6 |
| `src/staging/blk_00680000_od.obj` | `??__ENEG_INFINITY_69B@@YAXXZ` | `0x01015f5c` (.rdata) | an original constant, initialised at compile time: R6 (its bytes are the original's) |
| `src/staging/blk_00ac0000_od_ob1_variant.obj` | `??__E?id@?$codecvt@DDH@std@@2V0locale@2@A@@YAXXZ` | `0x011c33e0` (.bss) | zero in the original's file; not R6 |
| `src/staging/blk_00ac0000_od_ob1_variant.obj` | `??__E?id@codecvt@fnv_00acfab0@@2U02@A@@YAXXZ` | - | no original address (a decomp-only static); not R6 |
<!-- /compile:crt -->

  So the clause has one static to fix, kNegMax, at an original constant. Two sit in `.bss`: the NiPointer static
  `ms_pPreloadDecalDataFile`, a null pointer and so all zeros in either program, and `std::codecvt<char,char,int>::id`,
  which is R8's library object. Four have no address in their unit's map: the NiPointer static's `_ob1_variant`
  twin, `s_SNAMemBlocks`, `force_vtable@fnv_00d6a1f0`, and the decomp's own `codecvt` in namespace `fnv_00acfab0`.
  They have no original bytes to take.

**R7, calls and code pointers bind by original address.** A call or a code pointer whose original target has a
storage in the relink binds to that storage, also when a unit names a runtime function for game code or another
compile of the listed function. Funclet relocations bind by the original's target once the parent's FuncInfo is
paired.
- Whole image: W5 has 334 fields in groups of equal behaviour (119 `sprintf_s`, 71 `memset`, 67 + 3 + 1 empty
  functions, …: notes) and 3 stops (HashString's `tolower`; SpawnedBase's slot 0 is R4). W8 has 203 functions
  calling another compile of the same declared function and 20 the runtime's own copy (notes). W4 has P8 and 21
  runtime names. W3 has 1 call into a function's middle and 64 runtime-library notes. W7 has 1 funclet calling a
  decomp-only destructor (stop) and 43 `std::` copies (notes).
- Stops: 7 addresses, all live.
- Worked example: `FUN_00ec1d50_class::HashString` calls libcmt's `__tolower` (C `_tolower`) where the original
  calls `tolower` (d. below; a source fix).

**R8, a library object with an initialiser is never replaced by an image stub.** Link the library member the
original linked, with its storage at the original address, and copy no initialiser that builds a library object
there.
- Whole image: W7 has the wide-stderr filebuf (`wflog`, 0x0126fbc0; wclog.obj is not linked, wcerr.obj is). W6
  has a second `std::wcout` built at the original's address and one more facet id handed out. W2 and W1 have
  `codecvt<char,char,int>::id`, which the game's initialiser constructs in globals.obj's copy while every read
  and the one write reach libcpmt's.
- Stops: 1 (the `codecvt` id).

**R9, one storage per writable original address.** Unify every reference to one storage per writable address, the
runtime's variable where it has one; a static at a writable address keeps the original's layout whatever section
the decomp gives it.
- Whole image: W4 P6 has 6. W1 has 7 writable addresses reached at two storages. W5 has the writable splits among
  its 42 identity stops. W2 has 2 statics.
- Stops: 7 (`magicQuad` 0x011b1bd0, `kNull` 0x012024f0, a writable string 0x011b1f3c, …), 6 live.

**R10, other.** Fields stay addresses in code.obj's copies too. Give link.exe the import libraries in the
original's order (the DLL load order differs at 16 of 17 descriptors, W7), and put the 3 runtime initialisers at
the original's slots (W1, W4, W7). No stop.

**Debts, no rule needed**: the 146 classes without RTTI, the 110 `_fnv_unreachable` fields (all past an original
item's end, none where the original has code), the 9 imports (every caller dead in the original), the
initialiser slots.

### The order of attack

By live stops fixed (the walk's, and the TLS stops W6 proved live at run time), with W6's run-time evidence where
it measured something:

<!-- compile:attack -->
| # | rule | stop addresses | live (walk) | live (run time, W6) | slot only or dead | W6 evidence at |
|---:|---|---:|---:|---:|---:|---|
| 1 | R1 | 842 | 773 | 23 | 46 | `0x004121b0`, `0x004623f0`, `0x00462480`, `0x00469570` +3 |
| 2 | R5 | 229 | 222 | 0 | 7 | `0x010ce838` |
| 3 | R2 | 80 | 80 | 0 | 0 |  |
| 4 | R3 | 41 | 39 | 0 | 2 | `0x011a6230`, `0x011a6238`, `0x011a6240`, `0x011a6248` +4 |
| 5 | R4 | 22 | 22 | 0 | 0 | `0x00d2eae0`, `0x010ce838` |
| 6 | R7 | 7 | 7 | 0 | 0 |  |
| 7 | R9 | 7 | 6 | 0 | 1 |  |
| 8 | R6 | 6 | 6 | 0 | 0 |  |
| 9 | R8 | 1 | 1 | 0 | 0 |  |
<!-- /compile:attack -->

The address counts weigh rules by how their faults are spread, not by how hard they are:

1. **R1 (TLS)** fixes 773 live functions and 23 TLS variables live at run time, with one mechanism (30 offsets).
   It is the only rule with a measured effect on every save.
2. **R5 (slot -1)** fixes 205 live vftables (+18 records) with one change in the island builder.
3. **R2 (descriptors)** has 80 live stops: 5 source maps and the SpeedTree units, or one by-address rule.
4. **R3 (islands)** has 39 live stops over about a dozen gaps, among them NVAPI's table and the water shader.
5. **R4 (vftable identity)** has 22 live stops, among them the Havok agent's destructor, which W6 hit 73 times.

R7, R9, R6 and R8 have 7, 6, 6 and 1. Each is one rule with a short list.

**R5 and R4 are one piece of work.** Both come from how link.py copies a vftable the decomp declares as data. R5 is
one change in its island builder (start the island at slot -1); R4 is one change in its binder (every reference
to the address, an object's own static or stub included, reaches that copy). The link-rules session implements them
together, so R4's place in the list does not mean later.

## d. Behaviour

**The change forms: R1 measured.** The relink records flag changes of placed references that the original refuses.
A load-and-save round trip of the owner's `autosave.fos` adds 390 change forms, the same 390 in all four relink
runs: every one a placed reference (REFR) of FalloutNV.esm, change flag 0x1, form flags 0x9. A Goodsprings save
with no walking adds 2,071 (`runtime.md`, stage 3). W6 followed one of them (0x00103e19) through both programs.
The same `NotifyFormIDChanged` call (the 142nd, 71.8 s, inside `MarkForDeletion` during the reference load) asks
`ShouldSaveForm`. The original's answer is "no": the thread's save-load flag word at TLS+0x294 holds 1, "changes
disallowed". The relink records it. Its setter `SetThreadAllowChanges` (FUN_004623f0, fallout_shared/tesdatahandler.cpp,
0x00903dd4) wrote 1 at +0xc07c, and its getter `GetThreadAllowChanges` (FUN_00462480, staging/blk_00460000_od.cpp,
0x00c5c956) read 0 at +0x12074. The six users of the word reach six relink offsets, exactly W1's and W7's six copies
of +0x294. Bits 0x2 and 0x4 are split the same way; their effect was not traced. The format stays the original's
(the original loads the relink's saves, launch 71), so this is wrong content, not a broken file. docs/link.md's
"8,477 form IDs against 5,830 from different walks" is this.

**The Havok agent's destructor: R4 measured.** The store at FUN_00d2eae0+0x3 (relink 0x00b67723) ran 73 times in
one Goodsprings play: 5 during the `coc` load, 4 at the boxes, 51 while walking, 2 after the save, 11 at the quit.
It ran on two threads, every time from Havok removing a collision agent (`runtime.md`). Each run stores the
4-slot table where the original stores the 14-slot one. A virtual call through slot 4 or later on the object being
destroyed would reach another class's function, 0, or the trap. **A candidate for launch 62's crash**, the one
crash seen while walking without a debugger: walking is where 51 of the 73 happen. Nothing shows the crash's
address, so this stays a candidate (as `linkrecords.md` and `pe.md` say of their own candidates, the R1 allocation
context among them). The original's count of the same run was not taken.

**HashString's `_tolower`: R7, and its reach.** The decomp declares `extern "C" int __cdecl _tolower(int c);`
(fnv_decomp `src/staging/blk_00ec0000_od.cpp:2373`) and calls it at line 2396. The original calls `tolower`.
`_tolower(c)` is `c - 'A' + 'a'` for every c, so lowercase letters, digits and punctuation hash differently from
the original, and "ABC" and "abc" no longer hash alike (`bytes.md`). Who uses the hash decides its reach:
- In the original's analysis (W3's export, refs.tsv), the function's only reference is a data slot, 0x010f1c24:
  slot 1 of `BSTCaseInsensitiveStringMap<char*>`'s vftable 0x010f1c20 (vftables.tsv). It is that map's bucket
  function (Gamebryo's `KeyToHashIndex`). Slot 2 is `IsStringEqualIgnoreCase`; the result is `h % size`.
- The vftable is stored by `BSMoviePlayer`'s constructor (0x00ec20c0) and destructor (0x00ec15e0) and by two of
  the map's own functions (FUN_00ec1d30, and FUN_00ec1ee0, its slot 0). The map is `BSMoviePlayer::strings`
  (offset 0x40), filled by FUN_00ec2d80: a string copy, then `AddOrUpdate` 0x00ec2f00 on `this+0x40`.
- The hash is never stored and never compared with anything read from a file: it only picks the bucket, and insert
  and lookup both call it through the vftable. So in the relink every key still lands in one bucket, consistently.
  What changes is case-insensitivity. A key added as "Foo" and looked up as "foo" goes to another bucket and is not
  found, where the original finds it through `IsStringEqualIgnoreCase`. Iteration order over the buckets changes
  too.

So the reach is the movie player's name map only, and only a lookup in another case than its insert. Whether the
game ever does that was not traced. It is still a real source bug, and the fix is one line (e. below).

**The SpeedTree catches: R2 in EH tables.** In 29 functions of speedtreert_ob1_variant.cpp the original catches
`std::exception&` (descriptor 0x01185d14) and then `...`. The relink's clauses name a class each unit declares for
itself (`.?AVexception@std@fnv_00b05210@@`, `.?AUExcQ@@`, …), which matches neither by address nor by name. A
`length_error`, `out_of_range` or `bad_alloc` thrown below them passes the `std::exception` handler and lands in
`catch (...)`. W7 shows every one can see standard exceptions thrown, 4 calls deep. The throw in `SpdLoadQ` throws
the unit's own class; its own catch matches it, no `catch (std::exception&)` elsewhere does (`pe.md`). These are
error paths (a string past its maximum size, a failed allocation, a bad tree file). The original handles them in
SpeedTree's handler; in the relink they go another way, perhaps to `terminate`. No launch has thrown there.

## e. Upstream candidates for momusdigital/fnv_decomp

Byte-preserving source changes: each changes only the name a relocated field is bound by, or a constant's
initialiser, never a matched byte. Each needs its units re-matched before a pull request. Nothing has been filed.

| file:line (fnv_decomp) | now | the original | evidence |
|---|---|---|---|
| `src/staging/blk_00ec0000_od.cpp:2373` (used at 2396) | declares and calls `_tolower` | calls `tolower` | `bytes.md` (W5's behaviour check); the unit's map names 0x00ec67aa both `_tolower` and `__tolower` |
| `src/fallout_shared/testopicinfo.cpp:472, 477` and the unit's `symbols` map | casts to ActorValueInfo, then BGSPerk; map entries `??_R0?AVActorValueInfo@@@8: 0x011861dc`, `??_R0?AVBGSPerk@@@8: 0x0119a554` | BGSPerk at 0x011861dc, ActorValueInfo at 0x0119a554 | `reach.md` (records), W1 rule 2, W2 stop 11 |
| `src/fallout_shared/bipedanim.cpp:558` | `(TESNPC*)dynamic_cast<TESFaction*>(…)` | `dynamic_cast<TESNPC*>` | W1 rule 2, W2 stop 10, W3, W4 P5 |
| `src/fallout/ai/lowprocess.cpp:1021` | `dynamic_cast<TESFaction*>(…GetOwner())` | TESNPC | the same |
| `src/fallout/ai/highprocess.cpp:338`, `src/fallout_shared/bgsidlecollection.cpp:26`, `src/fallout_shared/packageeventaction.cpp:16`, `src/fallout_shared/tesidleform.cpp:132`, `src/fallout_shared/tesobjectanio.cpp:15` | `dynamic_cast<TESObjectANIO*>` | TESIdleForm (0x01186a18) | W1 rule 2, W2 stop 12, W3, W4 P5; each unit's map binds `??_R0?AVTESObjectANIO@@@8` to 0x01186a18 |
| `src/staging/blk_00680000_od.cpp:3132` | `static const float NEG_INFINITY_69B = -NI_INFINITY_69B;` (dynamically initialised, so 0.0 in the relink) | the constant −FLT_MAX in `.rdata` (0x01015f5c) | `reloc.md` rule 6, `bytes.md`, `linkrecords.md` P1; the object's `.CRT$XCU` entry `??__ENEG_INFINITY_69B@@YAXXZ`. Fix: a literal initialiser (`-3.402823466e+38f`) |
| `src/speedtree/speedtreert_ob1_variant.cpp` (29 functions, `pe.md`'s table) | catch clauses naming unit-private classes | `catch (std::exception&)` | `pe.md`, `linkrecords.md` P9, W1 rule 2 (a catch type changes no matched byte) |
| `src/fallout_shared/tesdatahandler.cpp` (its `??_R0?AVTESFaction@TESDataHandlerTypes@@@8`) | TESFaction in a namespace the decomp invented | `.?AVTESFaction@@` | `reloc.md` rule 2 (harmless at run time since `redirect_descriptors`; readability) |

For the casts, the fix goes in two places: the class name in the source, and the unit's symbols map entry, which
then names the original's class (`??_R0?AVTESNPC@@@8: 0x01183a1c`, …). Those units' functions use the cast's
result through the same offsets, which the re-match will confirm.

## f. The corrections to docs/link.md and docs/findings.md

Every row of the eight reports' corrections tables went into `docs/link.md` (W2 has no such table). Where findings.md
repeats a number, it went there too. All of it is one commit, "docs: link.md corrected from the static checks",
with one line per correction in the commit message. Where two reports give one fact in two conventions, the
correction says which:

| where in docs/link.md | was | now | from |
|---|---|---|---|
| Checks, Imports; Hazards, Imports | 272 against 280; fifteen DLLs exact; `GetFullPathNameW` added | 271 against 280; fourteen DLLs exact; nothing added; every caller of the 9 dead in the original too | W1, W3, W4, W5, W6, W7, W8 |
| Checks, Reached; Hazards, Code reached only by name | 65,774 of 68,655; 2,881 not reached, "the original reached them" | 65,794 of 68,657 by their own symbol (link.py: 65,795 of 68,655, `_tr_static_init`); of the 2,860, 2,799 dead in the original too, 61 reached, 25 of those as twins | W1, W4, W5, W8; b. above |
| Checks, Sections | `.reloc` 0.89 MB | 977,692 bytes, 0.93 MiB | W4 |
| step 2, short vftables; The debt; Measured | 1,081 A1.4 aliases | 1,444 (the current link; 1,081 an earlier one); and `??_7SpawnedBase@@6B@` still stored by an object's own reference | W4, W8, W5 |
| step 2, traps; Hazards, Traps | 146 slots and 2 entries | 110 fields, all past the end of their item; one reachable through the agent destructor's static | W1, W3, W4, W5, W8 |
| step 2, literals | 200.0 for 256.0 rebound | one alias still reads 200.0 (11 of 24 references) | W5, W2, W4 |
| step 2, pointer inside an item | 139 addresses | 148 in the current link | W4 |
| step 2, option A; RTTI hierarchies, Outcome; The debt | 2,182 / 2,015 / 2,015 / 2,389; 8,601 records; 71 / 1,850 descriptors | 2,187 / 2,018 / 2,018 / 2,392; 8,615; 74 / 1,853; and the 211 plain-data vftables without their locator | W4, W8, W1, W3, W5 |
| step 2, descriptor rule | "there are none" (names at several addresses); one storage per descriptor | four such names, 8 casts and 29 catch clauses on another class; 17 descriptor addresses reached at two storages | W1, W3, W5 |
| step 2, launch 57's rule | the 5 plain-data vftables are the original's | the destructor still stores `_g_vtblAgent`; slot -1 of the copy is 0 | W1, W3, W4, W5, W8 |
| step 2, launch 63's rule; launch 63 row; Where it stands | 244 slots | link.py's count of its own boundaries; the image has 16 interior slots | W1-W5, W8; b. above |
| What link.py does (4); Measured | prune 104,192 (200,653), 97,532 back, 6,660 left; bindings 51,897 / 3,842 / 1,791; 86,263 unified; 353,756 / 133,927 / 30,189; 2,277 edited objects | 121,838 (228,538), 114,585, 7,253; 35,653 / 3,791 / 1,472; 69,116; 353,223 / 142,081 / 46,806; 2,280 | W4, W8 |
| The debt, initialiser table | 51,144 slots | 51,142 between `__xc_a` and `__xc_z`, 51,144 counting both | W4, W1, W7 |
| Compared with your original | 8,477 against 5,830 form IDs "from walks" | the TLS split: 390 extra change forms on a round trip, 2,071 in a Goodsprings save | W6 |
| Hazards, Initialiser order | three libcpmt initialisers together after the first two | the original's 3 at slots 3, 7, 51,133 (entries 3, 7, 17,719, W7's numbering; W1 counts entries from 0); the relink's 16 runtime initialisers | W1, W4, W7 |
| Hazards, TLS | template 709; "harmless" | 708 (709 is the section); the split, the +0x288 past the template, the +0x294 flags measured | W1, W5, W6, W7 |
| Hazards, Copies of data | constants right, written wrong | the runtime's state copies, never written; a second `std::wcout` | W6 |
| Hazards, Items shorter… | "proposed as `tools/image_diff.py`" | done: `docs/image_diff/` | (status) |
| Hazards, RTTI class identity | 86,263 unified | 69,116 | W4 |

In docs/findings.md: section 11 (the A1.3 Ghidra analysis ran without the RTTI, EH and TEB analyzers, W3),
section 13's Reached, and section 14's 139 addresses, descriptor identity, launch 57's vftable and the 244.

**The spec's rows.** `spec.md` is the manager's. At the manager's decision, a follow-up commit put the interior-slot
definition where acceptance 1 counted 244 slots (16 by the image). The other rows are recorded here, not applied:
- acceptance 2 says 8 missing imports; there are 9, and W8 reads them as dead in both.
- acceptance 2 calls the 146 no-locator vftables D; the original has none either, and the D that matter are the
  211 of R5.
- acceptance 1 says hkpBvTreeStreamAgent's vftable is fixed at 14 slots; its destructor still stores the 4-slot
  static, and slot -1 is 0.
- acceptance 3 expects 0 differences; W5 finds 0 bytes and 286 fields that are findings.

The same follow-up added the manager's two pointers to the Ghidra re-analysis (`docs/ghidra_reanalysis.md`): a
Hazards paragraph in docs/link.md and a status line under plan A1.3.
