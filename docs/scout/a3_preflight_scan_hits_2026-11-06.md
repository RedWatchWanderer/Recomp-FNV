# A3 pre-flight scan: the full hit lists (2026-11-06)

The long lists behind `docs/scout/a3_preflight_scan_answer_2026-11-06.md`, the answer to
`docs/scout/a3_preflight_scan_prompt.md`, made by a worker session with its own searches (not by agy). Every
"the code" cell is the source line at that `path:line` of the decomp clone at 269ce01 (`fnv_decomp/`, paths
relative to it), read from the file by the scan. Read-only: nothing in `fnv_decomp/` was changed, nothing built.

**Status: category 1 complete, pending the manager's answer at gate G1 (the insertion point). Categories 2 to 6
follow.**

## Category 1: private layout declarations

### The sizes the headers give

| class | size | where |
|---|---:|---|
| TESObjectREFR | 0x68 | include/TESObjectREFR.h:106 `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` (last field `m_pRenderData` +0x64) |
| MobileObject | 0x88 | include/MobileObject.h:102 (first own field `m_pBaseProcess` +0x68) |
| Actor | 0x1B4 | include/Actor.h:250 (bases MobileObject, MagicCaster, MagicTarget, ActorValueOwner, CachedValuesOwner; first own field +0xAC) |
| Character | 0x1C8 | include/Character.h:21 |
| PlayerCharacter | 0xE50 | include/PlayerCharacter.h:52 |
| Creature | 0x1C0 (implied, no assert) | src/fallout/ai/creature_decls.h:254 (Actor + bRagDoll, pad, two floats) |
| Projectile | 0x170 **and** 0x150 | 0x170 (368): src/fallout/ai/combat/projectile_types_Projectile.h:261 and 3 more; 0x150: src/fallout/ai/processlists_private/processlists_Projectile.h:83. The two private declarations disagree; category 2 checks the original's allocation |
| GrenadeProjectile, FlameProjectile | 0x180 | src/fallout/ai/combat/grenadeprojectile_types.h:321, projectile_types_FlameProjectile.h:321 |
| Explosion | 0x104 | src/fallout/ai/processlists_private/processlists_Explosion.h:53 |
| Missile/Beam/ContinuousBeam/Arrow projectiles, MagicProjectile and its Ball/Bolt/Fog/Spray | no assert anywhere | |

### The assumption

**Assumed (a question to the manager):** the field is appended at TESObjectREFR's end (+0x68): TESObjectREFR's own fields keep their offsets, every class
derived from it grows by 4, and every offset >= 0x68 in an object of a derived class moves by 4. If it is inserted
earlier, the TESObjectREFR fields after it move too and the 1,496 by-number layouts listed as BELOW-0x68 (section H)
join the list from that offset.

### The searches (what makes the list complete)

1. **Every definition.** A comment- and string-aware scan of all 5,478 files under `src/` and `include/`
   (`.h .hpp .hh .inl .inc .cpp .c .cc .cxx`) for every `class|struct|union NAME [: bases] {` (multi-line,
   forward declarations excluded), brace-matched to its body, with its data members (depth-1 statements that are
   not functions, typedefs, statics, enums or nested types) and the offset comment on each member's line:
   193,206 definitions. Plus every `(FNV_)STATIC_ASSERT / static_assert / C_ASSERT (sizeof(X) == N)` and
   `(offsetof(X, f) == N)`.
2. **The family by name.** The 19 placed-reference classes of the original's RTTI (`tools/out/rtti_classes.json`):
   TESObjectREFR, MobileObject, Actor, Character, PlayerCharacter, Creature, Projectile, Missile/Grenade/Beam/
   ContinuousBeam/Arrow/Flame projectiles, MagicProjectile and Magic Ball/Bolt/Fog/Spray projectiles, Explosion:
   857 definitions under those names, anywhere (`*_private_*`, `*_layout_support.h`, `*_decls*.h`, `*_types*.h`,
   `*_rebase_*`, in-`.cpp`, staging blocks).
3. **Views.** Any class derived from those, in its own file (transitively) or through a name that only ever
   derives from the family: 935 definitions.
4. **Stand-ins by other names** (no family base): a name that says Actor, Ref/Refr/Reference, Mobile, Character,
   Creature, Player, PC, Projectile or Explosion (case-sensitive, so `ShaderFactory` and `NPC` do not match), or a
   member named like a field of the shared headers past TESForm's (`m_pBaseProcess`, `m_pActorMover`,
   `m_eLifeState`, `pBiped`, `m_kExtraDataCollection`... 40 names), or a process pointer at +0x68 (MobileObject's
   `m_pBaseProcess`); excluding the original's other classes (RTTI names), vtable structs, character
   controllers, ActorMover/path handlers/HighProcess, and Havok/Gamebryo/shader units: 1,906 with data members.
5. **Reach past the insertion point.** For each layout: the offset comments, else a sequential layout with the
   vptr and the resolved base's size (pointers, scalars, arrays with arithmetic sizes, NiPoint3), and member names
   that encode an offset (`unk6c`, `pad68`, `layoutPadding1C8`, `m_ucValueAt680`) as a second signal.
6. **Base resolution.** Each derived layout's base chain is resolved like MSVC: the nearest definition above it in
   its file, else the quoted-include closure (guards honoured, case-insensitive), else what its includers included
   first, down to the TESObjectREFR declaration it rests on. Resting on a TESObjectREFR with data = adapts; on one
   without data (vtable-only, size 4), on a partial one (ends before 0x60), or on no TESObjectREFR at all = placed
   by number.

**Limits.** (a) A stand-in with a neutral name and neutral field names cannot be tied to the family by text:
6,099 structs have offset-named fields past 0x68 and no family evidence; a sample of 70 were Gamebryo, Havok and
menu classes; category 3's casts are the second net. (b) About ten rows of D are likely other classes' overlays
(the `ActorBase*` in `tesactorbase.cpp` are TESActorBase, `ProjectileSave` in `bgsprojectile.cpp` is BGSProjectile,
`Creature77`/`Projectile77` in `tessaveloadgame.cpp` are created forms): each needs a look before it is edited.
(c) Offsets are best effort where a member's type size is unknown; the offset comments and offset-encoding names
then decide.

### The counts

| set | definitions | files | what the change must do |
|---|---:|---:|---|
| A. TESObjectREFR declarations with data (26 full or padded to 0x68, 4 partial) | 30 | 30 | the 26 grow by 4 (the field, or the pad +4); the 4 partial ones end before 0x60 and need nothing themselves |
| B. Real-name derived layouts placed by number | 62 | 46 | one 4-byte insertion at +0x68 each |
| C. Views placed by number | 31 | 14 | the same |
| D. Stand-ins placed by number | 427 | 148 | the same (after the look in limit b) |
| E. Layouts that adapt by inheritance | 84 | 63 | nothing (their asserts are F and G) |
| F. Size asserts of the family | 65 | 62 | the number +4 (TESObjectREFR 19, Actor 16, MobileObject 12, PlayerCharacter 5, Character 4, Projectile 5, Grenade/Flame 3, Explosion 1) |
| G. offsetof asserts at or past 0x68 | 1,600 | 44 | the number +4 (Actor 1,120, MobileObject 204, Projectile 155, PlayerCharacter 68, Explosion 25, Character 24, Grenade/Flame 4) |
| H. No data members (methods or vtable only) | 1,568 | 389 | nothing |
| H. Placed by number but nothing at or past 0x68 | 1,496 | | nothing (if the field is appended) |

B + C + D: 520 layouts in 183 files (by area: fallout 373, fallout_shared 86, staging 59, bsaudio 1, havok 1;
most: actor.cpp 78, playercharacter.cpp 42, playercharacter_rtti2_variant.cpp 24, tesobjectrefr.cpp 17,
projectile.cpp 13, tesscriptfunctions.cpp 12, actor_magic.cpp 11, highprocess.cpp 10). Files the change must touch
(A's 26, B, C, D, and the files holding an F or G assert): **252**, of which **245 are compiled** by a unit of
`build/units.json` (their include closures resolved as above); the 7 others are `src/fallout/ai/creature.h`,
`actor_rtti_actor.h`, `combat/projectile_types_FlameProjectile.h`, `combat/projectile_types_Projectile.h` (no unit
includes them) and three variant units `units.json` does not list (`tesconditionfunctions_o2_variant.cpp`,
`staging/blk_00e40000_o2_decl_variant.cpp`, `staging/blk_00e40000_o2_fpfast_variant.cpp`). **260 of the 2,988 units**
compile at least one touched file.

### Checks

- **The asserts are live.** Every variant of `FNV_STATIC_ASSERT` (54 definitions; `include/layout_support.h:7`
  `typedef char FNV_JOIN(fnv_static_assert_, __LINE__)[(condition) ? 1 : -1]`, one `FNVAssert<(cond) ? 1 : 0>`) is a
  compile-time check: once a class grows, F and G fail to compile at their line. They are a net for the copies
  that carry them (A's 19 asserted copies, E), not for B, C, D, which carry none.
- **No generator in the clone.** The headers say "PC corrections are in generate_headers.py" and "Private
  declaration copy; original: relay_work/queue/..."; `fnv_decomp/tools/` holds only `build_and_match.py`,
  `compare.py`, `compare_builds.py`, `function_spans.py`, `msvc.py`. The 26 copies are edited by hand, one by one.
- **Renames by macro.** `#define` of a family name: 3, all `PlayerCharacter` (`src/fallout/ai/character_decls.h:5`,
  `character_decls_rtti_character.h:5` -> `PlayerCharacter_ActorHeader` around `#include "Actor.h"`;
  `src/fallout/ai/sandboxpackage_idle.h:9` -> `SandboxSharedPlayerCharacter`); the declarations they rename are in
  the scan under their literal name. `typedef` or `using` to a family name: 0.

### The lists

counts: REAL ADAPTS 58, REAL BELOW-0x68 7, REAL BY-NUMBER 62, REAL NO-LAYOUT 700, REAL REFR-DATA 26, REAL REFR-PARTIAL 4, STANDIN BELOW-0x68 1479, STANDIN BY-NUMBER 424, STANDIN UNRESOLVED 3, VIEW ADAPTS 26, VIEW BELOW-0x68 10, VIEW BY-NUMBER 31, VIEW NO-LAYOUT 868

size asserts of the family: 65 in 62 files; offsetof asserts at or past 0x68: 1600 in 44 files

files the change must touch (a TESObjectREFR with data, a layout placed by number reaching 0x68, or an assert): 252

#### A. TESObjectREFR declarations with data members (30)

| path:line | the code | classification | why |
|---|---|---|---|
| include/TESObjectREFR.h:12 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 106 |
| include/TESObjectREFR_decl_grenadeprojectile.h:13 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 107 |
| include/TESObjectREFR_decl_middlehighprocess.h:13 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 110 |
| src/fallout/ai/actor_magic_refr.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout/ai/actor_refr.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 99 |
| src/fallout/ai/actor_refr_decl_actor_rtti_variant.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout/ai/highprocess_actor.h:56 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x68; no size assert |
| src/fallout/ai/lowprocess_TESObjectREFR.h:14 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 124 |
| src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 101 |
| src/fallout/dialogue/menutopic_tesobjectrefr.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout/interface/interface_rebase_TESObjectREFR.h:9 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 96 |
| src/fallout/interface/menus/mapmenu_decls.h:305 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x70; no size assert |
| src/fallout/interface/menus/mapmenu_decls_decl_mapmenu.h:307 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x70; no size assert |
| src/fallout/magic/magiccaster_private_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 97 |
| src/fallout_shared/bgsperk_worker.h:354 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x68; asserts 0x68 at line 362 |
| src/fallout_shared/medialocationcontroller_update_decls.h:187 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x68; asserts 0x68 at line 241 |
| src/fallout_shared/medialocationcontroller_update_decls_decl_medialocationcontroller.h:188 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x68; asserts 0x68 at line 242 |
| src/fallout_shared/packagelocation_reference.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout_shared/pathfinding/navmesh_loadsave_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 97 |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 97 |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR_decl_tesconditionfunctions.h:10 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 100 |
| src/fallout_shared/tescontainer.cpp:1056 | `class TESObjectREFR` | REFR-DATA | 25 data members, ends at 0x68; no size assert |
| src/fallout_shared/tesdatahandler_forms.h:507 | `class TESObjectREFR : public TESForm` | REFR-DATA | 2 data members, ends at None; no size assert |
| src/fallout_shared/tesnpc_pc_decls.h:180 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x64; no size assert |
| src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:180 | `class TESObjectREFR : public TESForm` | REFR-DATA | 1 data members, ends at 0x64; no size assert |
| src/statsmenu_TESObjectREFR.h:11 | `class TESObjectREFR : public TESForm` | REFR-DATA | 7 data members, ends at 0x68; asserts 0x68 at line 98 |
| src/fallout/ai/combat/combatstate.cpp:11130 | `class TESObjectREFR` | REFR-PARTIAL | 1 data members, ends at 0x4; no size assert |
| src/fallout_shared/pathfinding/pathmanager_decls.h:107 | `class TESObjectREFR` | REFR-PARTIAL | 2 data members, ends at 0x8; no size assert |
| src/fallout_shared/tesobjectrefr_decls.h:51 | `class TESObjectREFR` | REFR-PARTIAL | 2 data members, ends at 0x40; no size assert |
| src/staging/blk_00940000_od.cpp:231 | `struct TESObjectREFR` | REFR-PARTIAL | 1 data members, ends at 0x4; no size assert |

#### B. Real-name derived declarations placed by number (62)

| path:line | the code | classification | why |
|---|---|---|---|
| src/bsaudio/bsaudio_player_decls.h:14 | `class PlayerCharacter` | BY-NUMBER | 6 members at or past 0x68, first +0x64a at line 169 `bool previousThirdPerson;`; none |
| src/fallout/ai/actor.cpp:40935 | `struct Creature` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 40939 `ActorValuesStub actorValues;`; none |
| src/fallout/ai/actor.cpp:47385 | `struct Projectile : public TESObjectREFR` | BY-NUMBER | 2 members at or past 0x68, first +0xa8 at line 47389 `unka8;`; base chain ends at a TESObjectREFR without data (src/fallout/ai/actor.cpp:26159) |
| src/fallout/ai/actor.cpp:62812 | `struct Actor` | BY-NUMBER | 45 members at or past 0x68, first +0x68 at line 63029 `unsigned int unk68;`; none |
| src/fallout/ai/actor.cpp:114554 | `class Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 114583 `Controller* m_pkController;`; none |
| src/fallout/ai/actor_rtm_variant.cpp:477 | `struct Actor` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 784 `Process* pProcess;`; none |
| src/fallout/ai/actorpackage.cpp:198 | `class PlayerCharacter` | BY-NUMBER | 2 members at or past 0x68, first +0x208 at line 201 `unsigned char m_padding208[0x208];`; none |
| src/fallout/ai/character_packet.h:4 | `class Character` | BY-NUMBER | 1 members at or past 0x68, first +0x1c1 at line 8 `bool m_bActorGuard;`; none |
| src/fallout/ai/combat/beamprojectile.cpp:12 | `struct Projectile` | BY-NUMBER | 1 members at or past 0x68, first +0x120 at line 14 `NiPointer m_actorCause; // +0x120`; none |
| src/fallout/ai/combat/missileprojectile_o2_variant_od_oy_noo2_variant.cpp:1065 | `struct Actor` | BY-NUMBER | 67 members at or past 0x68, first +0x68 at line 1268 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:1285 | `struct Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1288 `ActorSubObj m_a4;`; none |
| src/fallout/ai/combat/projectile.cpp:11759 | `struct Actor : Virtuals` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 11786 `int unk68;`; none |
| src/fallout/ai/combat/projectile_decls.h:43 | `class MobileObject : public TESForm, public TESChildCell` | BY-NUMBER | 2 members at or past 0x68, first +0x68 at line 49 `unsigned int word68;`; none |
| src/fallout/ai/combat/projectile_decls.h:91 | `class Projectile : public MobileObject` | BY-NUMBER | 16 members at or past 0x68, first +0x88 at line 99 `BSSimpleList<InventoryStackRecord*> list;`; none |
| src/fallout/ai/combat/vats_decls.h:29 | `class PlayerCharacter` | BY-NUMBER | 2 members at or past 0x68, first +0xe18 at line 33 `float fVATSTimer;`; none |
| src/fallout/ai/creature.h:21 | `class Actor` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 26 `void* pAnimData;`; none |
| src/fallout/ai/creature_decls.h:240 | `class Actor` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 246 `CreatureProcessAccess* pAnimData;`; none |
| src/fallout/ai/creature_decls.h:254 | `class Creature : public Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x1b5 at line 261 `char _pdbpad_1b5[3];`; none |
| src/fallout/ai/falloutcharacterprogression.cpp:52 | `class Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 56 `ActorValueOwner avOwner;`; none |
| src/fallout/ai/highprocess_rtti_variant.cpp:171 | `struct Actor` | BY-NUMBER | 74 members at or past 0x68, first +0x68 at line 459 `unsigned int unk68;`; none |
| src/fallout/ai/middlehighprocess_iso_variant.cpp:1942 | `struct Actor` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 2232 `int unk68;`; none |
| src/fallout/ai/playercharacter_o2_variant_od_oy_noo2_variant.cpp:1449 | `struct Projectile` | BY-NUMBER | 52 members at or past 0x68, first +0x7c at line 1454 `int unk60, unk64, unk68, unk6C, unk70, unk74, unk78, unk7C;`; none |
| src/fallout/audio/falloutaudio_decls.h:179 | `class PlayerCharacter` | BY-NUMBER | 4 members at or past 0x68, first +0x5f9 at line 309 `bool regionSoundsEnabled;`; none |
| src/fallout/interface/fopipboymanager_decls.h:177 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 181 `ActorValueOwner actorValues;`; none |
| src/fallout/interface/fopipboymanager_decls_decl_fopipboymanager.h:178 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 182 `ActorValueOwner actorValues;`; none |
| src/fallout/interface/menus/companionwheelmenu.cpp:2611 | `struct Actor : Reference` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 2638 `int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu_rtti_variant.cpp:1773 | `struct Actor : Reference` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 1800 `int unk68;`; none |
| src/fallout/interface/menus/dialogmenu_runtime.h:195 | `class MobileObject` | BY-NUMBER | 1 members at or past 0x68, first +0x7c at line 495 `bool bDialogueSelected;`; none |
| src/fallout/interface/menus/dialogmenu_runtime.h:914 | `class PlayerCharacter : public MobileObject` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 917 `unsigned char layoutPadding80[0x24];`; none |
| src/fallout/interface/menus/inventorymenu_decls.h:212 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 216 `ActorValueOwner actorValueOwner;`; none |
| src/fallout/interface/menus/inventorymenu_decls_decl_inventorymenu.h:216 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 220 `ActorValueOwner actorValueOwner;`; none |
| src/fallout/interface/menus/inventorymenu_decls_rtti_variant.h:214 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 218 `ActorValueOwner actorValueOwner;`; none |
| src/fallout/magic/concussioneffect_decls.h:39 | `class Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 262 `ActorSecondSubobject second;`; none |
| src/fallout/magic/magicballprojectile.cpp:1125 | `class TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0xb0 at line 1255 `float fScale;`; no family base |
| src/fallout/magic/magicballprojectile.cpp:2147 | `struct Projectile` | BY-NUMBER | 19 members at or past 0x68, first +0x68 at line 2370 `int unk68;`; none |
| src/fallout/magic/magicballprojectile.cpp:4804 | `struct ContinuousBeamProjectile` | BY-NUMBER | 20 members at or past 0x68, first +0x68 at line 5028 `int unkp_068;`; none |
| src/fallout/magic/magicballprojectile.cpp:8233 | `class MobileObject` | BY-NUMBER | 19 members at or past 0x68, first +0x68 at line 8265 `unsigned int unk68;`; none |
| src/fallout/magic/magicboltprojectile.cpp:1668 | `class MagicProjectile : public TESObjectREFR` | BY-NUMBER | 21 members at or past 0x68, first +0x68 at line 1696 `int unk68;`; base chain ends at a TESObjectREFR without data (src/fallout/magic/magicboltprojectile.cpp:1502) |
| src/fallout/magic/magicfogprojectile.cpp:96 | `struct MagicFogProjectile` | BY-NUMBER | 1 members at or past 0x68, first +0xc8 at line 103 `}* pActiveTargetList;`; none |
| src/fallout/magic/magicfogprojectile.cpp:346 | `struct Projectile` | BY-NUMBER | 26 members at or past 0x68, first +0x68 at line 487 `int unk68;`; none |
| src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp:3314 | `struct Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 3538 `Scene* scene;`; none |
| src/fallout/magic/magictarget_decls.h:202 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 206 `ActorValueOwner actorValues;`; none |
| src/fallout/magic/summoncreatureeffect.cpp:216 | `struct Actor` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 244 `int unk68;`; none |
| src/fallout/magic/valuemodifiereffect_decls.h:23 | `class Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 265 `ActorValueOwner avOwner;`; none |
| src/fallout/magic/valuemodifiereffect_decls.h:332 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0x94 at line 336 `MagicTarget target;`; none |
| src/fallout/misc/taskqueueinterface_decls.h:285 | `class Actor : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0xc0 at line 383 `Actor* pKillerEntry;`; base chain ends at a TESObjectREFR without data (src/fallout/misc/taskqueueinterface_decls.h:171) |
| src/fallout/misc/taskqueueinterface_decls.h:774 | `class Creature` | BY-NUMBER | 4 members at or past 0x68, first +0x1b3 at line 780 `bool bRagDoll;`; none |
| src/fallout_shared/bgsterminal_decls.h:296 | `class PlayerCharacter` | BY-NUMBER | 1 members at or past 0x68, first +0x5e4 at line 300 `BSSimpleList<BGSNote*> notes;`; none |
| src/fallout_shared/tesactorbasedata.cpp:716 | `struct Actor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 719 `ActorSub sub;`; none |
| src/fallout_shared/tesobjectbook.cpp:715 | `class Actor` | BY-NUMBER | 445 members at or past 0x68, first +0x68 at line 744 `unsigned int unk068;`; none |
| src/fallout_shared/tesobjectdoor_decls.h:733 | `class PlayerCharacter : public Actor` | BY-NUMBER | 5 members at or past 0x68, first +0x1ec at line 737 `unsigned int activationState;`; base chain ends at a TESObjectREFR without data (src/fallout_shared/tesobjectdoor_decls.h:249) |
| src/fallout_shared/tesobjectdoor_decls_decl_tesobjectdoor.h:733 | `class PlayerCharacter : public Actor` | BY-NUMBER | 5 members at or past 0x68, first +0x1ec at line 737 `unsigned int activationState;`; base chain ends at a TESObjectREFR without data (src/fallout_shared/tesobjectdoor_decls_decl_tesobjectdoor.h:249) |
| src/fallout_shared/tesobjectrefr.cpp:48208 | `class MobileObject : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x84 at line 48212 `unk78, unk7C, unk80, unk84;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48216 | `class Character : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48225 `unk1A0, unk1A4, unk1A8, unk1AC, unk1B0, unk1B4, unk1B8, unk1BC, unk1C0, unk1C4;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesscriptfunctions.cpp:47528 | `struct Projectile {` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 47604 `unsigned int unk68;`; none |
| src/havok/physics/dynamics/world/util/hkpworldoperationutil.cpp:4030 | `struct Actor` | BY-NUMBER | 33 members at or past 0x68, first +0x68 at line 4058 `int unk68;`; none |
| src/staging/blk_00860000_od.cpp:6369 | `struct Actor` | BY-NUMBER | 110 members at or past 0x68, first +0x68 at line 6705 `Process* process;`; none |
| src/staging/blk_008c0000_od.cpp:4421 | `struct ArrowProjectile` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 4565 `int unk68;`; none |
| src/staging/blk_008c0000_od.cpp:5478 | `class MobileObject : public CreatureRefr` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 5481 `unsigned int unk68;`; none |
| src/staging/blk_008c0000_od_rtti_variant.cpp:3363 | `struct ArrowProjectile` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 3507 `int unk68;`; none |
| src/staging/blk_009a0000_od.cpp:8290 | `class Projectile : public FUN_004f15a0::TESForm, public hk9AAF::TESChildCell` | BY-NUMBER | 6 members at or past 0x68, first +0x78 at line 8296 `int unk4C, unk50, unk54, unk58, unk5C, unk60, unk64, unk68, unk6C, unk70, unk74, unk78;`; none |
| src/staging/blk_009a0000_od.cpp:8306 | `class ContinuousBeamProjectile : public FUN_009bbc70::Projectile` | BY-NUMBER | 1 members at or past 0x68, first +0x150 at line 8312 `NiPointer<AnimIdle> m_spUnk150;`; none |

#### C. Views (classes derived from the family in their file) placed by number (31)

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/ai/actor.cpp:65564 | `struct ActorStub` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 65858 `MiddleObj* unk68;`; none |
| src/fallout/ai/actor.cpp:66174 | `struct ResetActor` | BY-NUMBER | 70 members at or past 0x68, first +0x68 at line 66437 `ResetProcess* process;`; none |
| src/fallout/ai/actor.cpp:69178 | `struct ActorStub` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 69328 `ProcStub* unk68;`; none |
| src/fallout/ai/actor.cpp:69409 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 69679 `int unk68;`; none |
| src/fallout/ai/actor.cpp:76781 | `struct MatchActor` | BY-NUMBER | 105 members at or past 0x68, first +0x68 at line 77060 `MatchProc* process;`; none |
| src/fallout/ai/actor.cpp:99174 | `struct UpdateActor` | BY-NUMBER | 71 members at or past 0x68, first +0x68 at line 99413 `unsigned int unk68;`; none |
| src/fallout/ai/actor.cpp:105349 | `class ActorStandIn` | BY-NUMBER | 4 members at or past 0x68, first +0x6c at line 105626 `int unk60, unk64, unk68, unk6C;`; none |
| src/fallout/ai/actor.cpp:109158 | `class MatchActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 109379 `MatchProcess* process;`; none |
| src/fallout/ai/actor.cpp:117373 | `class TargetActor : public MobileObject, public MagicCaster` | BY-NUMBER | 1 members at or past 0x68, first +0xed at line 117400 `bool m_bHasUpdated;`; none |
| src/fallout/ai/combat/explosion.cpp:2076 | `struct OwnerW7 : MobileObject` | BY-NUMBER | 24 members at or past 0x68, first +0x68 at line 2103 `int f68;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:1493 | `struct OwnerW7 : MobileObject` | BY-NUMBER | 24 members at or past 0x68, first +0x68 at line 1520 `int f68;`; none |
| src/fallout/ai/combat/projectile.cpp:12177 | `class FUN_009bc470 : public MobileObject` | BY-NUMBER | 16 members at or past 0x68, first +0x88 at line 12181 `BSSimpleListEx<InventoryStackRecord*> list;`; none |
| src/fallout/ai/playercharacter.cpp:12188 | `struct PlayerCharacterStandin` | BY-NUMBER | 881 members at or past 0x68, first +0x68 at line 12216 `int unk0068;`; none |
| src/fallout/magic/chameleoneffect.cpp:555 | `struct FUN_0080b0c0_arg : Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 582 `int unk68;`; none |
| src/fallout/magic/invisibilityeffect.cpp:1049 | `struct ActorData : Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1076 `int unk68;`; none |
| src/fallout/magic/magicprojectile.cpp:1360 | `struct FUN_0081dbb0 : MobileObject` | BY-NUMBER | 2 members at or past 0x68, first +0x90 at line 1362 `float unk88, unk8c, unk90;`; none |
| src/fallout/misc/saveload/bgssaveloadinitialdata.cpp:483 | `struct FUN_009abf30 : TESObjectREFR` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 511 `unsigned int unk68;`; base chain ends at a TESObjectREFR without data (src/fallout/misc/saveload/bgssaveloadinitialdata_packet.h:216) |
| src/fallout_shared/animation.cpp:6487 | `struct BlendActor` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 6579 `int unk68;`; none |
| src/fallout_shared/tesdatahandler.cpp:6186 | `class FUN_008d1d30 : public TESObjectREFR` | BY-NUMBER | 88 members at or past 0x68, first +0x68 at line 6190 `int unk068;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesdatahandler_forms.h:507) |
| src/fallout_shared/tesdatahandler.cpp:6279 | `class CreatureRef : public TESObjectREFR` | BY-NUMBER | 86 members at or past 0x68, first +0x68 at line 6283 `int unk068;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesdatahandler_forms.h:507) |
| src/fallout_shared/tesdatahandler.cpp:7316 | `struct CreatureRef : RefView` | BY-NUMBER | 86 members at or past 0x68, first +0x68 at line 7344 `int unk068;`; none |
| src/fallout_shared/tesobjectrefr.cpp:48229 | `class FUN_008d4500 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48238 `unk1A0, unk1A4, unk1A8, unk1AC, unk1B0, unk1B4, unk1B8, unk1BC;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48242 | `class FUN_009b7a50 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48249 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150, unk154, unk158, unk15C;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48253 | `class FUN_009b3fa0 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48260 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48264 | `class FUN_00978fd0 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48271 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48275 | `class FUN_009b3160 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48282 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150, unk154;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesobjectrefr.cpp:48286 | `class FUN_009aaff0 : public TESObjectREFR` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 48293 `unk130, unk134, unk138, unk13C, unk140, unk144, unk148, unk14C, unk150, unk154;`; base chain ends at a partial TESObjectREFR (src/fallout_shared/tesobjectrefr_decls.h:51) |
| src/fallout_shared/tesscriptfunctions.cpp:27265 | `struct ReferenceView : TESObjectREFR {` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 27310 `unsigned int field_68;`; base chain ends at a TESObjectREFR without data (src/fallout_shared/tesscriptfunctions.cpp:77) |
| src/fallout_shared/tesscriptfunctions.cpp:31849 | `struct CommandActorBody : Actor {` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 31875 `unsigned int unk68;`; base chain ends at a TESObjectREFR without data (src/fallout_shared/tesscriptfunctions.cpp:77) |
| src/fallout_shared/tesscriptfunctions.cpp:45104 | `struct ActorView : public Actor {` | BY-NUMBER | 3 members at or past 0x68, first +0x80 at line 45108 `int unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80;`; none |
| src/staging/blk_00960000_od.cpp:3566 | `class EffectOwner : public TESObjectREFR` | BY-NUMBER | 356 members at or past 0x68, first +0x68 at line 3594 `int unk068;`; base chain ends at a TESObjectREFR without data (src/staging/blk_00960000_od.cpp:3434) |

#### D. Stand-ins (no family base; name, field-name or process-pointer evidence) placed by number (427)

| path:line | the code | classification | why |
|---|---|---|---|
| src/fallout/ai/actor.cpp:4245 | `struct Target_00888ac0` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4248 `DummyProcess_00888ac0* pProcess;`; none |
| src/fallout/ai/actor.cpp:4873 | `struct _ActorAVO` | BY-NUMBER | 1 members at or past 0x68, first +0xa8 at line 4882 `} actorValues;`; none |
| src/fallout/ai/actor.cpp:14541 | `struct Actor_008be180` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 14544 `Process_008be180* pProcess;`; none |
| src/fallout/ai/actor.cpp:18969 | `struct FUN_0087d4a0 : public BMobile_S, public BCaster_S, public FUN_00822a40, public BAVOwner_S, public FU...` | BY-NUMBER | 4 members at or past 0x68, first +0xac at line 18971 `char padAC[0x24];`; none |
| src/fallout/ai/actor.cpp:28452 | `struct ActorP_S` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 28455 `Process_S* m_pBaseProcess;`; none |
| src/fallout/ai/actor.cpp:49931 | `struct RefrStand` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 50261 `int unk68;`; none |
| src/fallout/ai/actor.cpp:50557 | `struct ActorBase1130` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 50887 `Proc1130* process;`; none |
| src/fallout/ai/actor.cpp:51505 | `struct MoveActor : ActorMoveV` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 51532 `ProcessMove* process;`; none |
| src/fallout/ai/actor.cpp:52192 | `struct AgentActor` | BY-NUMBER | 83 members at or past 0x68, first +0x68 at line 52406 `Proc* process;`; none |
| src/fallout/ai/actor.cpp:53515 | `struct TransitionActor` | BY-NUMBER | 84 members at or past 0x68, first +0x68 at line 53817 `TransitionProcess* process;`; none |
| src/fallout/ai/actor.cpp:54372 | `struct ActS : RefS` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 54400 `ProcS* process;`; none |
| src/fallout/ai/actor.cpp:55525 | `struct ActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 55767 `ProcVT* process;`; none |
| src/fallout/ai/actor.cpp:56138 | `struct Actor88` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 56352 `int unk068;`; none |
| src/fallout/ai/actor.cpp:56763 | `class B88B5A0Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 56792 `int unk68;`; none |
| src/fallout/ai/actor.cpp:58865 | `struct SActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 59159 `SProcess* process;`; none |
| src/fallout/ai/actor.cpp:60230 | `struct Pawn` | BY-NUMBER | 43 members at or past 0x68, first +0x68 at line 60379 `Process* process;`; none |
| src/fallout/ai/actor.cpp:60648 | `struct Actor8` | BY-NUMBER | 35 members at or past 0x68, first +0x68 at line 60976 `Proc8* unk68;`; none |
| src/fallout/ai/actor.cpp:61148 | `struct FUN_00894d90_cls` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 61477 `void* m_pBaseProcess;`; none |
| src/fallout/ai/actor.cpp:61895 | `struct ActorReader` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 62223 `void* process;`; none |
| src/fallout/ai/actor.cpp:68004 | `struct AHActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 68033 `AHMiddle* pMiddle;`; none |
| src/fallout/ai/actor.cpp:68292 | `struct SelectingActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 68320 `TargetProcess* process;`; none |
| src/fallout/ai/actor.cpp:68801 | `struct CheckActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 68962 `CheckProcess* process;`; none |
| src/fallout/ai/actor.cpp:70897 | `class Actor8A7` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 70930 `Process8A7* m_pkProcess;`; none |
| src/fallout/ai/actor.cpp:71625 | `struct ActorView` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 71919 `ProcessView* process;`; none |
| src/fallout/ai/actor.cpp:72357 | `struct ActorSave` | BY-NUMBER | 74 members at or past 0x68, first +0x68 at line 72385 `int unk068;`; none |
| src/fallout/ai/actor.cpp:72655 | `struct SaveActor` | BY-NUMBER | 83 members at or past 0x68, first +0x68 at line 72683 `int unk068;`; none |
| src/fallout/ai/actor.cpp:76023 | `struct CalcActor` | BY-NUMBER | 72 members at or past 0x68, first +0x68 at line 76172 `CalcProcess* process;`; none |
| src/fallout/ai/actor.cpp:77886 | `struct Act2170` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 78103 `Proc2170* process;`; none |
| src/fallout/ai/actor.cpp:78739 | `class TESObjectREFR8B3` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 78771 `int unk068;`; none |
| src/fallout/ai/actor.cpp:78948 | `struct ActorSoundView` | BY-NUMBER | 74 members at or past 0x68, first +0x68 at line 79115 `int unk068;`; none |
| src/fallout/ai/actor.cpp:79581 | `class C8B39D0Actor` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 79610 `int unk068;`; none |
| src/fallout/ai/actor.cpp:82368 | `struct AVActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 82396 `int unk068;`; none |
| src/fallout/ai/actor.cpp:82697 | `struct StatActorPrefix` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 82725 `StatEffect* effect;`; none |
| src/fallout/ai/actor.cpp:83185 | `class C8BA210Primary` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 83214 `C8BA210Process* m_pkProcess;`; none |
| src/fallout/ai/actor.cpp:84965 | `struct EventActor` | BY-NUMBER | 43 members at or past 0x68, first +0x68 at line 85293 `EventProcess* process;`; none |
| src/fallout/ai/actor.cpp:85977 | `struct PlayerView` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 86140 `ActorInterface* m_68;`; none |
| src/fallout/ai/actor.cpp:91389 | `struct Actor8d2800` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 91691 `Proc8d2800* pProcess;`; none |
| src/fallout/ai/actor.cpp:92426 | `struct FaceActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 92571 `FaceProcess* process;`; none |
| src/fallout/ai/actor.cpp:93341 | `struct ActorNodeLoader` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 93641 `ProcessNodes* process;`; none |
| src/fallout/ai/actor.cpp:97315 | `struct PickActor` | BY-NUMBER | 17 members at or past 0x68, first +0x68 at line 97643 `PickProcess* process;`; none |
| src/fallout/ai/actor.cpp:101239 | `struct Actor89` | BY-NUMBER | 72 members at or past 0x68, first +0x68 at line 101494 `Process89* process;`; none |
| src/fallout/ai/actor.cpp:102538 | `struct W20Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 102832 `W20Process* process;`; none |
| src/fallout/ai/actor.cpp:104218 | `struct Actor68` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 104221 `void* m_68;`; none |
| src/fallout/ai/actor.cpp:110065 | `struct Actor419` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 110209 `Process419* process;`; none |
| src/fallout/ai/actor.cpp:110474 | `class AlarmActorView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 110768 `int unk068;`; none |
| src/fallout/ai/actor.cpp:112200 | `class AHActor` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 112474 `AHProcess* m_pkProcess; // +0x68`; none |
| src/fallout/ai/actor.cpp:114375 | `struct xActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 114378 `xMid* m_68;`; none |
| src/fallout/ai/actor.cpp:115187 | `struct ActorStandIn008a` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 115216 `ProcStandIn008a* unk68;`; none |
| src/fallout/ai/actor.cpp:116225 | `struct ActorBase_8803a0` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 116253 `int unk68;`; none |
| src/fallout/ai/actor.cpp:116293 | `struct ActorPart_8803a0` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 116612 `int unk68;`; none |
| src/fallout/ai/actor.cpp:121952 | `struct ActorHitOwner` | BY-NUMBER | 6 members at or past 0x68, first +0x80 at line 121973 `int unk064, unk068, unk06c, unk070, unk074, unk078, unk07c, unk080;`; none |
| src/fallout/ai/actor.cpp:125411 | `struct ActorBaseStub` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 125439 `int unk68;`; none |
| src/fallout/ai/actor.cpp:126674 | `struct EActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 126918 `int unk68;`; none |
| src/fallout/ai/actor.cpp:127991 | `struct ZActor` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 128285 `ZProcess* process;`; none |
| src/fallout/ai/actor.cpp:129102 | `struct HActor : HAV4bc` | BY-NUMBER (base: slots) | 76 members at or past 0x68, first +0x68 at line 129129 `HProcess* process68;`; unresolved:HSlots |
| src/fallout/ai/actor.cpp:130420 | `struct LimbActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 130582 `unsigned int unk68;`; none |
| src/fallout/ai/actor.cpp:131157 | `struct SelActor` | BY-NUMBER | 819 members at or past 0x68, first +0x68 at line 131360 `int unk068;`; none |
| src/fallout/ai/actor.cpp:133487 | `struct ActorUpdateActor` | BY-NUMBER | 80 members at or past 0x68, first +0x68 at line 133790 `ActorUpdateProcess* pProcess;`; none |
| src/fallout/ai/actor.cpp:139034 | `struct ActorView` | BY-NUMBER | 42 members at or past 0x68, first +0x68 at line 139196 `ProcessView* process;`; none |
| src/fallout/ai/actor.cpp:140522 | `struct MRef` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 140823 `MProc* unk68;`; none |
| src/fallout/ai/actor.cpp:143498 | `struct MovePlayer454` | BY-NUMBER | 104 members at or past 0x68, first +0x68 at line 143526 `int unk068;`; none |
| src/fallout/ai/actor.cpp:144345 | `class CharacterPackageActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 144563 `CharacterPackageProcess* pProc68;`; none |
| src/fallout/ai/actor.cpp:146957 | `struct AttackActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 147285 `AttackProcess* process;`; none |
| src/fallout/ai/actor.cpp:148468 | `struct KillActor` | BY-NUMBER | 72 members at or past 0x68, first +0x68 at line 148496 `void* m_pBaseProcess;`; none |
| src/fallout/ai/actor.cpp:150283 | `struct EffectAddedOwnerView` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 150311 `EffectAddedProcessView* pProcess;`; none |
| src/fallout/ai/actor_magic.cpp:1361 | `class B8C4890Actor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 1390 `B8C4890Process* m_pkProcess;`; none |
| src/fallout/ai/actor_magic.cpp:1427 | `struct TargetActorS` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 1455 `int unk68;`; none |
| src/fallout/ai/actor_magic.cpp:3067 | `struct XHost17 : public XHostVtbl17` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 3096 `XProc17* m_pBaseProcess;`; none |
| src/fallout/ai/actor_magic.cpp:3998 | `class Actor8C1` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 4124 `int unk68;`; none |
| src/fallout/ai/actor_magic.cpp:4887 | `struct Actor8c37` | BY-NUMBER | 1 members at or past 0x68, first +0x88 at line 5012 `Holder8c37 m_kHolder;`; none |
| src/fallout/ai/actor_magic.cpp:5211 | `struct Actor8c39` | BY-NUMBER | 1 members at or past 0x68, first +0x88 at line 5214 `Holder8c39 m_kHolder;`; none |
| src/fallout/ai/actor_magic.cpp:5653 | `struct Actor5890 : Slots216` | BY-NUMBER | 1 members at or past 0x68, first +0x88 at line 5657 `Caster5890 caster;`; none |
| src/fallout/ai/actor_magic.cpp:5756 | `struct ActorRefStandIn` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 5799 `int unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80;`; none |
| src/fallout/ai/actor_magic.cpp:5878 | `struct ActorBase` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 6122 `int unk68;`; none |
| src/fallout/ai/actor_magic.cpp:6971 | `struct SightActor` | BY-NUMBER | 49 members at or past 0x68, first +0x68 at line 7300 `SightProcess* process;`; none |
| src/fallout/ai/actor_magic.cpp:7547 | `class RefBase` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 7792 `int unk68;`; none |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:1023 | `class RefT8` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1241 `AVOwnerT8 m_kAVOwner;`; none |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:4178 | `class RefC7` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4377 `ProcessC7* m_pkProcess;`; none |
| src/fallout/ai/actor_o2_variant_od_oy_noo2_variant.cpp:4381 | `class ActorC7 : public RefC7` | BY-NUMBER | 3 members at or past 0x68, first +0x6c at line 4390 `char m_acPad2[0xac - 0x6c];`; none |
| src/fallout/ai/backuppackage.cpp:664 | `struct ActorBase897` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 692 `int unk68;`; none |
| src/fallout/ai/character.cpp:2955 | `struct ActorBF : SlotsBF<26, ActorBF0>` | BY-NUMBER (base: slots) | 1 members at or past 0x68, first +0x68 at line 2959 `OtherBF* other;`; unresolved:SlotsBF |
| src/fallout/ai/character.cpp:3678 | `struct RefStandin : public FormStandin, public ChildCellStandin` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 3699 `int unk68;`; none |
| src/fallout/ai/combat/combatgroup.cpp:6294 | `struct ActorMergeData` | BY-NUMBER | 53 members at or past 0x68, first +0x68 at line 6318 `unsigned int unk068;`; none |
| src/fallout/ai/combat/combatgroup_iso_variant.cpp:4373 | `struct ActorMergeData` | BY-NUMBER | 53 members at or past 0x68, first +0x68 at line 4397 `unsigned int unk068;`; none |
| src/fallout/ai/combat/combatmanager.cpp:2996 | `struct ThreatActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3024 `int unk68;`; none |
| src/fallout/ai/combat/combatprocedureattackmelee.cpp:1074 | `struct ActorA` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1224 `int m_68;`; none |
| src/fallout/ai/combat/combatprocedureattackmelee.cpp:2609 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 2734 `AVOwner avOwner;`; none |
| src/fallout/ai/combat/combatprocedureattackmelee.cpp:6325 | `struct Actor_9cf` | BY-NUMBER | 3 members at or past 0x68, first +0x80 at line 6472 `int unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80;`; none |
| src/fallout/ai/combat/combatstate.cpp:8996 | `struct CS_Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 9024 `int unk68;`; none |
| src/fallout/ai/combat/explosion.cpp:647 | `struct MobileObject_9b22c0` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 675 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion.cpp:1185 | `struct MobileObjectBase` | BY-NUMBER | 2 members at or past 0x68, first +0x7c at line 1191 `unsigned int unk60, unk64, unk68, unk6C, unk70, unk74, unk78, unk7C;`; none |
| src/fallout/ai/combat/explosion.cpp:1434 | `struct Explosion_9b25b0 : ExplosionBase` | BY-NUMBER | 30 members at or past 0x68, first +0x68 at line 1461 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion.cpp:2664 | `struct RefX` | BY-NUMBER | 23 members at or past 0x68, first +0x68 at line 2817 `HighProcess* process;`; none |
| src/fallout/ai/combat/explosion.cpp:3153 | `struct DRRef : DRRefPrimary, DRRefSecondary` | BY-NUMBER | 14 members at or past 0x68, first +0x68 at line 3174 `int unk68;`; none |
| src/fallout/ai/combat/explosion.cpp:3306 | `class ExplosionSave` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3335 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:482 | `struct MobileObject_9b22c0` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 510 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:912 | `struct MobileObjectBase` | BY-NUMBER | 2 members at or past 0x68, first +0x7c at line 918 `unsigned int unk60, unk64, unk68, unk6C, unk70, unk74, unk78, unk7C;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:1145 | `struct Explosion_9b25b0 : ExplosionBase` | BY-NUMBER | 30 members at or past 0x68, first +0x68 at line 1172 `unsigned int unk68;`; none |
| src/fallout/ai/combat/explosion_o2_nood_variant.cpp:2057 | `struct RefX` | BY-NUMBER | 23 members at or past 0x68, first +0x68 at line 2210 `HighProcess* process;`; none |
| src/fallout/ai/combat/flameprojectile.cpp:711 | `class Projectile9B3` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 740 `int unk68;`; none |
| src/fallout/ai/combat/grenadeprojectile.cpp:1362 | `struct ImpactProjectile : Ref` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 1415 `int unk068;`; none |
| src/fallout/ai/combat/grenadeprojectile_decl_variant.cpp:1192 | `struct ImpactProjectile : Ref` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 1245 `int unk068;`; none |
| src/fallout/ai/combat/grenadeprojectile_o2_variant_od_oy_noo2_variant.cpp:103 | `class PlayerCharacter9B4` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 132 `unsigned int unk68;`; none |
| src/fallout/ai/combat/grenadeprojectile_o2_variant_od_oy_noo2_variant.cpp:247 | `class Actor9B4` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 392 `unsigned int unk68;`; none |
| src/fallout/ai/combat/hitdata.cpp:680 | `struct ActorCore` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 843 `int unk68;`; none |
| src/fallout/ai/combat/hitdata_o2_variant_od_oy_noo2_variant.cpp:334 | `class Ref9B6` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 581 `unsigned int unk68;`; none |
| src/fallout/ai/combat/missileprojectile.cpp:1455 | `struct UpdateProjectile` | BY-NUMBER | 43 members at or past 0x68, first +0x68 at line 1608 `unsigned int unk068;`; none |
| src/fallout/ai/combat/missileprojectile.cpp:2344 | `struct MissileActor` | BY-NUMBER | 46 members at or past 0x68, first +0x68 at line 2541 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:3268 | `struct ProjectileView : VirtualObject` | BY-NUMBER | 50 members at or past 0x68, first +0x68 at line 3295 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:4400 | `struct Mob9c` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4555 `BaseProcess9c* process;`; none |
| src/fallout/ai/combat/projectile.cpp:4659 | `struct Owner_9c4a40` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4687 `BaseProcess_9c4a40* process;`; none |
| src/fallout/ai/combat/projectile.cpp:5006 | `struct PrjActor : PrjRef` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 5033 `int unk068;`; none |
| src/fallout/ai/combat/projectile.cpp:5136 | `struct PrjMobile : PrjFormBase, PrjChildCell` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 5157 `int iUnk68;`; none |
| src/fallout/ai/combat/projectile.cpp:7536 | `struct ProjectileHit` | BY-NUMBER | 37 members at or past 0x68, first +0x68 at line 7757 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:8690 | `struct ZProjectile : ZObject` | BY-NUMBER | 30 members at or past 0x68, first +0x68 at line 8717 `int unk68;`; none |
| src/fallout/ai/combat/projectile.cpp:10103 | `class PVProjectile` | BY-NUMBER | 59 members at or past 0x68, first +0x68 at line 10332 `int unk068;`; none |
| src/fallout/ai/combat/projectile.cpp:10668 | `struct Projectile9b34` | BY-NUMBER | 3 members at or past 0x68, first +0x88 at line 10874 `List9b34 m_kImpacts;`; none |
| src/fallout/ai/combat/projectile.cpp:11064 | `struct Projectile9c58` | BY-NUMBER | 13 members at or past 0x68, first +0x88 at line 11262 `ItemList9c58 m_kChanges;`; none |
| src/fallout/ai/combat/projectile_o2_variant_od_oy_noo2_variant.cpp:155 | `class RefPB` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 361 `AVOwnerPB m_kAVOwner;`; none |
| src/fallout/ai/combat/projectile_o2_variant_od_oy_noo2_variant.cpp:1351 | `class RefP9` | BY-NUMBER | 1 members at or past 0x68, first +0x11c at line 1541 `CollSrcP9 m_kCollSrc;`; none |
| src/fallout/ai/combatcontroller.cpp:4602 | `struct UpdateActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4899 `UpdateActor* baseForm;`; none |
| src/fallout/ai/dialoguepackage.cpp:54 | `struct PC7d` | BY-NUMBER | 1 members at or past 0x68, first +0x208 at line 57 `void* f208;`; none |
| src/fallout/ai/dialoguepackage.cpp:924 | `struct Player114` | BY-NUMBER | 105 members at or past 0x68, first +0x68 at line 952 `unsigned int unk68;`; none |
| src/fallout/ai/highprocess.cpp:12316 | `class C8D8A20Projectile` | BY-NUMBER | 116 members at or past 0x68, first +0x68 at line 12345 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:15239 | `struct RefX` | BY-NUMBER | 2 members at or past 0x68, first +0x7f at line 15405 `bool m_bActorStateFlag;`; none |
| src/fallout/ai/highprocess.cpp:25342 | `struct ActorGroupOwner` | BY-NUMBER | 143 members at or past 0x68, first +0x68 at line 25496 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:32289 | `struct FollowRef` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 32596 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:34253 | `struct Actor93` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 34397 `Process93* process;`; none |
| src/fallout/ai/highprocess.cpp:38489 | `struct ActorProxyFnv` | BY-NUMBER | 148 members at or past 0x68, first +0x68 at line 38817 `unsigned int unk_068;`; none |
| src/fallout/ai/highprocess.cpp:40214 | `struct Actor63` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 40504 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:43866 | `struct Actor104` | BY-NUMBER | 106 members at or past 0x68, first +0x68 at line 44033 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:53662 | `struct MoveActor` | BY-NUMBER | 126 members at or past 0x68, first +0x68 at line 54221 `int unk068;`; none |
| src/fallout/ai/highprocess.cpp:62820 | `struct PackageActor` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 63089 `bool bInDialogue;`; none |
| src/fallout/ai/highprocess_o2_variant_od_oy_noo2_variant.cpp:513 | `struct xActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 642 `xMiddle* m_68;`; none |
| src/fallout/ai/middlehighprocess.cpp:2731 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 2734 `AVOwnerIf avOwner;`; none |
| src/fallout/ai/middlehighprocess.cpp:13921 | `struct CFActor` | BY-NUMBER | 274 members at or past 0x68, first +0x68 at line 13979 `int unk068;`; none |
| src/fallout/ai/middlehighprocess.cpp:22122 | `struct ActorStand` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 22327 `int unk68;`; none |
| src/fallout/ai/middlehighprocess.cpp:30461 | `struct Ref92` | BY-NUMBER | 2 members at or past 0x68, first +0x194 at line 30589 `char pad194[0x190 - 4];`; none |
| src/fallout/ai/middlehighprocess.cpp:33563 | `struct Ref91` | BY-NUMBER | 2 members at or past 0x68, first +0xac at line 33566 `Ragdoll91* off0ac;`; none |
| src/fallout/ai/middlehighprocess.cpp:39474 | `struct Actor70` | BY-NUMBER | 69 members at or past 0x68, first +0x68 at line 40571 `int unk68;`; none |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:398 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 401 `AVOwnerIf avOwner;`; none |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:4668 | `struct CFActor` | BY-NUMBER | 274 members at or past 0x68, first +0x68 at line 4726 `int unk068;`; none |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:13183 | `struct Ref91` | BY-NUMBER | 2 members at or past 0x68, first +0xac at line 13186 `Ragdoll91* off0ac;`; none |
| src/fallout/ai/middlehighprocess_o2_variant_od_oy_noo2_variant.cpp:571 | `class PlayerL` | BY-NUMBER | 57 members at or past 0x68, first +0x68 at line 774 `unsigned int unk68;`; none |
| src/fallout/ai/mobileobject.cpp:7313 | `struct FUN_00932880_shell` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 7316 `TESResponse* m_pBaseProcess;`; none |
| src/fallout/ai/mobileobject.cpp:7915 | `struct FUN_0092ec40 : RefStub` | BY-NUMBER | 17 members at or past 0x68, first +0x68 at line 7917 `ProcessStub* m_pBaseProcess;`; none |
| src/fallout/ai/mobileobject.cpp:8823 | `struct ActorStandIn : RefStandIn` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 8994 `ProcessStandIn* unk68;`; none |
| src/fallout/ai/mobileobject.cpp:11557 | `struct Owner : OwnerBase` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 11584 `BaseProcess* m_pBaseProcess;`; none |
| src/fallout/ai/mobileobject.cpp:12086 | `class xActorD` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 12280 `xProc* m_pkProc;`; none |
| src/fallout/ai/mobileobject.cpp:12758 | `class MagicProjectileObject` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 12787 `MagicProjectileRef* unk68;`; none |
| src/fallout/ai/mobileobject.cpp:13332 | `struct ActorObject` | BY-NUMBER | 7 members at or past 0x68, first +0x68 at line 13543 `Process* process;`; none |
| src/fallout/ai/mobileobject_o2_variant_od_oy_noo2_variant.cpp:217 | `struct xRef` | BY-NUMBER | 1 members at or past 0x68, first +0xa0 at line 337 `xPtr m_a0;`; none |
| src/fallout/ai/mobileobject_o2_variant_od_oy_noo2_variant.cpp:1388 | `class Actor9BE` | BY-NUMBER | 38 members at or past 0x68, first +0x68 at line 1548 `Process9BE* m_pkProcess;`; none |
| src/fallout/ai/movement/actormover.cpp:6643 | `struct Actor884750` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 6671 `Process884750* m_pkProcess;`; none |
| src/fallout/ai/playercharacter.cpp:2836 | `struct ActorPrimaryX` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3156 `int unk68;`; none |
| src/fallout/ai/playercharacter.cpp:3529 | `struct MAVActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3859 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:3914 | `class PlayerPrimaryStub` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 4245 `int unk68;`; none |
| src/fallout/ai/playercharacter.cpp:5142 | `struct PlayerLike` | BY-NUMBER | 453 members at or past 0x68, first +0x68 at line 5472 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:7753 | `struct MatchPlayer` | BY-NUMBER | 874 members at or past 0x68, first +0x68 at line 7956 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:9159 | `struct TravelRef` | BY-NUMBER | 387 members at or past 0x68, first +0x68 at line 9440 `int unk68;`; none |
| src/fallout/ai/playercharacter.cpp:14084 | `struct AimPlayer : AimObject` | BY-NUMBER | 416 members at or past 0x68, first +0x68 at line 14163 `AimPlayerProcess* process;`; none |
| src/fallout/ai/playercharacter.cpp:16662 | `struct FUN_009481d0_Owner` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 16690 `WeapProcess* pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:17265 | `struct PlayerX` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 17569 `ProcessX* pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:18342 | `struct CameraPlayer` | BY-NUMBER | 481 members at or past 0x68, first +0x68 at line 18370 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:19002 | `struct Obj117` | BY-NUMBER | 862 members at or past 0x68, first +0x68 at line 19205 `Obj117* process;`; none |
| src/fallout/ai/playercharacter.cpp:22794 | `struct PlayerView` | BY-NUMBER | 835 members at or past 0x68, first +0x68 at line 22822 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:24676 | `struct PlayerCharacterByteField075c` | BY-NUMBER | 446 members at or past 0x68, first +0x68 at line 24704 `unsigned int unk0068;`; none |
| src/fallout/ai/playercharacter.cpp:25454 | `struct FUN_00950030_shell` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 25482 `FUN_00950030_proc* pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:26457 | `class B50610Player` | BY-NUMBER | 382 members at or past 0x68, first +0x68 at line 26486 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:26944 | `struct FUN_00950660_shell` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 27062 `Proc950* pkProcess;`; none |
| src/fallout/ai/playercharacter.cpp:30165 | `struct PlayerView` | BY-NUMBER | 396 members at or past 0x68, first +0x68 at line 30368 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:31056 | `struct PlayerCharacterStandIn` | BY-NUMBER | 5 members at or past 0x68, first +0x206 at line 31059 `bool m_bPlayerFlag206;`; none |
| src/fallout/ai/playercharacter.cpp:31277 | `struct PlayerMarkerOwner` | BY-NUMBER | 421 members at or past 0x68, first +0x68 at line 31305 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:31882 | `class xActor` | BY-NUMBER | 8 members at or past 0x68, first +0x190 at line 32062 `xHigh* m_pkHigh;`; none |
| src/fallout/ai/playercharacter.cpp:32681 | `struct PlayerStub` | BY-NUMBER | 75 members at or past 0x68, first +0x68 at line 32898 `ProcessStub* process;`; none |
| src/fallout/ai/playercharacter.cpp:33303 | `struct TransferOwner` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 33582 `TransferProcess* process;`; none |
| src/fallout/ai/playercharacter.cpp:36665 | `struct PlayerX` | BY-NUMBER | 119 members at or past 0x68, first +0x1fc at line 36668 `int i1fc;`; none |
| src/fallout/ai/playercharacter.cpp:38282 | `struct ResetPlayer` | BY-NUMBER | 390 members at or past 0x68, first +0x68 at line 38310 `unsigned unk68;`; none |
| src/fallout/ai/playercharacter.cpp:38898 | `struct PlayerCharacter_StandIn` | BY-NUMBER | 1 members at or past 0x68, first +0x94 at line 38901 `MagicTarget_StandIn magicTarget;`; none |
| src/fallout/ai/playercharacter.cpp:39035 | `struct StandinPlayer : public Base1, public MagicTargetStandin` | BY-NUMBER | 102 members at or past 0x68, first +0xa4 at line 39037 `int unkA4;`; none |
| src/fallout/ai/playercharacter.cpp:40194 | `struct xPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 40498 `xProcess* m_pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:40700 | `class C95DDC0Actor : public C95DDC0ActorBase` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 40729 `C95DDC0Process* m_pkProcess;`; none |
| src/fallout/ai/playercharacter.cpp:44358 | `class PerkCharacter` | BY-NUMBER | 520 members at or past 0x68, first +0x68 at line 44387 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:45881 | `struct PlayerView` | BY-NUMBER | 362 members at or past 0x68, first +0x68 at line 45909 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:46639 | `struct AimPlayer` | BY-NUMBER | 819 members at or past 0x68, first +0x68 at line 46667 `AimObject* process;`; none |
| src/fallout/ai/playercharacter.cpp:47821 | `struct PlayerNoteStub` | BY-NUMBER | 352 members at or past 0x68, first +0x68 at line 47849 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:50323 | `struct LightPlayer` | BY-NUMBER | 823 members at or past 0x68, first +0x68 at line 50351 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:51250 | `struct LocalPlayer` | BY-NUMBER | 105 members at or past 0x68, first +0x68 at line 51278 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:56502 | `struct RMPlayer` | BY-NUMBER | 470 members at or past 0x68, first +0x68 at line 56763 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:57846 | `struct Player` | BY-NUMBER | 515 members at or past 0x68, first +0x68 at line 57874 `int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:59241 | `struct InputPlayer : InputCharacter` | BY-NUMBER | 525 members at or past 0x68, first +0x68 at line 59296 `InputProcess* process;`; none |
| src/fallout/ai/playercharacter.cpp:60268 | `struct PlayerLoadView` | BY-NUMBER | 515 members at or past 0x68, first +0x68 at line 60296 `PlayerLoadProcess* process;`; none |
| src/fallout/ai/playercharacter.cpp:65208 | `class PlayerLoadStateQ` | BY-NUMBER | 308 members at or past 0x68, first +0x68 at line 65237 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter.cpp:66460 | `struct PCStandin` | BY-NUMBER | 823 members at or past 0x68, first +0x68 at line 66488 `LoadProcessView* pProcess;`; none |
| src/fallout/ai/playercharacter.cpp:67907 | `struct ActorStandIn` | BY-NUMBER | 102 members at or past 0x68, first +0x68 at line 68155 `ProcStandIn* unk68;`; none |
| src/fallout/ai/playercharacter_gf_variant.cpp:91 | `struct ThisShell` | BY-NUMBER | 381 members at or past 0x68, first +0x68 at line 119 `int f_068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:2237 | `struct ActorPrimaryX` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 2557 `int unk68;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:2863 | `struct MAVActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3193 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:3227 | `class PlayerPrimaryStub` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3558 `int unk68;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:4346 | `struct PlayerLike` | BY-NUMBER | 453 members at or past 0x68, first +0x68 at line 4676 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:6569 | `struct TravelRef` | BY-NUMBER | 387 members at or past 0x68, first +0x68 at line 6850 `int unk68;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:8259 | `struct AimPlayer : AimObject` | BY-NUMBER | 416 members at or past 0x68, first +0x68 at line 8338 `AimPlayerProcess* process;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:9689 | `struct FUN_009481d0_Owner` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 9717 `WeapProcess* pProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:10593 | `struct PlayerCharacterByteField075c` | BY-NUMBER | 446 members at or past 0x68, first +0x68 at line 10621 `unsigned int unk0068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:11360 | `struct FUN_00950030_shell` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 11388 `FUN_00950030_proc* pProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:12232 | `struct FUN_00950660_shell` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 12350 `Proc950* pkProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:13114 | `struct PlayerMarkerOwner` | BY-NUMBER | 421 members at or past 0x68, first +0x68 at line 13142 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:15292 | `struct PlayerX` | BY-NUMBER | 119 members at or past 0x68, first +0x1fc at line 15295 `int i1fc;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:16479 | `struct PlayerCharacter_StandIn` | BY-NUMBER | 1 members at or past 0x68, first +0x94 at line 16482 `MagicTarget_StandIn magicTarget;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:16572 | `struct StandinPlayer : public Base1, public MagicTargetStandin` | BY-NUMBER | 102 members at or past 0x68, first +0xa4 at line 16574 `int unkA4;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:17550 | `struct xPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 17854 `xProcess* m_pProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:17957 | `class C95DDC0Actor : public C95DDC0ActorBase` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 17986 `C95DDC0Process* m_pkProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:20458 | `class PerkCharacter` | BY-NUMBER | 520 members at or past 0x68, first +0x68 at line 20487 `unsigned int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:21906 | `struct PlayerNoteStub` | BY-NUMBER | 352 members at or past 0x68, first +0x68 at line 21934 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:27169 | `struct RMPlayer` | BY-NUMBER | 470 members at or past 0x68, first +0x68 at line 27430 `int unk068;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:28657 | `struct InputPlayer : InputCharacter` | BY-NUMBER | 525 members at or past 0x68, first +0x68 at line 28712 `InputProcess* process;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:29377 | `struct PlayerLoadView` | BY-NUMBER | 515 members at or past 0x68, first +0x68 at line 29405 `PlayerLoadProcess* process;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:33682 | `struct PCStandin` | BY-NUMBER | 823 members at or past 0x68, first +0x68 at line 33710 `LoadProcessView* pProcess;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:34975 | `struct ActorStandIn` | BY-NUMBER | 102 members at or past 0x68, first +0x68 at line 35223 `ProcStandIn* unk68;`; none |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:36305 | `struct PlayerSave` | BY-NUMBER | 551 members at or past 0x68, first +0x68 at line 36333 `unsigned int unk068;`; none |
| src/fallout/ai/processlists.cpp:5632 | `struct ProcActorStub` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 5872 `int unk68;`; none |
| src/fallout/ai/processlists.cpp:9433 | `struct ActorEntity` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 9635 `int field68;`; none |
| src/fallout/ai/processlists.cpp:16997 | `struct RefEx : Ref` | BY-NUMBER | 1 members at or past 0x68, first +0x82 at line 17000 `bool b82;`; none |
| src/fallout/dialogue/menutopic.cpp:1221 | `class MenuPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1225 `AvOwner actorValues;`; none |
| src/fallout/dialogue/menutopic_decls.h:43 | `class MenuTopicPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 47 `MenuTopicActorValueOwner actorValues;`; none |
| src/fallout/interface/interface.cpp:8120 | `struct DisplayPlayerPrefix` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 8175 `int unk68;`; none |
| src/fallout/interface/interface_rtti3_variant.cpp:3958 | `struct DisplayPlayerPrefix` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 4013 `int unk68;`; none |
| src/fallout/interface/interfacemanager.cpp:12326 | `struct AnimationPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 12354 `unsigned int unk68;`; none |
| src/fallout/interface/menus/blackjackmenu.cpp:3111 | `struct Player129` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3139 `int unk68;`; none |
| src/fallout/interface/menus/blackjackmenu_ctx_variant.cpp:1709 | `struct Player129` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1737 `int unk68;`; none |
| src/fallout/interface/menus/caravanmenu.cpp:20789 | `struct ActorView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 20817 `int unk068;`; none |
| src/fallout/interface/menus/caravanmenu.cpp:23365 | `struct xPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 23368 `xAVOwner m_av;`; none |
| src/fallout/interface/menus/chargenmenu.cpp:799 | `struct Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 827 `unsigned int unk68;`; none |
| src/fallout/interface/menus/chargenmenu.cpp:1342 | `struct SkillPlayer : PC7d` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1370 `int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu.cpp:855 | `struct InteractionActor` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 1272 `unsigned int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu.cpp:2967 | `struct HealingActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3090 `int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu.cpp:3249 | `struct ActorBase755d` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3516 `int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu_rtti_variant.cpp:254 | `struct InteractionActor` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 671 `unsigned int unk68;`; none |
| src/fallout/interface/menus/companionwheelmenu_rtti_variant.cpp:2084 | `struct HealingActorBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 2207 `int unk68;`; none |
| src/fallout/interface/menus/containermenu.cpp:1997 | `struct Actor_75e0b0` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2312 `int unk68;`; none |
| src/fallout/interface/menus/hackingmenu.cpp:3787 | `struct Player84` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3815 `int unk68;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:76 | `struct PlayerDummy` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 219 `AVOwner avOwner;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:4250 | `struct ActorStand` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 4278 `int unk68;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:5176 | `struct HealthActor : RefX` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 5203 `int unk068;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:5594 | `struct HudPlayerBase` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 5622 `int unk68;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:5749 | `struct RadPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 5777 `int unk068;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:7635 | `struct PlayerC` | BY-NUMBER | 2 members at or past 0x68, first +0x94 at line 7638 `FirstSrc m_94;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:8587 | `struct CompassRef` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 8905 `int unk068;`; none |
| src/fallout/interface/menus/hudmainmenu.cpp:10495 | `struct VATSCreateRefX` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 10716 `unsigned int unk068;`; none |
| src/fallout/interface/menus/hudmainmenu_ctx2_variant.cpp:37 | `struct XPPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 65 `int unk68;`; none |
| src/fallout/interface/menus/levelupmenu.cpp:976 | `struct PlayerSkills` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1300 `int unk68;`; none |
| src/fallout/interface/menus/lockpickmenu.cpp:659 | `struct PlayerStandIn` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 662 `ActorValueOwnerStandIn kAVOwner;`; none |
| src/fallout/interface/menus/lockpickmenu.cpp:1627 | `class xPlayerL` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1631 `xAVOwner m_kAV;`; none |
| src/fallout/interface/menus/lockpickmenu.cpp:1843 | `struct xPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 2137 `bool m_20c;`; none |
| src/fallout/interface/menus/lovetestermenu.cpp:141 | `struct PC7d` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 144 `InnerV inner;`; none |
| src/fallout/interface/menus/lovetestermenu.cpp:295 | `struct Player_007927a0` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 298 `AVOwner_007927a0 avOwner;`; none |
| src/fallout/interface/menus/lovetestermenu.cpp:1437 | `struct SKPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1465 `int unk68;`; none |
| src/fallout/interface/menus/lovetestermenu.cpp:2763 | `struct InputPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2791 `int unk68;`; none |
| src/fallout/interface/menus/mapmenu.cpp:4302 | `struct Reference` | BY-NUMBER | 360 members at or past 0x68, first +0x68 at line 4505 `int unk068;`; none |
| src/fallout/interface/menus/racesexmenu.cpp:4704 | `struct FaceActor` | BY-NUMBER | 42 members at or past 0x68, first +0x68 at line 4732 `unsigned int unk068;`; none |
| src/fallout/interface/menus/racesexmenu.cpp:5067 | `struct SliderActor` | BY-NUMBER | 6 members at or past 0x68, first +0x7c at line 5072 `int unk60, unk64, unk68, unk6c, unk70, unk74, unk78, unk7c;`; none |
| src/fallout/interface/menus/racesexmenu.cpp:7473 | `class HCPlayer` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 7502 `int unk068;`; none |
| src/fallout/interface/menus/recipemenu.cpp:3423 | `struct ActorData` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3515 `int unk68;`; none |
| src/fallout/interface/menus/recipemenu.cpp:4186 | `struct RecipeStatsPlayerView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 4214 `int unk68;`; none |
| src/fallout/interface/menus/repairmenu.cpp:231 | `struct PlayerStub` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 262 `int unk68;`; none |
| src/fallout/interface/menus/repairservicesmenu.cpp:480 | `struct RSMActor` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 483 `RSMExtraList kExtraList;`; none |
| src/fallout/interface/menus/roulettemenu.cpp:10048 | `struct PlayerForRoulette` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 10076 `int unk068;`; none |
| src/fallout/interface/menus/roulettemenu_ctx_variant.cpp:9476 | `struct PlayerForRoulette` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 9504 `int unk068;`; none |
| src/fallout/interface/menus/slotmachinemenu.cpp:987 | `struct Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1015 `int unk68;`; none |
| src/fallout/interface/menus/specialbookmenu.cpp:493 | `struct Player6440` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 521 `int unk68;`; none |
| src/fallout/interface/menus/specialbookmenu.cpp:1763 | `struct BookPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1791 `int unk68;`; none |
| src/fallout/interface/menus/startmenu.cpp:4564 | `class C7D1360Actor` | BY-NUMBER | 877 members at or past 0x68, first +0x68 at line 4593 `int unk068;`; none |
| src/fallout/interface/menus/statsmenu.cpp:2605 | `class B7DDE00Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2634 `int unk068;`; none |
| src/fallout/interface/menus/statsmenu.cpp:2702 | `class DF920Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2731 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:434 | `struct Player_shell` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 437 `Player_a4 sub;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:829 | `struct PlayerX` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 857 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:1046 | `struct PainPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1310 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:1532 | `struct PlayerView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1560 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:3025 | `struct PickPlayer` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 3028 `PickActorValues kValues;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:3224 | `struct EventPlayer` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3487 `int unk68;`; none |
| src/fallout/interface/menus/surgerymenu.cpp:3800 | `struct BonePlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3828 `int unk68;`; none |
| src/fallout/interface/menus/vatsmenu.cpp:1230 | `struct ActorX` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1374 `ActorValueOwnerX kAVOwner;`; none |
| src/fallout/interface/menus/vatsmenu.cpp:2867 | `struct PlayerPrompt` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2895 `int unk068;`; none |
| src/fallout/magic/absorbeffect.cpp:599 | `struct BoltActorStandIn` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 744 `BoltAVOwner kAVOwner;`; none |
| src/fallout/magic/bounditemeffect.cpp:3328 | `struct ActorHead` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 3356 `int unk68;`; none |
| src/fallout/magic/chameleoneffect.cpp:707 | `struct ChamActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1000 `int unk68;`; none |
| src/fallout/magic/invisibilityeffect.cpp:1182 | `struct MVActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1435 `int unk068;`; none |
| src/fallout/magic/magicballprojectile.cpp:666 | `struct ProjectileImpact` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 819 `int unk68;`; none |
| src/fallout/magic/magicballprojectile.cpp:1336 | `struct AreaProjectile` | BY-NUMBER | 23 members at or past 0x68, first +0x68 at line 1559 `int unk68;`; none |
| src/fallout/magic/magicballprojectile.cpp:4517 | `struct ProjectileNodeStandin` | BY-NUMBER | 235 members at or past 0x68, first +0x68 at line 4545 `int unks_068;`; none |
| src/fallout/magic/magicballprojectile.cpp:6537 | `struct CleanupReference : FUN_0092ec40, CleanupSecondary` | BY-NUMBER | 3 members at or past 0x68, first +0x84 at line 6541 `int unk60, unk64, unk68, unk6c, unk70, unk74, unk78, unk7c, unk80, unk84;`; none |
| src/fallout/magic/magicballprojectile.cpp:7905 | `struct DialogueActor` | BY-NUMBER | 7 members at or past 0x68, first +0x68 at line 8080 `DialogueActor* process;`; none |
| src/fallout/magic/magicballprojectile_o2_variant_od_oy_noo2_variant.cpp:384 | `struct xActor` | BY-NUMBER | 3 members at or past 0x68, first +0x68 at line 513 `xMid* m_68;`; none |
| src/fallout/magic/magicboltprojectile.cpp:544 | `struct HUDPlayerBase` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 572 `int unk068;`; none |
| src/fallout/magic/magicboltprojectile.cpp:1199 | `struct AimActor : AimRef` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 1226 `int unk068;`; none |
| src/fallout/magic/magicboltprojectile.cpp:1283 | `struct AimProjectile` | BY-NUMBER | 20 members at or past 0x68, first +0x68 at line 1311 `int unk068;`; none |
| src/fallout/magic/magicboltprojectile.cpp:2917 | `class AEProjectile : public AERefr` | BY-NUMBER | 9 members at or past 0x68, first +0xf88 at line 2921 `float m_f88;`; none |
| src/fallout/magic/magiccaster.cpp:2674 | `class ExplosionActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 2989 `int unk68;`; none |
| src/fallout/magic/magiccaster.cpp:4408 | `struct ActorCast : ActorHead` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 4435 `unsigned int unk68;`; none |
| src/fallout/magic/magicfogprojectile.cpp:652 | `struct FogProjectileInit` | BY-NUMBER | 1 members at or past 0x68, first +0xb8 at line 783 `float m_fScale;`; none |
| src/fallout/magic/magicfogprojectile.cpp:993 | `struct FogProjectileLoad` | BY-NUMBER | 5 members at or past 0x68, first +0xac at line 1115 `float m_fBoundRadius;`; none |
| src/fallout/magic/magicprojectile.cpp:1324 | `struct SecondaryRef` | BY-NUMBER | 7 members at or past 0x68, first +0x6c at line 1347 `int unk6c;`; none |
| src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp:955 | `class Actor80F` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 1113 `Process80F* m_pkProcess;`; none |
| src/fallout/magic/magicprojectile_o2_variant_od_oy_noo2_variant.cpp:2171 | `class Actor80F` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 2329 `Process80F* m_pkProcess;`; none |
| src/fallout/magic/magictarget.cpp:832 | `struct ActorPrefixS` | BY-NUMBER | 11 members at or past 0x68, first +0x68 at line 860 `int unk68;`; none |
| src/fallout/magic/magictarget.cpp:1614 | `struct ActorPrimaryBase` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 1858 `int unk68;`; none |
| src/fallout/magic/nighteyeeffect.cpp:265 | `struct FUN_00825990_PlayerData` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 293 `int unk68;`; none |
| src/fallout/magic/reanimateeffect.cpp:1774 | `struct RActorAccess : RActor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1801 `int unk68;`; none |
| src/fallout/magic/valuemodifiereffect.cpp:318 | `struct LocalPlayer` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 346 `int unk68;`; none |
| src/fallout/misc/main.cpp:7390 | `struct PlayerInit` | BY-NUMBER | 890 members at or past 0x68, first +0x68 at line 7588 `int unk068;`; none |
| src/fallout_shared/aiformulas.cpp:386 | `struct ActorBase0` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 631 `int unk68;`; none |
| src/fallout_shared/bgsdecalmanager.cpp:2482 | `struct XRef` | BY-NUMBER | 3 members at or past 0x68, first +0x72 at line 2494 `unsigned char m72;`; none |
| src/fallout_shared/bgsdehydration.cpp:2335 | `struct ActionActor` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 2637 `unsigned int unknown68;`; none |
| src/fallout_shared/bgsdehydration.cpp:4027 | `class AAActor` | BY-NUMBER | 1 members at or past 0x68, first +0x88 at line 4299 `AAAnimData m_kAnim; // +0x88`; none |
| src/fallout_shared/bgsdestructibleobjectform.cpp:693 | `struct FUN_00475ab0_ref` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 696 `FUN_00475ab0_emb m_a4;`; none |
| src/fallout_shared/bgsentrypointfunction.cpp:57 | `class E5DF0Actor` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 86 `int unk68;`; none |
| src/fallout_shared/bgsexplosion.cpp:567 | `class ExplosionFB6 : public TESFormFB6, public TESSoundFileFB6, public LoaderClientFB6` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 572 `AttachTargetFB6* m_pkTarget;`; none |
| src/fallout_shared/bgsprojectile.cpp:923 | `struct ProjectileSave` | BY-NUMBER | 26 members at or past 0x68, first +0x68 at line 951 `int field68;`; none |
| src/fallout_shared/bgsterminal.cpp:1067 | `struct OwnerActor` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 1095 `int unk068;`; none |
| src/fallout_shared/bgstouchspellform.cpp:131 | `class C47AAF0Player` | BY-NUMBER | 395 members at or past 0x68, first +0x68 at line 160 `int unk068;`; none |
| src/fallout_shared/combatformulas.cpp:1252 | `struct CreatureCombatPrefix` | BY-NUMBER | 14 members at or past 0x68, first +0x68 at line 1280 `int unk068;`; none |
| src/fallout_shared/extradatalist.cpp:19447 | `struct ActorBaseFixup` | BY-NUMBER | 36 members at or past 0x68, first +0x68 at line 19475 `int unk68;`; none |
| src/fallout_shared/extradatalist.cpp:21946 | `struct ActorExtraShell` | BY-NUMBER | 40 members at or past 0x68, first +0x68 at line 22191 `int unk68;`; none |
| src/fallout_shared/extradataobjects.cpp:7155 | `struct MobileObjectBase : FormBase, ChildCellBase` | BY-NUMBER | 10 members at or past 0x68, first +0x68 at line 7181 `HighProcess* process;`; none |
| src/fallout_shared/inventorychanges.cpp:3923 | `struct ActorStand` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 4015 `int unk68;`; none |
| src/fallout_shared/inventorychanges.cpp:6636 | `struct EquipActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 6780 `EquipProcess* process;`; none |
| src/fallout_shared/inventorychanges.cpp:13755 | `struct Transfer4c37ActorValueView` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 13783 `int unk68;`; none |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:1608 | `struct ActorStand` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 1700 `int unk68;`; none |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:2742 | `struct EquipActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 2886 `EquipProcess* process;`; none |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:6825 | `struct Transfer4c37ActorValueView` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 6853 `int unk68;`; none |
| src/fallout_shared/modelloader.cpp:14604 | `struct CreaturePrefix : Form` | BY-NUMBER | 29 members at or past 0x68, first +0x68 at line 14632 `unsigned int unk68;`; none |
| src/fallout_shared/modelloader.cpp:18460 | `struct Ref3` | BY-NUMBER | 19 members at or past 0x68, first +0x68 at line 18625 `int unk068;`; none |
| src/fallout_shared/package.cpp:8861 | `struct PlayerPackage74 : Package74` | BY-NUMBER | 14 members at or past 0x68, first +0x68 at line 8889 `unsigned int unk68;`; none |
| src/fallout_shared/package_rtti_variant.cpp:548 | `struct A` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 838 `Proc* process;`; none |
| src/fallout_shared/tes.cpp:11976 | `struct ActorBaseView` | BY-NUMBER | 6 members at or past 0x68, first +0x68 at line 12004 `int unk68;`; none |
| src/fallout_shared/tes.cpp:12053 | `struct ActorFields` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 12304 `int unk68;`; none |
| src/fallout_shared/tesactorbase.cpp:549 | `struct ActorBaseSaveView` | BY-NUMBER | 23 members at or past 0x68, first +0x68 at line 577 `int unk68;`; none |
| src/fallout_shared/tesactorbase.cpp:700 | `struct SaveActorBase` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 728 `unsigned int unk68;`; none |
| src/fallout_shared/tesactorbase.cpp:1046 | `struct ActorBaseLoad` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 1074 `int field68;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:14 | `struct PlayerCharacterMovingStateView` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 17 `unsigned char movingIntoNewSpace;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:5522 | `struct ActorState` | BY-NUMBER | 1 members at or past 0x68, first +0x140 at line 5525 `unsigned int state;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:17966 | `class ActorV` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 18059 `int unk68;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:18443 | `class ActorV` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 18536 `int unk68;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:21214 | `class ActorV` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 21307 `int unk68;`; none |
| src/fallout_shared/tesconditionfunctions.cpp:21631 | `class ActorC` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 21724 `int unk68;`; none |
| src/fallout_shared/tesconditionfunctions_decl_variant.cpp:15 | `struct PlayerCharacterMovingStateView` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 18 `unsigned char movingIntoNewSpace;`; none |
| src/fallout_shared/tesconditionfunctions_o2_variant.cpp:14 | `struct PlayerCharacterMovingStateView` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 17 `unsigned char movingIntoNewSpace;`; none |
| src/fallout_shared/tesconditionfunctions_rtm_variant.cpp:14 | `struct PlayerCharacterMovingStateView` | BY-NUMBER | 1 members at or past 0x68, first +0x20c at line 17 `unsigned char movingIntoNewSpace;`; none |
| src/fallout_shared/tescreature.cpp:1880 | `struct CreatureRecord : CreaturePrimary,` | BY-NUMBER | 3 members at or past 0x68, first +0x131 at line 1899 `unsigned char reach, unk131;`; none |
| src/fallout_shared/tescreature.cpp:3132 | `struct ActorPrefix` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 3294 `Process* process;`; none |
| src/fallout_shared/tescreature_rtti2_variant.cpp:99 | `struct Host_CreatureInit` | BY-NUMBER | 23 members at or past 0x68, first +0x70 at line 205 `Sub70_CreatureInit m_70;`; none |
| src/fallout_shared/tesdatahandler.cpp:7199 | `struct NPCRef : RefView` | BY-NUMBER | 88 members at or past 0x68, first +0x68 at line 7227 `int unk068;`; none |
| src/fallout_shared/tesobjectrefr.cpp:6407 | `struct Dummy` | BY-NUMBER | 1 members at or past 0x68, first +0x70 at line 6410 `MobileObject* m_pMobileObject;`; none |
| src/fallout_shared/tesobjectrefr.cpp:18884 | `struct ActorX : RefX` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 18911 `int unk68;`; none |
| src/fallout_shared/tesobjectrefr.cpp:26410 | `struct RestoreRef` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 26579 `int unk68;`; none |
| src/fallout_shared/tesobjectrefr.cpp:30803 | `struct Reference` | BY-NUMBER | 17 members at or past 0x68, first +0x68 at line 31056 `unsigned int unk68;`; none |
| src/fallout_shared/tesobjectrefr.cpp:39308 | `struct Ref00561860 : RefVt` | BY-NUMBER | 1 members at or past 0x68, first +0xac at line 39310 `QHolder* fAC;`; none |
| src/fallout_shared/tesobjectrefr.cpp:46221 | `struct Actor57` | BY-NUMBER | 1 members at or past 0x68, first +0x7f at line 46364 `unsigned char b7f;`; none |
| src/fallout_shared/tesobjectrefr.cpp:47250 | `struct DlgActor` | BY-NUMBER | 10 members at or past 0x68, first +0x78 at line 47436 `float m_fFirstReferenceTimer;`; none |
| src/fallout_shared/tesobjectrefr.cpp:49551 | `class EqActorView` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 49831 `EqProcess* m_pkProcess; // +0x68`; none |
| src/fallout_shared/tesobjectrefr.cpp:50799 | `struct HealthActorView` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 50827 `int unk068;`; none |
| src/fallout_shared/tesobjectweap.cpp:2938 | `struct FireRef {` | BY-NUMBER | 79 members at or past 0x68, first +0x68 at line 3231 `int field068;`; none |
| src/fallout_shared/tessaveloadgame.cpp:10116 | `struct Creature77 : CreatedForm77` | BY-NUMBER | 86 members at or past 0x68, first +0x68 at line 10138 `int unk68;`; none |
| src/fallout_shared/tessaveloadgame.cpp:10250 | `struct Projectile77 : CreatedForm77` | BY-NUMBER | 24 members at or past 0x68, first +0x68 at line 10272 `int unk68;`; none |
| src/fallout_shared/tesscriptcompiler.cpp:834 | `struct ScriptRefHolder` | BY-NUMBER | 5 members at or past 0x68, first +0x200 at line 837 `int m_200;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:22397 | `struct RefS {` | BY-NUMBER | 15 members at or past 0x68, first +0x68 at line 22549 `int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:27354 | `struct GrabIKActorView {` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 27381 `int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:27504 | `struct ActorLookLayout {` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 27531 `int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:28369 | `struct ActorLayout {` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 28396 `int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:28596 | `struct ActorProcessState {` | BY-NUMBER | 22 members at or past 0x68, first +0x68 at line 28623 `unsigned int unk68;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:29342 | `struct OtherActor_005bd960 {` | BY-NUMBER | 39 members at or past 0x68, first +0x68 at line 29369 `unsigned int unk068;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:29409 | `struct Actor_005bd960 {` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 29727 `unsigned int unk068;`; none |
| src/fallout_shared/tesscriptfunctions.cpp:29980 | `class KillActor {` | BY-NUMBER | 3 members at or past 0x68, first +0x94 at line 30119 `KillMagicTarget magicTarget;`; none |
| src/fallout_shared/tesspelllist.cpp:293 | `struct PlayerBaseData` | BY-NUMBER | 5 members at or past 0x68, first +0x68 at line 321 `unsigned int unk68;`; none |
| src/fallout_shared/testopicinfo.cpp:1246 | `struct ActorS` | BY-NUMBER | 1 members at or past 0x68, first +0xa4 at line 1249 `AVOwner avOwner;`; none |
| src/staging/blk_00420000_od.cpp:2518 | `struct CloneRef` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 2685 `int unk068;`; none |
| src/staging/blk_00420000_od_rtti_variant.cpp:1230 | `struct CloneRef` | BY-NUMBER | 8 members at or past 0x68, first +0x68 at line 1397 `int unk068;`; none |
| src/staging/blk_00460000_od.cpp:3714 | `struct DRef` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 3879 `int unk68;`; none |
| src/staging/blk_007c0000_od.cpp:1469 | `class CA4D0Player` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 1498 `int unk68;`; none |
| src/staging/blk_00880000_od.cpp:1361 | `struct SpellActor` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 1523 `OwnerInfo* owner;`; none |
| src/staging/blk_00880000_od.cpp:1837 | `struct SubActor` | BY-NUMBER | 58 members at or past 0x68, first +0x68 at line 2132 `B5512Target* m_pFlagTarget;`; none |
| src/staging/blk_008a0000_od.cpp:3178 | `struct ActorX` | BY-NUMBER | 3 members at or past 0x68, first +0xa4 at line 3181 `Sub4 m_a4;`; none |
| src/staging/blk_008c0000_o2_od_noo2_variant.cpp:113 | `struct Ref8` | BY-NUMBER | 25 members at or past 0x68, first +0x68 at line 408 `unsigned int unk068;`; none |
| src/staging/blk_008c0000_o2_od_oy_noo2_variant.cpp:692 | `struct xActor` | BY-NUMBER | 4 members at or past 0x68, first +0x88 at line 812 `xData* m_88;`; none |
| src/staging/blk_008c0000_o2_od_oy_noo2_variant.cpp:906 | `struct xActor` | BY-NUMBER | 4 members at or past 0x68, first +0x88 at line 1026 `xData* m_88;`; none |
| src/staging/blk_008c0000_o2_od_oy_noo2_variant.cpp:1206 | `class Projectile8CD` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 1403 `unsigned int unk68;`; none |
| src/staging/blk_008c0000_od.cpp:1819 | `class TESObjectREFR8C4` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 1827 `int unk64, unk68, unk6C, unk70, unk74, unk78, unk7C, unk80;`; none |
| src/staging/blk_008c0000_od.cpp:2748 | `struct Player` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 2944 `unsigned int unknown68;`; none |
| src/staging/blk_008c0000_od.cpp:5307 | `class RefrBase5e30` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 5314 `int unk64, unk68, unk6C, unk70, unk74, unk78, unk7C, unk80;`; none |
| src/staging/blk_008c0000_od_rtti_variant.cpp:1124 | `class TESObjectREFR8C4` | BY-NUMBER | 2 members at or past 0x68, first +0x80 at line 1132 `int unk64, unk68, unk6C, unk70, unk74, unk78, unk7C, unk80;`; none |
| src/staging/blk_008c0000_od_rtti_variant.cpp:1896 | `struct Player` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 2092 `unsigned int unknown68;`; none |
| src/staging/blk_008c0000_od_rtti_variant.cpp:4323 | `struct SceneProjectile` | BY-NUMBER | 9 members at or past 0x68, first +0x68 at line 4520 `int unk68;`; none |
| src/staging/blk_00920000_od.cpp:4714 | `struct xCharacter : xB0, xB1, xB2, xB3, xB4, xB5` | BY-NUMBER | 8 members at or past 0x68, first +0xac at line 4717 `int m_uiStandInValue[89];`; none |
| src/staging/blk_00920000_od.cpp:5570 | `struct TickPlayer : VSlot<AV17, 0>` | BY-NUMBER (base: slots) | 500 members at or past 0x68, first +0x68 at line 5584 `TickProc* unk68;`; unresolved:VSlot |
| src/staging/blk_00940000_od.cpp:610 | `struct PlayerEnchantStub` | BY-NUMBER | 115 members at or past 0x68, first +0x68 at line 638 `int unk68;`; none |
| src/staging/blk_00940000_od.cpp:856 | `class PlayerStub` | BY-NUMBER | 445 members at or past 0x68, first +0x68 at line 981 `int unk068;`; none |
| src/staging/blk_00940000_od.cpp:1490 | `struct RestorePlayer` | BY-NUMBER | 464 members at or past 0x68, first +0x68 at line 1656 `int unk068;`; none |
| src/staging/blk_00960000_od.cpp:1066 | `struct XActor` | BY-NUMBER | 2 members at or past 0x68, first +0xcc at line 1069 `float m_cc;`; none |
| src/staging/blk_00960000_od.cpp:1992 | `class C978F70Projectile` | BY-NUMBER | 58 members at or past 0x68, first +0x68 at line 2023 `int unk068;`; none |
| src/staging/blk_00960000_od.cpp:2926 | `struct PlayerDOFOwner` | BY-NUMBER | 378 members at or past 0x68, first +0x68 at line 2954 `int unk068;`; none |
| src/staging/blk_00960000_od.cpp:5874 | `struct ActorDecomp` | BY-NUMBER | 481 members at or past 0x68, first +0x68 at line 6030 `int unk068;`; none |
| src/staging/blk_009a0000_od.cpp:3580 | `struct ActorX` | BY-NUMBER | 18 members at or past 0x68, first +0x68 at line 3608 `int unk68;`; none |
| src/staging/blk_009a0000_od.cpp:6402 | `struct Actor9af` | BY-NUMBER | 31 members at or past 0x68, first +0x68 at line 6430 `int unk68;`; none |
| src/staging/blk_009a0000_od.cpp:7046 | `struct ActorHit` | BY-NUMBER | 16 members at or past 0x68, first +0x68 at line 7347 `int unk68;`; none |
| src/staging/blk_009a0000_od.cpp:8466 | `struct HitActor` | BY-NUMBER | 12 members at or past 0x68, first +0x68 at line 8635 `int unk68;`; none |
| src/staging/blk_009c0000_o2_od_oy_noo2_variant.cpp:101 | `struct xActor` | BY-NUMBER | 1 members at or past 0x68, first +0xfc at line 230 `xActor* m_fc;`; none |
| src/staging/blk_009c0000_od.cpp:3284 | `struct ImpProjectile` | BY-NUMBER | 4 members at or past 0x68, first +0xf8 at line 3378 `ImpImpactSet* pImpacts;`; none |
| src/staging/blk_00a40000_o2.cpp:4901 | `struct Ref68` | BY-NUMBER | 1 members at or past 0x68, first +0x68 at line 4929 `int* m_piValue;`; none |
| src/staging/blk_00ba0000_o2.cpp:12380 | `struct BB5DD0Ref` | BY-NUMBER | 21 members at or past 0x68, first +0x68 at line 12408 `int unk68;`; none |
| src/staging/blk_00c40000_od.cpp:5074 | `class ActorTable` | BY-NUMBER | 1 members at or past 0x68, first +0x90 at line 5084 `int m_90;`; none |
| src/staging/blk_00c40000_od.cpp:8170 | `struct KwHi {` | BY-NUMBER | 1 members at or past 0x68, first +0xed at line 8199 `bool bAnimated;`; none |
| src/staging/blk_00c40000_od_ehs_ob1_noehsc_variant.cpp:3907 | `struct KwHi {` | BY-NUMBER | 1 members at or past 0x68, first +0xed at line 3936 `bool bAnimated;`; none |
| src/staging/blk_00c40000_od_ob1_variant.cpp:4454 | `struct KwHi` | BY-NUMBER | 1 members at or past 0x68, first +0xed at line 4484 `bool bAnimated;`; none |
| src/staging/blk_00c40000_od_ob1_variant_helpers_variant.cpp:3888 | `struct KwHi {` | BY-NUMBER | 1 members at or past 0x68, first +0xed at line 3917 `bool bAnimated;`; none |
| src/staging/blk_00c40000_od_ob1_variant_rtm_variant.cpp:4431 | `struct KwHi` | BY-NUMBER | 1 members at or past 0x68, first +0xed at line 4461 `bool bAnimated;`; none |
| src/staging/blk_00c60000_o2.cpp:9041 | `class C70B60Character` | BY-NUMBER | 223 members at or past 0x68, first +0x68 at line 9121 `int unk068;`; none |
| src/staging/blk_00c60000_o2.cpp:10673 | `class C761F0Character` | BY-NUMBER | 33 members at or past 0x68, first +0x68 at line 10702 `int unk68;`; none |
| src/staging/blk_00c60000_o2.cpp:25129 | `struct RayRefObject` | BY-NUMBER | 187 members at or past 0x68, first +0x68 at line 25157 `int unk068;`; none |
| src/staging/blk_00c60000_od_o2_nood_variant.cpp:3749 | `struct Actor_c7` | BY-NUMBER | 145 members at or past 0x68, first +0x68 at line 3779 `unsigned int unk068;`; none |
| src/staging/blk_00e40000_o2.cpp:3044 | `struct ActorEntry {` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 3048 `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;`; none |
| src/staging/blk_00e40000_o2_decl_variant.cpp:1369 | `struct ActorEntry` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1397 `int unk068;`; none |
| src/staging/blk_00e40000_o2_decl_variant_ob1_variant.cpp:1372 | `struct ActorEntry` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1400 `int unk068;`; none |
| src/staging/blk_00e40000_o2_fpfast_variant.cpp:1369 | `struct ActorEntry` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1397 `int unk068;`; none |
| src/staging/blk_00e40000_o2_fpfast_variant_rtm_variant.cpp:1371 | `struct ActorEntry` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1399 `int unk068;`; none |
| src/staging/blk_00e40000_o2_gs_nogs_variant.cpp:1247 | `struct ActorEntry {` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1251 `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;`; none |
| src/staging/blk_00e40000_o2_gs_nogs_variant_rtm_variant.cpp:1249 | `struct ActorEntry {` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1253 `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;`; none |
| src/staging/blk_00e40000_o2_rtm_variant.cpp:1246 | `struct ActorEntry {` | BY-NUMBER | 108 members at or past 0x68, first +0x68 at line 1250 `int unk060; int unk064; int unk068; int unk06c; int unk070; int unk074; int unk078; int unk07c;`; none |

#### E. Declarations that adapt by inheritance (asserts aside) (84)

| path:line | the code | classification | why |
|---|---|---|---|
| include/Actor.h:16 | `class Actor : public MobileObject,` | ADAPTS | 87 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| include/Actor_decl_middlehighprocess.h:17 | `class Actor : public MobileObject,` | ADAPTS | 87 members; asserts 0x1B4; rests on include/TESObjectREFR_decl_middlehighprocess.h:13 |
| include/Actor_decl_middlelowprocess.h:17 | `class Actor : public MobileObject,` | ADAPTS | 87 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| include/Character.h:7 | `class Character : public Actor` | ADAPTS | 7 members; asserts 0x1C8; rests on include/TESObjectREFR.h:12 |
| include/MobileObject.h:12 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR.h:12 |
| include/MobileObject_decl_grenadeprojectile.h:12 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR_decl_grenadeprojectile.h:13 |
| include/MobileObject_decl_middlehighprocess.h:12 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR_decl_middlehighprocess.h:13 |
| include/PlayerCharacter.h:7 | `class PlayerCharacter : public Character` | ADAPTS | 28 members; asserts 0xE50; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_magic_actor.h:15 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_rtti2_actor.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_rtti_actor.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/actor_rtti_character.h:23 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/character_decls.h:16 | `class Character : public Actor` | ADAPTS | 7 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/character_decls_rtti_character.h:16 | `class Character : public Actor` | ADAPTS | 7 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/grenadeprojectile_types.h:114 | `class Projectile : public MobileObject` | ADAPTS | 35 members; asserts 368; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/grenadeprojectile_types.h:291 | `class GrenadeProjectile : public Projectile` | ADAPTS | 2 members; asserts 384; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:117 | `class Projectile : public MobileObject` | ADAPTS | 35 members; asserts 368; rests on include/TESObjectREFR_decl_grenadeprojectile.h:13 |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:294 | `class GrenadeProjectile : public Projectile` | ADAPTS | 2 members; asserts 384; rests on include/TESObjectREFR_decl_grenadeprojectile.h:13 |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:123 | `class Projectile : public MobileObject` | ADAPTS | 35 members; asserts 368; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:293 | `class FlameProjectile : public Projectile` | ADAPTS | 3 members; asserts 384; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/combat/projectile_types_Projectile.h:122 | `class Projectile : public MobileObject` | ADAPTS | 35 members; asserts 368; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/highprocess_actor.h:397 | `class MobileObject : public TESObjectREFR` | ADAPTS | 2 members; rests on src/fallout/ai/highprocess_actor.h:56 |
| src/fallout/ai/highprocess_actor.h:415 | `class Actor : public MobileObject` | ADAPTS | 2 members; rests on src/fallout/ai/highprocess_actor.h:56 |
| src/fallout/ai/lowprocess_Actor.h:17 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on src/fallout/ai/lowprocess_TESObjectREFR.h:14 |
| src/fallout/ai/lowprocess_MobileObject.h:7 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout/ai/lowprocess_TESObjectREFR.h:14 |
| src/fallout/ai/lowprocess_decls.h:347 | `class PlayerCharacter : public Actor` | ADAPTS | 2 members; rests on src/fallout/ai/lowprocess_TESObjectREFR.h:14 |
| src/fallout/ai/mobileobject_decls.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/movement/playermover_actor.h:14 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/movement/playermover_mobile.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_actor_decls.h:15 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_decls.h:50 | `class PlayerCharacter : public Character` | ADAPTS | 23 members; asserts 0xE50; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/processlists_private/processlists_Actor.h:13 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_Character.h:7 | `class Character : public Actor` | ADAPTS | 7 members; asserts 0x1C8; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_Explosion.h:16 | `class Explosion : public MobileObject` | ADAPTS | 25 members; asserts 0x104; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_MobileObject.h:7 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_PlayerCharacter.h:7 | `class PlayerCharacter : public Character` | ADAPTS | 21 members; asserts 0xE50; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/ai/processlists_private/processlists_Projectile.h:20 | `class Projectile : public MobileObject` | ADAPTS | 31 members; asserts 0x150; rests on src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:10 |
| src/fallout/interface/interface_rebase_Actor.h:12 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on src/fallout/interface/interface_rebase_TESObjectREFR.h:9 |
| src/fallout/interface/interface_rebase_Character.h:6 | `class Character : public Actor` | ADAPTS | 7 members; asserts 0x1C8; rests on src/fallout/interface/interface_rebase_TESObjectREFR.h:9 |
| src/fallout/interface/interface_rebase_MobileObject.h:6 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout/interface/interface_rebase_TESObjectREFR.h:9 |
| src/fallout/interface/interface_rebase_PlayerCharacter.h:6 | `class PlayerCharacter : public Character` | ADAPTS | 23 members; asserts 0xE50; rests on src/fallout/interface/interface_rebase_TESObjectREFR.h:9 |
| src/fallout/interface/menus/mapmenu_decls.h:435 | `class Character : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout/interface/menus/mapmenu_decls.h:305 |
| src/fallout/interface/menus/mapmenu_decls_decl_mapmenu.h:437 | `class Character : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout/interface/menus/mapmenu_decls_decl_mapmenu.h:307 |
| src/fallout/magic/magiccaster_private_MobileObject.h:7 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout/magic/magiccaster_private_TESObjectREFR.h:10 |
| src/fallout_shared/combatformulas_actor.h:14 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on include/TESObjectREFR.h:12 |
| src/fallout_shared/packagelocation_process.h:338 | `class MobileObject : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout_shared/packagelocation_reference.h:11 |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR.h:10 |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR_decl_tesconditionfunctions.h:10 |
| src/fallout_shared/tesnpc_pc_decls.h:393 | `class MobileObject : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout_shared/tesnpc_pc_decls.h:180 |
| src/fallout_shared/tesnpc_pc_decls.h:407 | `class Actor : public MobileObject, public MagicCaster` | ADAPTS | 4 members; rests on src/fallout_shared/tesnpc_pc_decls.h:180 |
| src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:393 | `class MobileObject : public TESObjectREFR` | ADAPTS | 1 members; rests on src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:180 |
| src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:407 | `class Actor : public MobileObject, public MagicCaster` | ADAPTS | 4 members; rests on src/fallout_shared/tesnpc_pc_decls_decl_tesnpc.h:180 |
| src/statsmenu_Actor.h:14 | `class Actor : public MobileObject,` | ADAPTS | 82 members; asserts 0x1B4; rests on src/statsmenu_TESObjectREFR.h:11 |
| src/statsmenu_Character.h:8 | `class Character : public Actor` | ADAPTS | 7 members; asserts 0x1C8; rests on src/statsmenu_TESObjectREFR.h:11 |
| src/statsmenu_MobileObject.h:8 | `class MobileObject : public TESObjectREFR` | ADAPTS | 17 members; asserts 0x88; rests on src/statsmenu_TESObjectREFR.h:11 |
| src/statsmenu_PlayerCharacter.h:8 | `class PlayerCharacter : public Character` | ADAPTS | 21 members; asserts 0xE50; rests on src/statsmenu_TESObjectREFR.h:11 |
| src/fallout/ai/actor_magic.cpp:8021 | `struct WaterActor : TESObjectREFR` | ADAPTS | 30 members; rests on src/fallout/ai/actor_magic_refr.h:11 |
| src/fallout/ai/character_rtti_variant.cpp:2492 | `struct FUN_008d22b0_shell : public Actor` | ADAPTS | 2 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/highprocess.cpp:10285 | `struct FUN_008feb60_shell : public PlayerCharacter` | ADAPTS | 3 members; rests on src/fallout/ai/highprocess_actor.h:56 |
| src/fallout/ai/middlehighprocess.cpp:19351 | `struct ActivationPlayer : Actor` | ADAPTS | 23 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/middlehighprocess_gs_nogs_rtm_variant.cpp:7976 | `struct ActivationPlayer : Actor` | ADAPTS | 23 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/mobileobject.cpp:9520 | `struct DialogueHost : TESObjectREFR` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:4662 | `struct PlayerCharacterStandin : public Character` | ADAPTS | 366 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:15372 | `struct ActorAnimation : TESObjectREFR` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:15668 | `struct PCTravelStub : Character` | ADAPTS | 381 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:55762 | `class PlayerNearbyRefs : public Character` | ADAPTS | 389 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:61687 | `struct PlayerLoadFields : Character` | ADAPTS | 596 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:63118 | `struct PlayerAudio : Character` | ADAPTS | 749 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:68400 | `struct PlayerAIControlFields : Character` | ADAPTS | 374 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:69011 | `struct PickPocketWarningState : Character` | ADAPTS | 28 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter.cpp:69134 | `struct StealWarningState : Character` | ADAPTS | 26 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:3932 | `struct PlayerCharacterStandin : public Character` | ADAPTS | 366 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:8904 | `struct PCTravelStub : Character` | ADAPTS | 381 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:26729 | `class PlayerNearbyRefs : public Character` | ADAPTS | 389 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:30674 | `struct PlayerLoadFields : Character` | ADAPTS | 596 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:31652 | `struct PlayerAudio : Character` | ADAPTS | 749 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:35405 | `struct PlayerAIControlFields : Character` | ADAPTS | 374 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:35964 | `struct PickPocketWarningState : Character` | ADAPTS | 28 members; rests on include/TESObjectREFR.h:12 |
| src/fallout/ai/playercharacter_rtti2_variant.cpp:36049 | `struct StealWarningState : Character` | ADAPTS | 26 members; rests on include/TESObjectREFR.h:12 |
| src/fallout_shared/animation.cpp:7770 | `struct ActorView : MobileObject` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |
| src/fallout_shared/inventorychanges.cpp:5253 | `struct Actor90 : MobileObject` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |
| src/fallout_shared/inventorychanges_ctxr_variant.cpp:2048 | `struct Actor90 : MobileObject` | ADAPTS | 1 members; rests on include/TESObjectREFR.h:12 |

#### F. Size assertions of the family (65)

| path:line | the code | classification | why |
|---|---|---|---|
| include/Actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| include/Actor_decl_middlehighprocess.h:251 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| include/Actor_decl_middlelowprocess.h:254 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| include/Character.h:21 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | SIZE-ASSERT | fails to compile once the class grows |
| include/MobileObject.h:102 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| include/MobileObject_decl_grenadeprojectile.h:102 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| include/MobileObject_decl_middlehighprocess.h:102 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| include/PlayerCharacter.h:52 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| include/TESObjectREFR.h:106 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| include/TESObjectREFR_decl_grenadeprojectile.h:107 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| include/TESObjectREFR_decl_middlehighprocess.h:110 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_magic_actor.h:245 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_magic_refr.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_refr.h:99 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_refr_decl_actor_rtti_variant.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_rtti2_actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_rtti_actor.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h:257 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/actor_rtti_character.h:250 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/grenadeprojectile_types.h:259 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/grenadeprojectile_types.h:321 | `FNV_STATIC_ASSERT(sizeof(GrenadeProjectile) == 384);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:262 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:327 | `FNV_STATIC_ASSERT(sizeof(GrenadeProjectile) == 384);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:260 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h:321 | `FNV_STATIC_ASSERT(sizeof(FlameProjectile) == 384);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/combat/projectile_types_Projectile.h:261 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 368);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/lowprocess_Actor.h:257 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/lowprocess_MobileObject.h:82 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/lowprocess_TESObjectREFR.h:124 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/mobileobject_decls.h:84 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/movement/playermover_actor.h:226 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/movement/playermover_mobile.h:80 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/playercharacter_actor_decls.h:228 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/playercharacter_decls.h:90 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_Actor.h:228 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_Character.h:20 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_Explosion.h:53 | `FNV_STATIC_ASSERT(sizeof(Explosion) == 0x104);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_MobileObject.h:82 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_PlayerCharacter.h:41 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_Projectile.h:83 | `FNV_STATIC_ASSERT(sizeof(Projectile) == 0x150);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/ai/processlists_private/processlists_TESObjectREFR.h:101 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/dialogue/menutopic_tesobjectrefr.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_Actor.h:223 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_Character.h:19 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_MobileObject.h:77 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_PlayerCharacter.h:42 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/interface/interface_rebase_TESObjectREFR.h:96 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/magic/magiccaster_private_MobileObject.h:78 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout/magic/magiccaster_private_TESObjectREFR.h:97 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/bgsperk_worker.h:362 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/combatformulas_actor.h:226 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/medialocationcontroller_update_decls.h:241 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/medialocationcontroller_update_decls_decl_medialocationcontroller.h:242 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/packagelocation_reference.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/pathfinding/navmesh_loadsave_TESObjectREFR.h:97 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h:80 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h:80 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR.h:97 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/fallout_shared/tesconditionfunctions_conditionfn_dep_TESObjectREFR_decl_tesconditionfunctions.h:100 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_Actor.h:224 | `FNV_STATIC_ASSERT(sizeof(Actor) == 0x1B4);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_Character.h:21 | `FNV_STATIC_ASSERT(sizeof(Character) == 0x1C8);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_MobileObject.h:79 | `FNV_STATIC_ASSERT(sizeof(MobileObject) == 0x88);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_PlayerCharacter.h:41 | `FNV_STATIC_ASSERT(sizeof(PlayerCharacter) == 0xE50);` | SIZE-ASSERT | fails to compile once the class grows |
| src/statsmenu_TESObjectREFR.h:98 | `FNV_STATIC_ASSERT(sizeof(TESObjectREFR) == 0x68);` | SIZE-ASSERT | fails to compile once the class grows |

#### G. offsetof assertions at or past 0x68, per file (1600 in 44 files)

| file | asserts | first (path:line, the code) |
|---|---:|---|
| include/Actor.h | 70 | include/Actor.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| include/Actor_decl_middlehighprocess.h | 70 | include/Actor_decl_middlehighprocess.h:252 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| include/Actor_decl_middlelowprocess.h | 70 | include/Actor_decl_middlelowprocess.h:255 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| include/Character.h | 6 | include/Character.h:22 `FNV_STATIC_ASSERT(offsetof(Character, pBiped) == 0x1B4);` |
| include/MobileObject.h | 17 | include/MobileObject.h:103 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| include/MobileObject_decl_grenadeprojectile.h | 17 | include/MobileObject_decl_grenadeprojectile.h:103 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| include/MobileObject_decl_middlehighprocess.h | 17 | include/MobileObject_decl_middlehighprocess.h:103 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| include/PlayerCharacter.h | 13 | include/PlayerCharacter.h:53 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, ActorValueModifierData) == 0x244);` |
| src/fallout/ai/actor.h | 70 | src/fallout/ai/actor.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_magic_actor.h | 70 | src/fallout/ai/actor_magic_actor.h:246 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_rtti2_actor.h | 70 | src/fallout/ai/actor_rtti2_actor.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_rtti_actor.h | 70 | src/fallout/ai/actor_rtti_actor.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h | 70 | src/fallout/ai/actor_rtti_actor_decl_actor_rtti_variant.h:258 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/actor_rtti_character.h | 70 | src/fallout/ai/actor_rtti_character.h:251 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/combat/grenadeprojectile_types.h | 32 | src/fallout/ai/combat/grenadeprojectile_types.h:260 `FNV_STATIC_ASSERT(offsetof(Projectile, m_kProjectileImpactList) == 136);` |
| src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h | 32 | src/fallout/ai/combat/grenadeprojectile_types_decl_grenadeprojectile.h:263 `FNV_STATIC_ASSERT(offsetof(Projectile, m_kProjectileImpactList) == 136);` |
| src/fallout/ai/combat/projectile_types_FlameProjectile.h | 33 | src/fallout/ai/combat/projectile_types_FlameProjectile.h:261 `FNV_STATIC_ASSERT(offsetof(Projectile, m_kProjectileImpactList) == 136);` |
| src/fallout/ai/combat/projectile_types_Projectile.h | 31 | src/fallout/ai/combat/projectile_types_Projectile.h:262 `FNV_STATIC_ASSERT(offsetof(Projectile, m_kProjectileImpactList) == 136);` |
| src/fallout/ai/lowprocess_Actor.h | 70 | src/fallout/ai/lowprocess_Actor.h:258 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/lowprocess_MobileObject.h | 17 | src/fallout/ai/lowprocess_MobileObject.h:83 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/ai/mobileobject_decls.h | 17 | src/fallout/ai/mobileobject_decls.h:85 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/ai/movement/playermover_actor.h | 70 | src/fallout/ai/movement/playermover_actor.h:227 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/movement/playermover_mobile.h | 17 | src/fallout/ai/movement/playermover_mobile.h:81 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/ai/playercharacter_actor_decls.h | 70 | src/fallout/ai/playercharacter_actor_decls.h:229 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/playercharacter_decls.h | 14 | src/fallout/ai/playercharacter_decls.h:91 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, m_pCombatData) == 0xD64);` |
| src/fallout/ai/processlists_private/processlists_Actor.h | 70 | src/fallout/ai/processlists_private/processlists_Actor.h:229 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/ai/processlists_private/processlists_Character.h | 6 | src/fallout/ai/processlists_private/processlists_Character.h:21 `FNV_STATIC_ASSERT(offsetof(Character, pBiped) == 0x1B4);` |
| src/fallout/ai/processlists_private/processlists_Explosion.h | 25 | src/fallout/ai/processlists_private/processlists_Explosion.h:54 `FNV_STATIC_ASSERT(offsetof(Explosion, m_fFirstFloatValue) == 0x88);` |
| src/fallout/ai/processlists_private/processlists_MobileObject.h | 17 | src/fallout/ai/processlists_private/processlists_MobileObject.h:83 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/ai/processlists_private/processlists_PlayerCharacter.h | 13 | src/fallout/ai/processlists_private/processlists_PlayerCharacter.h:42 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, ActorValueModifierData) == 0x244);` |
| src/fallout/ai/processlists_private/processlists_Projectile.h | 31 | src/fallout/ai/processlists_private/processlists_Projectile.h:84 `FNV_STATIC_ASSERT(offsetof(Projectile, kImpacts) == 0x88);` |
| src/fallout/interface/interface_rebase_Actor.h | 70 | src/fallout/interface/interface_rebase_Actor.h:224 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout/interface/interface_rebase_Character.h | 6 | src/fallout/interface/interface_rebase_Character.h:20 `FNV_STATIC_ASSERT(offsetof(Character, pBiped) == 0x1B4);` |
| src/fallout/interface/interface_rebase_MobileObject.h | 17 | src/fallout/interface/interface_rebase_MobileObject.h:78 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout/interface/interface_rebase_PlayerCharacter.h | 14 | src/fallout/interface/interface_rebase_PlayerCharacter.h:43 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, p1stPersonAnimation) == 0x690);` |
| src/fallout/interface/menus/dialogmenu_runtime.h | 1 | src/fallout/interface/menus/dialogmenu_runtime.h:937 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, actorValueOwner) == 0xA4);` |
| src/fallout/magic/magiccaster_private_MobileObject.h | 17 | src/fallout/magic/magiccaster_private_MobileObject.h:79 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout_shared/combatformulas_actor.h | 70 | src/fallout_shared/combatformulas_actor.h:227 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h | 17 | src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject.h:81 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h | 17 | src/fallout_shared/tesconditionfunctions_conditionfn_MobileObject_decl_tesconditionfunctions.h:81 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/statsmenu_Actor.h | 70 | src/statsmenu_Actor.h:225 `FNV_STATIC_ASSERT(offsetof(Actor, m_pRagdollController) == 0xAC);` |
| src/statsmenu_Character.h | 6 | src/statsmenu_Character.h:22 `FNV_STATIC_ASSERT(offsetof(Character, pBiped) == 0x1B4);` |
| src/statsmenu_MobileObject.h | 17 | src/statsmenu_MobileObject.h:80 `FNV_STATIC_ASSERT(offsetof(MobileObject, m_pBaseProcess) == 0x68);` |
| src/statsmenu_PlayerCharacter.h | 13 | src/statsmenu_PlayerCharacter.h:42 `FNV_STATIC_ASSERT(offsetof(PlayerCharacter, ActorValueModifierData) == 0x244);` |

#### H. Counted, not listed row by row

- REAL NO-LAYOUT: 700 declarations in 350 files
- VIEW NO-LAYOUT: 868 declarations in 97 files
- REAL BELOW-0x68: 7 declarations in 7 files
- VIEW BELOW-0x68: 10 declarations in 4 files
- STANDIN BELOW-0x68: 1479 declarations in 428 files

